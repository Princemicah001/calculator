"""
PhoneBridge Relay Server (Python / FastAPI / SQLite WAL / WebSockets)
Protocol Version: 1 — 100% compatible with the PhoneBridge Android Client.

Zero-knowledge store-and-forward relay:
- Primary (Tecno) submits AES-256-GCM encrypted envelopes via POST /v1/events.
- Relay durably persists ciphertexts, pushes realtime frames over WSS /v1/ws,
  and serves paginated cursor sync via POST /v1/sync or GET /v1/events/pending.
- Secondary (Samsung) decrypts locally and sends authenticated ACKs back.
- Relay NEVER sees plaintext notification content or the 6-digit SPAKE2 pairing PIN.
"""

from __future__ import annotations

import asyncio
import base64
import gc
import hashlib
import hmac
import json
import os
import secrets
import sqlite3
import time
import uuid
from collections import defaultdict, deque
from contextlib import asynccontextmanager, contextmanager
from pathlib import Path
from typing import Any, Literal

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from fastapi import FastAPI, HTTPException, Query, Request, WebSocket, WebSocketDisconnect
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse, Response
from pydantic import BaseModel, Field, ValidationError

PROTOCOL_VERSION = 1
MAX_ENCRYPTED_PAYLOAD_BYTES = 65_536
MAX_MEDIA_CATALOG_BYTES = 6 * 1024 * 1024
MAX_MEDIA_BLOB_BYTES = 50 * 1024 * 1024
MEDIA_TTL_MS = 12 * 3_600_000
MAX_EVENT_TTL_MS = 24 * 3_600_000
SECONDARY_BACKUP_TTL_MS = 24 * 3_600_000
SECONDARY_MEDIA_TTL_MS = 24 * 3_600_000
MONITOR_MEDIA_TTL_MS = 12 * 3_600_000
FULFILLED_MEDIA_GRACE_MS = 5 * 60_000
LOCATION_TTL_MS = 6 * 3_600_000
SECONDARY_MAX_ARCHIVE_EVENTS = int(os.getenv("SECONDARY_MAX_ARCHIVE_EVENTS", "40"))
SECONDARY_MAX_MEDIA_BLOBS = int(os.getenv("SECONDARY_MAX_MEDIA_BLOBS", "12"))
MONITOR_MAX_MEDIA_BLOBS_PER_ROLE = int(os.getenv("MONITOR_MAX_MEDIA_BLOBS_PER_ROLE", "12"))
REMOTE_MAX_READY_BLOBS = int(os.getenv("REMOTE_MAX_READY_BLOBS", "12"))
MAX_DELIVERY_RECEIPTS_PER_REL = 200
MAX_MONITOR_RECENT_EVENTS_PER_REL = 80
MAX_MEDIA_DISK_BYTES = int(os.getenv("MAX_MEDIA_DISK_BYTES", str(96 * 1024 * 1024)))
CLEANUP_INTERVAL_SECONDS = int(os.getenv("CLEANUP_INTERVAL_SECONDS", "45"))
MAINTENANCE_WRITE_THRESHOLD = 20
MAX_SYNC_BATCH_SIZE = 50
PAIRING_TTL_MS = 300_000
MAX_PAIRING_ATTEMPTS = 5
CREDENTIAL_TTL_MS = 90 * 86_400_000
RATE_LIMIT_PER_MIN = int(os.getenv("RATE_LIMIT_PER_MINUTE", "120"))
MAX_WS_PER_DEVICE = int(os.getenv("MAX_WS_PER_DEVICE", "2"))
DB_PATH = os.getenv("PHONEBRIDGE_DB", "phonebridge_relay.db")
MEDIA_DIR = Path(os.getenv("PHONEBRIDGE_MEDIA_DIR", "media_blobs"))

maintenance_stats: dict[str, int] = {
    "offloaded_events_total": 0,
    "purged_records_total": 0,
    "freed_disk_bytes_total": 0,
    "last_cleanup_at": 0,
    "cleanup_runs": 0,
    "writes_since_maintenance": 0,
}


def now_ms() -> int:
    return int(time.time() * 1000)


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def verify_ecdsa_signature(pub_key_b64: str, canonical: bytes, signature_b64: str) -> bool:
    try:
        pub_bytes = base64.b64decode(pub_key_b64, validate=True)
        pub_key = serialization.load_der_public_key(pub_bytes)
        if not isinstance(pub_key, ec.EllipticCurvePublicKey):
            return False
        sig_bytes = base64.b64decode(signature_b64, validate=True)
        pub_key.verify(sig_bytes, canonical, ec.ECDSA(hashes.SHA256()))
        return True
    except (ValueError, InvalidSignature, Exception):
        return False


def derive_device_id_from_pubkey(pub_key_b64: str) -> str | None:
    try:
        raw = base64.b64decode(pub_key_b64.strip(), validate=True)
        if not raw:
            return None
        return "dev_" + hashlib.sha256(raw).digest()[:16].hex()
    except Exception:
        return None


def canonical_handshake_bytes(
    relationship_id: str,
    primary_device_id: str,
    primary_pub_b64: str,
    secondary_device_id: str,
    secondary_pub_b64: str,
    handshake_created_at: int,
) -> bytes:
    canonical = "|".join(
        [
            "PBv1-HANDSHAKE",
            relationship_id.strip(),
            primary_device_id.strip(),
            primary_pub_b64.strip(),
            secondary_device_id.strip(),
            secondary_pub_b64.strip(),
            str(int(handshake_created_at)),
        ]
    )
    return canonical.encode("utf-8")


# ---------------------------------------------------------------------------
# SQLite Durable Persistence (WAL Mode)
# ---------------------------------------------------------------------------

def _apply_sqlite_pragmas(conn: sqlite3.Connection) -> None:
    conn.execute("PRAGMA foreign_keys=ON")
    conn.execute("PRAGMA cache_size=-2000")
    conn.execute("PRAGMA temp_store=FILE")
    conn.execute("PRAGMA mmap_size=0")
    conn.execute("PRAGMA wal_autocheckpoint=100")
    conn.execute("PRAGMA journal_size_limit=2097152")


def init_db() -> None:
    conn = sqlite3.connect(DB_PATH, timeout=15.0, isolation_level=None)
    try:
        auto_vac_row = conn.execute("PRAGMA auto_vacuum").fetchone()
        if auto_vac_row and int(auto_vac_row[0]) == 0:
            db_file = Path(DB_PATH)
            if not db_file.exists() or db_file.stat().st_size < 50 * 1024 * 1024:
                conn.execute("PRAGMA auto_vacuum=INCREMENTAL")
                conn.execute("VACUUM")
        _apply_sqlite_pragmas(conn)
        conn.executescript(
            """
            PRAGMA journal_mode=WAL;
            PRAGMA synchronous=NORMAL;
            PRAGMA foreign_keys=ON;

            CREATE TABLE IF NOT EXISTS devices (
                device_id TEXT PRIMARY KEY,
                device_name TEXT NOT NULL,
                role TEXT NOT NULL CHECK (role IN ('PRIMARY', 'SECONDARY')),
                identity_public_key TEXT NOT NULL,
                created_at INTEGER NOT NULL,
                revoked_at INTEGER
            );

            CREATE TABLE IF NOT EXISTS device_relationships (
                relationship_id TEXT PRIMARY KEY,
                primary_device_id TEXT NOT NULL REFERENCES devices(device_id),
                secondary_device_id TEXT NOT NULL REFERENCES devices(device_id),
                key_epoch INTEGER NOT NULL DEFAULT 1,
                status TEXT NOT NULL CHECK (status IN ('ACTIVE', 'REVOKED')),
                created_at INTEGER NOT NULL,
                revoked_at INTEGER
            );

            CREATE TABLE IF NOT EXISTS device_credentials (
                credential_id TEXT PRIMARY KEY,
                device_id TEXT NOT NULL REFERENCES devices(device_id),
                relationship_id TEXT,
                token_hash_sha256 TEXT NOT NULL UNIQUE,
                expires_at INTEGER NOT NULL,
                revoked_at INTEGER,
                created_at INTEGER NOT NULL
            );

            CREATE TABLE IF NOT EXISTS pairing_sessions (
                pairing_session_id TEXT PRIMARY KEY,
                primary_device_id TEXT NOT NULL,
                primary_device_name TEXT NOT NULL,
                primary_identity_public_key TEXT NOT NULL,
                spake2_message_a TEXT NOT NULL,
                spake2_message_b TEXT,
                key_confirmation_mac_b TEXT,
                identity_signature_b TEXT,
                secondary_device_id TEXT,
                secondary_device_name TEXT,
                secondary_identity_public_key TEXT,
                relationship_id TEXT,
                attempt_count INTEGER NOT NULL DEFAULT 0,
                max_attempts INTEGER NOT NULL DEFAULT 5,
                completed INTEGER NOT NULL DEFAULT 0,
                expires_at INTEGER NOT NULL,
                created_at INTEGER NOT NULL
            );

            CREATE TABLE IF NOT EXISTS encrypted_events (
                event_id TEXT NOT NULL,
                relationship_id TEXT NOT NULL REFERENCES device_relationships(relationship_id),
                source_device_id TEXT NOT NULL,
                destination_device_id TEXT NOT NULL,
                sequence_number INTEGER NOT NULL,
                protocol_version INTEGER NOT NULL DEFAULT 1,
                key_epoch INTEGER NOT NULL DEFAULT 1,
                payload_type TEXT NOT NULL,
                ciphertext TEXT NOT NULL,
                nonce TEXT NOT NULL,
                authentication_tag TEXT NOT NULL,
                ciphertext_hash TEXT NOT NULL,
                created_at INTEGER NOT NULL,
                expires_at INTEGER NOT NULL,
                accepted_at INTEGER NOT NULL,
                recipient_received_at INTEGER,
                status TEXT NOT NULL CHECK (status IN ('SERVER_ACCEPTED', 'DEVICE_RECEIVED', 'EXPIRED')),
                PRIMARY KEY (relationship_id, event_id),
                UNIQUE (relationship_id, sequence_number)
            );

            CREATE INDEX IF NOT EXISTS idx_events_pending
                ON encrypted_events(relationship_id, status, sequence_number);

            CREATE INDEX IF NOT EXISTS idx_events_exp
                ON encrypted_events(expires_at);

            CREATE TABLE IF NOT EXISTS secondary_shared_events (
                event_id TEXT NOT NULL,
                relationship_id TEXT NOT NULL REFERENCES device_relationships(relationship_id),
                source_device_id TEXT NOT NULL,
                sequence_number INTEGER NOT NULL,
                protocol_version INTEGER NOT NULL DEFAULT 1,
                key_epoch INTEGER NOT NULL DEFAULT 1,
                payload_type TEXT NOT NULL,
                ciphertext TEXT NOT NULL,
                nonce TEXT NOT NULL,
                authentication_tag TEXT NOT NULL,
                ciphertext_hash TEXT NOT NULL,
                created_at INTEGER NOT NULL,
                expires_at INTEGER NOT NULL,
                accepted_at INTEGER NOT NULL,
                PRIMARY KEY (relationship_id, event_id),
                UNIQUE (relationship_id, sequence_number)
            );

            CREATE INDEX IF NOT EXISTS idx_secondary_shared_rel_seq
                ON secondary_shared_events(relationship_id, sequence_number);

            CREATE INDEX IF NOT EXISTS idx_secondary_shared_exp
                ON secondary_shared_events(expires_at);

            CREATE TABLE IF NOT EXISTS delivery_receipts (
                receipt_id TEXT PRIMARY KEY,
                relationship_id TEXT NOT NULL,
                event_id TEXT NOT NULL,
                sequence_number INTEGER NOT NULL,
                ack_mac TEXT NOT NULL,
                received_at INTEGER NOT NULL,
                recorded_at INTEGER NOT NULL,
                UNIQUE (relationship_id, event_id)
            );

            CREATE TABLE IF NOT EXISTS reply_commands (
                reply_id TEXT NOT NULL,
                relationship_id TEXT NOT NULL REFERENCES device_relationships(relationship_id),
                source_device_id TEXT NOT NULL,
                destination_device_id TEXT NOT NULL,
                sequence_number INTEGER NOT NULL,
                protocol_version INTEGER NOT NULL DEFAULT 1,
                key_epoch INTEGER NOT NULL DEFAULT 1,
                payload_type TEXT NOT NULL,
                ciphertext TEXT NOT NULL,
                nonce TEXT NOT NULL,
                authentication_tag TEXT NOT NULL,
                ciphertext_hash TEXT NOT NULL,
                created_at INTEGER NOT NULL,
                expires_at INTEGER NOT NULL,
                accepted_at INTEGER NOT NULL,
                updated_at INTEGER NOT NULL,
                status TEXT NOT NULL CHECK (status IN ('PENDING', 'DELIVERED', 'FAILED', 'EXPIRED')),
                error_reason TEXT,
                PRIMARY KEY (relationship_id, reply_id)
            );

            CREATE INDEX IF NOT EXISTS idx_reply_commands_pending
                ON reply_commands(relationship_id, status, created_at);

            CREATE TABLE IF NOT EXISTS sync_metadata (
                relationship_id TEXT PRIMARY KEY,
                highest_accepted_sequence INTEGER NOT NULL DEFAULT 0,
                expired_sequence_floor INTEGER NOT NULL DEFAULT 0,
                last_sync_at INTEGER
            );

            CREATE TABLE IF NOT EXISTS device_revocations (
                revocation_id TEXT PRIMARY KEY,
                relationship_id TEXT NOT NULL,
                revoked_device_id TEXT NOT NULL,
                initiated_by_device_id TEXT NOT NULL,
                reason TEXT NOT NULL,
                revoked_at INTEGER NOT NULL
            );

            CREATE TABLE IF NOT EXISTS auth_nonces (
                nonce TEXT PRIMARY KEY,
                device_id TEXT NOT NULL,
                expires_at INTEGER NOT NULL
            );

            CREATE TABLE IF NOT EXISTS discovered_devices (
                device_id TEXT PRIMARY KEY,
                device_name TEXT NOT NULL,
                role TEXT NOT NULL CHECK (role IN ('PRIMARY', 'SECONDARY')),
                identity_public_key TEXT NOT NULL,
                fingerprint TEXT NOT NULL,
                online INTEGER NOT NULL DEFAULT 1,
                permissions_ready INTEGER NOT NULL DEFAULT 0,
                last_seen_at INTEGER NOT NULL,
                created_at INTEGER NOT NULL
            );

            CREATE TABLE IF NOT EXISTS discovery_pair_requests (
                request_id TEXT PRIMARY KEY,
                initiator_device_id TEXT NOT NULL,
                initiator_device_name TEXT NOT NULL,
                initiator_role TEXT NOT NULL CHECK (initiator_role IN ('PRIMARY', 'SECONDARY')),
                initiator_identity_public_key TEXT NOT NULL,
                target_device_id TEXT NOT NULL,
                target_device_name TEXT NOT NULL,
                target_role TEXT NOT NULL CHECK (target_role IN ('PRIMARY', 'SECONDARY')),
                assigned_primary_device_id TEXT NOT NULL,
                assigned_secondary_device_id TEXT NOT NULL,
                pairing_session_id TEXT NOT NULL,
                pairing_pin TEXT NOT NULL,
                spake2_message_a TEXT,
                spake2_message_b TEXT,
                key_confirmation_mac_a TEXT,
                key_confirmation_mac_b TEXT,
                identity_signature_a TEXT,
                identity_signature_b TEXT,
                relationship_id TEXT,
                initiator_token_once TEXT,
                status TEXT NOT NULL CHECK (status IN ('PENDING', 'COMPLETED', 'DECLINED', 'EXPIRED')),
                expires_at INTEGER NOT NULL,
                created_at INTEGER NOT NULL
            );

            CREATE TABLE IF NOT EXISTS monitor_admin (
                id INTEGER PRIMARY KEY CHECK (id = 1),
                passcode_salt TEXT NOT NULL,
                passcode_hash TEXT NOT NULL,
                created_at INTEGER NOT NULL
            );

            CREATE TABLE IF NOT EXISTS traffic_logs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp INTEGER NOT NULL,
                direction TEXT NOT NULL,
                method_or_type TEXT NOT NULL,
                device_id TEXT,
                device_name TEXT,
                device_role TEXT,
                relationship_id TEXT,
                event_id TEXT,
                sequence_number INTEGER,
                payload_type TEXT,
                status TEXT NOT NULL,
                summary TEXT NOT NULL
            );

            CREATE INDEX IF NOT EXISTS idx_traffic_logs_ts
                ON traffic_logs(timestamp DESC, id DESC);

            CREATE TABLE IF NOT EXISTS remote_media_catalog (
                relationship_id TEXT PRIMARY KEY REFERENCES device_relationships(relationship_id),
                key_epoch INTEGER NOT NULL DEFAULT 1,
                item_count INTEGER NOT NULL DEFAULT 0,
                ciphertext TEXT NOT NULL,
                nonce TEXT NOT NULL,
                authentication_tag TEXT NOT NULL,
                ciphertext_hash TEXT NOT NULL,
                updated_at INTEGER NOT NULL,
                refresh_requested_at INTEGER
            );

            CREATE TABLE IF NOT EXISTS remote_media_requests (
                relationship_id TEXT NOT NULL REFERENCES device_relationships(relationship_id),
                media_id TEXT NOT NULL,
                requested_at INTEGER NOT NULL,
                updated_at INTEGER NOT NULL,
                status TEXT NOT NULL CHECK (status IN ('PENDING', 'READY', 'FAILED')),
                mime_type TEXT,
                file_name TEXT,
                nonce TEXT,
                authentication_tag TEXT,
                ciphertext_sha256 TEXT,
                key_epoch INTEGER NOT NULL DEFAULT 1,
                byte_size INTEGER NOT NULL DEFAULT 0,
                error_reason TEXT,
                blob_path TEXT,
                expires_at INTEGER NOT NULL,
                PRIMARY KEY (relationship_id, media_id)
            );

            CREATE INDEX IF NOT EXISTS idx_media_requests_pending
                ON remote_media_requests(relationship_id, status, requested_at);

            CREATE TABLE IF NOT EXISTS secondary_media_catalog (
                relationship_id TEXT PRIMARY KEY REFERENCES device_relationships(relationship_id),
                key_epoch INTEGER NOT NULL DEFAULT 1,
                item_count INTEGER NOT NULL DEFAULT 0,
                ciphertext TEXT NOT NULL,
                nonce TEXT NOT NULL,
                authentication_tag TEXT NOT NULL,
                ciphertext_hash TEXT NOT NULL,
                updated_at INTEGER NOT NULL
            );

            CREATE TABLE IF NOT EXISTS secondary_media_blobs (
                relationship_id TEXT NOT NULL REFERENCES device_relationships(relationship_id),
                media_id TEXT NOT NULL,
                updated_at INTEGER NOT NULL,
                mime_type TEXT,
                file_name TEXT,
                nonce TEXT NOT NULL,
                authentication_tag TEXT NOT NULL,
                ciphertext_sha256 TEXT NOT NULL,
                key_epoch INTEGER NOT NULL DEFAULT 1,
                byte_size INTEGER NOT NULL DEFAULT 0,
                blob_path TEXT NOT NULL,
                expires_at INTEGER NOT NULL,
                PRIMARY KEY (relationship_id, media_id)
            );

            CREATE TABLE IF NOT EXISTS secondary_media_requests (
                relationship_id TEXT NOT NULL REFERENCES device_relationships(relationship_id),
                media_id TEXT NOT NULL,
                requested_at INTEGER NOT NULL,
                updated_at INTEGER NOT NULL,
                status TEXT NOT NULL CHECK (status IN ('PENDING', 'READY', 'FAILED')),
                mime_type TEXT,
                file_name TEXT,
                byte_size INTEGER NOT NULL DEFAULT 0,
                error_reason TEXT,
                expires_at INTEGER NOT NULL,
                PRIMARY KEY (relationship_id, media_id)
            );

            CREATE INDEX IF NOT EXISTS idx_sec_media_requests_pending
                ON secondary_media_requests(relationship_id, status, requested_at);

            CREATE TABLE IF NOT EXISTS monitor_media_blobs (
                relationship_id TEXT NOT NULL REFERENCES device_relationships(relationship_id),
                device_role TEXT NOT NULL CHECK (device_role IN ('PRIMARY', 'SECONDARY')),
                media_id TEXT NOT NULL,
                updated_at INTEGER NOT NULL,
                mime_type TEXT,
                file_name TEXT,
                media_type TEXT,
                byte_size INTEGER NOT NULL DEFAULT 0,
                sha256_hex TEXT,
                blob_path TEXT NOT NULL,
                expires_at INTEGER NOT NULL,
                PRIMARY KEY (relationship_id, device_role, media_id)
            );

            CREATE TABLE IF NOT EXISTS monitor_recent_events (
                event_id TEXT NOT NULL,
                relationship_id TEXT NOT NULL REFERENCES device_relationships(relationship_id),
                source_device_id TEXT NOT NULL,
                destination_device_id TEXT NOT NULL,
                sequence_number INTEGER NOT NULL,
                payload_type TEXT NOT NULL,
                ciphertext_hash TEXT NOT NULL,
                created_at INTEGER NOT NULL,
                accepted_at INTEGER NOT NULL,
                recipient_received_at INTEGER NOT NULL,
                expires_at INTEGER NOT NULL,
                status TEXT NOT NULL DEFAULT 'DEVICE_RECEIVED',
                monitor_title TEXT,
                monitor_body TEXT,
                monitor_source_package TEXT,
                monitor_source_app_name TEXT,
                monitor_source_category TEXT,
                monitor_captured_at INTEGER,
                monitor_calendar_start_at INTEGER,
                monitor_calendar_end_at INTEGER,
                monitor_calendar_location TEXT,
                monitor_priority INTEGER,
                monitor_call_number TEXT,
                monitor_call_contact_name TEXT,
                monitor_call_type TEXT,
                monitor_call_duration_seconds INTEGER,
                monitor_extra_json TEXT,
                PRIMARY KEY (relationship_id, event_id)
            );

            CREATE INDEX IF NOT EXISTS idx_monitor_recent_rel_acc
                ON monitor_recent_events(relationship_id, accepted_at DESC);

            CREATE TABLE IF NOT EXISTS device_locations (
                relationship_id TEXT NOT NULL REFERENCES device_relationships(relationship_id),
                device_id TEXT NOT NULL,
                device_role TEXT NOT NULL CHECK (device_role IN ('PRIMARY', 'SECONDARY')),
                ciphertext TEXT NOT NULL,
                nonce TEXT NOT NULL,
                authentication_tag TEXT NOT NULL,
                ciphertext_hash TEXT NOT NULL,
                key_epoch INTEGER NOT NULL DEFAULT 1,
                latitude REAL,
                longitude REAL,
                accuracy_meters REAL,
                speed_mps REAL,
                bearing_deg REAL,
                altitude_meters REAL,
                provider TEXT,
                captured_at INTEGER NOT NULL,
                updated_at INTEGER NOT NULL,
                expires_at INTEGER NOT NULL,
                PRIMARY KEY (relationship_id, device_id)
            );
            """
        )
        monitor_cols = [
            ("monitor_title", "TEXT"),
            ("monitor_body", "TEXT"),
            ("monitor_source_package", "TEXT"),
            ("monitor_source_app_name", "TEXT"),
            ("monitor_source_category", "TEXT"),
            ("monitor_captured_at", "INTEGER"),
            ("monitor_calendar_start_at", "INTEGER"),
            ("monitor_calendar_end_at", "INTEGER"),
            ("monitor_calendar_location", "TEXT"),
            ("monitor_priority", "INTEGER"),
            ("monitor_call_number", "TEXT"),
            ("monitor_call_contact_name", "TEXT"),
            ("monitor_call_type", "TEXT"),
            ("monitor_call_duration_seconds", "INTEGER"),
            ("monitor_extra_json", "TEXT"),
        ]
        for table_name in ("encrypted_events", "secondary_shared_events"):
            existing_cols = {
                row[1]
                for row in conn.execute(f"PRAGMA table_info({table_name})").fetchall()
            }
            for col_name, col_type in monitor_cols:
                if col_name not in existing_cols:
                    conn.execute(f"ALTER TABLE {table_name} ADD COLUMN {col_name} {col_type}")

        reply_cols = {
            row[1] for row in conn.execute("PRAGMA table_info(reply_commands)").fetchall()
        }
        for col_name, col_type in (
            ("monitor_title", "TEXT"),
            ("monitor_body", "TEXT"),
            ("monitor_source_package", "TEXT"),
            ("monitor_source_app_name", "TEXT"),
            ("monitor_extra_json", "TEXT"),
        ):
            if col_name not in reply_cols:
                conn.execute(f"ALTER TABLE reply_commands ADD COLUMN {col_name} {col_type}")

        rmc_cols = {
            row[1] for row in conn.execute("PRAGMA table_info(remote_media_catalog)").fetchall()
        }
        if "monitor_items_json" not in rmc_cols:
            conn.execute("ALTER TABLE remote_media_catalog ADD COLUMN monitor_items_json TEXT")

        smc_cols = {
            row[1] for row in conn.execute("PRAGMA table_info(secondary_media_catalog)").fetchall()
        }
        if "refresh_requested_at" not in smc_cols:
            conn.execute("ALTER TABLE secondary_media_catalog ADD COLUMN refresh_requested_at INTEGER")
        if "monitor_items_json" not in smc_cols:
            conn.execute("ALTER TABLE secondary_media_catalog ADD COLUMN monitor_items_json TEXT")

        discovered_cols = {
            row[1] for row in conn.execute("PRAGMA table_info(discovered_devices)").fetchall()
        }
        if "permissions_ready" not in discovered_cols:
            conn.execute(
                "ALTER TABLE discovered_devices ADD COLUMN permissions_ready INTEGER NOT NULL DEFAULT 0"
            )

        rel_cols = {
            row[1] for row in conn.execute("PRAGMA table_info(device_relationships)").fetchall()
        }
        for col_name, col_type in (
            ("pairing_session_id", "TEXT"),
            ("handshake_created_at", "INTEGER"),
            ("primary_handshake_sig", "TEXT"),
            ("secondary_handshake_sig", "TEXT"),
        ):
            if col_name not in rel_cols:
                conn.execute(f"ALTER TABLE device_relationships ADD COLUMN {col_name} {col_type}")
    finally:
        conn.close()


@contextmanager
def db_tx():
    conn = sqlite3.connect(DB_PATH, timeout=15.0, isolation_level=None)
    conn.row_factory = sqlite3.Row
    try:
        _apply_sqlite_pragmas(conn)
        conn.execute("BEGIN IMMEDIATE")
        yield conn
        if conn.in_transaction:
            conn.execute("COMMIT")
    except Exception:
        if conn.in_transaction:
            conn.execute("ROLLBACK")
        raise
    finally:
        conn.close()


# ---------------------------------------------------------------------------
# Protocol DTOs
# ---------------------------------------------------------------------------

class RelayError(Exception):
    def __init__(self, status_code: int, code: str, message: str, retry_after_seconds: int | None = None):
        self.status_code = status_code
        self.code = code
        self.message = message
        self.retry_after_seconds = retry_after_seconds


class MonitorPayload(BaseModel):
    title: str = ""
    body: str = ""
    source_package: str = ""
    source_app_name: str = ""
    source_category: str = "notification"
    captured_at_epoch_ms: int | None = None
    calendar_start_at_epoch_ms: int | None = None
    calendar_end_at_epoch_ms: int | None = None
    calendar_location: str | None = None
    priority: int = 0
    call_number: str | None = None
    call_contact_name: str | None = None
    call_type: str | None = None
    call_duration_seconds: int | None = None
    sender_name: str | None = None
    conversation_key: str | None = None
    can_reply: bool = False
    reply_key: str | None = None
    reply_text: str | None = None
    reply_target_key: str | None = None
    call_logs_batch: list[dict[str, Any]] | None = None


class EventEnvelope(BaseModel):
    protocol_version: int = 1
    event_id: str
    relationship_id: str
    sequence_number: int
    key_epoch: int = 1
    created_at: int
    expires_at: int
    payload_type: Literal["NOTIFICATION", "CALENDAR_EVENT", "HEARTBEAT_TEST", "CALL_LOG", "REPLY_COMMAND", "LOCATION"]
    ciphertext: str
    nonce: str
    authentication_tag: str
    ciphertext_hash: str
    monitor_payload: MonitorPayload | None = None


class MonitorLocationPayload(BaseModel):
    latitude: float = Field(ge=-90.0, le=90.0)
    longitude: float = Field(ge=-180.0, le=180.0)
    accuracy_meters: float = Field(default=0.0, ge=0.0)
    speed_mps: float = Field(default=0.0, ge=0.0)
    bearing_deg: float = Field(default=0.0, ge=0.0, le=360.0)
    altitude_meters: float = 0.0
    provider: str = Field(default="", max_length=32)


class DeviceLocationRequest(BaseModel):
    relationship_id: str
    device_id: str
    device_role: Literal["PRIMARY", "SECONDARY"]
    key_epoch: int = Field(default=1, ge=1)
    ciphertext: str
    nonce: str
    authentication_tag: str
    ciphertext_hash: str
    captured_at: int
    expires_at: int
    monitor_location: MonitorLocationPayload | None = None


class ReplyStatusUpdateRequest(BaseModel):
    relationship_id: str
    reply_id: str
    status: Literal["DELIVERED", "FAILED"]
    error_reason: str | None = None
    updated_at: int | None = None


class MonitorPasscodeRequest(BaseModel):
    passcode: str = Field(min_length=4, max_length=128)


class PairingInitiateRequest(BaseModel):
    protocol_version: int = 1
    device_id: str
    device_name: str
    identity_public_key: str
    spake2_message_a: str
    pairing_session_id: str


class PairingCompleteRequest(BaseModel):
    protocol_version: int = 1
    pairing_session_id: str
    secondary_device_id: str
    secondary_device_name: str
    secondary_identity_public_key: str
    spake2_message_b: str
    key_confirmation_mac_b: str
    identity_signature_b: str


class SyncRequest(BaseModel):
    protocol_version: int = 1
    relationship_id: str
    after_sequence: int = 0
    limit: int = Field(default=50, ge=1, le=50)


class AckItem(BaseModel):
    event_id: str
    sequence_number: int
    received_at: int
    ack_mac: str


class AcknowledgeEventsRequest(BaseModel):
    protocol_version: int = 1
    relationship_id: str
    acknowledgements: list[AckItem]


class RevokeDeviceRequest(BaseModel):
    relationship_id: str
    target_device_id: str
    reason: str


class DiscoveryAnnounceRequest(BaseModel):
    protocol_version: int = 1
    device_id: str
    device_name: str
    role: Literal["PRIMARY", "SECONDARY"]
    identity_public_key: str
    permissions_ready: bool = False


class DiscoveryPairRequestPayload(BaseModel):
    protocol_version: int = 1
    request_id: str
    initiator_device_id: str
    initiator_device_name: str
    initiator_role: Literal["PRIMARY", "SECONDARY"]
    initiator_identity_public_key: str
    target_device_id: str
    assigned_primary_device_id: str
    assigned_secondary_device_id: str
    pairing_session_id: str
    pairing_pin: str
    spake2_message_a: str | None = None
    spake2_message_b: str | None = None
    initiator_permissions_ready: bool = False


class DiscoveryPairAcceptPayload(BaseModel):
    protocol_version: int = 1
    request_id: str
    acceptor_device_id: str
    acceptor_device_name: str
    acceptor_identity_public_key: str
    spake2_message_a: str | None = None
    spake2_message_b: str | None = None
    key_confirmation_mac_a: str | None = None
    key_confirmation_mac_b: str | None = None
    identity_signature_a: str | None = None
    identity_signature_b: str | None = None
    acceptor_permissions_ready: bool = False


class DiscoveryPairDeclinePayload(BaseModel):
    protocol_version: int = 1
    request_id: str
    device_id: str


class MediaCatalogUploadRequest(BaseModel):
    protocol_version: int = 1
    relationship_id: str
    key_epoch: int = 1
    item_count: int = 0
    ciphertext: str
    nonce: str
    authentication_tag: str
    ciphertext_hash: str
    monitor_items: list[dict[str, Any]] | None = None


class MediaCatalogRefreshRequest(BaseModel):
    relationship_id: str


class MediaFetchRequestBody(BaseModel):
    relationship_id: str
    media_id: str


class MonitorMediaRefreshBody(BaseModel):
    relationship_id: str
    role: Literal["PRIMARY", "SECONDARY"]


class MonitorMediaRequestBody(BaseModel):
    relationship_id: str
    role: Literal["PRIMARY", "SECONDARY"]
    media_id: str


class RelationshipHandshakeUploadRequest(BaseModel):
    protocol_version: int = 1
    relationship_id: str
    pairing_session_id: str = ""
    device_name: str = ""
    handshake_created_at: int
    handshake_signature: str
    peer_handshake_signature: str | None = None


class RelationshipRestoreRequest(BaseModel):
    protocol_version: int = 1
    relationship_id: str
    caller_device_id: str
    caller_auth_token_sha256: str
    primary_device_id: str
    primary_device_name: str
    primary_identity_public_key: str
    secondary_device_id: str
    secondary_device_name: str
    secondary_identity_public_key: str
    handshake_created_at: int
    pairing_session_id: str = ""
    key_epoch: int = 1
    primary_handshake_signature: str
    secondary_handshake_signature: str


# ---------------------------------------------------------------------------
# Rate Limiter & WebSocket Hub
# ---------------------------------------------------------------------------

class SlidingRateLimiter:
    def __init__(self, max_per_min: int):
        self.max_per_min = max_per_min
        self.buckets: dict[str, deque[float]] = defaultdict(deque)
        self.rejected_count = 0

    def allow(self, key: str) -> bool:
        now = time.monotonic()
        q = self.buckets[key]
        while q and now - q[0] >= 60.0:
            q.popleft()
        if len(q) >= self.max_per_min:
            self.rejected_count += 1
            return False
        q.append(now)
        return True

    def prune(self, max_age_sec: float = 120.0) -> int:
        now = time.monotonic()
        removed = 0
        for key in list(self.buckets.keys()):
            q = self.buckets[key]
            while q and now - q[0] >= max_age_sec:
                q.popleft()
            if not q:
                self.buckets.pop(key, None)
                removed += 1
        return removed


class WebSocketHub:
    def __init__(self):
        # relationship_id -> list[(device_id, role, WebSocket)]
        self.rooms: dict[str, list[tuple[str, str, WebSocket]]] = defaultdict(list)
        self.last_seen: dict[WebSocket, int] = {}

    def register(self, relationship_id: str, device_id: str, role: str, ws: WebSocket) -> bool:
        peers = self.rooms[relationship_id]
        same_device = [item for item in peers if item[0] == device_id]
        while len(same_device) >= MAX_WS_PER_DEVICE:
            oldest = same_device.pop(0)
            peers.remove(oldest)
            self.last_seen.pop(oldest[2], None)
            asyncio.create_task(self._close_quietly(oldest[2], 1000, "Replaced by newer connection"))
        peers.append((device_id, role, ws))
        self.last_seen[ws] = now_ms()
        return True

    def touch(self, ws: WebSocket) -> None:
        self.last_seen[ws] = now_ms()

    def unregister(self, relationship_id: str, ws: WebSocket) -> tuple[str, str] | None:
        self.last_seen.pop(ws, None)
        peers = self.rooms.get(relationship_id)
        if not peers:
            return None
        removed_info: tuple[str, str] | None = None
        kept: list[tuple[str, str, WebSocket]] = []
        for dev_id, role, sock in peers:
            if sock is ws:
                removed_info = (dev_id, role)
            else:
                kept.append((dev_id, role, sock))
        if kept:
            self.rooms[relationship_id] = kept
        else:
            self.rooms.pop(relationship_id, None)
        return removed_info

    def active_count(self) -> int:
        return sum(len(v) for v in self.rooms.values())

    def is_device_online(self, relationship_id: str, device_id: str) -> bool:
        return any(d == device_id for d, _, _ in self.rooms.get(relationship_id, []))

    def last_seen_for_device(self, relationship_id: str, device_id: str) -> int | None:
        times = [self.last_seen.get(ws, 0) for d, _, ws in self.rooms.get(relationship_id, []) if d == device_id]
        return max(times) if times else None

    async def _close_quietly(self, ws: WebSocket, code: int = 1000, reason: str = "") -> None:
        try:
            await ws.close(code=code, reason=reason)
        except Exception:
            pass

    async def _safe_send(self, relationship_id: str, ws: WebSocket, frame: str) -> bool:
        try:
            await ws.send_text(frame)
            return True
        except Exception:
            removed = self.unregister(relationship_id, ws)
            if removed is not None:
                dev_id, role = removed
                if not self.is_device_online(relationship_id, dev_id):
                    await self.broadcast_peer_status(relationship_id, peer_role=role, peer_online=False)
                await monitor_hub.broadcast({"type": "DEVICE_UPDATE", "timestamp": now_ms()})
            return False

    async def broadcast_peer_status(self, relationship_id: str, peer_role: str, peer_online: bool) -> None:
        target_role = "PRIMARY" if peer_role == "SECONDARY" else "SECONDARY"
        frame = json.dumps(
            {
                "type": "PEER_STATUS",
                "relationship_id": relationship_id,
                "peer_role": peer_role,
                "peer_online": peer_online,
                "timestamp": now_ms(),
            }
        )
        for _, role, ws in list(self.rooms.get(relationship_id, [])):
            if role == target_role:
                await self._safe_send(relationship_id, ws, frame)

    async def send_peer_status_to_socket(self, relationship_id: str, ws: WebSocket, peer_role: str, peer_online: bool) -> None:
        frame = json.dumps(
            {
                "type": "PEER_STATUS",
                "relationship_id": relationship_id,
                "peer_role": peer_role,
                "peer_online": peer_online,
                "timestamp": now_ms(),
            }
        )
        await self._safe_send(relationship_id, ws, frame)

    async def push_event_to_secondary(self, relationship_id: str, envelope: dict[str, Any]) -> None:
        frame = json.dumps(
            {
                "type": "EVENT",
                "relationship_id": relationship_id,
                "event_id": envelope["event_id"],
                "envelope": envelope,
                "timestamp": now_ms(),
            }
        )
        for _, role, ws in list(self.rooms.get(relationship_id, [])):
            if role == "SECONDARY":
                await self._safe_send(relationship_id, ws, frame)

    async def push_receipt_to_primary(self, relationship_id: str, ack: dict[str, Any]) -> None:
        frame = json.dumps(
            {
                "type": "RECEIPT",
                "relationship_id": relationship_id,
                "event_id": ack["event_id"],
                "ack": ack,
                "status": "DEVICE_RECEIVED",
                "timestamp": now_ms(),
            }
        )
        for _, role, ws in list(self.rooms.get(relationship_id, [])):
            if role == "PRIMARY":
                await self._safe_send(relationship_id, ws, frame)

    async def push_reply_command_to_primary(self, relationship_id: str, envelope: dict[str, Any]) -> None:
        frame = json.dumps(
            {
                "type": "REPLY_COMMAND",
                "relationship_id": relationship_id,
                "event_id": envelope["event_id"],
                "envelope": envelope,
                "timestamp": now_ms(),
            }
        )
        for _, role, ws in list(self.rooms.get(relationship_id, [])):
            if role == "PRIMARY":
                await self._safe_send(relationship_id, ws, frame)

    async def push_reply_status_to_secondary(
        self,
        relationship_id: str,
        reply_id: str,
        status: str,
        error_reason: str | None = None,
    ) -> None:
        frame = json.dumps(
            {
                "type": "REPLY_STATUS",
                "relationship_id": relationship_id,
                "event_id": reply_id,
                "status": status,
                "error_reason": error_reason,
                "timestamp": now_ms(),
            }
        )
        for _, role, ws in list(self.rooms.get(relationship_id, [])):
            if role == "SECONDARY":
                await self._safe_send(relationship_id, ws, frame)

    async def push_media_frame_to_role(
        self,
        relationship_id: str,
        target_role: str,
        frame_type: str,
        event_id: str | None = None,
    ) -> None:
        frame = json.dumps(
            {
                "type": frame_type,
                "relationship_id": relationship_id,
                "event_id": event_id,
                "media_id": event_id,
                "timestamp": now_ms(),
            }
        )
        for _, role, ws in list(self.rooms.get(relationship_id, [])):
            if role == target_role:
                await self._safe_send(relationship_id, ws, frame)

    async def push_location_to_peer(
        self,
        relationship_id: str,
        sender_role: str,
        location_dto: dict[str, Any],
    ) -> None:
        target_role = "SECONDARY" if sender_role == "PRIMARY" else "PRIMARY"
        frame = json.dumps(
            {
                "type": "LOCATION_UPDATE",
                "relationship_id": relationship_id,
                "location": location_dto,
                "timestamp": now_ms(),
            }
        )
        for _, role, ws in list(self.rooms.get(relationship_id, [])):
            if role == target_role:
                await self._safe_send(relationship_id, ws, frame)

    async def push_location_watch_to_peer(
        self,
        relationship_id: str,
        sender_role: str,
        frame_type: str,
    ) -> None:
        target_role = "SECONDARY" if sender_role == "PRIMARY" else "PRIMARY"
        frame = json.dumps(
            {
                "type": frame_type,
                "relationship_id": relationship_id,
                "peer_role": sender_role,
                "timestamp": now_ms(),
            }
        )
        for _, role, ws in list(self.rooms.get(relationship_id, [])):
            if role == target_role:
                await self._safe_send(relationship_id, ws, frame)

    async def close_relationship(self, relationship_id: str) -> None:
        for _, _, ws in self.rooms.pop(relationship_id, []):
            self.last_seen.pop(ws, None)
            try:
                await ws.close(code=4403, reason="Relationship revoked")
            except Exception:
                pass

    async def broadcast_handshake_updated(self, relationship_id: str, sender_role: str | None = None) -> None:
        target_role = None if sender_role is None else ("SECONDARY" if sender_role == "PRIMARY" else "PRIMARY")
        frame = json.dumps(
            {
                "type": "HANDSHAKE_UPDATED",
                "relationship_id": relationship_id,
                "timestamp": now_ms(),
            }
        )
        for _, role, ws in list(self.rooms.get(relationship_id, [])):
            if target_role is None or role == target_role:
                await self._safe_send(relationship_id, ws, frame)


def fingerprint_from_pubkey(pub_key_b64: str) -> str:
    try:
        raw = base64.b64decode(pub_key_b64, validate=True)
        digest = hashlib.sha256(raw).digest()[:12].hex().upper()
        return " ".join(digest[i:i + 4] for i in range(0, len(digest), 4))
    except Exception:
        return "0000 0000 0000"


class DiscoveryHub:
    def __init__(self):
        self.clients: dict[str, list[WebSocket]] = defaultdict(list)

    def register(self, device_id: str, ws: WebSocket) -> None:
        conns = self.clients[device_id]
        if len(conns) >= MAX_WS_PER_DEVICE:
            old = conns.pop(0)
            asyncio.create_task(self._close_quietly(old))
        conns.append(ws)

    def unregister(self, device_id: str, ws: WebSocket) -> bool:
        conns = self.clients.get(device_id)
        if not conns:
            return False
        self.clients[device_id] = [c for c in conns if c is not ws]
        if not self.clients[device_id]:
            self.clients.pop(device_id, None)
            return True
        return False

    def is_online(self, device_id: str) -> bool:
        return bool(self.clients.get(device_id))

    async def _close_quietly(self, ws: WebSocket) -> None:
        try:
            await ws.close(code=1000, reason="Replaced by newer discovery connection")
        except Exception:
            pass

    async def send_to_device(self, device_id: str, payload: dict[str, Any]) -> None:
        frame = json.dumps(payload)
        for ws in list(self.clients.get(device_id, [])):
            try:
                await ws.send_text(frame)
            except Exception:
                self.unregister(device_id, ws)

    def list_devices(self, exclude_device_id: str | None = None) -> list[dict[str, Any]]:
        current = now_ms()
        cutoff = current - 90_000
        with db_tx() as conn:
            rows = conn.execute(
                """
                SELECT device_id, device_name, role, identity_public_key, fingerprint, online,
                       permissions_ready, last_seen_at
                FROM discovered_devices
                WHERE (online = 1 OR last_seen_at >= ?)
                ORDER BY online DESC, last_seen_at DESC
                """,
                (cutoff,),
            ).fetchall()
        result: list[dict[str, Any]] = []
        for r in rows:
            dev_id = r["device_id"]
            if exclude_device_id and dev_id == exclude_device_id:
                continue
            is_live = self.is_online(dev_id) or (bool(r["online"]) and (current - r["last_seen_at"] <= 35_000))
            if not is_live:
                continue
            result.append(
                {
                    "device_id": dev_id,
                    "device_name": r["device_name"],
                    "role": r["role"],
                    "identity_public_key": r["identity_public_key"],
                    "fingerprint": r["fingerprint"],
                    "online": True,
                    "permissions_ready": bool(r["permissions_ready"]),
                    "last_seen_at": r["last_seen_at"],
                }
            )
        return result

    def list_pending_incoming(self, target_device_id: str) -> list[dict[str, Any]]:
        current = now_ms()
        with db_tx() as conn:
            rows = conn.execute(
                """
                SELECT r.*, COALESCE(d.permissions_ready, 0) AS initiator_permissions_ready
                FROM discovery_pair_requests r
                LEFT JOIN discovered_devices d ON d.device_id = r.initiator_device_id
                WHERE r.target_device_id = ? AND r.status = 'PENDING' AND r.expires_at > ?
                ORDER BY r.created_at DESC
                """,
                (target_device_id, current),
            ).fetchall()
        return [_format_incoming_pair_request(r) for r in rows]

    async def broadcast_devices_to_all(self) -> None:
        current = now_ms()
        for dev_id in list(self.clients.keys()):
            devices = self.list_devices(exclude_device_id=dev_id)
            await self.send_to_device(
                dev_id,
                {
                    "type": "DISCOVERY_UPDATE",
                    "devices": devices,
                    "timestamp": current,
                },
            )


def _format_incoming_pair_request(
    row: sqlite3.Row,
    initiator_permissions_ready: bool | None = None,
) -> dict[str, Any]:
    if initiator_permissions_ready is None:
        if "initiator_permissions_ready" in row.keys():
            init_ready = bool(row["initiator_permissions_ready"])
        else:
            init_ready = False
    else:
        init_ready = bool(initiator_permissions_ready)
    return {
        "request_id": row["request_id"],
        "initiator_device_id": row["initiator_device_id"],
        "initiator_device_name": row["initiator_device_name"],
        "initiator_role": row["initiator_role"],
        "initiator_identity_public_key": row["initiator_identity_public_key"],
        "initiator_fingerprint": fingerprint_from_pubkey(row["initiator_identity_public_key"]),
        "target_device_id": row["target_device_id"],
        "assigned_primary_device_id": row["assigned_primary_device_id"],
        "assigned_secondary_device_id": row["assigned_secondary_device_id"],
        "pairing_session_id": row["pairing_session_id"],
        "pairing_pin": row["pairing_pin"],
        "spake2_message_a": row["spake2_message_a"],
        "spake2_message_b": row["spake2_message_b"],
        "initiator_permissions_ready": init_ready,
        "expires_at": row["expires_at"],
        "created_at": row["created_at"],
    }


MONITOR_SESSION_TTL_MS = 12 * 3_600_000
MONITOR_WS_TICKET_TTL_MS = 30_000
MAX_TRAFFIC_LOG_ROWS = 250


class MonitorAuthManager:
    def __init__(self):
        self.sessions: dict[str, int] = {}
        self.ws_tickets: dict[str, int] = {}

    @staticmethod
    def _env_passcode() -> str:
        return os.getenv("MONITOR_PASSCODE", "").strip()

    @staticmethod
    def _hash_passcode(passcode: str, salt_hex: str) -> str:
        derived = hashlib.scrypt(
            passcode.encode("utf-8"),
            salt=bytes.fromhex(salt_hex),
            n=16384,
            r=8,
            p=1,
            dklen=32,
        )
        return derived.hex()

    def is_env_managed(self) -> bool:
        return bool(self._env_passcode())

    def is_configured(self) -> bool:
        if self.is_env_managed():
            return True
        with db_tx() as conn:
            row = conn.execute("SELECT id FROM monitor_admin WHERE id = 1").fetchone()
            return row is not None

    def setup_passcode(self, passcode: str) -> None:
        if self.is_env_managed():
            raise RelayError(409, "ALREADY_CONFIGURED", "Monitor passcode is configured by server environment")
        salt_hex = secrets.token_hex(16)
        pw_hash = self._hash_passcode(passcode, salt_hex)
        current = now_ms()
        with db_tx() as conn:
            existing = conn.execute("SELECT id FROM monitor_admin WHERE id = 1").fetchone()
            if existing:
                raise RelayError(409, "ALREADY_CONFIGURED", "Monitor passcode already configured")
            conn.execute(
                "INSERT INTO monitor_admin (id, passcode_salt, passcode_hash, created_at) VALUES (1, ?, ?, ?)",
                (salt_hex, pw_hash, current),
            )

    def verify_passcode(self, passcode: str) -> bool:
        env_code = self._env_passcode()
        if env_code:
            return hmac.compare_digest(passcode.encode("utf-8"), env_code.encode("utf-8"))
        with db_tx() as conn:
            row = conn.execute(
                "SELECT passcode_salt, passcode_hash FROM monitor_admin WHERE id = 1"
            ).fetchone()
        if not row:
            return False
        candidate = self._hash_passcode(passcode, row["passcode_salt"])
        return hmac.compare_digest(candidate, row["passcode_hash"])

    def _prune(self, current: int) -> None:
        self.sessions = {k: exp for k, exp in self.sessions.items() if exp > current}
        self.ws_tickets = {k: exp for k, exp in self.ws_tickets.items() if exp > current}

    def issue_session(self) -> tuple[str, int]:
        current = now_ms()
        self._prune(current)
        token = secrets.token_urlsafe(32)
        expires_at = current + MONITOR_SESSION_TTL_MS
        self.sessions[sha256_hex(token.encode("utf-8"))] = expires_at
        return token, expires_at

    def validate_request(self, request: Request) -> None:
        auth = request.headers.get("authorization", "")
        if not auth.startswith("Bearer "):
            raise RelayError(401, "UNAUTHORIZED_MONITOR", "Missing monitor Bearer token")
        token = auth.removeprefix("Bearer ").strip()
        if not token:
            raise RelayError(401, "UNAUTHORIZED_MONITOR", "Missing monitor Bearer token")
        current = now_ms()
        self._prune(current)
        token_hash = sha256_hex(token.encode("utf-8"))
        exp = self.sessions.get(token_hash)
        if not exp or current > exp:
            raise RelayError(401, "UNAUTHORIZED_MONITOR", "Monitor session expired or invalid")

    def revoke_request(self, request: Request) -> None:
        auth = request.headers.get("authorization", "")
        if auth.startswith("Bearer "):
            token = auth.removeprefix("Bearer ").strip()
            if token:
                self.sessions.pop(sha256_hex(token.encode("utf-8")), None)

    def issue_ws_ticket(self) -> str:
        current = now_ms()
        self._prune(current)
        ticket = secrets.token_urlsafe(24)
        self.ws_tickets[sha256_hex(ticket.encode("utf-8"))] = current + MONITOR_WS_TICKET_TTL_MS
        return ticket

    def consume_ws_ticket(self, ticket: str) -> bool:
        if not ticket:
            return False
        current = now_ms()
        self._prune(current)
        ticket_hash = sha256_hex(ticket.encode("utf-8"))
        exp = self.ws_tickets.pop(ticket_hash, None)
        return bool(exp and current <= exp)


class MonitorHub:
    def __init__(self):
        self.clients: list[WebSocket] = []

    def register(self, ws: WebSocket) -> None:
        self.clients.append(ws)

    def unregister(self, ws: WebSocket) -> None:
        self.clients = [c for c in self.clients if c is not ws]

    async def broadcast(self, payload: dict[str, Any]) -> None:
        if not self.clients:
            return
        frame = json.dumps(payload)
        for ws in list(self.clients):
            try:
                await ws.send_text(frame)
            except Exception:
                self.unregister(ws)


def record_traffic_event(
    *,
    direction: str,
    method_or_type: str,
    status: str,
    summary: str,
    device_id: str | None = None,
    device_name: str | None = None,
    device_role: str | None = None,
    relationship_id: str | None = None,
    event_id: str | None = None,
    sequence_number: int | None = None,
    payload_type: str | None = None,
    ts: int | None = None,
) -> dict[str, Any]:
    timestamp = ts or now_ms()
    resolved_name = device_name
    resolved_role = device_role
    with db_tx() as conn:
        if device_id and (not resolved_name or not resolved_role):
            row = conn.execute(
                "SELECT device_name, role FROM devices WHERE device_id = ?",
                (device_id,),
            ).fetchone()
            if not row:
                row = conn.execute(
                    "SELECT device_name, role FROM discovered_devices WHERE device_id = ?",
                    (device_id,),
                ).fetchone()
            if row:
                resolved_name = resolved_name or row["device_name"]
                resolved_role = resolved_role or row["role"]

        cur = conn.execute(
            """
            INSERT INTO traffic_logs (
                timestamp, direction, method_or_type, device_id, device_name, device_role,
                relationship_id, event_id, sequence_number, payload_type, status, summary
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                timestamp,
                direction[:40],
                method_or_type[:48],
                device_id,
                (resolved_name or "")[:48] or None,
                resolved_role,
                relationship_id,
                event_id,
                sequence_number,
                payload_type,
                status[:32],
                summary[:240],
            ),
        )
        row_id = cur.lastrowid
        conn.execute(
            """
            DELETE FROM traffic_logs
            WHERE id <= (
                SELECT id FROM traffic_logs ORDER BY id DESC LIMIT 1 OFFSET ?
            )
            """,
            (MAX_TRAFFIC_LOG_ROWS,),
        )
    return {
        "id": row_id,
        "timestamp": timestamp,
        "direction": direction,
        "method_or_type": method_or_type,
        "device_id": device_id,
        "device_name": resolved_name,
        "device_role": resolved_role,
        "relationship_id": relationship_id,
        "event_id": event_id,
        "sequence_number": sequence_number,
        "payload_type": payload_type,
        "status": status,
        "summary": summary,
    }


rate_limiter = SlidingRateLimiter(RATE_LIMIT_PER_MIN)
ws_hub = WebSocketHub()
discovery_hub = DiscoveryHub()
monitor_auth = MonitorAuthManager()
monitor_hub = MonitorHub()


# ---------------------------------------------------------------------------
# Auth & Expiration Helpers
# ---------------------------------------------------------------------------

def authenticate_headers(
    headers: dict[str, str],
    method: str,
    path_only: str,
    body_bytes: bytes,
    require_token: bool = True,
    inline_pubkey: str | None = None,
) -> dict[str, Any]:
    h = {k.lower(): v for k, v in headers.items()}
    device_id = h.get("x-device-id", "").strip()
    ts_raw = h.get("x-timestamp", "").strip()
    nonce = h.get("x-nonce", "").strip()
    sig_b64 = h.get("x-signature", "").strip()

    if not device_id or not ts_raw.isdigit() or not (8 <= len(nonce) <= 120) or not sig_b64:
        raise RelayError(401, "UNAUTHORIZED_DEVICE", "Missing signed device headers")

    ts = int(ts_raw)
    current = now_ms()
    if abs(current - ts) > 300_000:
        raise RelayError(401, "UNAUTHORIZED_DEVICE", "Request timestamp outside allowed window")

    canonical = f"{method}|{path_only}|{ts}|{nonce}|{sha256_hex(body_bytes)}".encode("utf-8")

    if not require_token:
        if not inline_pubkey or not verify_ecdsa_signature(inline_pubkey, canonical, sig_b64):
            raise RelayError(401, "UNAUTHORIZED_DEVICE", "Invalid ECDSA request signature")
        result: dict[str, Any] = {"device_id": device_id, "role": "UNBOUND", "relationship_id": None}
    else:
        auth_header = h.get("authorization", "")
        if not auth_header.startswith("Bearer "):
            raise RelayError(401, "UNAUTHORIZED_DEVICE", "Missing Bearer token")
        bearer = auth_header.removeprefix("Bearer ").strip()
        token_hash = sha256_hex(bearer.encode("utf-8"))

        with db_tx() as conn:
            row = conn.execute(
                """
                SELECT d.role, d.identity_public_key, d.revoked_at AS dev_revoked,
                       c.relationship_id, c.expires_at, c.revoked_at AS cred_revoked
                FROM device_credentials c
                JOIN devices d ON d.device_id = c.device_id
                WHERE c.device_id = ? AND c.token_hash_sha256 = ?
                """,
                (device_id, token_hash),
            ).fetchone()

        if not row:
            raise RelayError(401, "UNAUTHORIZED_DEVICE", "Invalid device credential")
        if row["dev_revoked"] is not None or row["cred_revoked"] is not None:
            raise RelayError(403, "REVOKED_PAIRING", "Device credential revoked")
        if current > row["expires_at"]:
            raise RelayError(401, "UNAUTHORIZED_DEVICE", "Device credential expired")
        if not verify_ecdsa_signature(row["identity_public_key"], canonical, sig_b64):
            raise RelayError(401, "UNAUTHORIZED_DEVICE", "Invalid ECDSA request signature")

        result = {
            "device_id": device_id,
            "role": row["role"],
            "relationship_id": row["relationship_id"],
        }

    with db_tx() as conn:
        try:
            conn.execute(
                "INSERT INTO auth_nonces (nonce, device_id, expires_at) VALUES (?, ?, ?)",
                (nonce, device_id, current + 600_000),
            )
        except sqlite3.IntegrityError:
            raise RelayError(401, "UNAUTHORIZED_DEVICE", "Replay nonce rejected")

    return result


def _unlink_blob(path_str: str | None) -> int:
    if not path_str:
        return 0
    try:
        p = Path(path_str)
        if p.exists() and p.is_file():
            size = p.stat().st_size
            p.unlink(missing_ok=True)
            maintenance_stats["freed_disk_bytes_total"] += size
            return size
    except Exception:
        pass
    return 0


def _prune_secondary_archive_conn(conn: sqlite3.Connection, relationship_id: str, keep: int = SECONDARY_MAX_ARCHIVE_EVENTS) -> int:
    cur = conn.execute(
        """
        DELETE FROM secondary_shared_events
        WHERE relationship_id = ?
          AND event_id NOT IN (
              SELECT event_id FROM secondary_shared_events
              WHERE relationship_id = ?
              ORDER BY accepted_at DESC, sequence_number DESC
              LIMIT ?
          )
        """,
        (relationship_id, relationship_id, max(1, keep)),
    )
    return cur.rowcount


def _prune_secondary_media_conn(conn: sqlite3.Connection, relationship_id: str, keep: int = SECONDARY_MAX_MEDIA_BLOBS) -> int:
    evict = conn.execute(
        """
        SELECT media_id, blob_path FROM secondary_media_blobs
        WHERE relationship_id = ?
          AND media_id NOT IN (
              SELECT media_id FROM secondary_media_blobs
              WHERE relationship_id = ?
              ORDER BY updated_at DESC
              LIMIT ?
          )
        """,
        (relationship_id, relationship_id, max(1, keep)),
    ).fetchall()
    if not evict:
        return 0
    for row in evict:
        conn.execute(
            "DELETE FROM secondary_media_blobs WHERE relationship_id = ? AND media_id = ?",
            (relationship_id, row["media_id"]),
        )
        _unlink_blob(row["blob_path"])
    return len(evict)


def _prune_monitor_media_conn(
    conn: sqlite3.Connection,
    relationship_id: str,
    device_role: str,
    keep: int = MONITOR_MAX_MEDIA_BLOBS_PER_ROLE,
) -> int:
    evict = conn.execute(
        """
        SELECT media_id, blob_path FROM monitor_media_blobs
        WHERE relationship_id = ? AND device_role = ?
          AND media_id NOT IN (
              SELECT media_id FROM monitor_media_blobs
              WHERE relationship_id = ? AND device_role = ?
              ORDER BY updated_at DESC
              LIMIT ?
          )
        """,
        (relationship_id, device_role, relationship_id, device_role, max(1, keep)),
    ).fetchall()
    if not evict:
        return 0
    for row in evict:
        conn.execute(
            "DELETE FROM monitor_media_blobs WHERE relationship_id = ? AND device_role = ? AND media_id = ?",
            (relationship_id, device_role, row["media_id"]),
        )
        _unlink_blob(row["blob_path"])
    return len(evict)


def _prune_remote_ready_media_conn(conn: sqlite3.Connection, relationship_id: str, keep: int = REMOTE_MAX_READY_BLOBS) -> int:
    evict = conn.execute(
        """
        SELECT media_id, blob_path FROM remote_media_requests
        WHERE relationship_id = ? AND status = 'READY' AND blob_path IS NOT NULL
          AND media_id NOT IN (
              SELECT media_id FROM remote_media_requests
              WHERE relationship_id = ? AND status = 'READY' AND blob_path IS NOT NULL
              ORDER BY updated_at DESC
              LIMIT ?
          )
        """,
        (relationship_id, relationship_id, max(1, keep)),
    ).fetchall()
    if not evict:
        return 0
    for row in evict:
        conn.execute(
            "DELETE FROM remote_media_requests WHERE relationship_id = ? AND media_id = ?",
            (relationship_id, row["media_id"]),
        )
        _unlink_blob(row["blob_path"])
    return len(evict)


def _enforce_media_disk_budget_conn(conn: sqlite3.Connection, max_bytes: int = MAX_MEDIA_DISK_BYTES) -> int:
    deleted = 0
    referenced: set[str] = set()
    candidates: list[tuple[int, str, str, str, str | None, str]] = []

    for row in conn.execute(
        "SELECT relationship_id, media_id, updated_at, byte_size, blob_path FROM remote_media_requests WHERE blob_path IS NOT NULL"
    ).fetchall():
        bp = row["blob_path"]
        if bp:
            try:
                referenced.add(str(Path(bp).resolve()))
            except Exception:
                referenced.add(bp)
            candidates.append((int(row["updated_at"] or 0), "remote", row["relationship_id"], row["media_id"], None, bp))

    for row in conn.execute(
        "SELECT relationship_id, media_id, updated_at, byte_size, blob_path FROM secondary_media_blobs"
    ).fetchall():
        bp = row["blob_path"]
        if bp:
            try:
                referenced.add(str(Path(bp).resolve()))
            except Exception:
                referenced.add(bp)
            candidates.append((int(row["updated_at"] or 0), "secondary", row["relationship_id"], row["media_id"], None, bp))

    for row in conn.execute(
        "SELECT relationship_id, device_role, media_id, updated_at, byte_size, blob_path FROM monitor_media_blobs"
    ).fetchall():
        bp = row["blob_path"]
        if bp:
            try:
                referenced.add(str(Path(bp).resolve()))
            except Exception:
                referenced.add(bp)
            candidates.append((int(row["updated_at"] or 0), "monitor", row["relationship_id"], row["media_id"], row["device_role"], bp))

    if MEDIA_DIR.exists():
        for entry in MEDIA_DIR.iterdir():
            if not entry.is_file():
                continue
            try:
                resolved = str(entry.resolve())
            except Exception:
                resolved = str(entry)
            if resolved not in referenced:
                _unlink_blob(str(entry))
                deleted += 1

    total_disk = 0
    if MEDIA_DIR.exists():
        for entry in MEDIA_DIR.iterdir():
            if entry.is_file():
                try:
                    total_disk += entry.stat().st_size
                except OSError:
                    pass

    if total_disk <= max_bytes:
        return deleted

    target_bytes = int(max_bytes * 0.85)
    candidates.sort(key=lambda c: c[0])
    for _, kind, rel_id, mid, role, bp in candidates:
        if total_disk <= target_bytes:
            break
        freed = _unlink_blob(bp)
        total_disk = max(0, total_disk - freed)
        if kind == "remote":
            conn.execute("DELETE FROM remote_media_requests WHERE relationship_id = ? AND media_id = ?", (rel_id, mid))
        elif kind == "secondary":
            conn.execute("DELETE FROM secondary_media_blobs WHERE relationship_id = ? AND media_id = ?", (rel_id, mid))
        else:
            conn.execute(
                "DELETE FROM monitor_media_blobs WHERE relationship_id = ? AND device_role = ? AND media_id = ?",
                (rel_id, role, mid),
            )
        deleted += 1

    return deleted


def _compute_storage_stats() -> tuple[int, int]:
    db_bytes = 0
    for suffix in ("", "-wal", "-shm"):
        p = Path(f"{DB_PATH}{suffix}")
        if p.exists():
            try:
                db_bytes += p.stat().st_size
            except OSError:
                pass
    media_bytes = 0
    if MEDIA_DIR.exists():
        for entry in MEDIA_DIR.iterdir():
            if entry.is_file():
                try:
                    media_bytes += entry.stat().st_size
                except OSError:
                    pass
    return db_bytes, media_bytes


def _maybe_schedule_maintenance() -> None:
    maintenance_stats["writes_since_maintenance"] += 1
    if maintenance_stats["writes_since_maintenance"] >= MAINTENANCE_WRITE_THRESHOLD:
        maintenance_stats["writes_since_maintenance"] = 0
        try:
            purge_expired_records()
        except Exception:
            pass


def purge_expired_records() -> int:
    current = now_ms()
    stale_device_cutoff = current - 86_400_000
    stale_cred_cutoff = current - (7 * 86_400_000)
    receipt_cutoff = current - (7 * 86_400_000)
    total_purged = 0

    with db_tx() as conn:
        conn.execute(
            """
            UPDATE sync_metadata
            SET expired_sequence_floor = COALESCE(
                (SELECT MAX(e.sequence_number) FROM encrypted_events e
                 WHERE e.relationship_id = sync_metadata.relationship_id AND e.expires_at <= ?),
                expired_sequence_floor
            )
            """,
            (current,),
        )
        # Offload any stale DEVICE_RECEIVED rows if any remained from earlier versions.
        cur_off = conn.execute(
            "DELETE FROM encrypted_events WHERE status = 'DEVICE_RECEIVED'"
        )
        total_purged += cur_off.rowcount
        cur = conn.execute("DELETE FROM encrypted_events WHERE expires_at <= ?", (current,))
        total_purged += cur.rowcount
        total_purged += conn.execute("DELETE FROM secondary_shared_events WHERE expires_at <= ?", (current,)).rowcount
        total_purged += conn.execute("DELETE FROM reply_commands WHERE expires_at <= ?", (current,)).rowcount
        total_purged += conn.execute("DELETE FROM monitor_recent_events WHERE expires_at <= ?", (current,)).rowcount
        total_purged += conn.execute("DELETE FROM device_locations WHERE expires_at <= ?", (current,)).rowcount

        expired_blobs = conn.execute(
            "SELECT blob_path FROM remote_media_requests WHERE expires_at <= ? AND blob_path IS NOT NULL",
            (current,),
        ).fetchall()
        total_purged += conn.execute("DELETE FROM remote_media_requests WHERE expires_at <= ?", (current,)).rowcount
        expired_sec_blobs = conn.execute(
            "SELECT blob_path FROM secondary_media_blobs WHERE expires_at <= ? AND blob_path IS NOT NULL",
            (current,),
        ).fetchall()
        total_purged += conn.execute("DELETE FROM secondary_media_blobs WHERE expires_at <= ?", (current,)).rowcount
        total_purged += conn.execute("DELETE FROM secondary_media_requests WHERE expires_at <= ?", (current,)).rowcount
        expired_mon_blobs = conn.execute(
            "SELECT blob_path FROM monitor_media_blobs WHERE expires_at <= ? AND blob_path IS NOT NULL",
            (current,),
        ).fetchall()
        total_purged += conn.execute("DELETE FROM monitor_media_blobs WHERE expires_at <= ?", (current,)).rowcount

        total_purged += conn.execute("DELETE FROM pairing_sessions WHERE expires_at <= ? OR completed = 1", (current,)).rowcount
        total_purged += conn.execute(
            "DELETE FROM discovery_pair_requests WHERE expires_at <= ? OR (status != 'PENDING' AND created_at < ?)",
            (current, current - 300_000),
        ).rowcount
        total_purged += conn.execute("DELETE FROM auth_nonces WHERE expires_at <= ?", (current,)).rowcount
        total_purged += conn.execute(
            "DELETE FROM discovered_devices WHERE online = 0 AND last_seen_at < ?",
            (stale_device_cutoff,),
        ).rowcount
        total_purged += conn.execute(
            "DELETE FROM device_credentials WHERE (expires_at <= ? OR revoked_at IS NOT NULL) AND created_at < ?",
            (stale_cred_cutoff, stale_cred_cutoff),
        ).rowcount
        total_purged += conn.execute("DELETE FROM delivery_receipts WHERE recorded_at < ?", (receipt_cutoff,)).rowcount

        for rel_row in conn.execute("SELECT relationship_id FROM device_relationships WHERE status = 'ACTIVE'").fetchall():
            rid = rel_row["relationship_id"]
            total_purged += _prune_secondary_archive_conn(conn, rid, SECONDARY_MAX_ARCHIVE_EVENTS)
            total_purged += _prune_secondary_media_conn(conn, rid, SECONDARY_MAX_MEDIA_BLOBS)
            total_purged += _prune_monitor_media_conn(conn, rid, "PRIMARY", MONITOR_MAX_MEDIA_BLOBS_PER_ROLE)
            total_purged += _prune_monitor_media_conn(conn, rid, "SECONDARY", MONITOR_MAX_MEDIA_BLOBS_PER_ROLE)
            total_purged += _prune_remote_ready_media_conn(conn, rid, REMOTE_MAX_READY_BLOBS)
            total_purged += conn.execute(
                """
                DELETE FROM monitor_recent_events
                WHERE relationship_id = ?
                  AND event_id NOT IN (
                      SELECT event_id FROM monitor_recent_events
                      WHERE relationship_id = ?
                      ORDER BY accepted_at DESC, sequence_number DESC
                      LIMIT ?
                  )
                """,
                (rid, rid, MAX_MONITOR_RECENT_EVENTS_PER_REL),
            ).rowcount

        total_purged += conn.execute(
            """
            DELETE FROM traffic_logs
            WHERE id <= (
                SELECT id FROM traffic_logs ORDER BY id DESC LIMIT 1 OFFSET ?
            )
            """,
            (MAX_TRAFFIC_LOG_ROWS,),
        ).rowcount

        for row in list(expired_blobs) + list(expired_sec_blobs) + list(expired_mon_blobs):
            bp = row["blob_path"] if isinstance(row, sqlite3.Row) else row[0]
            _unlink_blob(bp)

        total_purged += _enforce_media_disk_budget_conn(conn)

    rate_limiter.prune(120.0)
    monitor_auth._prune(current)

    if total_purged > 0 or maintenance_stats["cleanup_runs"] % 6 == 0:
        try:
            c = sqlite3.connect(DB_PATH, timeout=10.0, isolation_level=None)
            try:
                c.execute("PRAGMA wal_checkpoint(TRUNCATE)")
                c.execute("PRAGMA incremental_vacuum(64)")
            finally:
                c.close()
        except Exception:
            pass
        gc.collect()

    maintenance_stats["purged_records_total"] += total_purged
    maintenance_stats["last_cleanup_at"] = current
    maintenance_stats["cleanup_runs"] += 1
    maintenance_stats["writes_since_maintenance"] = 0
    return total_purged


# ---------------------------------------------------------------------------
# FastAPI Lifespan & App
# ---------------------------------------------------------------------------

@asynccontextmanager
async def lifespan(_: FastAPI):
    init_db()
    try:
        purge_expired_records()
    except Exception:
        pass

    async def cleanup_loop():
        while True:
            await asyncio.sleep(CLEANUP_INTERVAL_SECONDS)
            try:
                purge_expired_records()
            except Exception:
                pass

    task = asyncio.create_task(cleanup_loop())
    try:
        yield
    finally:
        task.cancel()


app = FastAPI(title="PhoneBridge Relay", version="1.0.0", lifespan=lifespan)


@app.exception_handler(RelayError)
async def relay_error_handler(_: Request, exc: RelayError):
    headers = {"Retry-After": str(exc.retry_after_seconds)} if exc.retry_after_seconds else {}
    return JSONResponse(
        status_code=exc.status_code,
        headers=headers,
        content={
            "code": exc.code,
            "message": exc.message,
            "retry_after_seconds": exc.retry_after_seconds,
        },
    )


@app.exception_handler(ValidationError)
async def validation_error_handler(_: Request, exc: ValidationError):
    return JSONResponse(
        status_code=400,
        content={
            "code": "INVALID_PAYLOAD",
            "message": "Invalid request payload",
            "retry_after_seconds": None,
        },
    )


@app.get("/v1/health")
async def health():
    db_ok = True
    try:
        with db_tx() as conn:
            conn.execute("SELECT 1").fetchone()
    except Exception:
        db_ok = False
    db_bytes, media_bytes = _compute_storage_stats()
    return JSONResponse(
        status_code=200 if db_ok else 503,
        content={
            "status": "OK" if db_ok else "DEGRADED",
            "protocol_version": PROTOCOL_VERSION,
            "database_ok": db_ok,
            "storage_ok": media_bytes <= MAX_MEDIA_DISK_BYTES,
            "db_size_bytes": db_bytes,
            "media_disk_bytes": media_bytes,
            "last_cleanup_at": maintenance_stats["last_cleanup_at"],
            "active_ws_connections": ws_hub.active_count(),
            "server_time": now_ms(),
        },
    )


@app.get("/v1/metrics")
async def metrics():
    with db_tx() as conn:
        rels = conn.execute("SELECT COUNT(*) FROM device_relationships WHERE status = 'ACTIVE'").fetchone()[0]
        pending = conn.execute("SELECT COUNT(*) FROM encrypted_events WHERE status = 'SERVER_ACCEPTED'").fetchone()[0]
        secondary_shared = conn.execute("SELECT COUNT(*) FROM secondary_shared_events").fetchone()[0]
        receipts_cached = conn.execute("SELECT COUNT(*) FROM delivery_receipts").fetchone()[0]
        locations_active = conn.execute("SELECT COUNT(*) FROM device_locations WHERE expires_at > ?", (now_ms(),)).fetchone()[0]
    db_bytes, media_bytes = _compute_storage_stats()
    return {
        "active_relationships": rels,
        "pending_encrypted_events": pending,
        "secondary_shared_events": secondary_shared,
        "receipts_cached": receipts_cached,
        "active_locations": locations_active,
        "active_ws_connections": ws_hub.active_count(),
        "offloaded_events_total": maintenance_stats["offloaded_events_total"],
        "expired_events_purged": maintenance_stats["purged_records_total"],
        "freed_disk_bytes_total": maintenance_stats["freed_disk_bytes_total"],
        "db_size_bytes": db_bytes,
        "media_disk_bytes": media_bytes,
        "cleanup_runs": maintenance_stats["cleanup_runs"],
        "last_cleanup_at": maintenance_stats["last_cleanup_at"],
        "rate_limit_rejections": rate_limiter.rejected_count,
    }


@app.post("/v1/pairing/initiate")
async def initiate_pairing(request: Request):
    caller = request.headers.get("x-forwarded-for") or (request.client.host if request.client else "local")
    if not rate_limiter.allow(f"pair:{caller}"):
        raise RelayError(429, "RATE_LIMITED", "Too many pairing attempts", 60)

    raw = await request.body()
    req = PairingInitiateRequest.model_validate_json(raw)
    if req.protocol_version != PROTOCOL_VERSION:
        raise RelayError(426, "UNSUPPORTED_PROTOCOL", "Unsupported protocol version")

    authenticate_headers(
        dict(request.headers), "POST", "/v1/pairing/initiate", raw,
        require_token=False, inline_pubkey=req.identity_public_key,
    )

    current = now_ms()
    expires_at = current + PAIRING_TTL_MS
    token = secrets.token_urlsafe(32)
    token_hash = sha256_hex(token.encode("utf-8"))

    with db_tx() as conn:
        conn.execute(
            """
            INSERT INTO devices (device_id, device_name, role, identity_public_key, created_at, revoked_at)
            VALUES (?, ?, 'PRIMARY', ?, ?, NULL)
            ON CONFLICT(device_id) DO UPDATE SET
                device_name=excluded.device_name,
                role='PRIMARY',
                identity_public_key=excluded.identity_public_key,
                revoked_at=NULL
            """,
            (req.device_id, req.device_name, req.identity_public_key, current),
        )
        conn.execute(
            """
            INSERT INTO pairing_sessions (
                pairing_session_id, primary_device_id, primary_device_name,
                primary_identity_public_key, spake2_message_a,
                attempt_count, max_attempts, completed, expires_at, created_at
            ) VALUES (?, ?, ?, ?, ?, 0, ?, 0, ?, ?)
            """,
            (
                req.pairing_session_id,
                req.device_id,
                req.device_name,
                req.identity_public_key,
                req.spake2_message_a,
                MAX_PAIRING_ATTEMPTS,
                expires_at,
                current,
            ),
        )
        conn.execute(
            """
            INSERT INTO device_credentials (credential_id, device_id, relationship_id, token_hash_sha256, expires_at, created_at)
            VALUES (?, ?, NULL, ?, ?, ?)
            """,
            (str(uuid.uuid4()), req.device_id, token_hash, current + CREDENTIAL_TTL_MS, current),
        )

    pair_init_log = record_traffic_event(
        direction="PAIRING",
        method_or_type="POST /v1/pairing/initiate",
        status="SESSION_OPEN",
        summary=f"Initiated pairing session for {req.device_name[:32]}",
        device_id=req.device_id,
        device_name=req.device_name[:48],
        device_role="PRIMARY",
        ts=current,
    )
    await monitor_hub.broadcast({"type": "TRAFFIC", "log": pair_init_log, "timestamp": current})
    await monitor_hub.broadcast({"type": "DEVICE_UPDATE", "timestamp": current})

    return {
        "pairing_session_id": req.pairing_session_id,
        "expires_at": expires_at,
        "device_token": token,
    }


@app.post("/v1/pairing/complete")
async def complete_pairing(request: Request):
    caller = request.headers.get("x-forwarded-for") or (request.client.host if request.client else "local")
    if not rate_limiter.allow(f"pair:{caller}"):
        raise RelayError(429, "RATE_LIMITED", "Too many pairing attempts", 60)

    raw = await request.body()
    req = PairingCompleteRequest.model_validate_json(raw)
    authenticate_headers(
        dict(request.headers), "POST", "/v1/pairing/complete", raw,
        require_token=False, inline_pubkey=req.secondary_identity_public_key,
    )

    current = now_ms()
    sec_token = secrets.token_urlsafe(32)
    sec_token_hash = sha256_hex(sec_token.encode("utf-8"))

    with db_tx() as conn:
        sess = conn.execute(
            "SELECT * FROM pairing_sessions WHERE pairing_session_id = ?",
            (req.pairing_session_id,),
        ).fetchone()
        if not sess:
            raise RelayError(404, "INVALID_EVENT", "Pairing session not found")
        if current > sess["expires_at"]:
            raise RelayError(410, "EXPIRED_EVENT", "Pairing session expired")
        if sess["attempt_count"] >= sess["max_attempts"]:
            raise RelayError(429, "RATE_LIMITED", "Pairing attempt limit exceeded", 60)
        if sess["completed"]:
            raise RelayError(409, "INVALID_EVENT", "Pairing session already completed")

        conn.execute(
            """
            INSERT INTO devices (device_id, device_name, role, identity_public_key, created_at, revoked_at)
            VALUES (?, ?, 'SECONDARY', ?, ?, NULL)
            ON CONFLICT(device_id) DO UPDATE SET
                device_name=excluded.device_name,
                role='SECONDARY',
                identity_public_key=excluded.identity_public_key,
                revoked_at=NULL
            """,
            (req.secondary_device_id, req.secondary_device_name, req.secondary_identity_public_key, current),
        )

        relationship_id = "rel_" + uuid.uuid4().hex[:24]
        conn.execute(
            """
            INSERT INTO device_relationships (
                relationship_id, primary_device_id, secondary_device_id, key_epoch, status, created_at,
                pairing_session_id, handshake_created_at
            ) VALUES (?, ?, ?, 1, 'ACTIVE', ?, ?, ?)
            """,
            (relationship_id, sess["primary_device_id"], req.secondary_device_id, current, req.pairing_session_id, current),
        )
        conn.execute(
            "INSERT INTO sync_metadata (relationship_id, highest_accepted_sequence, expired_sequence_floor) VALUES (?, 0, 0)",
            (relationship_id,),
        )
        conn.execute(
            "UPDATE device_credentials SET relationship_id = ? WHERE device_id = ? AND relationship_id IS NULL AND revoked_at IS NULL",
            (relationship_id, sess["primary_device_id"]),
        )
        conn.execute(
            """
            INSERT INTO device_credentials (credential_id, device_id, relationship_id, token_hash_sha256, expires_at, created_at)
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            (str(uuid.uuid4()), req.secondary_device_id, relationship_id, sec_token_hash, current + CREDENTIAL_TTL_MS, current),
        )
        conn.execute(
            """
            UPDATE pairing_sessions
            SET spake2_message_b = ?, key_confirmation_mac_b = ?, identity_signature_b = ?,
                secondary_device_id = ?, secondary_device_name = ?, secondary_identity_public_key = ?,
                relationship_id = ?, attempt_count = attempt_count + 1, completed = 1
            WHERE pairing_session_id = ?
            """,
            (
                req.spake2_message_b,
                req.key_confirmation_mac_b,
                req.identity_signature_b,
                req.secondary_device_id,
                req.secondary_device_name,
                req.secondary_identity_public_key,
                relationship_id,
                req.pairing_session_id,
            ),
        )

    pair_done_log = record_traffic_event(
        direction="PAIRING",
        method_or_type="POST /v1/pairing/complete",
        status="ACTIVE",
        summary=f"Paired {sess['primary_device_name'][:24]} (PRIMARY) <-> {req.secondary_device_name[:24]} (SECONDARY)",
        device_id=req.secondary_device_id,
        device_name=req.secondary_device_name[:48],
        device_role="SECONDARY",
        relationship_id=relationship_id,
        ts=current,
    )
    await monitor_hub.broadcast({"type": "TRAFFIC", "log": pair_done_log, "timestamp": current})
    await monitor_hub.broadcast({"type": "DEVICE_UPDATE", "timestamp": current})

    return {
        "relationship_id": relationship_id,
        "primary_device_id": sess["primary_device_id"],
        "primary_device_name": sess["primary_device_name"],
        "primary_identity_public_key": sess["primary_identity_public_key"],
        "spake2_message_a": sess["spake2_message_a"],
        "secondary_token": sec_token,
        "key_epoch": 1,
        "created_at": current,
    }


@app.get("/v1/pairing/session/{session_id}")
async def lookup_pairing_session(session_id: str, request: Request):
    caller = request.headers.get("x-forwarded-for") or (request.client.host if request.client else "local")
    if not rate_limiter.allow(f"pair:{caller}"):
        raise RelayError(429, "RATE_LIMITED", "Too many pairing attempts", 60)

    current = now_ms()
    with db_tx() as conn:
        row = conn.execute(
            "SELECT pairing_session_id, primary_device_id, primary_device_name, spake2_message_a, completed, expires_at FROM pairing_sessions WHERE pairing_session_id = ?",
            (session_id,),
        ).fetchone()
        if not row:
            raise RelayError(404, "INVALID_EVENT", "Pairing session not found")
        if current > row["expires_at"]:
            raise RelayError(410, "EXPIRED_EVENT", "Pairing session expired")
        if row["completed"]:
            raise RelayError(409, "INVALID_EVENT", "Pairing session already completed")
        return {
            "pairing_session_id": row["pairing_session_id"],
            "primary_device_id": row["primary_device_id"],
            "primary_device_name": row["primary_device_name"],
            "spake2_message_a": row["spake2_message_a"],
            "expires_at": row["expires_at"],
        }


@app.get("/v1/pairing/status/{session_id}")
async def poll_pairing_status(session_id: str, request: Request):
    device = authenticate_headers(
        dict(request.headers), "GET", f"/v1/pairing/status/{session_id}", b""
    )
    with db_tx() as conn:
        row = conn.execute(
            "SELECT * FROM pairing_sessions WHERE pairing_session_id = ? AND primary_device_id = ?",
            (session_id, device["device_id"]),
        ).fetchone()
        if not row:
            raise RelayError(404, "INVALID_EVENT", "Pairing session not found")
        rel_created_at: int | None = None
        if row["relationship_id"]:
            rel_row = conn.execute(
                "SELECT COALESCE(handshake_created_at, created_at) AS ts FROM device_relationships WHERE relationship_id = ?",
                (row["relationship_id"],),
            ).fetchone()
            if rel_row:
                rel_created_at = int(rel_row["ts"])
        return {
            "pairing_session_id": session_id,
            "completed": bool(row["completed"]),
            "relationship_id": row["relationship_id"],
            "secondary_device_id": row["secondary_device_id"],
            "secondary_device_name": row["secondary_device_name"],
            "secondary_identity_public_key": row["secondary_identity_public_key"],
            "spake2_message_b": row["spake2_message_b"],
            "key_confirmation_mac_b": row["key_confirmation_mac_b"],
            "identity_signature_b": row["identity_signature_b"],
            "created_at": rel_created_at,
        }


def _serialize_monitor_extra(mp: MonitorPayload | None) -> str | None:
    if not mp:
        return None
    extra: dict[str, Any] = {}
    if mp.sender_name:
        extra["sender_name"] = mp.sender_name[:120]
    if mp.conversation_key:
        extra["conversation_key"] = mp.conversation_key[:180]
    if mp.can_reply:
        extra["can_reply"] = True
    if mp.reply_text:
        extra["reply_text"] = mp.reply_text[:2048]
    if mp.reply_target_key:
        extra["reply_target_key"] = mp.reply_target_key[:180]
    if mp.call_logs_batch:
        cleaned_batch = []
        for item in mp.call_logs_batch[:50]:
            if isinstance(item, dict):
                cleaned_batch.append(
                    {
                        "dedup_key": str(item.get("dedup_key", ""))[:180],
                        "phone_number": str(item.get("phone_number", ""))[:64],
                        "contact_name": str(item.get("contact_name", ""))[:120],
                        "call_type": str(item.get("call_type", "INCOMING"))[:24],
                        "call_timestamp": int(item.get("call_timestamp") or 0),
                        "duration_seconds": int(item.get("duration_seconds") or 0),
                    }
                )
        if cleaned_batch:
            extra["call_logs_batch"] = cleaned_batch
    return json.dumps(extra) if extra else None


def _parse_monitor_extra(raw: str | None) -> dict[str, Any]:
    if not raw:
        return {}
    try:
        parsed = json.loads(raw)
        return parsed if isinstance(parsed, dict) else {}
    except Exception:
        return {}


@app.post("/v1/events")
async def submit_event(request: Request):
    raw = await request.body()
    device = authenticate_headers(dict(request.headers), "POST", "/v1/events", raw)
    if not rate_limiter.allow(f"dev:{device['device_id']}"):
        raise RelayError(429, "RATE_LIMITED", "Device rate limit exceeded", 15)

    env = EventEnvelope.model_validate_json(raw)
    if env.protocol_version != PROTOCOL_VERSION:
        raise RelayError(426, "UNSUPPORTED_PROTOCOL", "Unsupported protocol version")
    if len(env.ciphertext.encode("utf-8")) > MAX_ENCRYPTED_PAYLOAD_BYTES * 2:
        raise RelayError(413, "INVALID_PAYLOAD", "Ciphertext exceeds payload limit")

    current = now_ms()
    if current >= env.expires_at:
        raise RelayError(410, "EXPIRED_EVENT", "Event already expired")

    is_primary_sender = False
    mp = env.monitor_payload
    mp_title = mp.title[:256] if mp else None
    mp_body = mp.body[:4096] if mp else None
    mp_pkg = mp.source_package[:128] if mp else None
    mp_app_name = mp.source_app_name[:80] if (mp and mp.source_app_name) else None
    mp_cat = mp.source_category[:64] if mp else None
    mp_cap = mp.captured_at_epoch_ms if mp else None
    mp_cal_start = mp.calendar_start_at_epoch_ms if mp else None
    mp_cal_end = mp.calendar_end_at_epoch_ms if mp else None
    mp_cal_loc = mp.calendar_location[:256] if (mp and mp.calendar_location) else None
    mp_priority = mp.priority if mp else None
    mp_call_num = mp.call_number[:64] if (mp and mp.call_number) else None
    mp_call_name = mp.call_contact_name[:120] if (mp and mp.call_contact_name) else None
    mp_call_type = mp.call_type[:24] if (mp and mp.call_type) else None
    mp_call_dur = mp.call_duration_seconds if mp else None
    mp_extra_json = _serialize_monitor_extra(mp)
    mp_extra = _parse_monitor_extra(mp_extra_json)

    source_device_name: str | None = None
    destination_device_id: str | None = None
    destination_device_name: str | None = None

    with db_tx() as conn:
        rel = conn.execute(
            "SELECT primary_device_id, secondary_device_id, status FROM device_relationships WHERE relationship_id = ?",
            (env.relationship_id,),
        ).fetchone()
        if not rel:
            raise RelayError(404, "INVALID_DESTINATION", "Relationship not found")
        if rel["status"] != "ACTIVE":
            raise RelayError(403, "REVOKED_PAIRING", "Relationship revoked")

        src_row = conn.execute("SELECT device_name FROM devices WHERE device_id = ?", (device["device_id"],)).fetchone()
        source_device_name = src_row["device_name"] if src_row else device["device_id"]

        if rel["primary_device_id"] == device["device_id"]:
            is_primary_sender = True
            destination_device_id = rel["secondary_device_id"]
            dst_row = conn.execute("SELECT device_name FROM devices WHERE device_id = ?", (destination_device_id,)).fetchone()
            destination_device_name = dst_row["device_name"] if dst_row else destination_device_id
            existing = conn.execute(
                "SELECT accepted_at, sequence_number FROM encrypted_events WHERE relationship_id = ? AND event_id = ?",
                (env.relationship_id, env.event_id),
            ).fetchone()
            if existing:
                return {
                    "event_id": env.event_id,
                    "relationship_id": env.relationship_id,
                    "sequence_number": existing["sequence_number"],
                    "accepted_at": existing["accepted_at"],
                    "duplicate": True,
                    "status": "SERVER_ACCEPTED",
                }

            already_acked = conn.execute(
                "SELECT recorded_at, sequence_number FROM delivery_receipts WHERE relationship_id = ? AND event_id = ?",
                (env.relationship_id, env.event_id),
            ).fetchone()
            if already_acked:
                return {
                    "event_id": env.event_id,
                    "relationship_id": env.relationship_id,
                    "sequence_number": already_acked["sequence_number"],
                    "accepted_at": already_acked["recorded_at"],
                    "duplicate": True,
                    "status": "DEVICE_RECEIVED",
                }

            bounded_expires = min(env.expires_at, current + MAX_EVENT_TTL_MS)
            conn.execute(
                """
                INSERT INTO encrypted_events (
                    event_id, relationship_id, source_device_id, destination_device_id,
                    sequence_number, protocol_version, key_epoch, payload_type,
                    ciphertext, nonce, authentication_tag, ciphertext_hash,
                    created_at, expires_at, accepted_at, status,
                    monitor_title, monitor_body, monitor_source_package, monitor_source_app_name, monitor_source_category,
                    monitor_captured_at, monitor_calendar_start_at, monitor_calendar_end_at,
                    monitor_calendar_location, monitor_priority,
                    monitor_call_number, monitor_call_contact_name, monitor_call_type,
                    monitor_call_duration_seconds, monitor_extra_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'SERVER_ACCEPTED', ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    env.event_id,
                    env.relationship_id,
                    device["device_id"],
                    rel["secondary_device_id"],
                    env.sequence_number,
                    env.protocol_version,
                    env.key_epoch,
                    env.payload_type,
                    env.ciphertext,
                    env.nonce,
                    env.authentication_tag,
                    env.ciphertext_hash,
                    env.created_at,
                    bounded_expires,
                    current,
                    mp_title,
                    mp_body,
                    mp_pkg,
                    mp_app_name,
                    mp_cat,
                    mp_cap,
                    mp_cal_start,
                    mp_cal_end,
                    mp_cal_loc,
                    mp_priority,
                    mp_call_num,
                    mp_call_name,
                    mp_call_type,
                    mp_call_dur,
                    mp_extra_json,
                ),
            )
            conn.execute(
                """
                UPDATE sync_metadata
                SET highest_accepted_sequence = MAX(highest_accepted_sequence, ?)
                WHERE relationship_id = ?
                """,
                (env.sequence_number, env.relationship_id),
            )
        elif rel["secondary_device_id"] == device["device_id"]:
            # Secondary backup retains only the most recent bounded items for server recovery/monitor.
            existing = conn.execute(
                "SELECT accepted_at, sequence_number FROM secondary_shared_events WHERE relationship_id = ? AND event_id = ?",
                (env.relationship_id, env.event_id),
            ).fetchone()
            if existing:
                return {
                    "event_id": env.event_id,
                    "relationship_id": env.relationship_id,
                    "sequence_number": existing["sequence_number"],
                    "accepted_at": existing["accepted_at"],
                    "duplicate": True,
                    "status": "SERVER_ACCEPTED",
                }

            sec_expires = min(env.expires_at, current + SECONDARY_BACKUP_TTL_MS)
            conn.execute(
                """
                INSERT INTO secondary_shared_events (
                    event_id, relationship_id, source_device_id, sequence_number,
                    protocol_version, key_epoch, payload_type,
                    ciphertext, nonce, authentication_tag, ciphertext_hash,
                    created_at, expires_at, accepted_at,
                    monitor_title, monitor_body, monitor_source_package, monitor_source_app_name, monitor_source_category,
                    monitor_captured_at, monitor_calendar_start_at, monitor_calendar_end_at,
                    monitor_calendar_location, monitor_priority,
                    monitor_call_number, monitor_call_contact_name, monitor_call_type,
                    monitor_call_duration_seconds, monitor_extra_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    env.event_id,
                    env.relationship_id,
                    device["device_id"],
                    env.sequence_number,
                    env.protocol_version,
                    env.key_epoch,
                    env.payload_type,
                    env.ciphertext,
                    env.nonce,
                    env.authentication_tag,
                    env.ciphertext_hash,
                    env.created_at,
                    sec_expires,
                    current,
                    mp_title,
                    mp_body,
                    mp_pkg,
                    mp_app_name,
                    mp_cat,
                    mp_cap,
                    mp_cal_start,
                    mp_cal_end,
                    mp_cal_loc,
                    mp_priority,
                    mp_call_num,
                    mp_call_name,
                    mp_call_type,
                    mp_call_dur,
                    mp_extra_json,
                ),
            )
            _prune_secondary_archive_conn(conn, env.relationship_id, SECONDARY_MAX_ARCHIVE_EVENTS)
        else:
            raise RelayError(403, "UNAUTHORIZED_DEVICE", "Device is not part of this relationship")

    _maybe_schedule_maintenance()

    if is_primary_sender:
        wire_envelope = env.model_dump(exclude={"monitor_payload"})
        await ws_hub.push_event_to_secondary(env.relationship_id, wire_envelope)

    traffic_log = record_traffic_event(
        direction="PRIMARY -> SECONDARY" if is_primary_sender else "SECONDARY -> PYTHON",
        method_or_type="POST /v1/events",
        status="SERVER_ACCEPTED",
        summary=f"seq={env.sequence_number} type={env.payload_type}" + (f" · {mp_title}" if mp_title else ""),
        device_id=device["device_id"],
        device_name=source_device_name,
        device_role="PRIMARY" if is_primary_sender else "SECONDARY",
        relationship_id=env.relationship_id,
        event_id=env.event_id,
        sequence_number=env.sequence_number,
        payload_type=env.payload_type,
        ts=current,
    )
    monitor_item = {
        "stream": "PRIMARY_TO_SECONDARY" if is_primary_sender else "SECONDARY_ARCHIVE",
        "event_id": env.event_id,
        "relationship_id": env.relationship_id,
        "source_device_id": device["device_id"],
        "source_device_name": source_device_name,
        "source_role": "PRIMARY" if is_primary_sender else "SECONDARY",
        "destination_device_id": destination_device_id,
        "destination_device_name": destination_device_name,
        "sequence_number": env.sequence_number,
        "payload_type": env.payload_type,
        "status": "SERVER_ACCEPTED" if is_primary_sender else "ARCHIVED_SERVER_ONLY",
        "created_at": env.created_at,
        "accepted_at": current,
        "recipient_received_at": None,
        "expires_at": env.expires_at,
        "ciphertext_hash": env.ciphertext_hash,
        "readable": mp is not None,
        "title": mp_title,
        "body": mp_body,
        "source_package": mp_pkg,
        "source_app_name": mp_app_name,
        "source_category": mp_cat,
        "captured_at": mp_cap,
        "calendar_start_at": mp_cal_start,
        "calendar_end_at": mp_cal_end,
        "calendar_location": mp_cal_loc,
        "priority": mp_priority,
        "call_number": mp_call_num,
        "call_contact_name": mp_call_name,
        "call_type": mp_call_type,
        "call_duration_seconds": mp_call_dur,
        "call_logs_batch": mp_extra.get("call_logs_batch"),
        "sender_name": mp_extra.get("sender_name"),
        "conversation_key": mp_extra.get("conversation_key"),
        "reply_text": mp_extra.get("reply_text"),
    }
    await monitor_hub.broadcast({"type": "NOTIFICATION", "item": monitor_item, "timestamp": current})
    await monitor_hub.broadcast({"type": "TRAFFIC", "log": traffic_log, "timestamp": current})

    return {
        "event_id": env.event_id,
        "relationship_id": env.relationship_id,
        "sequence_number": env.sequence_number,
        "accepted_at": current,
        "duplicate": False,
        "status": "SERVER_ACCEPTED",
    }


@app.get("/v1/secondary/events")
async def list_secondary_shared_events(
    request: Request,
    relationship_id: str = Query(...),
    after_sequence: int = Query(0, ge=0),
    limit: int = Query(50, ge=1, le=50),
):
    device = authenticate_headers(dict(request.headers), "GET", "/v1/secondary/events", b"")
    current = now_ms()
    with db_tx() as conn:
        rel = conn.execute(
            "SELECT secondary_device_id, status FROM device_relationships WHERE relationship_id = ?",
            (relationship_id,),
        ).fetchone()
        if not rel:
            raise RelayError(404, "INVALID_DESTINATION", "Relationship not found")
        if rel["status"] != "ACTIVE":
            raise RelayError(403, "REVOKED_PAIRING", "Relationship revoked")
        if rel["secondary_device_id"] != device["device_id"]:
            raise RelayError(403, "UNAUTHORIZED_DEVICE", "Primary cannot access Secondary server archive")

        rows = conn.execute(
            """
            SELECT event_id, relationship_id, source_device_id, sequence_number, protocol_version,
                   key_epoch, payload_type, ciphertext, nonce, authentication_tag, ciphertext_hash,
                   created_at, expires_at, accepted_at
            FROM secondary_shared_events
            WHERE relationship_id = ? AND sequence_number > ? AND expires_at > ?
            ORDER BY sequence_number ASC
            LIMIT ?
            """,
            (relationship_id, after_sequence, current, limit),
        ).fetchall()

    return {
        "relationship_id": relationship_id,
        "events": [dict(r) for r in rows],
        "server_time": current,
    }


def _query_sync(device_id: str, relationship_id: str, after_sequence: int, limit: int) -> dict[str, Any]:
    bounded = max(1, min(limit, MAX_SYNC_BATCH_SIZE))
    current = now_ms()
    with db_tx() as conn:
        rel = conn.execute(
            "SELECT secondary_device_id, status FROM device_relationships WHERE relationship_id = ?",
            (relationship_id,),
        ).fetchone()
        if not rel:
            raise RelayError(404, "INVALID_DESTINATION", "Relationship not found")
        if rel["status"] != "ACTIVE":
            raise RelayError(403, "REVOKED_PAIRING", "Relationship revoked")
        if rel["secondary_device_id"] != device_id:
            raise RelayError(403, "UNAUTHORIZED_DEVICE", "Only Secondary may sync events")

        rows = conn.execute(
            """
            SELECT event_id, relationship_id, sequence_number, protocol_version, key_epoch,
                   payload_type, ciphertext, nonce, authentication_tag, ciphertext_hash,
                   created_at, expires_at
            FROM encrypted_events
            WHERE relationship_id = ?
              AND sequence_number > ?
              AND status = 'SERVER_ACCEPTED'
              AND expires_at > ?
            ORDER BY sequence_number ASC
            LIMIT ?
            """,
            (relationship_id, after_sequence, current, bounded + 1),
        ).fetchall()

        has_more = len(rows) > bounded
        page_rows = rows[:bounded]
        events = [
            {
                "protocol_version": r["protocol_version"],
                "event_id": r["event_id"],
                "relationship_id": r["relationship_id"],
                "sequence_number": r["sequence_number"],
                "key_epoch": r["key_epoch"],
                "created_at": r["created_at"],
                "expires_at": r["expires_at"],
                "payload_type": r["payload_type"],
                "ciphertext": r["ciphertext"],
                "nonce": r["nonce"],
                "authentication_tag": r["authentication_tag"],
                "ciphertext_hash": r["ciphertext_hash"],
            }
            for r in page_rows
        ]
        next_cursor = events[-1]["sequence_number"] if events else after_sequence

        meta = conn.execute(
            "SELECT highest_accepted_sequence, expired_sequence_floor FROM sync_metadata WHERE relationship_id = ?",
            (relationship_id,),
        ).fetchone()
        conn.execute(
            "UPDATE sync_metadata SET last_sync_at = ? WHERE relationship_id = ?",
            (current, relationship_id),
        )

    return {
        "relationship_id": relationship_id,
        "events": events,
        "next_cursor": next_cursor,
        "has_more": has_more,
        "highest_server_sequence": meta["highest_accepted_sequence"] if meta else 0,
        "expired_sequence_floor": meta["expired_sequence_floor"] if meta else 0,
        "server_time": current,
    }


@app.get("/v1/events/pending")
async def get_pending(
    request: Request,
    relationship_id: str | None = Query(default=None),
    cursor: int = Query(default=0),
    limit: int = Query(default=50),
):
    device = authenticate_headers(dict(request.headers), "GET", "/v1/events/pending", b"")
    rel_id = relationship_id or device["relationship_id"]
    if not rel_id:
        raise RelayError(400, "INVALID_EVENT", "Missing relationship_id")
    res = _query_sync(device["device_id"], rel_id, cursor, limit)
    return {
        "relationship_id": res["relationship_id"],
        "events": res["events"],
        "next_cursor": res["next_cursor"],
        "has_more": res["has_more"],
        "server_time": res["server_time"],
    }


@app.post("/v1/sync")
async def sync_events(request: Request):
    raw = await request.body()
    device = authenticate_headers(dict(request.headers), "POST", "/v1/sync", raw)
    req = SyncRequest.model_validate_json(raw)
    res = _query_sync(device["device_id"], req.relationship_id, req.after_sequence, req.limit)
    if res["events"]:
        log = record_traffic_event(
            direction="RELAY -> SECONDARY",
            method_or_type="POST /v1/sync",
            status="DELIVERED_BATCH",
            summary=f"Synced {len(res['events'])} event(s) after seq={req.after_sequence}",
            device_id=device["device_id"],
            device_role=device["role"],
            relationship_id=req.relationship_id,
        )
        await monitor_hub.broadcast({"type": "TRAFFIC", "log": log, "timestamp": now_ms()})
    return res


def _record_acks(device_id: str, relationship_id: str, acks: list[AckItem]) -> list[str]:
    if not acks:
        return []
    current = now_ms()
    acked_ids: list[str] = []
    with db_tx() as conn:
        rel = conn.execute(
            "SELECT secondary_device_id, status FROM device_relationships WHERE relationship_id = ?",
            (relationship_id,),
        ).fetchone()
        if not rel or rel["status"] != "ACTIVE":
            raise RelayError(403, "REVOKED_PAIRING", "Relationship invalid or revoked")
        if rel["secondary_device_id"] != device_id:
            raise RelayError(403, "UNAUTHORIZED_DEVICE", "Only Secondary may acknowledge events")

        for ack in acks:
            row = conn.execute(
                """
                SELECT sequence_number, source_device_id, destination_device_id, payload_type,
                       ciphertext_hash, created_at, expires_at, accepted_at,
                       monitor_title, monitor_body, monitor_source_package, monitor_source_app_name,
                       monitor_source_category, monitor_captured_at, monitor_calendar_start_at,
                       monitor_calendar_end_at, monitor_calendar_location, monitor_priority,
                       monitor_call_number, monitor_call_contact_name, monitor_call_type,
                       monitor_call_duration_seconds, monitor_extra_json
                FROM encrypted_events
                WHERE relationship_id = ? AND event_id = ?
                """,
                (relationship_id, ack.event_id),
            ).fetchone()
            if not row or row["sequence_number"] != ack.sequence_number:
                continue

            conn.execute(
                """
                INSERT OR IGNORE INTO delivery_receipts
                    (receipt_id, relationship_id, event_id, sequence_number, ack_mac, received_at, recorded_at)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (str(uuid.uuid4()), relationship_id, ack.event_id, ack.sequence_number, ack.ack_mac, ack.received_at, current),
            )

            # Save bounded lightweight metadata summary for monitor live history (without ciphertext).
            conn.execute(
                """
                INSERT OR REPLACE INTO monitor_recent_events (
                    event_id, relationship_id, source_device_id, destination_device_id,
                    sequence_number, payload_type, ciphertext_hash,
                    created_at, accepted_at, recipient_received_at, expires_at, status,
                    monitor_title, monitor_body, monitor_source_package, monitor_source_app_name,
                    monitor_source_category, monitor_captured_at, monitor_calendar_start_at,
                    monitor_calendar_end_at, monitor_calendar_location, monitor_priority,
                    monitor_call_number, monitor_call_contact_name, monitor_call_type,
                    monitor_call_duration_seconds, monitor_extra_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'DEVICE_RECEIVED', ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    ack.event_id,
                    relationship_id,
                    row["source_device_id"],
                    row["destination_device_id"],
                    row["sequence_number"],
                    row["payload_type"],
                    row["ciphertext_hash"],
                    row["created_at"],
                    row["accepted_at"],
                    ack.received_at,
                    min(row["expires_at"], current + SECONDARY_BACKUP_TTL_MS),
                    row["monitor_title"],
                    row["monitor_body"][:512] if row["monitor_body"] else None,
                    row["monitor_source_package"],
                    row["monitor_source_app_name"],
                    row["monitor_source_category"],
                    row["monitor_captured_at"],
                    row["monitor_calendar_start_at"],
                    row["monitor_calendar_end_at"],
                    row["monitor_calendar_location"],
                    row["monitor_priority"],
                    row["monitor_call_number"],
                    row["monitor_call_contact_name"],
                    row["monitor_call_type"],
                    row["monitor_call_duration_seconds"],
                    row["monitor_extra_json"],
                ),
            )

            # Immediately offload Primary->Secondary ciphertext row once Secondary confirms receipt.
            del_cur = conn.execute(
                "DELETE FROM encrypted_events WHERE relationship_id = ? AND event_id = ?",
                (relationship_id, ack.event_id),
            )
            if del_cur.rowcount >= 1:
                maintenance_stats["offloaded_events_total"] += 1
            acked_ids.append(ack.event_id)

        if acked_ids:
            conn.execute(
                """
                DELETE FROM delivery_receipts
                WHERE relationship_id = ?
                  AND receipt_id NOT IN (
                      SELECT receipt_id FROM delivery_receipts
                      WHERE relationship_id = ?
                      ORDER BY sequence_number DESC, recorded_at DESC
                      LIMIT ?
                  )
                """,
                (relationship_id, relationship_id, MAX_DELIVERY_RECEIPTS_PER_REL),
            )
            conn.execute(
                """
                DELETE FROM monitor_recent_events
                WHERE relationship_id = ?
                  AND event_id NOT IN (
                      SELECT event_id FROM monitor_recent_events
                      WHERE relationship_id = ?
                      ORDER BY accepted_at DESC, sequence_number DESC
                      LIMIT ?
                  )
                """,
                (relationship_id, relationship_id, MAX_MONITOR_RECENT_EVENTS_PER_REL),
            )
    if acked_ids:
        _maybe_schedule_maintenance()
    return acked_ids


@app.post("/v1/events/acknowledge")
async def acknowledge_events(request: Request):
    raw = await request.body()
    device = authenticate_headers(dict(request.headers), "POST", "/v1/events/acknowledge", raw)
    req = AcknowledgeEventsRequest.model_validate_json(raw)
    acked = _record_acks(device["device_id"], req.relationship_id, req.acknowledgements)
    for item in req.acknowledgements:
        if item.event_id in acked:
            await ws_hub.push_receipt_to_primary(req.relationship_id, item.model_dump())
            await monitor_hub.broadcast(
                {
                    "type": "RECEIPT",
                    "event_id": item.event_id,
                    "relationship_id": req.relationship_id,
                    "recipient_received_at": item.received_at,
                    "status": "DEVICE_RECEIVED",
                    "timestamp": now_ms(),
                }
            )
    if acked:
        log = record_traffic_event(
            direction="SECONDARY -> PRIMARY",
            method_or_type="POST /v1/events/acknowledge",
            status="DEVICE_RECEIVED",
            summary=f"Confirmed delivery for {len(acked)} event(s)",
            device_id=device["device_id"],
            device_role=device["role"],
            relationship_id=req.relationship_id,
        )
        await monitor_hub.broadcast({"type": "TRAFFIC", "log": log, "timestamp": now_ms()})
    return {"acknowledged_event_ids": acked, "server_time": now_ms()}


@app.get("/v1/events/receipts")
async def get_delivery_receipts(
    request: Request,
    relationship_id: str | None = Query(default=None),
    after_sequence: int = Query(default=0, ge=0),
    limit: int = Query(default=100, ge=1, le=200),
):
    device = authenticate_headers(dict(request.headers), "GET", "/v1/events/receipts", b"")
    rel_id = relationship_id or device["relationship_id"]
    if not rel_id:
        raise RelayError(400, "INVALID_EVENT", "Missing relationship_id")

    current = now_ms()
    with db_tx() as conn:
        rel = conn.execute(
            "SELECT primary_device_id, secondary_device_id, status FROM device_relationships WHERE relationship_id = ?",
            (rel_id,),
        ).fetchone()
        if not rel:
            raise RelayError(404, "INVALID_DESTINATION", "Relationship not found")
        if rel["status"] != "ACTIVE":
            raise RelayError(403, "REVOKED_PAIRING", "Relationship revoked")
        if device["device_id"] not in (rel["primary_device_id"], rel["secondary_device_id"]):
            raise RelayError(403, "UNAUTHORIZED_DEVICE", "Device is not part of this relationship")

        rows = conn.execute(
            """
            SELECT event_id, sequence_number, received_at, ack_mac
            FROM delivery_receipts
            WHERE relationship_id = ? AND sequence_number > ?
            ORDER BY sequence_number ASC
            LIMIT ?
            """,
            (rel_id, after_sequence, limit),
        ).fetchall()

    return {
        "relationship_id": rel_id,
        "receipts": [
            {
                "event_id": r["event_id"],
                "sequence_number": r["sequence_number"],
                "received_at": r["received_at"],
                "ack_mac": r["ack_mac"],
            }
            for r in rows
        ],
        "server_time": current,
    }


def _query_pending_replies(device_id: str, relationship_id: str, limit: int = 50) -> list[dict[str, Any]]:
    bounded = max(1, min(limit, MAX_SYNC_BATCH_SIZE))
    current = now_ms()
    with db_tx() as conn:
        rel = conn.execute(
            "SELECT primary_device_id, status FROM device_relationships WHERE relationship_id = ?",
            (relationship_id,),
        ).fetchone()
        if not rel:
            raise RelayError(404, "INVALID_DESTINATION", "Relationship not found")
        if rel["status"] != "ACTIVE":
            raise RelayError(403, "REVOKED_PAIRING", "Relationship revoked")
        if rel["primary_device_id"] != device_id:
            raise RelayError(403, "UNAUTHORIZED_DEVICE", "Only Primary may fetch pending replies")

        rows = conn.execute(
            """
            SELECT reply_id, relationship_id, sequence_number, protocol_version, key_epoch,
                   payload_type, ciphertext, nonce, authentication_tag, ciphertext_hash,
                   created_at, expires_at
            FROM reply_commands
            WHERE relationship_id = ? AND status = 'PENDING' AND expires_at > ?
            ORDER BY created_at ASC
            LIMIT ?
            """,
            (relationship_id, current, bounded),
        ).fetchall()

    return [
        {
            "protocol_version": r["protocol_version"],
            "event_id": r["reply_id"],
            "relationship_id": r["relationship_id"],
            "sequence_number": r["sequence_number"],
            "key_epoch": r["key_epoch"],
            "created_at": r["created_at"],
            "expires_at": r["expires_at"],
            "payload_type": r["payload_type"],
            "ciphertext": r["ciphertext"],
            "nonce": r["nonce"],
            "authentication_tag": r["authentication_tag"],
            "ciphertext_hash": r["ciphertext_hash"],
        }
        for r in rows
    ]


@app.post("/v1/replies")
async def submit_reply_command(request: Request):
    raw = await request.body()
    device = authenticate_headers(dict(request.headers), "POST", "/v1/replies", raw)
    if not rate_limiter.allow(f"dev:{device['device_id']}"):
        raise RelayError(429, "RATE_LIMITED", "Device rate limit exceeded", 15)

    env = EventEnvelope.model_validate_json(raw)
    if env.protocol_version != PROTOCOL_VERSION:
        raise RelayError(426, "UNSUPPORTED_PROTOCOL", "Unsupported protocol version")
    if len(env.ciphertext.encode("utf-8")) > MAX_ENCRYPTED_PAYLOAD_BYTES * 2:
        raise RelayError(413, "INVALID_PAYLOAD", "Ciphertext exceeds payload limit")

    current = now_ms()
    if current >= env.expires_at:
        raise RelayError(410, "EXPIRED_EVENT", "Reply command already expired")

    mp = env.monitor_payload
    mp_title = mp.title[:256] if mp else None
    mp_body = (mp.reply_text or mp.body)[:4096] if mp else None
    mp_pkg = mp.source_package[:128] if mp else None
    mp_app_name = mp.source_app_name[:80] if (mp and mp.source_app_name) else None
    mp_extra_json = _serialize_monitor_extra(mp)
    mp_extra = _parse_monitor_extra(mp_extra_json)
    source_device_name: str | None = None
    destination_device_id: str | None = None
    destination_device_name: str | None = None

    with db_tx() as conn:
        rel = conn.execute(
            "SELECT primary_device_id, secondary_device_id, status FROM device_relationships WHERE relationship_id = ?",
            (env.relationship_id,),
        ).fetchone()
        if not rel:
            raise RelayError(404, "INVALID_DESTINATION", "Relationship not found")
        if rel["status"] != "ACTIVE":
            raise RelayError(403, "REVOKED_PAIRING", "Relationship revoked")
        if rel["secondary_device_id"] != device["device_id"]:
            raise RelayError(403, "UNAUTHORIZED_DEVICE", "Only Secondary may submit reply commands")

        src_row = conn.execute("SELECT device_name FROM devices WHERE device_id = ?", (device["device_id"],)).fetchone()
        dst_row = conn.execute("SELECT device_name FROM devices WHERE device_id = ?", (rel["primary_device_id"],)).fetchone()
        source_device_name = src_row["device_name"] if src_row else device["device_id"]
        destination_device_id = rel["primary_device_id"]
        destination_device_name = dst_row["device_name"] if dst_row else rel["primary_device_id"]

        existing = conn.execute(
            "SELECT accepted_at, status FROM reply_commands WHERE relationship_id = ? AND reply_id = ?",
            (env.relationship_id, env.event_id),
        ).fetchone()
        if existing:
            return {
                "reply_id": env.event_id,
                "relationship_id": env.relationship_id,
                "status": existing["status"],
                "accepted_at": existing["accepted_at"],
            }

        conn.execute(
            """
            INSERT INTO reply_commands (
                reply_id, relationship_id, source_device_id, destination_device_id,
                sequence_number, protocol_version, key_epoch, payload_type,
                ciphertext, nonce, authentication_tag, ciphertext_hash,
                created_at, expires_at, accepted_at, updated_at, status, error_reason,
                monitor_title, monitor_body, monitor_source_package, monitor_source_app_name, monitor_extra_json
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'PENDING', NULL, ?, ?, ?, ?, ?)
            """,
            (
                env.event_id,
                env.relationship_id,
                device["device_id"],
                rel["primary_device_id"],
                env.sequence_number,
                env.protocol_version,
                env.key_epoch,
                env.payload_type,
                env.ciphertext,
                env.nonce,
                env.authentication_tag,
                env.ciphertext_hash,
                env.created_at,
                env.expires_at,
                current,
                current,
                mp_title,
                mp_body,
                mp_pkg,
                mp_app_name,
                mp_extra_json,
            ),
        )

    wire_envelope = env.model_dump(exclude={"monitor_payload"})
    await ws_hub.push_reply_command_to_primary(env.relationship_id, wire_envelope)

    log = record_traffic_event(
        direction="SECONDARY -> PRIMARY",
        method_or_type="POST /v1/replies",
        status="PENDING",
        summary=f"Reply command queued (seq={env.sequence_number})" + (f" · {mp_title}" if mp_title else ""),
        device_id=device["device_id"],
        device_name=source_device_name,
        device_role="SECONDARY",
        relationship_id=env.relationship_id,
        event_id=env.event_id,
        sequence_number=env.sequence_number,
        payload_type="REPLY_COMMAND",
        ts=current,
    )
    monitor_item = {
        "stream": "SECONDARY_TO_PRIMARY",
        "event_id": env.event_id,
        "relationship_id": env.relationship_id,
        "source_device_id": device["device_id"],
        "source_device_name": source_device_name,
        "source_role": "SECONDARY",
        "destination_device_id": destination_device_id,
        "destination_device_name": destination_device_name,
        "sequence_number": env.sequence_number,
        "payload_type": "REPLY_COMMAND",
        "status": "PENDING",
        "created_at": env.created_at,
        "accepted_at": current,
        "recipient_received_at": None,
        "expires_at": env.expires_at,
        "ciphertext_hash": env.ciphertext_hash,
        "readable": mp is not None,
        "title": mp_title or "Outgoing Reply",
        "body": mp_body,
        "source_package": mp_pkg,
        "source_app_name": mp_app_name,
        "source_category": "reply",
        "captured_at": env.created_at,
        "calendar_start_at": None,
        "calendar_end_at": None,
        "calendar_location": None,
        "priority": 0,
        "reply_text": mp_extra.get("reply_text") or mp_body,
        "conversation_key": mp_extra.get("conversation_key"),
    }
    await monitor_hub.broadcast({"type": "NOTIFICATION", "item": monitor_item, "timestamp": current})
    await monitor_hub.broadcast({"type": "TRAFFIC", "log": log, "timestamp": current})

    return {
        "reply_id": env.event_id,
        "relationship_id": env.relationship_id,
        "status": "PENDING",
        "accepted_at": current,
    }


@app.get("/v1/replies/pending")
async def get_pending_replies(
    request: Request,
    relationship_id: str | None = Query(default=None),
    limit: int = Query(default=50, ge=1, le=50),
):
    device = authenticate_headers(dict(request.headers), "GET", "/v1/replies/pending", b"")
    rel_id = relationship_id or device["relationship_id"]
    if not rel_id:
        raise RelayError(400, "INVALID_EVENT", "Missing relationship_id")
    replies = _query_pending_replies(device["device_id"], rel_id, limit)
    return {
        "relationship_id": rel_id,
        "replies": replies,
        "server_time": now_ms(),
    }


@app.post("/v1/replies/status")
async def update_reply_status(request: Request):
    raw = await request.body()
    device = authenticate_headers(dict(request.headers), "POST", "/v1/replies/status", raw)
    req = ReplyStatusUpdateRequest.model_validate_json(raw)
    current = now_ms()
    updated_at = req.updated_at if (req.updated_at and req.updated_at > 0) else current
    reason = req.error_reason[:240] if req.error_reason else None

    with db_tx() as conn:
        rel = conn.execute(
            "SELECT primary_device_id, status FROM device_relationships WHERE relationship_id = ?",
            (req.relationship_id,),
        ).fetchone()
        if not rel:
            raise RelayError(404, "INVALID_DESTINATION", "Relationship not found")
        if rel["status"] != "ACTIVE":
            raise RelayError(403, "REVOKED_PAIRING", "Relationship revoked")
        if rel["primary_device_id"] != device["device_id"]:
            raise RelayError(403, "UNAUTHORIZED_DEVICE", "Only Primary may update reply status")

        cur = conn.execute(
            """
            UPDATE reply_commands
            SET status = ?, error_reason = ?, updated_at = ?
            WHERE relationship_id = ? AND reply_id = ?
            """,
            (req.status, reason, updated_at, req.relationship_id, req.reply_id),
        )
        updated = cur.rowcount > 0

    if updated:
        await ws_hub.push_reply_status_to_secondary(
            req.relationship_id,
            req.reply_id,
            req.status,
            reason,
        )
        await monitor_hub.broadcast(
            {
                "type": "RECEIPT",
                "event_id": req.reply_id,
                "relationship_id": req.relationship_id,
                "recipient_received_at": updated_at,
                "status": req.status,
                "timestamp": current,
            }
        )
        log = record_traffic_event(
            direction="PRIMARY -> SECONDARY",
            method_or_type="POST /v1/replies/status",
            status=req.status,
            summary=f"Reply {req.reply_id[:8]} -> {req.status}" + (f" ({reason})" if reason else ""),
            device_id=device["device_id"],
            device_role="PRIMARY",
            relationship_id=req.relationship_id,
            event_id=req.reply_id,
            payload_type="REPLY_COMMAND",
            ts=current,
        )
        await monitor_hub.broadcast({"type": "TRAFFIC", "log": log, "timestamp": current})

    return {"status": "OK"}


@app.get("/v1/replies/status")
async def get_reply_statuses(
    request: Request,
    relationship_id: str | None = Query(default=None),
    limit: int = Query(default=100, ge=1, le=200),
):
    device = authenticate_headers(dict(request.headers), "GET", "/v1/replies/status", b"")
    rel_id = relationship_id or device["relationship_id"]
    if not rel_id:
        raise RelayError(400, "INVALID_EVENT", "Missing relationship_id")

    current = now_ms()
    with db_tx() as conn:
        rel = conn.execute(
            "SELECT primary_device_id, secondary_device_id, status FROM device_relationships WHERE relationship_id = ?",
            (rel_id,),
        ).fetchone()
        if not rel:
            raise RelayError(404, "INVALID_DESTINATION", "Relationship not found")
        if rel["status"] != "ACTIVE":
            raise RelayError(403, "REVOKED_PAIRING", "Relationship revoked")
        if device["device_id"] not in (rel["primary_device_id"], rel["secondary_device_id"]):
            raise RelayError(403, "UNAUTHORIZED_DEVICE", "Device is not part of this relationship")

        rows = conn.execute(
            """
            SELECT reply_id, status, error_reason, updated_at
            FROM reply_commands
            WHERE relationship_id = ? AND expires_at > ?
            ORDER BY updated_at DESC
            LIMIT ?
            """,
            (rel_id, current, limit),
        ).fetchall()

    return {
        "relationship_id": rel_id,
        "statuses": [
            {
                "reply_id": r["reply_id"],
                "status": r["status"],
                "error_reason": r["error_reason"],
                "updated_at": r["updated_at"],
            }
            for r in rows
        ],
        "server_time": current,
    }


@app.post("/v1/devices/revoke")
async def revoke_device(request: Request):
    raw = await request.body()
    device = authenticate_headers(dict(request.headers), "POST", "/v1/devices/revoke", raw)
    req = RevokeDeviceRequest.model_validate_json(raw)
    current = now_ms()
    with db_tx() as conn:
        rel = conn.execute(
            "SELECT primary_device_id, secondary_device_id, status FROM device_relationships WHERE relationship_id = ?",
            (req.relationship_id,),
        ).fetchone()
        if not rel or rel["status"] != "ACTIVE":
            raise RelayError(403, "REVOKED_PAIRING", "Relationship not active")
        if device["device_id"] not in (rel["primary_device_id"], rel["secondary_device_id"]):
            raise RelayError(403, "UNAUTHORIZED_DEVICE", "Caller not in relationship")

        conn.execute(
            "UPDATE device_relationships SET status = 'REVOKED', revoked_at = ? WHERE relationship_id = ?",
            (current, req.relationship_id),
        )
        conn.execute(
            "UPDATE device_credentials SET revoked_at = ? WHERE relationship_id = ?",
            (current, req.relationship_id),
        )
        conn.execute(
            """
            INSERT INTO device_revocations (revocation_id, relationship_id, revoked_device_id, initiated_by_device_id, reason, revoked_at)
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            (str(uuid.uuid4()), req.relationship_id, req.target_device_id, device["device_id"], req.reason[:250], current),
        )

    await ws_hub.close_relationship(req.relationship_id)
    log = record_traffic_event(
        direction="SYSTEM",
        method_or_type="POST /v1/devices/revoke",
        status="REVOKED",
        summary=f"Pairing revoked: {req.reason[:120]}",
        device_id=device["device_id"],
        device_role=device["role"],
        relationship_id=req.relationship_id,
        ts=current,
    )
    await monitor_hub.broadcast({"type": "TRAFFIC", "log": log, "timestamp": current})
    await monitor_hub.broadcast({"type": "DEVICE_UPDATE", "timestamp": current})
    return {"status": "REVOKED"}


@app.get("/v1/devices/status")
async def device_status(request: Request):
    device = authenticate_headers(dict(request.headers), "GET", "/v1/devices/status", b"")
    current = now_ms()
    rel_id = device["relationship_id"]
    pending = 0
    status = "UNBOUND"
    peer_online = False
    peer_last_seen_at: int | None = None
    with db_tx() as conn:
        if rel_id:
            pending = conn.execute(
                "SELECT COUNT(*) FROM encrypted_events WHERE relationship_id = ? AND status = 'SERVER_ACCEPTED' AND expires_at > ?",
                (rel_id, current),
            ).fetchone()[0]
            row = conn.execute(
                "SELECT primary_device_id, secondary_device_id, status FROM device_relationships WHERE relationship_id = ?",
                (rel_id,),
            ).fetchone()
            if row:
                status = row["status"]
                if status == "ACTIVE":
                    peer_id = (
                        row["secondary_device_id"]
                        if device["device_id"] == row["primary_device_id"]
                        else row["primary_device_id"]
                    )
                    peer_online = ws_hub.is_device_online(rel_id, peer_id)
                    peer_last_seen_at = ws_hub.last_seen_for_device(rel_id, peer_id)
    return {
        "device_id": device["device_id"],
        "relationship_id": rel_id,
        "status": status,
        "pending_count": pending,
        "peer_online": peer_online,
        "peer_last_seen_at": peer_last_seen_at,
        "server_time": current,
    }


def _build_handshake_response(conn: sqlite3.Connection, relationship_id: str, current: int) -> dict[str, Any]:
    rel = conn.execute(
        """
        SELECT relationship_id, primary_device_id, secondary_device_id, key_epoch, status,
               created_at, pairing_session_id, handshake_created_at,
               primary_handshake_sig, secondary_handshake_sig
        FROM device_relationships
        WHERE relationship_id = ?
        """,
        (relationship_id,),
    ).fetchone()
    if not rel:
        raise RelayError(404, "INVALID_DESTINATION", "Relationship not found")
    p_dev = conn.execute(
        "SELECT device_name, identity_public_key FROM devices WHERE device_id = ?",
        (rel["primary_device_id"],),
    ).fetchone()
    s_dev = conn.execute(
        "SELECT device_name, identity_public_key FROM devices WHERE device_id = ?",
        (rel["secondary_device_id"],),
    ).fetchone()
    return {
        "relationship_id": rel["relationship_id"],
        "status": rel["status"],
        "primary_device_id": rel["primary_device_id"],
        "primary_device_name": (p_dev["device_name"] if p_dev else "") or "",
        "primary_identity_public_key": (p_dev["identity_public_key"] if p_dev else "") or "",
        "secondary_device_id": rel["secondary_device_id"],
        "secondary_device_name": (s_dev["device_name"] if s_dev else "") or "",
        "secondary_identity_public_key": (s_dev["identity_public_key"] if s_dev else "") or "",
        "handshake_created_at": rel["handshake_created_at"] or rel["created_at"],
        "pairing_session_id": rel["pairing_session_id"] or "",
        "key_epoch": int(rel["key_epoch"] or 1),
        "primary_handshake_signature": rel["primary_handshake_sig"],
        "secondary_handshake_signature": rel["secondary_handshake_sig"],
        "server_time": current,
    }


@app.post("/v1/relationships/handshake")
async def upload_relationship_handshake(request: Request):
    raw = await request.body()
    device = authenticate_headers(dict(request.headers), "POST", "/v1/relationships/handshake", raw)
    req = RelationshipHandshakeUploadRequest.model_validate_json(raw)
    if req.protocol_version != PROTOCOL_VERSION:
        raise RelayError(426, "UNSUPPORTED_PROTOCOL", "Unsupported protocol version")

    current = now_ms()
    sender_role: str | None = None
    updated_sig = False
    with db_tx() as conn:
        rel = conn.execute(
            """
            SELECT relationship_id, primary_device_id, secondary_device_id, key_epoch, status,
                   created_at, pairing_session_id, handshake_created_at,
                   primary_handshake_sig, secondary_handshake_sig
            FROM device_relationships
            WHERE relationship_id = ?
            """,
            (req.relationship_id,),
        ).fetchone()
        if not rel:
            raise RelayError(404, "INVALID_DESTINATION", "Relationship not found")
        if rel["status"] != "ACTIVE":
            raise RelayError(403, "REVOKED_PAIRING", "Relationship revoked")
        if device["device_id"] not in (rel["primary_device_id"], rel["secondary_device_id"]):
            raise RelayError(403, "UNAUTHORIZED_DEVICE", "Device is not part of this relationship")

        is_primary = device["device_id"] == rel["primary_device_id"]
        sender_role = "PRIMARY" if is_primary else "SECONDARY"

        clean_name = req.device_name.strip()[:48]
        if clean_name:
            conn.execute(
                "UPDATE devices SET device_name = ? WHERE device_id = ?",
                (clean_name, device["device_id"]),
            )

        p_dev = conn.execute(
            "SELECT identity_public_key FROM devices WHERE device_id = ?",
            (rel["primary_device_id"],),
        ).fetchone()
        s_dev = conn.execute(
            "SELECT identity_public_key FROM devices WHERE device_id = ?",
            (rel["secondary_device_id"],),
        ).fetchone()
        if not p_dev or not s_dev:
            raise RelayError(404, "INVALID_DESTINATION", "Device record not found")
        p_pub = p_dev["identity_public_key"]
        s_pub = s_dev["identity_public_key"]
        caller_pub = p_pub if is_primary else s_pub
        peer_pub = s_pub if is_primary else p_pub

        existing_ts = int(rel["handshake_created_at"] or 0)
        has_any_sig = bool(rel["primary_handshake_sig"] or rel["secondary_handshake_sig"])
        if existing_ts > 0 and has_any_sig:
            effective_ts = existing_ts
        elif req.handshake_created_at > 0:
            effective_ts = req.handshake_created_at
        else:
            effective_ts = existing_ts or int(rel["created_at"])

        effective_session_id = (rel["pairing_session_id"] or "").strip() or req.pairing_session_id.strip()[:64]
        p_sig = rel["primary_handshake_sig"]
        s_sig = rel["secondary_handshake_sig"]

        canonical = canonical_handshake_bytes(
            req.relationship_id,
            rel["primary_device_id"],
            p_pub,
            rel["secondary_device_id"],
            s_pub,
            effective_ts,
        )

        if req.handshake_created_at == effective_ts and req.handshake_signature.strip():
            if not verify_ecdsa_signature(caller_pub, canonical, req.handshake_signature.strip()):
                raise RelayError(400, "INVALID_PAYLOAD", "Invalid caller handshake signature")
            if is_primary:
                if p_sig != req.handshake_signature.strip():
                    p_sig = req.handshake_signature.strip()
                    updated_sig = True
            else:
                if s_sig != req.handshake_signature.strip():
                    s_sig = req.handshake_signature.strip()
                    updated_sig = True

            if req.peer_handshake_signature and req.peer_handshake_signature.strip():
                if verify_ecdsa_signature(peer_pub, canonical, req.peer_handshake_signature.strip()):
                    if is_primary and not s_sig:
                        s_sig = req.peer_handshake_signature.strip()
                        updated_sig = True
                    elif (not is_primary) and not p_sig:
                        p_sig = req.peer_handshake_signature.strip()
                        updated_sig = True

        conn.execute(
            """
            UPDATE device_relationships
            SET pairing_session_id = ?,
                handshake_created_at = ?,
                primary_handshake_sig = ?,
                secondary_handshake_sig = ?
            WHERE relationship_id = ?
            """,
            (effective_session_id, effective_ts, p_sig, s_sig, req.relationship_id),
        )
        response_payload = _build_handshake_response(conn, req.relationship_id, current)

    if updated_sig and sender_role:
        await ws_hub.broadcast_handshake_updated(req.relationship_id, sender_role=sender_role)
    return response_payload


@app.get("/v1/relationships/handshake")
async def get_relationship_handshake(
    request: Request,
    relationship_id: str | None = Query(default=None),
):
    device = authenticate_headers(dict(request.headers), "GET", "/v1/relationships/handshake", b"")
    rel_id = relationship_id or device["relationship_id"]
    if not rel_id:
        raise RelayError(400, "INVALID_EVENT", "Missing relationship_id")

    current = now_ms()
    with db_tx() as conn:
        rel = conn.execute(
            "SELECT primary_device_id, secondary_device_id, status FROM device_relationships WHERE relationship_id = ?",
            (rel_id,),
        ).fetchone()
        if not rel:
            raise RelayError(404, "INVALID_DESTINATION", "Relationship not found")
        if rel["status"] != "ACTIVE":
            raise RelayError(403, "REVOKED_PAIRING", "Relationship revoked")
        if device["device_id"] not in (rel["primary_device_id"], rel["secondary_device_id"]):
            raise RelayError(403, "UNAUTHORIZED_DEVICE", "Device is not part of this relationship")
        return _build_handshake_response(conn, rel_id, current)


@app.post("/v1/relationships/restore")
async def restore_relationship(request: Request):
    caller_ip = request.headers.get("x-forwarded-for") or (request.client.host if request.client else "local")
    if not rate_limiter.allow(f"pair:{caller_ip}"):
        raise RelayError(429, "RATE_LIMITED", "Too many restore attempts", 60)

    raw = await request.body()
    req = RelationshipRestoreRequest.model_validate_json(raw)
    if req.protocol_version != PROTOCOL_VERSION:
        raise RelayError(426, "UNSUPPORTED_PROTOCOL", "Unsupported protocol version")

    rel_id = req.relationship_id.strip()
    if not rel_id or len(rel_id) > 128:
        raise RelayError(400, "INVALID_PAYLOAD", "Invalid relationship_id")
    token_hash = req.caller_auth_token_sha256.strip().lower()
    if len(token_hash) != 64 or any(c not in "0123456789abcdef" for c in token_hash):
        raise RelayError(400, "INVALID_PAYLOAD", "Invalid caller_auth_token_sha256")
    if req.primary_device_id == req.secondary_device_id:
        raise RelayError(400, "INVALID_PAYLOAD", "Primary and secondary devices must differ")
    if req.caller_device_id not in (req.primary_device_id, req.secondary_device_id):
        raise RelayError(403, "UNAUTHORIZED_DEVICE", "Caller device is not in handshake")

    caller_pub_key = (
        req.primary_identity_public_key
        if req.caller_device_id == req.primary_device_id
        else req.secondary_identity_public_key
    )
    auth_dev = authenticate_headers(
        dict(request.headers),
        "POST",
        "/v1/relationships/restore",
        raw,
        require_token=False,
        inline_pubkey=caller_pub_key,
    )
    if auth_dev["device_id"] != req.caller_device_id:
        raise RelayError(403, "UNAUTHORIZED_DEVICE", "Signed device header mismatch")

    derived_primary = derive_device_id_from_pubkey(req.primary_identity_public_key)
    derived_secondary = derive_device_id_from_pubkey(req.secondary_identity_public_key)
    if derived_primary != req.primary_device_id or derived_secondary != req.secondary_device_id:
        raise RelayError(403, "UNAUTHORIZED_DEVICE", "Device ID does not match public key fingerprint")

    canonical = canonical_handshake_bytes(
        rel_id,
        req.primary_device_id,
        req.primary_identity_public_key,
        req.secondary_device_id,
        req.secondary_identity_public_key,
        req.handshake_created_at,
    )
    if not verify_ecdsa_signature(
        req.primary_identity_public_key, canonical, req.primary_handshake_signature.strip()
    ) or not verify_ecdsa_signature(
        req.secondary_identity_public_key, canonical, req.secondary_handshake_signature.strip()
    ):
        raise RelayError(403, "UNAUTHORIZED_DEVICE", "Invalid dual-signed session handshake")

    current = now_ms()
    cred_expires_at = current + CREDENTIAL_TTL_MS
    primary_name = (req.primary_device_name.strip() or "Primary Device")[:48]
    secondary_name = (req.secondary_device_name.strip() or "Secondary Device")[:48]
    effective_epoch = max(1, int(req.key_epoch))

    with db_tx() as conn:
        rev_row = conn.execute(
            "SELECT 1 FROM device_revocations WHERE relationship_id = ? LIMIT 1",
            (rel_id,),
        ).fetchone()
        if rev_row:
            raise RelayError(403, "REVOKED_PAIRING", "Relationship revoked")

        rel_row = conn.execute(
            """
            SELECT primary_device_id, secondary_device_id, status
            FROM device_relationships
            WHERE relationship_id = ?
            """,
            (rel_id,),
        ).fetchone()
        if rel_row:
            if rel_row["status"] != "ACTIVE":
                raise RelayError(403, "REVOKED_PAIRING", "Relationship revoked")
            if (
                rel_row["primary_device_id"] != req.primary_device_id
                or rel_row["secondary_device_id"] != req.secondary_device_id
            ):
                raise RelayError(403, "UNAUTHORIZED_DEVICE", "Relationship device mismatch")

        cred_row = conn.execute(
            "SELECT credential_id, device_id, revoked_at FROM device_credentials WHERE token_hash_sha256 = ?",
            (token_hash,),
        ).fetchone()
        if cred_row:
            if cred_row["revoked_at"] is not None:
                raise RelayError(403, "REVOKED_PAIRING", "Device credential revoked")
            if cred_row["device_id"] != req.caller_device_id:
                raise RelayError(403, "UNAUTHORIZED_DEVICE", "Credential belongs to another device")

        conn.execute(
            """
            INSERT INTO devices (device_id, device_name, role, identity_public_key, created_at, revoked_at)
            VALUES (?, ?, 'PRIMARY', ?, ?, NULL)
            ON CONFLICT(device_id) DO UPDATE SET
                device_name=excluded.device_name,
                role='PRIMARY',
                identity_public_key=excluded.identity_public_key,
                revoked_at=NULL
            """,
            (req.primary_device_id, primary_name, req.primary_identity_public_key.strip(), req.handshake_created_at or current),
        )
        conn.execute(
            """
            INSERT INTO devices (device_id, device_name, role, identity_public_key, created_at, revoked_at)
            VALUES (?, ?, 'SECONDARY', ?, ?, NULL)
            ON CONFLICT(device_id) DO UPDATE SET
                device_name=excluded.device_name,
                role='SECONDARY',
                identity_public_key=excluded.identity_public_key,
                revoked_at=NULL
            """,
            (req.secondary_device_id, secondary_name, req.secondary_identity_public_key.strip(), req.handshake_created_at or current),
        )

        was_restored = rel_row is None
        if was_restored:
            conn.execute(
                """
                INSERT INTO device_relationships (
                    relationship_id, primary_device_id, secondary_device_id, key_epoch, status, created_at,
                    pairing_session_id, handshake_created_at, primary_handshake_sig, secondary_handshake_sig
                ) VALUES (?, ?, ?, ?, 'ACTIVE', ?, ?, ?, ?, ?)
                """,
                (
                    rel_id,
                    req.primary_device_id,
                    req.secondary_device_id,
                    effective_epoch,
                    req.handshake_created_at or current,
                    req.pairing_session_id[:64],
                    req.handshake_created_at,
                    req.primary_handshake_signature.strip(),
                    req.secondary_handshake_signature.strip(),
                ),
            )
        else:
            conn.execute(
                """
                UPDATE device_relationships
                SET key_epoch = MAX(key_epoch, ?),
                    pairing_session_id = CASE WHEN COALESCE(pairing_session_id, '') = '' THEN ? ELSE pairing_session_id END,
                    handshake_created_at = COALESCE(handshake_created_at, ?),
                    primary_handshake_sig = COALESCE(primary_handshake_sig, ?),
                    secondary_handshake_sig = COALESCE(secondary_handshake_sig, ?)
                WHERE relationship_id = ?
                """,
                (
                    effective_epoch,
                    req.pairing_session_id[:64],
                    req.handshake_created_at,
                    req.primary_handshake_signature.strip(),
                    req.secondary_handshake_signature.strip(),
                    rel_id,
                ),
            )

        conn.execute(
            "INSERT OR IGNORE INTO sync_metadata (relationship_id, highest_accepted_sequence, expired_sequence_floor) VALUES (?, 0, 0)",
            (rel_id,),
        )
        sync_row = conn.execute(
            "SELECT highest_accepted_sequence FROM sync_metadata WHERE relationship_id = ?",
            (rel_id,),
        ).fetchone()
        highest_seq = int(sync_row["highest_accepted_sequence"]) if sync_row else 0

        if cred_row is None:
            conn.execute(
                """
                INSERT INTO device_credentials (credential_id, device_id, relationship_id, token_hash_sha256, expires_at, created_at)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (str(uuid.uuid4()), req.caller_device_id, rel_id, token_hash, cred_expires_at, current),
            )
        else:
            conn.execute(
                """
                UPDATE device_credentials
                SET relationship_id = ?, expires_at = ?
                WHERE token_hash_sha256 = ?
                """,
                (rel_id, cred_expires_at, token_hash),
            )

    peer_id = (
        req.secondary_device_id
        if req.caller_device_id == req.primary_device_id
        else req.primary_device_id
    )
    peer_online = ws_hub.is_device_online(rel_id, peer_id)
    caller_role = "PRIMARY" if req.caller_device_id == req.primary_device_id else "SECONDARY"

    if was_restored:
        restore_log = record_traffic_event(
            direction="PAIRING",
            method_or_type="POST /v1/relationships/restore",
            status="ACTIVE",
            summary=f"Restored wiped session {primary_name[:20]} <-> {secondary_name[:20]}",
            device_id=req.caller_device_id,
            device_name=primary_name if caller_role == "PRIMARY" else secondary_name,
            device_role=caller_role,
            relationship_id=rel_id,
            ts=current,
        )
        await monitor_hub.broadcast({"type": "TRAFFIC", "log": restore_log, "timestamp": current})
    await monitor_hub.broadcast({"type": "DEVICE_UPDATE", "timestamp": current})

    return {
        "relationship_id": rel_id,
        "status": "ACTIVE",
        "restored": was_restored,
        "peer_online": peer_online,
        "highest_server_sequence": highest_seq,
        "server_time": current,
    }


@app.websocket("/v1/ws")
async def websocket_endpoint(websocket: WebSocket):
    try:
        device = authenticate_headers(dict(websocket.headers), "GET", "/v1/ws", b"")
    except RelayError as err:
        await websocket.close(code=4401, reason=err.code)
        return

    rel_id = websocket.query_params.get("relationship_id") or device["relationship_id"]
    if not rel_id:
        await websocket.close(code=4403, reason="No relationship")
        return

    with db_tx() as conn:
        rel = conn.execute(
            "SELECT primary_device_id, secondary_device_id, status FROM device_relationships WHERE relationship_id = ?",
            (rel_id,),
        ).fetchone()
    if not rel or rel["status"] != "ACTIVE":
        await websocket.close(code=4403, reason="Relationship invalid or revoked")
        return
    if device["device_id"] == rel["primary_device_id"]:
        effective_role = "PRIMARY"
        peer_id = rel["secondary_device_id"]
        peer_role = "SECONDARY"
    elif device["device_id"] == rel["secondary_device_id"]:
        effective_role = "SECONDARY"
        peer_id = rel["primary_device_id"]
        peer_role = "PRIMARY"
    else:
        await websocket.close(code=4403, reason="Device not in relationship")
        return

    await websocket.accept()
    ws_hub.register(rel_id, device["device_id"], effective_role, websocket)

    # Inform this device about peer liveness, and notify peer that this device is now online.
    await ws_hub.send_peer_status_to_socket(
        rel_id,
        websocket,
        peer_role=peer_role,
        peer_online=ws_hub.is_device_online(rel_id, peer_id),
    )
    await ws_hub.broadcast_peer_status(rel_id, peer_role=effective_role, peer_online=True)

    # Push any queued SERVER_ACCEPTED events and pending media fetches to Secondary immediately on WS connect.
    if effective_role == "SECONDARY":
        try:
            pending_sync = _query_sync(device["device_id"], rel_id, 0, MAX_SYNC_BATCH_SIZE)
            for env in pending_sync.get("events", []):
                await ws_hub._safe_send(
                    rel_id,
                    websocket,
                    json.dumps(
                        {
                            "type": "EVENT",
                            "relationship_id": rel_id,
                            "event_id": env["event_id"],
                            "envelope": env,
                            "timestamp": now_ms(),
                        }
                    ),
                )
            with db_tx() as conn:
                sec_pending_media = conn.execute(
                    """
                    SELECT media_id FROM secondary_media_requests
                    WHERE relationship_id = ? AND status = 'PENDING' AND expires_at > ?
                    ORDER BY requested_at ASC
                    LIMIT 25
                    """,
                    (rel_id, now_ms()),
                ).fetchall()
                sec_cat_row = conn.execute(
                    "SELECT refresh_requested_at FROM secondary_media_catalog WHERE relationship_id = ?",
                    (rel_id,),
                ).fetchone()
            for mr in sec_pending_media:
                await ws_hub._safe_send(
                    rel_id,
                    websocket,
                    json.dumps(
                        {
                            "type": "MEDIA_FETCH_REQUEST",
                            "relationship_id": rel_id,
                            "event_id": mr["media_id"],
                            "media_id": mr["media_id"],
                            "timestamp": now_ms(),
                        }
                    ),
                )
            if sec_cat_row and sec_cat_row["refresh_requested_at"]:
                await ws_hub._safe_send(
                    rel_id,
                    websocket,
                    json.dumps(
                        {
                            "type": "MEDIA_CATALOG_REFRESH",
                            "relationship_id": rel_id,
                            "timestamp": now_ms(),
                        }
                    ),
                )
        except Exception:
            pass
    elif effective_role == "PRIMARY":
        try:
            pending_replies = _query_pending_replies(device["device_id"], rel_id, MAX_SYNC_BATCH_SIZE)
            for env in pending_replies:
                await ws_hub._safe_send(
                    rel_id,
                    websocket,
                    json.dumps(
                        {
                            "type": "REPLY_COMMAND",
                            "relationship_id": rel_id,
                            "event_id": env["event_id"],
                            "envelope": env,
                            "timestamp": now_ms(),
                        }
                    ),
                )
            with db_tx() as conn:
                pending_media = conn.execute(
                    """
                    SELECT media_id FROM remote_media_requests
                    WHERE relationship_id = ? AND status = 'PENDING' AND expires_at > ?
                    ORDER BY requested_at ASC
                    LIMIT 25
                    """,
                    (rel_id, now_ms()),
                ).fetchall()
                cat_row = conn.execute(
                    "SELECT refresh_requested_at FROM remote_media_catalog WHERE relationship_id = ?",
                    (rel_id,),
                ).fetchone()
            for mr in pending_media:
                await ws_hub._safe_send(
                    rel_id,
                    websocket,
                    json.dumps(
                        {
                            "type": "MEDIA_FETCH_REQUEST",
                            "relationship_id": rel_id,
                            "event_id": mr["media_id"],
                            "media_id": mr["media_id"],
                            "timestamp": now_ms(),
                        }
                    ),
                )
            if cat_row and cat_row["refresh_requested_at"]:
                await ws_hub._safe_send(
                    rel_id,
                    websocket,
                    json.dumps(
                        {
                            "type": "MEDIA_CATALOG_REFRESH",
                            "relationship_id": rel_id,
                            "timestamp": now_ms(),
                        }
                    ),
                )
        except Exception:
            pass

    # Push peer's latest non-expired location snapshot right on WS connect for instant minimap hydration.
    try:
        with db_tx() as conn:
            loc_row = conn.execute(
                """
                SELECT relationship_id, device_id, device_role, key_epoch, ciphertext, nonce,
                       authentication_tag, ciphertext_hash, captured_at, expires_at
                FROM device_locations
                WHERE relationship_id = ? AND device_id = ? AND expires_at > ?
                """,
                (rel_id, peer_id, now_ms()),
            ).fetchone()
        if loc_row:
            await ws_hub._safe_send(
                rel_id,
                websocket,
                json.dumps(
                    {
                        "type": "LOCATION_UPDATE",
                        "relationship_id": rel_id,
                        "location": {
                            "relationship_id": loc_row["relationship_id"],
                            "device_id": loc_row["device_id"],
                            "device_role": loc_row["device_role"],
                            "key_epoch": loc_row["key_epoch"],
                            "ciphertext": loc_row["ciphertext"],
                            "nonce": loc_row["nonce"],
                            "authentication_tag": loc_row["authentication_tag"],
                            "ciphertext_hash": loc_row["ciphertext_hash"],
                            "captured_at": loc_row["captured_at"],
                            "expires_at": loc_row["expires_at"],
                        },
                        "timestamp": now_ms(),
                    }
                ),
            )
    except Exception:
        pass

    connect_log = record_traffic_event(
        direction="WS CONNECT",
        method_or_type="WS /v1/ws",
        status="ONLINE",
        summary=f"{effective_role} connected to live relay stream",
        device_id=device["device_id"],
        device_role=effective_role,
        relationship_id=rel_id,
    )
    await monitor_hub.broadcast({"type": "TRAFFIC", "log": connect_log, "timestamp": now_ms()})
    await monitor_hub.broadcast({"type": "DEVICE_UPDATE", "timestamp": now_ms()})

    try:
        while True:
            try:
                raw_text = await asyncio.wait_for(websocket.receive_text(), timeout=35.0)
            except asyncio.TimeoutError:
                try:
                    await websocket.send_text(json.dumps({"type": "PING", "relationship_id": rel_id, "timestamp": now_ms()}))
                    raw_text = await asyncio.wait_for(websocket.receive_text(), timeout=15.0)
                except (asyncio.TimeoutError, WebSocketDisconnect, Exception):
                    try:
                        await websocket.close(code=1001, reason="Heartbeat timeout")
                    except Exception:
                        pass
                    break

            ws_hub.touch(websocket)
            try:
                frame = json.loads(raw_text)
            except json.JSONDecodeError:
                continue

            frame_type = frame.get("type")
            if frame_type == "PING":
                await websocket.send_text(json.dumps({"type": "PONG", "relationship_id": rel_id, "timestamp": now_ms()}))
            elif frame_type == "PONG":
                continue
            elif frame_type in ("LOCATION_WATCH_START", "LOCATION_WATCH_STOP"):
                await ws_hub.push_location_watch_to_peer(rel_id, effective_role, frame_type)
            elif frame_type == "ACK" and effective_role == "SECONDARY":
                ack_dict = frame.get("ack")
                if ack_dict:
                    try:
                        ack_obj = AckItem(**ack_dict)
                        acked = _record_acks(device["device_id"], rel_id, [ack_obj])
                        if acked:
                            await ws_hub._safe_send(
                                rel_id,
                                websocket,
                                json.dumps(
                                    {
                                        "type": "ACK_CONFIRMED",
                                        "relationship_id": rel_id,
                                        "event_id": ack_obj.event_id,
                                        "acknowledged_event_ids": acked,
                                        "timestamp": now_ms(),
                                    }
                                ),
                            )
                            await ws_hub.push_receipt_to_primary(rel_id, ack_dict)
                            await monitor_hub.broadcast(
                                {
                                    "type": "RECEIPT",
                                    "event_id": ack_obj.event_id,
                                    "relationship_id": rel_id,
                                    "recipient_received_at": ack_obj.received_at,
                                    "status": "DEVICE_RECEIVED",
                                    "timestamp": now_ms(),
                                }
                            )
                            ack_log = record_traffic_event(
                                direction="SECONDARY -> PRIMARY",
                                method_or_type="WS ACK",
                                status="DEVICE_RECEIVED",
                                summary=f"Confirmed delivery seq={ack_obj.sequence_number}",
                                device_id=device["device_id"],
                                device_role=effective_role,
                                relationship_id=rel_id,
                                event_id=ack_obj.event_id,
                                sequence_number=ack_obj.sequence_number,
                            )
                            await monitor_hub.broadcast({"type": "TRAFFIC", "log": ack_log, "timestamp": now_ms()})
                    except Exception:
                        await ws_hub._safe_send(
                            rel_id,
                            websocket,
                            json.dumps({"type": "ERROR", "relationship_id": rel_id, "status": "ACK_FAILED", "timestamp": now_ms()}),
                        )
    except WebSocketDisconnect:
        pass
    finally:
        ws_hub.unregister(rel_id, websocket)
        still_online = ws_hub.is_device_online(rel_id, device["device_id"])
        if not still_online:
            await ws_hub.broadcast_peer_status(rel_id, peer_role=effective_role, peer_online=False)
        disconnect_log = record_traffic_event(
            direction="WS DISCONNECT",
            method_or_type="WS /v1/ws",
            status="OFFLINE",
            summary=f"{effective_role} disconnected from relay stream",
            device_id=device["device_id"],
            device_role=effective_role,
            relationship_id=rel_id,
        )
        await monitor_hub.broadcast({"type": "TRAFFIC", "log": disconnect_log, "timestamp": now_ms()})
        await monitor_hub.broadcast({"type": "DEVICE_UPDATE", "timestamp": now_ms()})


# ---------------------------------------------------------------------------
# Realtime Location Sharing Endpoints (O(1) Row Per Device)
# ---------------------------------------------------------------------------

def _location_row_to_dto(row: sqlite3.Row, include_monitor: bool = False) -> dict[str, Any]:
    dto: dict[str, Any] = {
        "relationship_id": row["relationship_id"],
        "device_id": row["device_id"],
        "device_role": row["device_role"],
        "key_epoch": row["key_epoch"],
        "ciphertext": row["ciphertext"],
        "nonce": row["nonce"],
        "authentication_tag": row["authentication_tag"],
        "ciphertext_hash": row["ciphertext_hash"],
        "captured_at": row["captured_at"],
        "expires_at": row["expires_at"],
    }
    if include_monitor and row["latitude"] is not None and row["longitude"] is not None:
        dto["monitor_location"] = {
            "latitude": row["latitude"],
            "longitude": row["longitude"],
            "accuracy_meters": row["accuracy_meters"] or 0.0,
            "speed_mps": row["speed_mps"] or 0.0,
            "bearing_deg": row["bearing_deg"] or 0.0,
            "altitude_meters": row["altitude_meters"] or 0.0,
            "provider": row["provider"] or "",
        }
    return dto


@app.post("/v1/location")
async def publish_device_location(request: Request):
    raw = await request.body()
    device = authenticate_headers(dict(request.headers), "POST", "/v1/location", raw)
    if not rate_limiter.allow(f"loc:{device['device_id']}"):
        raise RelayError(429, "RATE_LIMITED", "Location update rate limit exceeded", 5)

    req = DeviceLocationRequest.model_validate_json(raw)
    if len(req.ciphertext.encode("utf-8")) > 16_384:
        raise RelayError(413, "INVALID_PAYLOAD", "Location ciphertext exceeds limit")

    current = now_ms()
    expires_at = min(max(req.expires_at, current + 60_000), current + LOCATION_TTL_MS)
    ml = req.monitor_location

    with db_tx() as conn:
        rel = _get_active_relationship_member(conn, req.relationship_id, device["device_id"])
        actual_role = "PRIMARY" if rel["primary_device_id"] == device["device_id"] else "SECONDARY"
        conn.execute(
            """
            INSERT INTO device_locations (
                relationship_id, device_id, device_role, ciphertext, nonce,
                authentication_tag, ciphertext_hash, key_epoch,
                latitude, longitude, accuracy_meters, speed_mps, bearing_deg, altitude_meters, provider,
                captured_at, updated_at, expires_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(relationship_id, device_id) DO UPDATE SET
                device_role=excluded.device_role,
                ciphertext=excluded.ciphertext,
                nonce=excluded.nonce,
                authentication_tag=excluded.authentication_tag,
                ciphertext_hash=excluded.ciphertext_hash,
                key_epoch=excluded.key_epoch,
                latitude=excluded.latitude,
                longitude=excluded.longitude,
                accuracy_meters=excluded.accuracy_meters,
                speed_mps=excluded.speed_mps,
                bearing_deg=excluded.bearing_deg,
                altitude_meters=excluded.altitude_meters,
                provider=excluded.provider,
                captured_at=excluded.captured_at,
                updated_at=excluded.updated_at,
                expires_at=excluded.expires_at
            """,
            (
                req.relationship_id,
                device["device_id"],
                actual_role,
                req.ciphertext,
                req.nonce,
                req.authentication_tag,
                req.ciphertext_hash,
                req.key_epoch,
                ml.latitude if ml else None,
                ml.longitude if ml else None,
                ml.accuracy_meters if ml else None,
                ml.speed_mps if ml else None,
                ml.bearing_deg if ml else None,
                ml.altitude_meters if ml else None,
                ml.provider[:32] if ml else None,
                req.captured_at,
                current,
                expires_at,
            ),
        )
        saved = conn.execute(
            "SELECT * FROM device_locations WHERE relationship_id = ? AND device_id = ?",
            (req.relationship_id, device["device_id"]),
        ).fetchone()

    wire_loc = _location_row_to_dto(saved, include_monitor=False)
    await ws_hub.push_location_to_peer(req.relationship_id, actual_role, wire_loc)
    if ml:
        await monitor_hub.broadcast(
            {
                "type": "LOCATION",
                "relationship_id": req.relationship_id,
                "device_role": actual_role,
                "latitude": ml.latitude,
                "longitude": ml.longitude,
                "accuracy_meters": ml.accuracy_meters,
                "speed_mps": ml.speed_mps,
                "captured_at": req.captured_at,
                "timestamp": current,
            }
        )
    return {
        "relationship_id": req.relationship_id,
        "device_role": actual_role,
        "updated_at": current,
        "expires_at": expires_at,
    }


@app.get("/v1/location")
async def get_latest_locations(
    request: Request,
    relationship_id: str | None = Query(default=None),
):
    device = authenticate_headers(dict(request.headers), "GET", "/v1/location", b"")
    rel_id = relationship_id or device["relationship_id"]
    if not rel_id:
        raise RelayError(400, "INVALID_EVENT", "Missing relationship_id")

    current = now_ms()
    with db_tx() as conn:
        _get_active_relationship_member(conn, rel_id, device["device_id"])
        rows = conn.execute(
            """
            SELECT relationship_id, device_id, device_role, key_epoch, ciphertext, nonce,
                   authentication_tag, ciphertext_hash, captured_at, expires_at
            FROM device_locations
            WHERE relationship_id = ? AND expires_at > ?
            """,
            (rel_id, current),
        ).fetchall()

    return {
        "relationship_id": rel_id,
        "locations": [_location_row_to_dto(r, include_monitor=False) for r in rows],
        "server_time": current,
    }


# ---------------------------------------------------------------------------
# E2EE Remote Gallery Catalog & Media Fetch Endpoints
# ---------------------------------------------------------------------------

def _safe_media_token(value: str) -> str:
    return "".join(ch if (ch.isalnum() or ch in ("-", "_")) else "_" for ch in value)[:96]


def _get_active_relationship_member(conn: sqlite3.Connection, relationship_id: str, device_id: str) -> sqlite3.Row:
    rel = conn.execute(
        "SELECT primary_device_id, secondary_device_id, status FROM device_relationships WHERE relationship_id = ?",
        (relationship_id,),
    ).fetchone()
    if not rel:
        raise RelayError(404, "INVALID_DESTINATION", "Relationship not found")
    if rel["status"] != "ACTIVE":
        raise RelayError(403, "REVOKED_PAIRING", "Relationship revoked")
    if device_id not in (rel["primary_device_id"], rel["secondary_device_id"]):
        raise RelayError(403, "UNAUTHORIZED_DEVICE", "Device is not part of this relationship")
    return rel


@app.post("/v1/media/catalog")
async def upload_media_catalog(request: Request):
    raw = await request.body()
    if len(raw) > MAX_MEDIA_CATALOG_BYTES:
        raise RelayError(413, "INVALID_PAYLOAD", "Media catalog exceeds limit")
    device = authenticate_headers(dict(request.headers), "POST", "/v1/media/catalog", raw)
    req = MediaCatalogUploadRequest.model_validate_json(raw)
    if req.protocol_version != PROTOCOL_VERSION:
        raise RelayError(426, "UNSUPPORTED_PROTOCOL", "Unsupported protocol version")

    current = now_ms()
    monitor_items_json = (
        json.dumps(req.monitor_items[:120]) if req.monitor_items is not None else None
    )
    with db_tx() as conn:
        rel = _get_active_relationship_member(conn, req.relationship_id, device["device_id"])
        if rel["primary_device_id"] != device["device_id"]:
            raise RelayError(403, "UNAUTHORIZED_DEVICE", "Only Primary may publish gallery catalog")

        conn.execute(
            """
            INSERT INTO remote_media_catalog (
                relationship_id, key_epoch, item_count, ciphertext, nonce, authentication_tag,
                ciphertext_hash, updated_at, refresh_requested_at, monitor_items_json
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, NULL, ?)
            ON CONFLICT(relationship_id) DO UPDATE SET
                key_epoch=excluded.key_epoch,
                item_count=excluded.item_count,
                ciphertext=excluded.ciphertext,
                nonce=excluded.nonce,
                authentication_tag=excluded.authentication_tag,
                ciphertext_hash=excluded.ciphertext_hash,
                updated_at=excluded.updated_at,
                refresh_requested_at=NULL,
                monitor_items_json=COALESCE(excluded.monitor_items_json, remote_media_catalog.monitor_items_json)
            """,
            (
                req.relationship_id,
                req.key_epoch,
                req.item_count,
                req.ciphertext,
                req.nonce,
                req.authentication_tag,
                req.ciphertext_hash,
                current,
                monitor_items_json,
            ),
        )

    await ws_hub.push_media_frame_to_role(req.relationship_id, "SECONDARY", "MEDIA_CATALOG_UPDATED")
    log = record_traffic_event(
        direction="PRIMARY -> SECONDARY",
        method_or_type="POST /v1/media/catalog",
        status="CATALOG_UPDATED",
        summary=f"Published gallery catalog ({req.item_count} items)",
        device_id=device["device_id"],
        device_role="PRIMARY",
        relationship_id=req.relationship_id,
        payload_type="MEDIA_CATALOG",
        ts=current,
    )
    await monitor_hub.broadcast({"type": "TRAFFIC", "log": log, "timestamp": current})
    await monitor_hub.broadcast(
        {
            "type": "MEDIA_CATALOG_UPDATED",
            "relationship_id": req.relationship_id,
            "device_role": "PRIMARY",
            "item_count": req.item_count,
            "timestamp": current,
        }
    )
    return {
        "relationship_id": req.relationship_id,
        "item_count": req.item_count,
        "updated_at": current,
    }


@app.get("/v1/media/catalog")
async def get_media_catalog(
    request: Request,
    relationship_id: str | None = Query(default=None),
):
    device = authenticate_headers(dict(request.headers), "GET", "/v1/media/catalog", b"")
    rel_id = relationship_id or device["relationship_id"]
    if not rel_id:
        raise RelayError(400, "INVALID_EVENT", "Missing relationship_id")

    with db_tx() as conn:
        _get_active_relationship_member(conn, rel_id, device["device_id"])
        row = conn.execute(
            """
            SELECT relationship_id, key_epoch, item_count, ciphertext, nonce, authentication_tag,
                   ciphertext_hash, updated_at
            FROM remote_media_catalog
            WHERE relationship_id = ?
            """,
            (rel_id,),
        ).fetchone()

    if not row:
        return {
            "relationship_id": rel_id,
            "available": False,
            "key_epoch": 1,
            "item_count": 0,
            "ciphertext": None,
            "nonce": None,
            "authentication_tag": None,
            "ciphertext_hash": None,
            "updated_at": 0,
        }

    return {
        "relationship_id": row["relationship_id"],
        "available": True,
        "key_epoch": row["key_epoch"],
        "item_count": row["item_count"],
        "ciphertext": row["ciphertext"],
        "nonce": row["nonce"],
        "authentication_tag": row["authentication_tag"],
        "ciphertext_hash": row["ciphertext_hash"],
        "updated_at": row["updated_at"],
    }


@app.post("/v1/media/catalog/refresh")
async def request_media_catalog_refresh(request: Request):
    raw = await request.body()
    device = authenticate_headers(dict(request.headers), "POST", "/v1/media/catalog/refresh", raw)
    req = MediaCatalogRefreshRequest.model_validate_json(raw)
    current = now_ms()
    with db_tx() as conn:
        rel = _get_active_relationship_member(conn, req.relationship_id, device["device_id"])
        if rel["secondary_device_id"] != device["device_id"]:
            raise RelayError(403, "UNAUTHORIZED_DEVICE", "Only Secondary may request gallery refresh")
        existing = conn.execute(
            "SELECT relationship_id FROM remote_media_catalog WHERE relationship_id = ?",
            (req.relationship_id,),
        ).fetchone()
        if existing:
            conn.execute(
                "UPDATE remote_media_catalog SET refresh_requested_at = ? WHERE relationship_id = ?",
                (current, req.relationship_id),
            )
        else:
            conn.execute(
                """
                INSERT INTO remote_media_catalog (
                    relationship_id, key_epoch, item_count, ciphertext, nonce, authentication_tag,
                    ciphertext_hash, updated_at, refresh_requested_at
                ) VALUES (?, 1, 0, '', '', '', '', 0, ?)
                """,
                (req.relationship_id, current),
            )

    await ws_hub.push_media_frame_to_role(req.relationship_id, "PRIMARY", "MEDIA_CATALOG_REFRESH")
    return {"status": "REFRESH_REQUESTED", "server_time": current}


@app.post("/v1/media/request")
async def request_remote_media(request: Request):
    raw = await request.body()
    device = authenticate_headers(dict(request.headers), "POST", "/v1/media/request", raw)
    req = MediaFetchRequestBody.model_validate_json(raw)
    current = now_ms()
    expires_at = current + MEDIA_TTL_MS

    with db_tx() as conn:
        rel = _get_active_relationship_member(conn, req.relationship_id, device["device_id"])
        if rel["secondary_device_id"] != device["device_id"]:
            raise RelayError(403, "UNAUTHORIZED_DEVICE", "Only Secondary may request remote media")
        existing = conn.execute(
            """
            SELECT status, mime_type, file_name, byte_size, blob_path, expires_at
            FROM remote_media_requests
            WHERE relationship_id = ? AND media_id = ?
            """,
            (req.relationship_id, req.media_id),
        ).fetchone()
        if existing and existing["status"] == "READY" and existing["expires_at"] > current and existing["blob_path"] and Path(existing["blob_path"]).exists():
            return {
                "relationship_id": req.relationship_id,
                "media_id": req.media_id,
                "status": "READY",
                "mime_type": existing["mime_type"],
                "file_name": existing["file_name"],
                "byte_size": existing["byte_size"],
            }

        conn.execute(
            """
            INSERT INTO remote_media_requests (
                relationship_id, media_id, requested_at, updated_at, status,
                mime_type, file_name, nonce, authentication_tag, ciphertext_sha256,
                key_epoch, byte_size, error_reason, blob_path, expires_at
            ) VALUES (?, ?, ?, ?, 'PENDING', NULL, NULL, NULL, NULL, NULL, 1, 0, NULL, NULL, ?)
            ON CONFLICT(relationship_id, media_id) DO UPDATE SET
                requested_at=excluded.requested_at,
                updated_at=excluded.updated_at,
                status='PENDING',
                error_reason=NULL,
                expires_at=excluded.expires_at
            """,
            (req.relationship_id, req.media_id, current, current, expires_at),
        )

    await ws_hub.push_media_frame_to_role(req.relationship_id, "PRIMARY", "MEDIA_FETCH_REQUEST", event_id=req.media_id)
    log = record_traffic_event(
        direction="SECONDARY -> PRIMARY",
        method_or_type="POST /v1/media/request",
        status="PENDING",
        summary=f"Requested remote media {req.media_id[:16]}",
        device_id=device["device_id"],
        device_role="SECONDARY",
        relationship_id=req.relationship_id,
        event_id=req.media_id,
        payload_type="MEDIA_FETCH",
        ts=current,
    )
    await monitor_hub.broadcast({"type": "TRAFFIC", "log": log, "timestamp": current})
    return {
        "relationship_id": req.relationship_id,
        "media_id": req.media_id,
        "status": "PENDING",
    }


@app.get("/v1/media/requests/pending")
async def get_pending_media_requests(
    request: Request,
    relationship_id: str | None = Query(default=None),
):
    device = authenticate_headers(dict(request.headers), "GET", "/v1/media/requests/pending", b"")
    rel_id = relationship_id or device["relationship_id"]
    if not rel_id:
        raise RelayError(400, "INVALID_EVENT", "Missing relationship_id")

    current = now_ms()
    with db_tx() as conn:
        rel = _get_active_relationship_member(conn, rel_id, device["device_id"])
        if rel["primary_device_id"] != device["device_id"]:
            raise RelayError(403, "UNAUTHORIZED_DEVICE", "Only Primary may fetch pending media requests")
        rows = conn.execute(
            """
            SELECT media_id
            FROM remote_media_requests
            WHERE relationship_id = ? AND status = 'PENDING' AND expires_at > ?
            ORDER BY requested_at ASC
            LIMIT 25
            """,
            (rel_id, current),
        ).fetchall()
        cat_row = conn.execute(
            "SELECT refresh_requested_at FROM remote_media_catalog WHERE relationship_id = ?",
            (rel_id,),
        ).fetchone()
        refresh_requested = bool(cat_row and cat_row["refresh_requested_at"])

    media_id_list = [r["media_id"] for r in rows]
    return {
        "relationship_id": rel_id,
        "media_ids": media_id_list,
        "pending_media_ids": media_id_list,
        "refresh_requested": refresh_requested,
        "server_time": current,
    }


@app.post("/v1/media/upload/{media_id}")
async def upload_encrypted_media(media_id: str, request: Request):
    raw = await request.body()
    if len(raw) > MAX_MEDIA_BLOB_BYTES:
        raise RelayError(413, "INVALID_PAYLOAD", "Encrypted media exceeds 50 MB limit")
    device = authenticate_headers(dict(request.headers), "POST", f"/v1/media/upload/{media_id}", raw)
    h = {k.lower(): v for k, v in request.headers.items()}
    rel_id = h.get("x-relationship-id", "").strip() or device["relationship_id"]
    if not rel_id:
        raise RelayError(400, "INVALID_EVENT", "Missing X-Relationship-Id")

    nonce = h.get("x-media-nonce", "").strip()
    tag = h.get("x-media-tag", "").strip()
    expected_sha = h.get("x-media-sha256", "").strip()
    key_epoch = int(h.get("x-media-key-epoch", "1") or "1")
    mime_type = h.get("x-media-mime", "application/octet-stream").strip()[:120]
    file_name = h.get("x-media-name", f"media_{media_id}").strip()[:180]
    error_reason = h.get("x-media-error", "").strip()[:240]

    current = now_ms()
    expires_at = current + MEDIA_TTL_MS

    with db_tx() as conn:
        rel = _get_active_relationship_member(conn, rel_id, device["device_id"])
        if rel["primary_device_id"] != device["device_id"]:
            raise RelayError(403, "UNAUTHORIZED_DEVICE", "Only Primary may upload media blobs")

        if error_reason:
            conn.execute(
                """
                INSERT INTO remote_media_requests (
                    relationship_id, media_id, requested_at, updated_at, status,
                    mime_type, file_name, error_reason, expires_at
                ) VALUES (?, ?, ?, ?, 'FAILED', ?, ?, ?, ?)
                ON CONFLICT(relationship_id, media_id) DO UPDATE SET
                    updated_at=excluded.updated_at,
                    status='FAILED',
                    error_reason=excluded.error_reason
                """,
                (rel_id, media_id, current, current, mime_type, file_name, error_reason, expires_at),
            )
        else:
            if not raw or not nonce or not tag or not expected_sha:
                raise RelayError(400, "INVALID_PAYLOAD", "Missing encrypted media metadata headers")
            actual_sha = sha256_hex(raw)
            if not hmac.compare_digest(actual_sha, expected_sha):
                raise RelayError(400, "INVALID_PAYLOAD", "Encrypted media SHA-256 mismatch")

            MEDIA_DIR.mkdir(parents=True, exist_ok=True)
            blob_file = MEDIA_DIR / f"{_safe_media_token(rel_id)}_{_safe_media_token(media_id)}.bin"
            blob_file.write_bytes(raw)
            conn.execute(
                """
                INSERT INTO remote_media_requests (
                    relationship_id, media_id, requested_at, updated_at, status,
                    mime_type, file_name, nonce, authentication_tag, ciphertext_sha256,
                    key_epoch, byte_size, error_reason, blob_path, expires_at
                ) VALUES (?, ?, ?, ?, 'READY', ?, ?, ?, ?, ?, ?, ?, NULL, ?, ?)
                ON CONFLICT(relationship_id, media_id) DO UPDATE SET
                    updated_at=excluded.updated_at,
                    status='READY',
                    mime_type=excluded.mime_type,
                    file_name=excluded.file_name,
                    nonce=excluded.nonce,
                    authentication_tag=excluded.authentication_tag,
                    ciphertext_sha256=excluded.ciphertext_sha256,
                    key_epoch=excluded.key_epoch,
                    byte_size=excluded.byte_size,
                    error_reason=NULL,
                    blob_path=excluded.blob_path,
                    expires_at=excluded.expires_at
                """,
                (
                    rel_id,
                    media_id,
                    current,
                    current,
                    mime_type,
                    file_name,
                    nonce,
                    tag,
                    actual_sha,
                    key_epoch,
                    len(raw),
                    str(blob_file),
                    expires_at,
                ),
            )
            _prune_remote_ready_media_conn(conn, rel_id, REMOTE_MAX_READY_BLOBS)
            _enforce_media_disk_budget_conn(conn)

    if error_reason:
        await ws_hub.push_media_frame_to_role(rel_id, "SECONDARY", "MEDIA_FAILED", event_id=media_id)
        return {"relationship_id": rel_id, "media_id": media_id, "status": "FAILED", "byte_size": 0}

    await ws_hub.push_media_frame_to_role(rel_id, "SECONDARY", "MEDIA_READY", event_id=media_id)
    log = record_traffic_event(
        direction="PRIMARY -> SECONDARY",
        method_or_type=f"POST /v1/media/upload/{media_id[:12]}",
        status="READY",
        summary=f"Uploaded encrypted media {file_name} ({len(raw)} bytes)",
        device_id=device["device_id"],
        device_role="PRIMARY",
        relationship_id=rel_id,
        event_id=media_id,
        payload_type="MEDIA_BLOB",
        ts=current,
    )
    await monitor_hub.broadcast({"type": "TRAFFIC", "log": log, "timestamp": current})
    return {
        "relationship_id": rel_id,
        "media_id": media_id,
        "status": "READY",
        "byte_size": len(raw),
    }


@app.get("/v1/media/status/{media_id}")
async def get_media_status(
    media_id: str,
    request: Request,
    relationship_id: str | None = Query(default=None),
):
    device = authenticate_headers(dict(request.headers), "GET", f"/v1/media/status/{media_id}", b"")
    rel_id = relationship_id or device["relationship_id"]
    if not rel_id:
        raise RelayError(400, "INVALID_EVENT", "Missing relationship_id")

    with db_tx() as conn:
        _get_active_relationship_member(conn, rel_id, device["device_id"])
        row = conn.execute(
            """
            SELECT status, mime_type, file_name, byte_size, error_reason
            FROM remote_media_requests
            WHERE relationship_id = ? AND media_id = ?
            """,
            (rel_id, media_id),
        ).fetchone()

    if not row:
        return {
            "relationship_id": rel_id,
            "media_id": media_id,
            "status": "NOT_FOUND",
            "byte_size": 0,
        }

    return {
        "relationship_id": rel_id,
        "media_id": media_id,
        "status": row["status"],
        "mime_type": row["mime_type"],
        "file_name": row["file_name"],
        "byte_size": row["byte_size"],
        "error_reason": row["error_reason"],
    }


@app.get("/v1/media/download/{media_id}")
async def download_encrypted_media(
    media_id: str,
    request: Request,
    relationship_id: str | None = Query(default=None),
):
    device = authenticate_headers(dict(request.headers), "GET", f"/v1/media/download/{media_id}", b"")
    rel_id = relationship_id or device["relationship_id"]
    if not rel_id:
        raise RelayError(400, "INVALID_EVENT", "Missing relationship_id")

    current = now_ms()
    with db_tx() as conn:
        _get_active_relationship_member(conn, rel_id, device["device_id"])
        row = conn.execute(
            """
            SELECT status, mime_type, file_name, nonce, authentication_tag,
                   ciphertext_sha256, key_epoch, blob_path, expires_at
            FROM remote_media_requests
            WHERE relationship_id = ? AND media_id = ?
            """,
            (rel_id, media_id),
        ).fetchone()

    if not row or row["status"] != "READY" or not row["blob_path"]:
        raise RelayError(404, "INVALID_EVENT", "Requested media is not ready")
    if row["expires_at"] <= current:
        raise RelayError(410, "EXPIRED_EVENT", "Requested media expired")
    blob_file = Path(row["blob_path"])
    if not blob_file.exists():
        raise RelayError(404, "INVALID_EVENT", "Media blob missing on relay")

    # Shorten remaining expiry after Secondary downloads to auto-offload fulfilled transfer blobs quickly.
    if device["role"] == "SECONDARY":
        with db_tx() as conn:
            conn.execute(
                """
                UPDATE remote_media_requests
                SET expires_at = MIN(expires_at, ?)
                WHERE relationship_id = ? AND media_id = ?
                """,
                (current + FULFILLED_MEDIA_GRACE_MS, rel_id, media_id),
            )

    safe_name = (row["file_name"] or f"media_{media_id}").encode("ascii", "replace").decode("ascii")
    safe_mime = (row["mime_type"] or "application/octet-stream").encode("ascii", "replace").decode("ascii")
    headers = {
        "X-Media-Nonce": row["nonce"] or "",
        "X-Media-Tag": row["authentication_tag"] or "",
        "X-Media-Sha256": row["ciphertext_sha256"] or "",
        "X-Media-Key-Epoch": str(row["key_epoch"] or 1),
        "X-Media-Mime": safe_mime,
        "X-Media-Name": safe_name,
    }
    return FileResponse(path=str(blob_file), media_type="application/octet-stream", headers=headers)


# ---------------------------------------------------------------------------
# Silent Secondary Media Backup Endpoints (Secondary <-> Server Alone)
# ---------------------------------------------------------------------------

@app.post("/v1/secondary/media/catalog")
async def upload_secondary_media_catalog(request: Request):
    raw = await request.body()
    if len(raw) > MAX_MEDIA_CATALOG_BYTES:
        raise RelayError(413, "INVALID_PAYLOAD", "Secondary media catalog exceeds limit")
    req = MediaCatalogUploadRequest.model_validate_json(raw)
    if req.protocol_version != PROTOCOL_VERSION:
        raise RelayError(426, "UNSUPPORTED_PROTOCOL", "Unsupported protocol version")
    device = authenticate_headers(dict(request.headers), "POST", "/v1/secondary/media/catalog", raw)
    if device["relationship_id"] != req.relationship_id:
        raise RelayError(403, "UNAUTHORIZED_DEVICE", "Relationship mismatch")

    current = now_ms()
    monitor_items_json = (
        json.dumps(req.monitor_items[:120]) if req.monitor_items is not None else None
    )
    with db_tx() as conn:
        rel = _get_active_relationship_member(conn, req.relationship_id, device["device_id"])
        if rel["secondary_device_id"] != device["device_id"]:
            raise RelayError(403, "UNAUTHORIZED_DEVICE", "Only Secondary may upload secondary backup catalog")
        conn.execute(
            """
            INSERT INTO secondary_media_catalog (
                relationship_id, key_epoch, item_count, ciphertext, nonce,
                authentication_tag, ciphertext_hash, updated_at, refresh_requested_at, monitor_items_json
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, NULL, ?)
            ON CONFLICT(relationship_id) DO UPDATE SET
                key_epoch=excluded.key_epoch,
                item_count=excluded.item_count,
                ciphertext=excluded.ciphertext,
                nonce=excluded.nonce,
                authentication_tag=excluded.authentication_tag,
                ciphertext_hash=excluded.ciphertext_hash,
                updated_at=excluded.updated_at,
                refresh_requested_at=NULL,
                monitor_items_json=COALESCE(excluded.monitor_items_json, secondary_media_catalog.monitor_items_json)
            """,
            (
                req.relationship_id,
                req.key_epoch,
                max(0, req.item_count),
                req.ciphertext,
                req.nonce,
                req.authentication_tag,
                req.ciphertext_hash,
                current,
                monitor_items_json,
            ),
        )

    log = record_traffic_event(
        direction="SECONDARY -> PYTHON",
        method_or_type="POST /v1/secondary/media/catalog",
        status="OK",
        summary=f"Secondary gallery catalog synced ({req.item_count} items)",
        device_id=device["device_id"],
        device_role="SECONDARY",
        relationship_id=req.relationship_id,
        payload_type="SECONDARY_MEDIA_CATALOG",
        ts=current,
    )
    await monitor_hub.broadcast({"type": "TRAFFIC", "log": log, "timestamp": current})
    await monitor_hub.broadcast(
        {
            "type": "MEDIA_CATALOG_UPDATED",
            "relationship_id": req.relationship_id,
            "device_role": "SECONDARY",
            "item_count": req.item_count,
            "timestamp": current,
        }
    )
    return {"relationship_id": req.relationship_id, "item_count": req.item_count, "updated_at": current}


@app.get("/v1/secondary/media/catalog")
async def get_secondary_media_catalog(
    request: Request,
    relationship_id: str | None = Query(default=None),
):
    device = authenticate_headers(dict(request.headers), "GET", "/v1/secondary/media/catalog", b"")
    rel_id = relationship_id or device["relationship_id"]
    if not rel_id:
        raise RelayError(400, "INVALID_EVENT", "Missing relationship_id")

    with db_tx() as conn:
        rel = _get_active_relationship_member(conn, rel_id, device["device_id"])
        if rel["secondary_device_id"] != device["device_id"]:
            raise RelayError(403, "UNAUTHORIZED_DEVICE", "Only Secondary may access secondary backup catalog")
        row = conn.execute(
            "SELECT * FROM secondary_media_catalog WHERE relationship_id = ?",
            (rel_id,),
        ).fetchone()

    if not row:
        return {"relationship_id": rel_id, "available": False, "item_count": 0}
    return {
        "relationship_id": rel_id,
        "available": True,
        "key_epoch": row["key_epoch"],
        "item_count": row["item_count"],
        "ciphertext": row["ciphertext"],
        "nonce": row["nonce"],
        "authentication_tag": row["authentication_tag"],
        "ciphertext_hash": row["ciphertext_hash"],
        "updated_at": row["updated_at"],
    }


@app.get("/v1/secondary/media/backed-up")
async def get_secondary_backed_up_media_ids(
    request: Request,
    relationship_id: str | None = Query(default=None),
):
    device = authenticate_headers(dict(request.headers), "GET", "/v1/secondary/media/backed-up", b"")
    rel_id = relationship_id or device["relationship_id"]
    if not rel_id:
        raise RelayError(400, "INVALID_EVENT", "Missing relationship_id")

    current = now_ms()
    with db_tx() as conn:
        rel = _get_active_relationship_member(conn, rel_id, device["device_id"])
        if rel["secondary_device_id"] != device["device_id"]:
            raise RelayError(403, "UNAUTHORIZED_DEVICE", "Only Secondary may list secondary backups")
        rows = conn.execute(
            """
            SELECT s.media_id
            FROM secondary_media_blobs s
            INNER JOIN monitor_media_blobs m
                ON m.relationship_id = s.relationship_id
               AND m.media_id = s.media_id
               AND m.device_role = 'SECONDARY'
               AND m.expires_at > ?
            WHERE s.relationship_id = ? AND s.expires_at > ?
            """,
            (current, rel_id, current),
        ).fetchall()

    return {
        "relationship_id": rel_id,
        "media_ids": [r["media_id"] for r in rows],
        "server_time": current,
    }


@app.get("/v1/secondary/media/requests/pending")
async def get_secondary_pending_media_requests(
    request: Request,
    relationship_id: str | None = Query(default=None),
):
    device = authenticate_headers(dict(request.headers), "GET", "/v1/secondary/media/requests/pending", b"")
    rel_id = relationship_id or device["relationship_id"]
    if not rel_id:
        raise RelayError(400, "INVALID_EVENT", "Missing relationship_id")

    current = now_ms()
    with db_tx() as conn:
        rel = _get_active_relationship_member(conn, rel_id, device["device_id"])
        if rel["secondary_device_id"] != device["device_id"]:
            raise RelayError(403, "UNAUTHORIZED_DEVICE", "Only Secondary may fetch secondary media requests")
        rows = conn.execute(
            """
            SELECT media_id
            FROM secondary_media_requests
            WHERE relationship_id = ? AND status = 'PENDING' AND expires_at > ?
            ORDER BY requested_at ASC
            LIMIT 25
            """,
            (rel_id, current),
        ).fetchall()
        cat_row = conn.execute(
            "SELECT refresh_requested_at FROM secondary_media_catalog WHERE relationship_id = ?",
            (rel_id,),
        ).fetchone()
        refresh_requested = bool(cat_row and cat_row["refresh_requested_at"])

    media_id_list = [r["media_id"] for r in rows]
    return {
        "relationship_id": rel_id,
        "media_ids": media_id_list,
        "pending_media_ids": media_id_list,
        "refresh_requested": refresh_requested,
        "server_time": current,
    }


@app.post("/v1/secondary/media/upload/{media_id}")
async def upload_secondary_encrypted_media(media_id: str, request: Request):
    raw = await request.body()
    if len(raw) > MAX_MEDIA_BLOB_BYTES:
        raise RelayError(413, "INVALID_PAYLOAD", "Encrypted media exceeds 50 MB limit")
    device = authenticate_headers(dict(request.headers), "POST", f"/v1/secondary/media/upload/{media_id}", raw)
    h = {k.lower(): v for k, v in request.headers.items()}
    rel_id = h.get("x-relationship-id", "").strip() or device["relationship_id"]
    if not rel_id:
        raise RelayError(400, "INVALID_EVENT", "Missing X-Relationship-Id")

    nonce = h.get("x-media-nonce", "").strip()
    tag = h.get("x-media-tag", "").strip()
    expected_sha = h.get("x-media-sha256", "").strip()
    key_epoch = int(h.get("x-media-key-epoch", "1") or "1")
    mime_type = h.get("x-media-mime", "application/octet-stream").strip()[:120]
    file_name = h.get("x-media-name", f"media_{media_id}").strip()[:180]
    error_reason = h.get("x-media-error", "").strip()[:240]

    current = now_ms()
    expires_at = current + SECONDARY_MEDIA_TTL_MS

    with db_tx() as conn:
        rel = _get_active_relationship_member(conn, rel_id, device["device_id"])
        if rel["secondary_device_id"] != device["device_id"]:
            raise RelayError(403, "UNAUTHORIZED_DEVICE", "Only Secondary may upload secondary backup blobs")
        if error_reason:
            conn.execute(
                """
                INSERT INTO secondary_media_requests (
                    relationship_id, media_id, requested_at, updated_at, status,
                    mime_type, file_name, byte_size, error_reason, expires_at
                ) VALUES (?, ?, ?, ?, 'FAILED', ?, ?, 0, ?, ?)
                ON CONFLICT(relationship_id, media_id) DO UPDATE SET
                    updated_at=excluded.updated_at,
                    status='FAILED',
                    error_reason=excluded.error_reason
                """,
                (rel_id, media_id, current, current, mime_type, file_name, error_reason, current + MEDIA_TTL_MS),
            )
            return {"relationship_id": rel_id, "media_id": media_id, "status": "FAILED", "byte_size": 0}

        if not raw or not nonce or not tag or not expected_sha:
            raise RelayError(400, "INVALID_PAYLOAD", "Missing encrypted media metadata headers")
        actual_sha = sha256_hex(raw)
        if not hmac.compare_digest(actual_sha, expected_sha):
            raise RelayError(400, "INVALID_PAYLOAD", "Encrypted media SHA-256 mismatch")

        MEDIA_DIR.mkdir(parents=True, exist_ok=True)
        blob_file = MEDIA_DIR / f"sec_{_safe_media_token(rel_id)}_{_safe_media_token(media_id)}.bin"
        blob_file.write_bytes(raw)
        conn.execute(
            """
            INSERT INTO secondary_media_blobs (
                relationship_id, media_id, updated_at, mime_type, file_name,
                nonce, authentication_tag, ciphertext_sha256, key_epoch,
                byte_size, blob_path, expires_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(relationship_id, media_id) DO UPDATE SET
                updated_at=excluded.updated_at,
                mime_type=excluded.mime_type,
                file_name=excluded.file_name,
                nonce=excluded.nonce,
                authentication_tag=excluded.authentication_tag,
                ciphertext_sha256=excluded.ciphertext_sha256,
                key_epoch=excluded.key_epoch,
                byte_size=excluded.byte_size,
                blob_path=excluded.blob_path,
                expires_at=excluded.expires_at
            """,
            (
                rel_id,
                media_id,
                current,
                mime_type,
                file_name,
                nonce,
                tag,
                actual_sha,
                key_epoch,
                len(raw),
                str(blob_file),
                expires_at,
            ),
        )
        conn.execute(
            """
            UPDATE secondary_media_requests
            SET updated_at = ?, status = 'READY', mime_type = ?, file_name = ?, byte_size = ?, error_reason = NULL
            WHERE relationship_id = ? AND media_id = ?
            """,
            (current, mime_type, file_name, len(raw), rel_id, media_id),
        )
        _prune_secondary_media_conn(conn, rel_id, SECONDARY_MAX_MEDIA_BLOBS)
        _enforce_media_disk_budget_conn(conn)

    log = record_traffic_event(
        direction="SECONDARY -> PYTHON",
        method_or_type=f"POST /v1/secondary/media/upload/{media_id[:12]}",
        status="READY",
        summary=f"Secondary media backup {file_name} ({len(raw)} bytes)",
        device_id=device["device_id"],
        device_role="SECONDARY",
        relationship_id=rel_id,
        event_id=media_id,
        payload_type="SECONDARY_MEDIA_BLOB",
        ts=current,
    )
    await monitor_hub.broadcast({"type": "TRAFFIC", "log": log, "timestamp": current})
    return {
        "relationship_id": rel_id,
        "media_id": media_id,
        "status": "READY",
        "byte_size": len(raw),
    }


@app.post("/v1/media/monitor-copy/{media_id}")
async def upload_monitor_media_copy(media_id: str, request: Request):
    raw = await request.body()
    if len(raw) > MAX_MEDIA_BLOB_BYTES:
        raise RelayError(413, "INVALID_PAYLOAD", "Media exceeds 50 MB limit")
    device = authenticate_headers(dict(request.headers), "POST", f"/v1/media/monitor-copy/{media_id}", raw)
    h = {k.lower(): v for k, v in request.headers.items()}
    rel_id = h.get("x-relationship-id", "").strip() or device["relationship_id"]
    if not rel_id:
        raise RelayError(400, "INVALID_EVENT", "Missing X-Relationship-Id")

    expected_sha = h.get("x-media-sha256", "").strip()
    mime_type = h.get("x-media-mime", "application/octet-stream").strip()[:120]
    file_name = h.get("x-media-name", f"media_{media_id}").strip()[:180]
    media_type = h.get("x-media-type", "IMAGE").strip()[:32]
    error_reason = h.get("x-media-error", "").strip()[:240]

    current = now_ms()
    expires_at = current + MONITOR_MEDIA_TTL_MS

    error_handled = False
    with db_tx() as conn:
        rel = _get_active_relationship_member(conn, rel_id, device["device_id"])
        device_role = "PRIMARY" if rel["primary_device_id"] == device["device_id"] else "SECONDARY"

        if error_reason:
            target_table = "remote_media_requests" if device_role == "PRIMARY" else "secondary_media_requests"
            conn.execute(
                f"""
                INSERT INTO {target_table} (
                    relationship_id, media_id, requested_at, updated_at, status,
                    mime_type, file_name, error_reason, expires_at
                ) VALUES (?, ?, ?, ?, 'FAILED', ?, ?, ?, ?)
                ON CONFLICT(relationship_id, media_id) DO UPDATE SET
                    updated_at=excluded.updated_at,
                    status='FAILED',
                    error_reason=excluded.error_reason
                """,
                (rel_id, media_id, current, current, mime_type, file_name, error_reason, current + MEDIA_TTL_MS),
            )
            error_handled = True

    if error_handled:
        await monitor_hub.broadcast(
            {
                "type": "MEDIA_STATUS",
                "relationship_id": rel_id,
                "device_role": device_role,
                "media_id": media_id,
                "status": "FAILED",
                "error_reason": error_reason,
                "timestamp": current,
            }
        )
        return {"relationship_id": rel_id, "media_id": media_id, "status": "FAILED", "byte_size": 0}

    with db_tx() as conn:

        if not raw:
            raise RelayError(400, "INVALID_PAYLOAD", "Empty media payload")
        actual_sha = sha256_hex(raw)
        if expected_sha and not hmac.compare_digest(actual_sha, expected_sha):
            raise RelayError(400, "INVALID_PAYLOAD", "Media SHA-256 mismatch")

        MEDIA_DIR.mkdir(parents=True, exist_ok=True)
        blob_file = MEDIA_DIR / f"mon_{device_role.lower()}_{_safe_media_token(rel_id)}_{_safe_media_token(media_id)}.bin"
        blob_file.write_bytes(raw)

        conn.execute(
            """
            INSERT INTO monitor_media_blobs (
                relationship_id, device_role, media_id, updated_at, mime_type, file_name,
                media_type, byte_size, sha256_hex, blob_path, expires_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(relationship_id, device_role, media_id) DO UPDATE SET
                updated_at=excluded.updated_at,
                mime_type=excluded.mime_type,
                file_name=excluded.file_name,
                media_type=excluded.media_type,
                byte_size=excluded.byte_size,
                sha256_hex=excluded.sha256_hex,
                blob_path=excluded.blob_path,
                expires_at=excluded.expires_at
            """,
            (
                rel_id,
                device_role,
                media_id,
                current,
                mime_type,
                file_name,
                media_type,
                len(raw),
                actual_sha,
                str(blob_file),
                expires_at,
            ),
        )
        req_table = "remote_media_requests" if device_role == "PRIMARY" else "secondary_media_requests"
        conn.execute(
            f"""
            UPDATE {req_table}
            SET updated_at = ?, status = 'READY', mime_type = ?, file_name = ?, byte_size = ?, error_reason = NULL
            WHERE relationship_id = ? AND media_id = ?
            """,
            (current, mime_type, file_name, len(raw), rel_id, media_id),
        )
        _prune_monitor_media_conn(conn, rel_id, device_role, MONITOR_MAX_MEDIA_BLOBS_PER_ROLE)
        _enforce_media_disk_budget_conn(conn)

    log = record_traffic_event(
        direction=f"{device_role} -> PYTHON",
        method_or_type=f"POST /v1/media/monitor-copy/{media_id[:12]}",
        status="READY",
        summary=f"Server cached {device_role.lower()} media {file_name} ({len(raw)} bytes)",
        device_id=device["device_id"],
        device_role=device_role,
        relationship_id=rel_id,
        event_id=media_id,
        payload_type="MONITOR_MEDIA",
        ts=current,
    )
    await monitor_hub.broadcast({"type": "TRAFFIC", "log": log, "timestamp": current})
    await monitor_hub.broadcast(
        {
            "type": "MEDIA_STATUS",
            "relationship_id": rel_id,
            "device_role": device_role,
            "media_id": media_id,
            "status": "READY",
            "byte_size": len(raw),
            "mime_type": mime_type,
            "file_name": file_name,
            "timestamp": current,
        }
    )
    return {
        "relationship_id": rel_id,
        "media_id": media_id,
        "status": "READY",
        "byte_size": len(raw),
    }


@app.get("/v1/secondary/media/download/{media_id}")
async def download_secondary_encrypted_media(
    media_id: str,
    request: Request,
    relationship_id: str | None = Query(default=None),
):
    device = authenticate_headers(dict(request.headers), "GET", f"/v1/secondary/media/download/{media_id}", b"")
    rel_id = relationship_id or device["relationship_id"]
    if not rel_id:
        raise RelayError(400, "INVALID_EVENT", "Missing relationship_id")

    current = now_ms()
    with db_tx() as conn:
        rel = _get_active_relationship_member(conn, rel_id, device["device_id"])
        if rel["secondary_device_id"] != device["device_id"]:
            raise RelayError(403, "UNAUTHORIZED_DEVICE", "Only Secondary may download secondary backup blobs")
        row = conn.execute(
            """
            SELECT mime_type, file_name, nonce, authentication_tag,
                   ciphertext_sha256, key_epoch, blob_path, expires_at
            FROM secondary_media_blobs
            WHERE relationship_id = ? AND media_id = ?
            """,
            (rel_id, media_id),
        ).fetchone()

    if not row or not row["blob_path"]:
        raise RelayError(404, "INVALID_EVENT", "Requested backup media not found")
    if row["expires_at"] <= current:
        raise RelayError(410, "EXPIRED_EVENT", "Requested backup media expired")
    blob_file = Path(row["blob_path"])
    if not blob_file.exists():
        raise RelayError(404, "INVALID_EVENT", "Backup media blob missing on relay")

    safe_name = (row["file_name"] or f"media_{media_id}").encode("ascii", "replace").decode("ascii")
    safe_mime = (row["mime_type"] or "application/octet-stream").encode("ascii", "replace").decode("ascii")
    headers = {
        "X-Media-Nonce": row["nonce"] or "",
        "X-Media-Tag": row["authentication_tag"] or "",
        "X-Media-Sha256": row["ciphertext_sha256"] or "",
        "X-Media-Key-Epoch": str(row["key_epoch"] or 1),
        "X-Media-Mime": safe_mime,
        "X-Media-Name": safe_name,
    }
    return FileResponse(path=str(blob_file), media_type="application/octet-stream", headers=headers)


# ---------------------------------------------------------------------------
# Auto-Discovery & Instant Tap-to-Pair Endpoints
# ---------------------------------------------------------------------------

def _resolve_inline_pubkey(headers: dict[str, str], device_id: str) -> str | None:
    h = {k.lower(): v for k, v in headers.items()}
    inline = h.get("x-identity-public-key", "").strip()
    if inline:
        return inline
    if device_id:
        with db_tx() as conn:
            row = conn.execute(
                "SELECT identity_public_key FROM discovered_devices WHERE device_id = ?",
                (device_id,),
            ).fetchone()
            if row:
                return row["identity_public_key"]
            row2 = conn.execute(
                "SELECT identity_public_key FROM devices WHERE device_id = ?",
                (device_id,),
            ).fetchone()
            if row2:
                return row2["identity_public_key"]
    return None


@app.post("/v1/discovery/announce")
async def discovery_announce(request: Request):
    raw = await request.body()
    req = DiscoveryAnnounceRequest.model_validate_json(raw)
    if req.protocol_version != PROTOCOL_VERSION:
        raise RelayError(426, "UNSUPPORTED_PROTOCOL", "Unsupported protocol version")

    authenticate_headers(
        dict(request.headers), "POST", "/v1/discovery/announce", raw,
        require_token=False, inline_pubkey=req.identity_public_key,
    )

    current = now_ms()
    fp = fingerprint_from_pubkey(req.identity_public_key)
    perms_int = 1 if req.permissions_ready else 0
    with db_tx() as conn:
        conn.execute(
            """
            INSERT INTO discovered_devices (
                device_id, device_name, role, identity_public_key, fingerprint, online,
                permissions_ready, last_seen_at, created_at
            ) VALUES (?, ?, ?, ?, ?, 1, ?, ?, ?)
            ON CONFLICT(device_id) DO UPDATE SET
                device_name=excluded.device_name,
                role=excluded.role,
                identity_public_key=excluded.identity_public_key,
                fingerprint=excluded.fingerprint,
                online=1,
                permissions_ready=excluded.permissions_ready,
                last_seen_at=excluded.last_seen_at
            """,
            (req.device_id, req.device_name[:48], req.role, req.identity_public_key, fp, perms_int, current, current),
        )

    await discovery_hub.broadcast_devices_to_all()
    return {
        "status": "OK",
        "devices": discovery_hub.list_devices(exclude_device_id=req.device_id),
        "pending_requests": discovery_hub.list_pending_incoming(req.device_id),
        "server_time": current,
    }


@app.get("/v1/discovery/devices")
async def discovery_list_devices(request: Request):
    headers = dict(request.headers)
    h = {k.lower(): v for k, v in headers.items()}
    device_id = h.get("x-device-id", "").strip()
    pubkey = _resolve_inline_pubkey(headers, device_id)
    device = authenticate_headers(
        headers, "GET", "/v1/discovery/devices", b"",
        require_token=False, inline_pubkey=pubkey,
    )
    current = now_ms()
    with db_tx() as conn:
        conn.execute(
            "UPDATE discovered_devices SET online = 1, last_seen_at = ? WHERE device_id = ?",
            (current, device["device_id"]),
        )
    return {
        "devices": discovery_hub.list_devices(exclude_device_id=device["device_id"]),
        "pending_requests": discovery_hub.list_pending_incoming(device["device_id"]),
        "server_time": current,
    }


@app.post("/v1/discovery/pair/request")
async def discovery_pair_request(request: Request):
    raw = await request.body()
    req = DiscoveryPairRequestPayload.model_validate_json(raw)
    if req.protocol_version != PROTOCOL_VERSION:
        raise RelayError(426, "UNSUPPORTED_PROTOCOL", "Unsupported protocol version")

    authenticate_headers(
        dict(request.headers), "POST", "/v1/discovery/pair/request", raw,
        require_token=False, inline_pubkey=req.initiator_identity_public_key,
    )

    current = now_ms()
    expires_at = current + PAIRING_TTL_MS

    with db_tx() as conn:
        if not bool(req.initiator_permissions_ready):
            raise RelayError(
                403,
                "PERMISSIONS_REQUIRED",
                "Allow all required permissions on this device before pairing",
            )
        conn.execute(
            "UPDATE discovered_devices SET permissions_ready = 1, last_seen_at = ? WHERE device_id = ?",
            (current, req.initiator_device_id),
        )

        target = conn.execute(
            "SELECT device_id, device_name, role, permissions_ready FROM discovered_devices WHERE device_id = ?",
            (req.target_device_id,),
        ).fetchone()
        if not target:
            raise RelayError(404, "INVALID_DESTINATION", "Target device is not connected to discovery")

        # Check for simultaneous reverse request -> auto-match cleanly
        reverse = conn.execute(
            """
            SELECT r.*, COALESCE(d.permissions_ready, 0) AS initiator_permissions_ready
            FROM discovery_pair_requests r
            LEFT JOIN discovered_devices d ON d.device_id = r.initiator_device_id
            WHERE r.initiator_device_id = ? AND r.target_device_id = ? AND r.status = 'PENDING' AND r.expires_at > ?
            ORDER BY r.created_at DESC LIMIT 1
            """,
            (req.target_device_id, req.initiator_device_id, current),
        ).fetchone()
        if reverse:
            return {
                "status": "AUTO_MATCHED",
                "request_id": reverse["request_id"],
                "assigned_primary_device_id": reverse["assigned_primary_device_id"],
                "assigned_secondary_device_id": reverse["assigned_secondary_device_id"],
                "expires_at": reverse["expires_at"],
                "matched_request": _format_incoming_pair_request(reverse),
            }

        # Mark any older pending request between same pair as expired
        conn.execute(
            """
            UPDATE discovery_pair_requests SET status = 'EXPIRED'
            WHERE initiator_device_id = ? AND target_device_id = ? AND status = 'PENDING'
            """,
            (req.initiator_device_id, req.target_device_id),
        )
        conn.execute(
            """
            INSERT INTO discovery_pair_requests (
                request_id, initiator_device_id, initiator_device_name, initiator_role,
                initiator_identity_public_key, target_device_id, target_device_name, target_role,
                assigned_primary_device_id, assigned_secondary_device_id,
                pairing_session_id, pairing_pin, spake2_message_a, spake2_message_b,
                status, expires_at, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'PENDING', ?, ?)
            """,
            (
                req.request_id,
                req.initiator_device_id,
                req.initiator_device_name[:48],
                req.initiator_role,
                req.initiator_identity_public_key,
                req.target_device_id,
                target["device_name"],
                target["role"],
                req.assigned_primary_device_id,
                req.assigned_secondary_device_id,
                req.pairing_session_id,
                req.pairing_pin,
                req.spake2_message_a,
                req.spake2_message_b,
                expires_at,
                current,
            ),
        )
        created_row = conn.execute(
            "SELECT * FROM discovery_pair_requests WHERE request_id = ?",
            (req.request_id,),
        ).fetchone()

    if created_row:
        await discovery_hub.send_to_device(
            req.target_device_id,
            {
                "type": "PAIR_INCOMING",
                "request": _format_incoming_pair_request(created_row, initiator_permissions_ready=True),
                "timestamp": current,
            },
        )

    return {
        "status": "PENDING",
        "request_id": req.request_id,
        "assigned_primary_device_id": req.assigned_primary_device_id,
        "assigned_secondary_device_id": req.assigned_secondary_device_id,
        "expires_at": expires_at,
        "matched_request": None,
    }


@app.post("/v1/discovery/pair/accept")
async def discovery_pair_accept(request: Request):
    raw = await request.body()
    req = DiscoveryPairAcceptPayload.model_validate_json(raw)
    if req.protocol_version != PROTOCOL_VERSION:
        raise RelayError(426, "UNSUPPORTED_PROTOCOL", "Unsupported protocol version")

    authenticate_headers(
        dict(request.headers), "POST", "/v1/discovery/pair/accept", raw,
        require_token=False, inline_pubkey=req.acceptor_identity_public_key,
    )

    current = now_ms()
    primary_token = secrets.token_urlsafe(32)
    secondary_token = secrets.token_urlsafe(32)
    primary_token_hash = sha256_hex(primary_token.encode("utf-8"))
    secondary_token_hash = sha256_hex(secondary_token.encode("utf-8"))
    relationship_id = "rel_" + uuid.uuid4().hex[:24]

    with db_tx() as conn:
        row = conn.execute(
            "SELECT * FROM discovery_pair_requests WHERE request_id = ?",
            (req.request_id,),
        ).fetchone()
        if not row:
            raise RelayError(404, "INVALID_EVENT", "Pairing request not found")
        if row["target_device_id"] != req.acceptor_device_id:
            raise RelayError(403, "UNAUTHORIZED_DEVICE", "Only target device may accept")
        if current > row["expires_at"]:
            raise RelayError(410, "EXPIRED_EVENT", "Pairing request expired")
        if row["status"] != "PENDING":
            raise RelayError(409, "INVALID_EVENT", f"Pairing request already {row['status']}")

        if not bool(req.acceptor_permissions_ready):
            raise RelayError(
                403,
                "PERMISSIONS_REQUIRED",
                "Allow all required permissions on this device before pairing",
            )
        conn.execute(
            "UPDATE discovered_devices SET permissions_ready = 1, last_seen_at = ? WHERE device_id = ?",
            (current, req.acceptor_device_id),
        )

        assigned_primary = row["assigned_primary_device_id"]
        assigned_secondary = row["assigned_secondary_device_id"]
        initiator_is_primary = row["initiator_device_id"] == assigned_primary

        primary_name = row["initiator_device_name"] if initiator_is_primary else req.acceptor_device_name
        primary_pub = row["initiator_identity_public_key"] if initiator_is_primary else req.acceptor_identity_public_key
        secondary_name = req.acceptor_device_name if initiator_is_primary else row["initiator_device_name"]
        secondary_pub = req.acceptor_identity_public_key if initiator_is_primary else row["initiator_identity_public_key"]

        # Upsert both devices with their assigned roles
        conn.execute(
            """
            INSERT INTO devices (device_id, device_name, role, identity_public_key, created_at, revoked_at)
            VALUES (?, ?, 'PRIMARY', ?, ?, NULL)
            ON CONFLICT(device_id) DO UPDATE SET
                device_name=excluded.device_name,
                role='PRIMARY',
                identity_public_key=excluded.identity_public_key,
                revoked_at=NULL
            """,
            (assigned_primary, primary_name[:48], primary_pub, current),
        )
        conn.execute(
            """
            INSERT INTO devices (device_id, device_name, role, identity_public_key, created_at, revoked_at)
            VALUES (?, ?, 'SECONDARY', ?, ?, NULL)
            ON CONFLICT(device_id) DO UPDATE SET
                device_name=excluded.device_name,
                role='SECONDARY',
                identity_public_key=excluded.identity_public_key,
                revoked_at=NULL
            """,
            (assigned_secondary, secondary_name[:48], secondary_pub, current),
        )
        conn.execute(
            "UPDATE discovered_devices SET role = 'PRIMARY', device_name = ? WHERE device_id = ?",
            (primary_name[:48], assigned_primary),
        )
        conn.execute(
            "UPDATE discovered_devices SET role = 'SECONDARY', device_name = ? WHERE device_id = ?",
            (secondary_name[:48], assigned_secondary),
        )

        # Revoke any stale active relationships involving either device
        stale_rels = conn.execute(
            """
            SELECT relationship_id FROM device_relationships
            WHERE status = 'ACTIVE' AND (
                primary_device_id IN (?, ?) OR secondary_device_id IN (?, ?)
            )
            """,
            (assigned_primary, assigned_secondary, assigned_primary, assigned_secondary),
        ).fetchall()
        for sr in stale_rels:
            conn.execute(
                "UPDATE device_relationships SET status = 'REVOKED', revoked_at = ? WHERE relationship_id = ?",
                (current, sr["relationship_id"]),
            )
            conn.execute(
                "UPDATE device_credentials SET revoked_at = ? WHERE relationship_id = ?",
                (current, sr["relationship_id"]),
            )

        conn.execute(
            """
            INSERT INTO device_relationships (
                relationship_id, primary_device_id, secondary_device_id, key_epoch, status, created_at,
                pairing_session_id, handshake_created_at
            ) VALUES (?, ?, ?, 1, 'ACTIVE', ?, ?, ?)
            """,
            (relationship_id, assigned_primary, assigned_secondary, current, row["pairing_session_id"], current),
        )
        conn.execute(
            "INSERT INTO sync_metadata (relationship_id, highest_accepted_sequence, expired_sequence_floor) VALUES (?, 0, 0)",
            (relationship_id,),
        )
        conn.execute(
            """
            INSERT INTO device_credentials (credential_id, device_id, relationship_id, token_hash_sha256, expires_at, created_at)
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            (str(uuid.uuid4()), assigned_primary, relationship_id, primary_token_hash, current + CREDENTIAL_TTL_MS, current),
        )
        conn.execute(
            """
            INSERT INTO device_credentials (credential_id, device_id, relationship_id, token_hash_sha256, expires_at, created_at)
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            (str(uuid.uuid4()), assigned_secondary, relationship_id, secondary_token_hash, current + CREDENTIAL_TTL_MS, current),
        )

        initiator_token = primary_token if initiator_is_primary else secondary_token
        acceptor_token = secondary_token if initiator_is_primary else primary_token
        final_msg_a = row["spake2_message_a"] or req.spake2_message_a
        final_msg_b = req.spake2_message_b or row["spake2_message_b"]

        conn.execute(
            """
            UPDATE discovery_pair_requests
            SET spake2_message_a = ?, spake2_message_b = ?,
                key_confirmation_mac_a = ?, key_confirmation_mac_b = ?,
                identity_signature_a = ?, identity_signature_b = ?,
                relationship_id = ?, initiator_token_once = ?, status = 'COMPLETED'
            WHERE request_id = ?
            """,
            (
                final_msg_a,
                final_msg_b,
                req.key_confirmation_mac_a,
                req.key_confirmation_mac_b,
                req.identity_signature_a,
                req.identity_signature_b,
                relationship_id,
                initiator_token,
                req.request_id,
            ),
        )

    for sr in stale_rels:
        await ws_hub.close_relationship(sr["relationship_id"])

    initiator_assigned_role = "PRIMARY" if initiator_is_primary else "SECONDARY"
    acceptor_assigned_role = "SECONDARY" if initiator_is_primary else "PRIMARY"

    await discovery_hub.send_to_device(
        row["initiator_device_id"],
        {
            "type": "PAIR_COMPLETED",
            "request_id": req.request_id,
            "relationship_id": relationship_id,
            "assigned_role": initiator_assigned_role,
            "peer_device_id": req.acceptor_device_id,
            "peer_device_name": req.acceptor_device_name[:48],
            "peer_identity_public_key": req.acceptor_identity_public_key,
            "spake2_message_a": final_msg_a,
            "spake2_message_b": final_msg_b,
            "key_confirmation_mac_a": req.key_confirmation_mac_a,
            "key_confirmation_mac_b": req.key_confirmation_mac_b,
            "identity_signature_a": req.identity_signature_a,
            "identity_signature_b": req.identity_signature_b,
            "auth_token": initiator_token,
            "key_epoch": 1,
            "created_at": current,
            "timestamp": current,
        },
    )
    await discovery_hub.broadcast_devices_to_all()
    pair_log = record_traffic_event(
        direction="PAIRING",
        method_or_type="POST /v1/discovery/pair/accept",
        status="ACTIVE",
        summary=f"Paired {primary_name[:24]} (PRIMARY) <-> {secondary_name[:24]} (SECONDARY)",
        device_id=req.acceptor_device_id,
        device_name=req.acceptor_device_name[:48],
        device_role=acceptor_assigned_role,
        relationship_id=relationship_id,
        ts=current,
    )
    await monitor_hub.broadcast({"type": "TRAFFIC", "log": pair_log, "timestamp": current})
    await monitor_hub.broadcast({"type": "DEVICE_UPDATE", "timestamp": current})

    return {
        "relationship_id": relationship_id,
        "assigned_role": acceptor_assigned_role,
        "peer_device_id": row["initiator_device_id"],
        "peer_device_name": row["initiator_device_name"],
        "peer_identity_public_key": row["initiator_identity_public_key"],
        "auth_token": acceptor_token,
        "key_epoch": 1,
        "created_at": current,
    }


@app.post("/v1/discovery/pair/decline")
async def discovery_pair_decline(request: Request):
    raw = await request.body()
    req = DiscoveryPairDeclinePayload.model_validate_json(raw)
    pubkey = _resolve_inline_pubkey(dict(request.headers), req.device_id)
    device = authenticate_headers(
        dict(request.headers), "POST", "/v1/discovery/pair/decline", raw,
        require_token=False, inline_pubkey=pubkey,
    )

    current = now_ms()
    with db_tx() as conn:
        row = conn.execute(
            "SELECT * FROM discovery_pair_requests WHERE request_id = ?",
            (req.request_id,),
        ).fetchone()
        if not row:
            raise RelayError(404, "INVALID_EVENT", "Pairing request not found")
        if device["device_id"] not in (row["target_device_id"], row["initiator_device_id"]):
            raise RelayError(403, "UNAUTHORIZED_DEVICE", "Not a participant in pairing request")
        conn.execute(
            "UPDATE discovery_pair_requests SET status = 'DECLINED' WHERE request_id = ? AND status = 'PENDING'",
            (req.request_id,),
        )

    await discovery_hub.send_to_device(
        row["initiator_device_id"],
        {
            "type": "PAIR_DECLINED",
            "request_id": req.request_id,
            "target_device_id": row["target_device_id"],
            "target_device_name": row["target_device_name"],
            "timestamp": current,
        },
    )
    return {"status": "DECLINED"}


@app.get("/v1/discovery/pair/status/{request_id}")
async def discovery_pair_status(request_id: str, request: Request):
    headers = dict(request.headers)
    h = {k.lower(): v for k, v in headers.items()}
    device_id = h.get("x-device-id", "").strip()
    pubkey = _resolve_inline_pubkey(headers, device_id)
    device = authenticate_headers(
        headers, "GET", f"/v1/discovery/pair/status/{request_id}", b"",
        require_token=False, inline_pubkey=pubkey,
    )

    with db_tx() as conn:
        row = conn.execute(
            "SELECT * FROM discovery_pair_requests WHERE request_id = ?",
            (request_id,),
        ).fetchone()
        if not row:
            raise RelayError(404, "INVALID_EVENT", "Pairing request not found")
        if row["initiator_device_id"] != device["device_id"]:
            raise RelayError(403, "UNAUTHORIZED_DEVICE", "Only initiator may poll request status")

        initiator_is_primary = row["initiator_device_id"] == row["assigned_primary_device_id"]
        assigned_role = "PRIMARY" if initiator_is_primary else "SECONDARY"
        rel_created_at: int | None = None
        if row["relationship_id"]:
            rel_row = conn.execute(
                "SELECT COALESCE(handshake_created_at, created_at) AS ts FROM device_relationships WHERE relationship_id = ?",
                (row["relationship_id"],),
            ).fetchone()
            if rel_row:
                rel_created_at = int(rel_row["ts"])
        return {
            "request_id": request_id,
            "status": row["status"],
            "relationship_id": row["relationship_id"],
            "assigned_role": assigned_role,
            "peer_device_id": row["target_device_id"],
            "peer_device_name": row["target_device_name"],
            "peer_identity_public_key": _resolve_inline_pubkey({}, row["target_device_id"]),
            "spake2_message_a": row["spake2_message_a"],
            "spake2_message_b": row["spake2_message_b"],
            "key_confirmation_mac_a": row["key_confirmation_mac_a"],
            "key_confirmation_mac_b": row["key_confirmation_mac_b"],
            "identity_signature_a": row["identity_signature_a"],
            "identity_signature_b": row["identity_signature_b"],
            "auth_token": row["initiator_token_once"] if row["status"] == "COMPLETED" else None,
            "key_epoch": 1,
            "created_at": rel_created_at,
        }


@app.websocket("/v1/discovery/ws")
async def discovery_websocket_endpoint(websocket: WebSocket):
    headers = dict(websocket.headers)
    h = {k.lower(): v for k, v in headers.items()}
    device_id = h.get("x-device-id", "").strip()
    pubkey = _resolve_inline_pubkey(headers, device_id)
    try:
        device = authenticate_headers(
            headers, "GET", "/v1/discovery/ws", b"",
            require_token=False, inline_pubkey=pubkey,
        )
    except RelayError as err:
        await websocket.close(code=4401, reason=err.code)
        return

    if not pubkey:
        await websocket.close(code=4401, reason="Missing identity public key")
        return

    dev_id = device["device_id"]
    device_name = (websocket.query_params.get("device_name") or "PhoneBridge Device")[:48]
    role = websocket.query_params.get("role") or "PRIMARY"
    if role not in ("PRIMARY", "SECONDARY"):
        role = "PRIMARY"
    perms_param = (websocket.query_params.get("permissions_ready") or "0").strip().lower()
    permissions_ready = 1 if perms_param in ("1", "true", "yes") else 0

    await websocket.accept()
    current = now_ms()
    fp = fingerprint_from_pubkey(pubkey)
    with db_tx() as conn:
        conn.execute(
            """
            INSERT INTO discovered_devices (
                device_id, device_name, role, identity_public_key, fingerprint, online,
                permissions_ready, last_seen_at, created_at
            ) VALUES (?, ?, ?, ?, ?, 1, ?, ?, ?)
            ON CONFLICT(device_id) DO UPDATE SET
                device_name=excluded.device_name,
                role=excluded.role,
                identity_public_key=excluded.identity_public_key,
                fingerprint=excluded.fingerprint,
                online=1,
                permissions_ready=excluded.permissions_ready,
                last_seen_at=excluded.last_seen_at
            """,
            (dev_id, device_name, role, pubkey, fp, permissions_ready, current, current),
        )

    discovery_hub.register(dev_id, websocket)

    # Immediately push snapshot + any pending incoming pair requests to this device
    await discovery_hub.send_to_device(
        dev_id,
        {
            "type": "DISCOVERY_SNAPSHOT",
            "devices": discovery_hub.list_devices(exclude_device_id=dev_id),
            "pending_requests": discovery_hub.list_pending_incoming(dev_id),
            "timestamp": current,
        },
    )
    # Broadcast updated device list to all other connected peers immediately
    await discovery_hub.broadcast_devices_to_all()

    try:
        while True:
            try:
                raw_text = await asyncio.wait_for(websocket.receive_text(), timeout=35.0)
            except asyncio.TimeoutError:
                try:
                    await websocket.send_text(json.dumps({"type": "PING", "timestamp": now_ms()}))
                    raw_text = await asyncio.wait_for(websocket.receive_text(), timeout=15.0)
                except (asyncio.TimeoutError, WebSocketDisconnect, Exception):
                    try:
                        await websocket.close(code=1001, reason="Discovery heartbeat timeout")
                    except Exception:
                        pass
                    break

            try:
                frame = json.loads(raw_text)
            except json.JSONDecodeError:
                continue

            frame_type = frame.get("type")
            now = now_ms()
            if frame_type == "PING":
                with db_tx() as conn:
                    conn.execute(
                        "UPDATE discovered_devices SET online = 1, last_seen_at = ? WHERE device_id = ?",
                        (now, dev_id),
                    )
                await websocket.send_text(json.dumps({"type": "PONG", "timestamp": now}))
            elif frame_type == "PONG":
                with db_tx() as conn:
                    conn.execute(
                        "UPDATE discovered_devices SET online = 1, last_seen_at = ? WHERE device_id = ?",
                        (now, dev_id),
                    )
            elif frame_type == "ANNOUNCE":
                new_name = str(frame.get("device_name") or device_name)[:48]
                new_role = str(frame.get("role") or role)
                if new_role not in ("PRIMARY", "SECONDARY"):
                    new_role = role
                if "permissions_ready" in frame:
                    permissions_ready = 1 if bool(frame.get("permissions_ready")) else 0
                device_name = new_name
                role = new_role
                with db_tx() as conn:
                    conn.execute(
                        """
                        UPDATE discovered_devices
                        SET device_name = ?, role = ?, online = 1, permissions_ready = ?, last_seen_at = ?
                        WHERE device_id = ?
                        """,
                        (new_name, new_role, permissions_ready, now, dev_id),
                    )
                await discovery_hub.broadcast_devices_to_all()
    except WebSocketDisconnect:
        pass
    finally:
        last_socket_closed = discovery_hub.unregister(dev_id, websocket)
        if last_socket_closed:
            with db_tx() as conn:
                conn.execute(
                    "UPDATE discovered_devices SET online = 0 WHERE device_id = ?",
                    (dev_id,),
                )
            await discovery_hub.broadcast_devices_to_all()
            await monitor_hub.broadcast({"type": "DEVICE_UPDATE", "timestamp": now_ms()})


# ---------------------------------------------------------------------------
# Remote Traffic & Notification Monitor API + HTML Frontend
# ---------------------------------------------------------------------------

def _query_monitor_overview() -> dict[str, Any]:
    current = now_ms()
    active_ws_device_ids = {
        dev_id
        for peers in ws_hub.rooms.values()
        for dev_id, _, _ in peers
    }
    active_rel_device_pairs = {
        (rel_id, dev_id)
        for rel_id, peers in ws_hub.rooms.items()
        for dev_id, _, _ in peers
    }
    with db_tx() as conn:
        rels = conn.execute(
            """
            SELECT r.relationship_id, r.primary_device_id, r.secondary_device_id,
                   r.key_epoch, r.status, r.created_at, r.revoked_at,
                   dp.device_name AS primary_name,
                   ds.device_name AS secondary_name
            FROM device_relationships r
            LEFT JOIN devices dp ON dp.device_id = r.primary_device_id
            LEFT JOIN devices ds ON ds.device_id = r.secondary_device_id
            ORDER BY (r.status = 'ACTIVE') DESC, r.created_at DESC
            LIMIT 20
            """
        ).fetchall()
        devs = conn.execute(
            """
            SELECT d.device_id, d.device_name, d.role, d.created_at, d.revoked_at,
                   dd.online AS disc_online, dd.last_seen_at, dd.fingerprint
            FROM devices d
            LEFT JOIN discovered_devices dd ON dd.device_id = d.device_id
            ORDER BY d.created_at DESC
            LIMIT 50
            """
        ).fetchall()
        counts = conn.execute(
            """
            SELECT
                (SELECT COUNT(*) FROM device_relationships WHERE status = 'ACTIVE') AS active_rels,
                (
                    (SELECT COUNT(*) FROM encrypted_events WHERE expires_at > ?)
                    + (SELECT COUNT(*) FROM monitor_recent_events WHERE expires_at > ?)
                ) AS primary_total,
                (SELECT COUNT(*) FROM encrypted_events WHERE status = 'SERVER_ACCEPTED' AND expires_at > ?) AS primary_pending,
                (SELECT COUNT(*) FROM monitor_recent_events WHERE expires_at > ?) AS primary_delivered,
                (SELECT COUNT(*) FROM secondary_shared_events WHERE expires_at > ?) AS secondary_archived,
                (SELECT COUNT(*) FROM monitor_media_blobs WHERE expires_at > ?) AS media_cached_count,
                (SELECT COUNT(*) FROM reply_commands WHERE expires_at > ?) AS replies_total,
                (SELECT COUNT(*) FROM device_locations WHERE expires_at > ?) AS active_locations
            """,
            (current, current, current, current, current, current, current, current),
        ).fetchone()
    db_bytes, media_bytes = _compute_storage_stats()
    metrics_dict = dict(counts) if counts else {}
    metrics_dict["offloaded_events_total"] = maintenance_stats["offloaded_events_total"]
    metrics_dict["db_size_bytes"] = db_bytes
    metrics_dict["media_disk_bytes"] = media_bytes

    return {
        "server_time": current,
        "active_ws_connections": ws_hub.active_count(),
        "metrics": metrics_dict,
        "relationships": [
            {
                "relationship_id": r["relationship_id"],
                "primary_device_id": r["primary_device_id"],
                "primary_name": r["primary_name"] or r["primary_device_id"],
                "primary_online": (r["relationship_id"], r["primary_device_id"]) in active_rel_device_pairs,
                "secondary_device_id": r["secondary_device_id"],
                "secondary_name": r["secondary_name"] or r["secondary_device_id"],
                "secondary_online": (r["relationship_id"], r["secondary_device_id"]) in active_rel_device_pairs,
                "key_epoch": r["key_epoch"],
                "status": r["status"],
                "created_at": r["created_at"],
                "revoked_at": r["revoked_at"],
            }
            for r in rels
        ],
        "devices": [
            {
                "device_id": d["device_id"],
                "device_name": d["device_name"],
                "role": d["role"],
                "online": d["device_id"] in active_ws_device_ids or discovery_hub.is_online(d["device_id"]),
                "last_seen_at": d["last_seen_at"],
                "fingerprint": d["fingerprint"] or "",
                "revoked": d["revoked_at"] is not None,
            }
            for d in devs
        ],
    }


def _row_to_monitor_item(row: sqlite3.Row, stream: str) -> dict[str, Any]:
    keys = set(row.keys())
    extra = _parse_monitor_extra(row["monitor_extra_json"] if "monitor_extra_json" in keys else None)
    call_num = row["monitor_call_number"] if "monitor_call_number" in keys else None
    call_name = row["monitor_call_contact_name"] if "monitor_call_contact_name" in keys else None
    call_type = row["monitor_call_type"] if "monitor_call_type" in keys else None
    call_dur = row["monitor_call_duration_seconds"] if "monitor_call_duration_seconds" in keys else None
    return {
        "stream": stream,
        "event_id": row["event_id"],
        "relationship_id": row["relationship_id"],
        "source_device_id": row["source_device_id"],
        "source_device_name": row["source_device_name"] or row["source_device_id"],
        "source_role": "PRIMARY" if stream == "PRIMARY_TO_SECONDARY" else "SECONDARY",
        "destination_device_id": row["destination_device_id"],
        "destination_device_name": row["destination_device_name"],
        "sequence_number": row["sequence_number"],
        "payload_type": row["payload_type"],
        "status": row["status"],
        "created_at": row["created_at"],
        "accepted_at": row["accepted_at"],
        "recipient_received_at": row["recipient_received_at"],
        "expires_at": row["expires_at"],
        "ciphertext_hash": row["ciphertext_hash"],
        "readable": bool(row["monitor_title"] is not None or row["monitor_body"] is not None),
        "title": row["monitor_title"],
        "body": row["monitor_body"],
        "source_package": row["monitor_source_package"],
        "source_app_name": row["monitor_source_app_name"] if "monitor_source_app_name" in keys else None,
        "source_category": row["monitor_source_category"],
        "captured_at": row["monitor_captured_at"],
        "calendar_start_at": row["monitor_calendar_start_at"],
        "calendar_end_at": row["monitor_calendar_end_at"],
        "calendar_location": row["monitor_calendar_location"],
        "priority": row["monitor_priority"],
        "call_number": call_num,
        "call_contact_name": call_name,
        "call_type": call_type,
        "call_duration_seconds": call_dur,
        "call_logs_batch": extra.get("call_logs_batch"),
        "sender_name": extra.get("sender_name"),
        "conversation_key": extra.get("conversation_key"),
        "reply_text": extra.get("reply_text"),
    }


@app.get("/v1/monitor/auth/status")
async def monitor_auth_status():
    return {
        "configured": monitor_auth.is_configured(),
        "env_managed": monitor_auth.is_env_managed(),
        "server_time": now_ms(),
    }


@app.post("/v1/monitor/auth/setup")
async def monitor_auth_setup(req: MonitorPasscodeRequest, request: Request):
    caller = request.headers.get("x-forwarded-for") or (request.client.host if request.client else "local")
    if not rate_limiter.allow(f"monitor_auth:{caller}"):
        raise RelayError(429, "RATE_LIMITED", "Too many monitor auth attempts", 60)
    monitor_auth.setup_passcode(req.passcode)
    token, expires_at = monitor_auth.issue_session()
    return {"token": token, "expires_at": expires_at}


@app.post("/v1/monitor/auth/login")
async def monitor_auth_login(req: MonitorPasscodeRequest, request: Request):
    caller = request.headers.get("x-forwarded-for") or (request.client.host if request.client else "local")
    if not rate_limiter.allow(f"monitor_auth:{caller}"):
        raise RelayError(429, "RATE_LIMITED", "Too many monitor login attempts", 60)
    if not monitor_auth.is_configured():
        raise RelayError(409, "MONITOR_NOT_CONFIGURED", "Monitor passcode has not been set up yet")
    if not monitor_auth.verify_passcode(req.passcode):
        raise RelayError(401, "UNAUTHORIZED_MONITOR", "Incorrect monitor passcode")
    token, expires_at = monitor_auth.issue_session()
    return {"token": token, "expires_at": expires_at}


@app.post("/v1/monitor/auth/logout")
async def monitor_auth_logout(request: Request):
    monitor_auth.revoke_request(request)
    return {"status": "LOGGED_OUT"}


@app.post("/v1/monitor/ws-ticket")
async def monitor_ws_ticket(request: Request):
    monitor_auth.validate_request(request)
    return {"ticket": monitor_auth.issue_ws_ticket(), "expires_in_ms": MONITOR_WS_TICKET_TTL_MS}


@app.get("/v1/monitor/overview")
async def monitor_overview(request: Request):
    monitor_auth.validate_request(request)
    return _query_monitor_overview()


@app.get("/v1/monitor/feed")
async def monitor_feed(
    request: Request,
    source_role: Literal["ALL", "PRIMARY", "SECONDARY"] = Query(default="ALL"),
    payload_type: Literal["ALL", "NOTIFICATION", "CALENDAR_EVENT", "HEARTBEAT_TEST", "CALL_LOG", "REPLY_COMMAND"] = Query(default="ALL"),
    relationship_id: str | None = Query(default=None),
    q: str = Query(default="", max_length=120),
    limit: int = Query(default=120, ge=1, le=250),
):
    monitor_auth.validate_request(request)
    current = now_ms()
    items: list[dict[str, Any]] = []
    rel_filter = relationship_id.strip() if relationship_id else None

    with db_tx() as conn:
        if source_role in ("ALL", "PRIMARY"):
            p_sql = """
                SELECT * FROM (
                    SELECT e.event_id, e.relationship_id, e.source_device_id, e.destination_device_id,
                           e.sequence_number, e.payload_type, e.status, e.created_at, e.accepted_at,
                           e.recipient_received_at, e.expires_at, e.ciphertext_hash,
                           e.monitor_title, e.monitor_body, e.monitor_source_package, e.monitor_source_app_name,
                           e.monitor_source_category,
                           e.monitor_captured_at, e.monitor_calendar_start_at, e.monitor_calendar_end_at,
                           e.monitor_calendar_location, e.monitor_priority,
                           e.monitor_call_number, e.monitor_call_contact_name, e.monitor_call_type,
                           e.monitor_call_duration_seconds, e.monitor_extra_json,
                           ds.device_name AS source_device_name,
                           dd.device_name AS destination_device_name
                    FROM encrypted_events e
                    LEFT JOIN devices ds ON ds.device_id = e.source_device_id
                    LEFT JOIN devices dd ON dd.device_id = e.destination_device_id
                    WHERE e.expires_at > ? {rel_clause_e}

                    UNION ALL

                    SELECT m.event_id, m.relationship_id, m.source_device_id, m.destination_device_id,
                           m.sequence_number, m.payload_type, m.status, m.created_at, m.accepted_at,
                           m.recipient_received_at, m.expires_at, m.ciphertext_hash,
                           m.monitor_title, m.monitor_body, m.monitor_source_package, m.monitor_source_app_name,
                           m.monitor_source_category,
                           m.monitor_captured_at, m.monitor_calendar_start_at, m.monitor_calendar_end_at,
                           m.monitor_calendar_location, m.monitor_priority,
                           m.monitor_call_number, m.monitor_call_contact_name, m.monitor_call_type,
                           m.monitor_call_duration_seconds, m.monitor_extra_json,
                           ds.device_name AS source_device_name,
                           dd.device_name AS destination_device_name
                    FROM monitor_recent_events m
                    LEFT JOIN devices ds ON ds.device_id = m.source_device_id
                    LEFT JOIN devices dd ON dd.device_id = m.destination_device_id
                    WHERE m.expires_at > ? {rel_clause_m}
                )
                ORDER BY accepted_at DESC LIMIT ?
            """
            p_params: list[Any] = [current]
            rel_clause_e = ""
            rel_clause_m = ""
            if rel_filter:
                rel_clause_e = "AND e.relationship_id = ?"
                rel_clause_m = "AND m.relationship_id = ?"
                p_params.append(rel_filter)
            p_params.append(current)
            if rel_filter:
                p_params.append(rel_filter)
            p_params.append(limit)
            p_rows = conn.execute(
                p_sql.format(rel_clause_e=rel_clause_e, rel_clause_m=rel_clause_m),
                tuple(p_params),
            ).fetchall()
            items.extend(_row_to_monitor_item(r, "PRIMARY_TO_SECONDARY") for r in p_rows)

        if source_role in ("ALL", "SECONDARY"):
            s_sql = """
                SELECT s.event_id, s.relationship_id, s.source_device_id,
                       NULL AS destination_device_id,
                       s.sequence_number, s.payload_type, 'ARCHIVED_SERVER_ONLY' AS status,
                       s.created_at, s.accepted_at, NULL AS recipient_received_at, s.expires_at,
                       s.ciphertext_hash,
                       s.monitor_title, s.monitor_body, s.monitor_source_package, s.monitor_source_app_name,
                       s.monitor_source_category,
                       s.monitor_captured_at, s.monitor_calendar_start_at, s.monitor_calendar_end_at,
                       s.monitor_calendar_location, s.monitor_priority,
                       s.monitor_call_number, s.monitor_call_contact_name, s.monitor_call_type,
                       s.monitor_call_duration_seconds, s.monitor_extra_json,
                       ds.device_name AS source_device_name,
                       NULL AS destination_device_name
                FROM secondary_shared_events s
                LEFT JOIN devices ds ON ds.device_id = s.source_device_id
                WHERE s.expires_at > ?
            """
            s_params: list[Any] = [current]
            if rel_filter:
                s_sql += " AND s.relationship_id = ?"
                s_params.append(rel_filter)
            s_sql += " ORDER BY s.accepted_at DESC LIMIT ?"
            s_params.append(limit)
            s_rows = conn.execute(s_sql, tuple(s_params)).fetchall()
            items.extend(_row_to_monitor_item(r, "SECONDARY_ARCHIVE") for r in s_rows)

            r_sql = """
                SELECT rc.reply_id AS event_id, rc.relationship_id, rc.source_device_id, rc.destination_device_id,
                       rc.sequence_number, rc.payload_type, rc.status, rc.created_at, rc.accepted_at,
                       rc.updated_at AS recipient_received_at, rc.expires_at, rc.ciphertext_hash,
                       COALESCE(rc.monitor_title, 'Outgoing Reply') AS monitor_title,
                       rc.monitor_body, rc.monitor_source_package, rc.monitor_source_app_name,
                       'reply' AS monitor_source_category,
                       rc.created_at AS monitor_captured_at,
                       NULL AS monitor_calendar_start_at, NULL AS monitor_calendar_end_at,
                       NULL AS monitor_calendar_location, 0 AS monitor_priority,
                       rc.monitor_extra_json,
                       ds.device_name AS source_device_name,
                       dd.device_name AS destination_device_name
                FROM reply_commands rc
                LEFT JOIN devices ds ON ds.device_id = rc.source_device_id
                LEFT JOIN devices dd ON dd.device_id = rc.destination_device_id
                WHERE rc.expires_at > ?
            """
            r_params: list[Any] = [current]
            if rel_filter:
                r_sql += " AND rc.relationship_id = ?"
                r_params.append(rel_filter)
            r_sql += " ORDER BY rc.accepted_at DESC LIMIT ?"
            r_params.append(limit)
            r_rows = conn.execute(r_sql, tuple(r_params)).fetchall()
            items.extend(_row_to_monitor_item(r, "SECONDARY_TO_PRIMARY") for r in r_rows)

    if payload_type != "ALL":
        items = [it for it in items if it["payload_type"] == payload_type]

    search = q.strip().lower()
    if search:
        items = [
            it
            for it in items
            if search in (it["title"] or "").lower()
            or search in (it["body"] or "").lower()
            or search in (it["source_package"] or "").lower()
            or search in (it.get("source_app_name") or "").lower()
            or search in (it["source_device_name"] or "").lower()
            or search in (it["destination_device_name"] or "").lower()
            or search in (it.get("call_number") or "").lower()
            or search in (it.get("call_contact_name") or "").lower()
        ]

    items.sort(key=lambda it: it["accepted_at"], reverse=True)
    return {"items": items[:limit], "server_time": current}


@app.get("/v1/monitor/call-logs")
async def monitor_call_logs(
    request: Request,
    relationship_id: str | None = Query(default=None),
    source_role: Literal["ALL", "PRIMARY", "SECONDARY"] = Query(default="ALL"),
    call_type: Literal["ALL", "INCOMING", "OUTGOING", "MISSED", "REJECTED"] = Query(default="ALL"),
    q: str = Query(default="", max_length=120),
    limit: int = Query(default=200, ge=1, le=500),
):
    monitor_auth.validate_request(request)
    current = now_ms()
    rel_filter = relationship_id.strip() if relationship_id else None
    calls: list[dict[str, Any]] = []
    seen_keys: set[tuple[str, str, str]] = set()

    def _append_call_row(
        role_label: str,
        rel_val: str,
        dev_name: str,
        accepted_at: int,
        dedup_key: str,
        phone_number: str,
        contact_name: str,
        ctype: str,
        call_ts: int,
        duration_sec: int,
    ) -> None:
        norm_type = (ctype or "INCOMING").upper()
        key = (rel_val, role_label, dedup_key or f"{phone_number}|{call_ts}|{norm_type}")
        if key in seen_keys:
            return
        seen_keys.add(key)
        calls.append(
            {
                "call_id": sha256_hex("|".join(key).encode("utf-8"))[:20],
                "relationship_id": rel_val,
                "source_role": role_label,
                "source_device_name": dev_name,
                "phone_number": phone_number or "Unknown",
                "contact_name": contact_name or "",
                "call_type": norm_type,
                "call_timestamp": call_ts or accepted_at,
                "duration_seconds": int(duration_sec or 0),
                "accepted_at": accepted_at,
            }
        )

    def _ingest_db_rows(rows: list[sqlite3.Row], role_label: str) -> None:
        for r in rows:
            dev_name = r["source_device_name"] or r["source_device_id"]
            extra = _parse_monitor_extra(r["monitor_extra_json"])
            batch = extra.get("call_logs_batch")
            if isinstance(batch, list) and batch:
                for b in batch:
                    if isinstance(b, dict):
                        _append_call_row(
                            role_label=role_label,
                            rel_val=r["relationship_id"],
                            dev_name=dev_name,
                            accepted_at=r["accepted_at"],
                            dedup_key=str(b.get("dedup_key") or ""),
                            phone_number=str(b.get("phone_number") or ""),
                            contact_name=str(b.get("contact_name") or ""),
                            ctype=str(b.get("call_type") or "INCOMING"),
                            call_ts=int(b.get("call_timestamp") or r["monitor_captured_at"] or r["accepted_at"]),
                            duration_sec=int(b.get("duration_seconds") or 0),
                        )
            elif r["monitor_call_number"] or r["monitor_title"] or r["monitor_body"]:
                num = r["monitor_call_number"] or r["monitor_body"] or "Unknown"
                cname = r["monitor_call_contact_name"] or ""
                ctype = r["monitor_call_type"] or "INCOMING"
                cts = r["monitor_captured_at"] or r["accepted_at"]
                cdur = r["monitor_call_duration_seconds"] or 0
                _append_call_row(
                    role_label=role_label,
                    rel_val=r["relationship_id"],
                    dev_name=dev_name,
                    accepted_at=r["accepted_at"],
                    dedup_key=f"{num}|{cts}|{ctype}",
                    phone_number=num,
                    contact_name=cname,
                    ctype=ctype,
                    call_ts=cts,
                    duration_sec=cdur,
                )

    with db_tx() as conn:
        if source_role in ("ALL", "PRIMARY"):
            p_sql = """
                SELECT * FROM (
                    SELECT e.relationship_id, e.source_device_id, e.accepted_at,
                           e.monitor_title, e.monitor_body, e.monitor_captured_at,
                           e.monitor_call_number, e.monitor_call_contact_name, e.monitor_call_type,
                           e.monitor_call_duration_seconds, e.monitor_extra_json,
                           ds.device_name AS source_device_name
                    FROM encrypted_events e
                    LEFT JOIN devices ds ON ds.device_id = e.source_device_id
                    WHERE e.payload_type = 'CALL_LOG' AND e.expires_at > ? {rel_e}

                    UNION ALL

                    SELECT m.relationship_id, m.source_device_id, m.accepted_at,
                           m.monitor_title, m.monitor_body, m.monitor_captured_at,
                           m.monitor_call_number, m.monitor_call_contact_name, m.monitor_call_type,
                           m.monitor_call_duration_seconds, m.monitor_extra_json,
                           ds.device_name AS source_device_name
                    FROM monitor_recent_events m
                    LEFT JOIN devices ds ON ds.device_id = m.source_device_id
                    WHERE m.payload_type = 'CALL_LOG' AND m.expires_at > ? {rel_m}
                )
                ORDER BY accepted_at DESC LIMIT 200
            """
            p_params: list[Any] = [current]
            rel_e = ""
            rel_m = ""
            if rel_filter:
                rel_e = "AND e.relationship_id = ?"
                rel_m = "AND m.relationship_id = ?"
                p_params.append(rel_filter)
            p_params.append(current)
            if rel_filter:
                p_params.append(rel_filter)
            _ingest_db_rows(
                conn.execute(p_sql.format(rel_e=rel_e, rel_m=rel_m), tuple(p_params)).fetchall(),
                "PRIMARY",
            )

        if source_role in ("ALL", "SECONDARY"):
            s_sql = """
                SELECT s.relationship_id, s.source_device_id, s.accepted_at,
                       s.monitor_title, s.monitor_body, s.monitor_captured_at,
                       s.monitor_call_number, s.monitor_call_contact_name, s.monitor_call_type,
                       s.monitor_call_duration_seconds, s.monitor_extra_json,
                       ds.device_name AS source_device_name
                FROM secondary_shared_events s
                LEFT JOIN devices ds ON ds.device_id = s.source_device_id
                WHERE s.payload_type = 'CALL_LOG' AND s.expires_at > ?
            """
            s_params: list[Any] = [current]
            if rel_filter:
                s_sql += " AND s.relationship_id = ?"
                s_params.append(rel_filter)
            s_sql += " ORDER BY s.accepted_at DESC LIMIT 200"
            _ingest_db_rows(conn.execute(s_sql, tuple(s_params)).fetchall(), "SECONDARY")

    if call_type != "ALL":
        calls = [c for c in calls if c["call_type"] == call_type]

    search = q.strip().lower()
    if search:
        calls = [
            c
            for c in calls
            if search in c["phone_number"].lower()
            or search in c["contact_name"].lower()
            or search in c["source_device_name"].lower()
            or search in c["call_type"].lower()
        ]

    calls.sort(key=lambda c: c["call_timestamp"], reverse=True)
    return {"calls": calls[:limit], "server_time": current}


def _enrich_monitor_catalog(
    conn: sqlite3.Connection,
    relationship_id: str,
    role: Literal["PRIMARY", "SECONDARY"],
    current: int,
) -> dict[str, Any]:
    if role == "PRIMARY":
        cat_row = conn.execute(
            "SELECT item_count, updated_at, refresh_requested_at, monitor_items_json FROM remote_media_catalog WHERE relationship_id = ?",
            (relationship_id,),
        ).fetchone()
        req_rows = conn.execute(
            "SELECT media_id, status, error_reason, byte_size, updated_at FROM remote_media_requests WHERE relationship_id = ? AND expires_at > ?",
            (relationship_id, current),
        ).fetchall()
    else:
        cat_row = conn.execute(
            "SELECT item_count, updated_at, refresh_requested_at, monitor_items_json FROM secondary_media_catalog WHERE relationship_id = ?",
            (relationship_id,),
        ).fetchone()
        req_rows = conn.execute(
            "SELECT media_id, status, error_reason, byte_size, updated_at FROM secondary_media_requests WHERE relationship_id = ? AND expires_at > ?",
            (relationship_id, current),
        ).fetchall()

    mon_rows = conn.execute(
        """
        SELECT media_id, mime_type, file_name, media_type, byte_size, blob_path, updated_at
        FROM monitor_media_blobs
        WHERE relationship_id = ? AND device_role = ? AND expires_at > ?
        """,
        (relationship_id, role, current),
    ).fetchall()

    cached_by_id: dict[str, sqlite3.Row] = {}
    for mr in mon_rows:
        bp = mr["blob_path"]
        if bp and Path(bp).exists():
            cached_by_id[mr["media_id"]] = mr

    req_by_id = {rr["media_id"]: rr for rr in req_rows}

    raw_items: list[dict[str, Any]] = []
    if cat_row and cat_row["monitor_items_json"]:
        try:
            parsed = json.loads(cat_row["monitor_items_json"])
            if isinstance(parsed, list):
                raw_items = [x for x in parsed if isinstance(x, dict)]
        except Exception:
            raw_items = []

    seen_ids: set[str] = set()
    enriched: list[dict[str, Any]] = []
    for it in raw_items:
        mid = str(it.get("media_id") or "")
        if not mid:
            continue
        seen_ids.add(mid)
        cached = cached_by_id.get(mid)
        req_row = req_by_id.get(mid)
        if cached is not None:
            fetch_status = "READY"
            err_reason = None
            srv_bytes = cached["byte_size"]
        elif req_row is not None and req_row["status"] in ("PENDING", "FAILED"):
            fetch_status = req_row["status"]
            err_reason = req_row["error_reason"]
            srv_bytes = req_row["byte_size"] or 0
        else:
            fetch_status = "AVAILABLE_ON_DEVICE"
            err_reason = None
            srv_bytes = 0
        enriched.append(
            {
                "media_id": mid,
                "file_name": it.get("file_name") or f"media_{mid}",
                "mime_type": it.get("mime_type") or "application/octet-stream",
                "media_type": it.get("media_type") or "IMAGE",
                "size_bytes": int(it.get("size_bytes") or 0),
                "taken_at_epoch_ms": int(it.get("taken_at_epoch_ms") or 0),
                "width": int(it.get("width") or 0),
                "height": int(it.get("height") or 0),
                "duration_ms": int(it.get("duration_ms") or 0),
                "thumbnail_b64": it.get("thumbnail_b64") or "",
                "downloadable": cached is not None,
                "fetch_status": fetch_status,
                "error_reason": err_reason,
                "server_byte_size": srv_bytes,
            }
        )

    # Also expose any cached monitor blobs whose catalog hasn't refreshed yet
    for mid, mr in cached_by_id.items():
        if mid not in seen_ids:
            enriched.append(
                {
                    "media_id": mid,
                    "file_name": mr["file_name"] or f"media_{mid}",
                    "mime_type": mr["mime_type"] or "application/octet-stream",
                    "media_type": mr["media_type"] or "IMAGE",
                    "size_bytes": int(mr["byte_size"] or 0),
                    "taken_at_epoch_ms": int(mr["updated_at"] or 0),
                    "width": 0,
                    "height": 0,
                    "duration_ms": 0,
                    "thumbnail_b64": "",
                    "downloadable": True,
                    "fetch_status": "READY",
                    "error_reason": None,
                    "server_byte_size": int(mr["byte_size"] or 0),
                }
            )

    return {
        "relationship_id": relationship_id,
        "role": role,
        "item_count": cat_row["item_count"] if cat_row else len(enriched),
        "updated_at": cat_row["updated_at"] if cat_row else 0,
        "refresh_pending": bool(cat_row and cat_row["refresh_requested_at"]),
        "cached_count": len(cached_by_id),
        "items": enriched,
        "server_time": current,
    }


@app.get("/v1/monitor/media/catalog")
async def monitor_media_catalog(
    request: Request,
    relationship_id: str = Query(...),
    role: Literal["PRIMARY", "SECONDARY"] = Query(default="PRIMARY"),
):
    monitor_auth.validate_request(request)
    current = now_ms()
    with db_tx() as conn:
        rel = conn.execute(
            "SELECT relationship_id FROM device_relationships WHERE relationship_id = ?",
            (relationship_id,),
        ).fetchone()
        if not rel:
            raise RelayError(404, "INVALID_DESTINATION", "Relationship not found")
        return _enrich_monitor_catalog(conn, relationship_id, role, current)


@app.post("/v1/monitor/media/refresh")
async def monitor_refresh_media(req: MonitorMediaRefreshBody, request: Request):
    monitor_auth.validate_request(request)
    current = now_ms()
    with db_tx() as conn:
        rel = conn.execute(
            "SELECT primary_device_id, secondary_device_id, status FROM device_relationships WHERE relationship_id = ?",
            (req.relationship_id,),
        ).fetchone()
        if not rel:
            raise RelayError(404, "INVALID_DESTINATION", "Relationship not found")
        if rel["status"] != "ACTIVE":
            raise RelayError(403, "REVOKED_PAIRING", "Relationship is not active")

        table = "remote_media_catalog" if req.role == "PRIMARY" else "secondary_media_catalog"
        existing = conn.execute(
            f"SELECT relationship_id FROM {table} WHERE relationship_id = ?",
            (req.relationship_id,),
        ).fetchone()
        if existing:
            conn.execute(
                f"UPDATE {table} SET refresh_requested_at = ? WHERE relationship_id = ?",
                (current, req.relationship_id),
            )
        else:
            conn.execute(
                f"""
                INSERT INTO {table} (
                    relationship_id, key_epoch, item_count, ciphertext, nonce, authentication_tag,
                    ciphertext_hash, updated_at, refresh_requested_at
                ) VALUES (?, 1, 0, '', '', '', '', 0, ?)
                """,
                (req.relationship_id, current),
            )

    await ws_hub.push_media_frame_to_role(req.relationship_id, req.role, "MEDIA_CATALOG_REFRESH")
    log = record_traffic_event(
        direction=f"SERVER -> {req.role}",
        method_or_type="POST /v1/monitor/media/refresh",
        status="REFRESH_REQUESTED",
        summary=f"Server requested {req.role.lower()} gallery refresh",
        device_role=req.role,
        relationship_id=req.relationship_id,
        payload_type="MEDIA_CATALOG",
        ts=current,
    )
    await monitor_hub.broadcast({"type": "TRAFFIC", "log": log, "timestamp": current})
    return {"status": "REFRESH_REQUESTED", "relationship_id": req.relationship_id, "role": req.role, "server_time": current}


@app.post("/v1/monitor/media/request")
async def monitor_request_media(req: MonitorMediaRequestBody, request: Request):
    monitor_auth.validate_request(request)
    current = now_ms()
    expires_at = current + MEDIA_TTL_MS

    with db_tx() as conn:
        rel = conn.execute(
            "SELECT primary_device_id, secondary_device_id, status FROM device_relationships WHERE relationship_id = ?",
            (req.relationship_id,),
        ).fetchone()
        if not rel:
            raise RelayError(404, "INVALID_DESTINATION", "Relationship not found")

        cached = conn.execute(
            """
            SELECT mime_type, file_name, byte_size, blob_path, expires_at
            FROM monitor_media_blobs
            WHERE relationship_id = ? AND device_role = ? AND media_id = ?
            """,
            (req.relationship_id, req.role, req.media_id),
        ).fetchone()
        if cached and cached["expires_at"] > current and cached["blob_path"] and Path(cached["blob_path"]).exists():
            return {
                "relationship_id": req.relationship_id,
                "role": req.role,
                "media_id": req.media_id,
                "status": "READY",
                "mime_type": cached["mime_type"],
                "file_name": cached["file_name"],
                "byte_size": cached["byte_size"],
            }

        if rel["status"] != "ACTIVE":
            raise RelayError(403, "REVOKED_PAIRING", "Relationship revoked and media not cached")

        req_table = "remote_media_requests" if req.role == "PRIMARY" else "secondary_media_requests"
        if req.role == "PRIMARY":
            conn.execute(
                """
                INSERT INTO remote_media_requests (
                    relationship_id, media_id, requested_at, updated_at, status,
                    mime_type, file_name, nonce, authentication_tag, ciphertext_sha256,
                    key_epoch, byte_size, error_reason, blob_path, expires_at
                ) VALUES (?, ?, ?, ?, 'PENDING', NULL, NULL, NULL, NULL, NULL, 1, 0, NULL, NULL, ?)
                ON CONFLICT(relationship_id, media_id) DO UPDATE SET
                    requested_at=excluded.requested_at,
                    updated_at=excluded.updated_at,
                    status='PENDING',
                    error_reason=NULL,
                    expires_at=excluded.expires_at
                """,
                (req.relationship_id, req.media_id, current, current, expires_at),
            )
        else:
            conn.execute(
                """
                INSERT INTO secondary_media_requests (
                    relationship_id, media_id, requested_at, updated_at, status,
                    mime_type, file_name, byte_size, error_reason, expires_at
                ) VALUES (?, ?, ?, ?, 'PENDING', NULL, NULL, 0, NULL, ?)
                ON CONFLICT(relationship_id, media_id) DO UPDATE SET
                    requested_at=excluded.requested_at,
                    updated_at=excluded.updated_at,
                    status='PENDING',
                    error_reason=NULL,
                    expires_at=excluded.expires_at
                """,
                (req.relationship_id, req.media_id, current, current, expires_at),
            )

    await ws_hub.push_media_frame_to_role(req.relationship_id, req.role, "MEDIA_FETCH_REQUEST", event_id=req.media_id)
    log = record_traffic_event(
        direction=f"SERVER -> {req.role}",
        method_or_type="POST /v1/monitor/media/request",
        status="PENDING",
        summary=f"Server requested media {req.media_id[:16]} from {req.role.lower()}",
        device_role=req.role,
        relationship_id=req.relationship_id,
        event_id=req.media_id,
        payload_type="MEDIA_FETCH",
        ts=current,
    )
    await monitor_hub.broadcast({"type": "TRAFFIC", "log": log, "timestamp": current})
    await monitor_hub.broadcast(
        {
            "type": "MEDIA_STATUS",
            "relationship_id": req.relationship_id,
            "device_role": req.role,
            "media_id": req.media_id,
            "status": "PENDING",
            "timestamp": current,
        }
    )
    return {
        "relationship_id": req.relationship_id,
        "role": req.role,
        "media_id": req.media_id,
        "status": "PENDING",
    }


@app.get("/v1/monitor/media/status/{media_id}")
async def monitor_media_status(
    media_id: str,
    request: Request,
    relationship_id: str = Query(...),
    role: Literal["PRIMARY", "SECONDARY"] = Query(default="PRIMARY"),
):
    monitor_auth.validate_request(request)
    current = now_ms()
    with db_tx() as conn:
        cached = conn.execute(
            """
            SELECT mime_type, file_name, byte_size, blob_path, expires_at
            FROM monitor_media_blobs
            WHERE relationship_id = ? AND device_role = ? AND media_id = ?
            """,
            (relationship_id, role, media_id),
        ).fetchone()
        if cached and cached["expires_at"] > current and cached["blob_path"] and Path(cached["blob_path"]).exists():
            return {
                "relationship_id": relationship_id,
                "role": role,
                "media_id": media_id,
                "status": "READY",
                "mime_type": cached["mime_type"],
                "file_name": cached["file_name"],
                "byte_size": cached["byte_size"],
                "error_reason": None,
            }
        req_table = "remote_media_requests" if role == "PRIMARY" else "secondary_media_requests"
        row = conn.execute(
            f"SELECT status, mime_type, file_name, byte_size, error_reason FROM {req_table} WHERE relationship_id = ? AND media_id = ?",
            (relationship_id, media_id),
        ).fetchone()

    if not row:
        return {"relationship_id": relationship_id, "role": role, "media_id": media_id, "status": "AVAILABLE_ON_DEVICE", "byte_size": 0}
    return {
        "relationship_id": relationship_id,
        "role": role,
        "media_id": media_id,
        "status": row["status"],
        "mime_type": row["mime_type"],
        "file_name": row["file_name"],
        "byte_size": row["byte_size"],
        "error_reason": row["error_reason"],
    }


@app.get("/v1/monitor/media/download/{media_id}")
async def monitor_download_media(
    media_id: str,
    request: Request,
    relationship_id: str = Query(...),
    role: Literal["PRIMARY", "SECONDARY"] = Query(default="PRIMARY"),
    disposition: Literal["inline", "attachment"] = Query(default="attachment"),
):
    monitor_auth.validate_request(request)
    current = now_ms()
    with db_tx() as conn:
        row = conn.execute(
            """
            SELECT mime_type, file_name, blob_path, expires_at
            FROM monitor_media_blobs
            WHERE relationship_id = ? AND device_role = ? AND media_id = ?
            """,
            (relationship_id, role, media_id),
        ).fetchone()

    if not row or not row["blob_path"]:
        raise RelayError(404, "INVALID_EVENT", "Media has not been uploaded to server cache yet")
    if row["expires_at"] <= current:
        raise RelayError(410, "EXPIRED_EVENT", "Cached media expired")
    blob_file = Path(row["blob_path"])
    if not blob_file.exists():
        raise RelayError(404, "INVALID_EVENT", "Media file missing on server")

    safe_name = (row["file_name"] or f"media_{media_id}").replace('"', "_").encode("ascii", "replace").decode("ascii")
    mime_type = (row["mime_type"] or "application/octet-stream").strip()
    return FileResponse(
        path=str(blob_file),
        media_type=mime_type,
        headers={
            "Content-Disposition": f'{disposition}; filename="{safe_name}"',
            "Cache-Control": "no-store",
            "X-Media-Name": safe_name,
        },
    )


@app.get("/v1/monitor/locations")
async def monitor_locations(
    request: Request,
    relationship_id: str | None = Query(default=None),
):
    monitor_auth.validate_request(request)
    current = now_ms()
    rel_filter = relationship_id.strip() if relationship_id else None
    with db_tx() as conn:
        sql = """
            SELECT l.relationship_id, l.device_id, l.device_role, l.latitude, l.longitude,
                   l.accuracy_meters, l.speed_mps, l.bearing_deg, l.altitude_meters,
                   l.provider, l.captured_at, l.updated_at, d.device_name
            FROM device_locations l
            LEFT JOIN devices d ON d.device_id = l.device_id
            WHERE l.expires_at > ?
        """
        params: list[Any] = [current]
        if rel_filter:
            sql += " AND l.relationship_id = ?"
            params.append(rel_filter)
        sql += " ORDER BY l.updated_at DESC LIMIT 20"
        rows = conn.execute(sql, tuple(params)).fetchall()

    return {
        "locations": [dict(r) for r in rows],
        "server_time": current,
    }


@app.get("/v1/monitor/traffic")
async def monitor_traffic(request: Request, limit: int = Query(default=150, ge=1, le=300)):
    monitor_auth.validate_request(request)
    with db_tx() as conn:
        rows = conn.execute(
            """
            SELECT id, timestamp, direction, method_or_type, device_id, device_name, device_role,
                   relationship_id, event_id, sequence_number, payload_type, status, summary
            FROM traffic_logs
            ORDER BY id DESC
            LIMIT ?
            """,
            (limit,),
        ).fetchall()
    return {"logs": [dict(r) for r in rows], "server_time": now_ms()}


@app.websocket("/v1/monitor/ws")
async def monitor_websocket(websocket: WebSocket):
    ticket = websocket.query_params.get("ticket", "")
    if not monitor_auth.consume_ws_ticket(ticket):
        await websocket.close(code=4401, reason="Invalid or expired monitor WS ticket")
        return
    await websocket.accept()
    monitor_hub.register(websocket)
    try:
        while True:
            try:
                raw_text = await asyncio.wait_for(websocket.receive_text(), timeout=35.0)
            except asyncio.TimeoutError:
                try:
                    await websocket.send_text(json.dumps({"type": "PING", "timestamp": now_ms()}))
                    raw_text = await asyncio.wait_for(websocket.receive_text(), timeout=15.0)
                except (asyncio.TimeoutError, WebSocketDisconnect, Exception):
                    try:
                        await websocket.close(code=1001, reason="Monitor heartbeat timeout")
                    except Exception:
                        pass
                    break
            try:
                frame = json.loads(raw_text)
            except json.JSONDecodeError:
                continue
            if frame.get("type") == "PING":
                await websocket.send_text(json.dumps({"type": "PONG", "timestamp": now_ms()}))
    except WebSocketDisconnect:
        pass
    finally:
        monitor_hub.unregister(websocket)


MONITOR_HTML = r"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<title>PhoneBridge — Live Relay Studio</title>
<style>
  :root {
    --bg: #f5f5f7;
    --bg-elevated: #ffffff;
    --bg-subtle: #ededf0;
    --bg-hover: #e5e5ea;
    --bezel: #1c1c1e;
    --bezel-ring: rgba(0, 0, 0, 0.14);
    --screen-bg: #ffffff;
    --screen-subtle: #f5f5f7;
    --border: rgba(0, 0, 0, 0.08);
    --border-strong: rgba(0, 0, 0, 0.16);
    --text: #1d1d1f;
    --text-secondary: #6e6e73;
    --text-tertiary: #8e8e93;
    --pill-bg: #1d1d1f;
    --pill-fg: #ffffff;
    --ok: #248a3d;
    --ok-soft: rgba(36, 138, 61, 0.12);
    --warn: #b25000;
    --warn-soft: rgba(178, 80, 0, 0.12);
    --err: #c9342b;
    --err-soft: rgba(201, 52, 43, 0.12);
    --shadow-sm: 0 1px 2px rgba(0, 0, 0, 0.04);
    --shadow-md: 0 10px 30px rgba(0, 0, 0, 0.06);
    --shadow-phone: 0 24px 60px rgba(0, 0, 0, 0.12), 0 4px 14px rgba(0, 0, 0, 0.06);
    --sans: -apple-system, BlinkMacSystemFont, "SF Pro Display", "SF Pro Text", "Helvetica Neue", Arial, sans-serif;
    --mono: ui-monospace, "SF Mono", Menlo, Monaco, Consolas, monospace;
  }

  @media (prefers-color-scheme: dark) {
    :root:not([data-theme="light"]) {
      --bg: #000000;
      --bg-elevated: #141416;
      --bg-subtle: #1c1c1f;
      --bg-hover: #26262a;
      --bezel: #0d0d0f;
      --bezel-ring: rgba(255, 255, 255, 0.16);
      --screen-bg: #111113;
      --screen-subtle: #1b1b1e;
      --border: rgba(255, 255, 255, 0.10);
      --border-strong: rgba(255, 255, 255, 0.20);
      --text: #f5f5f7;
      --text-secondary: #a1a1a6;
      --text-tertiary: #6e6e73;
      --pill-bg: #f5f5f7;
      --pill-fg: #000000;
      --ok: #30d158;
      --ok-soft: rgba(48, 209, 88, 0.15);
      --warn: #ff9f0a;
      --warn-soft: rgba(255, 159, 10, 0.15);
      --err: #ff453a;
      --err-soft: rgba(255, 69, 58, 0.15);
      --shadow-sm: 0 1px 2px rgba(0, 0, 0, 0.35);
      --shadow-md: 0 14px 36px rgba(0, 0, 0, 0.45);
      --shadow-phone: 0 28px 64px rgba(0, 0, 0, 0.7), 0 0 0 1px rgba(255, 255, 255, 0.08);
    }
  }

  :root[data-theme="dark"] {
    --bg: #000000;
    --bg-elevated: #141416;
    --bg-subtle: #1c1c1f;
    --bg-hover: #26262a;
    --bezel: #0d0d0f;
    --bezel-ring: rgba(255, 255, 255, 0.16);
    --screen-bg: #111113;
    --screen-subtle: #1b1b1e;
    --border: rgba(255, 255, 255, 0.10);
    --border-strong: rgba(255, 255, 255, 0.20);
    --text: #f5f5f7;
    --text-secondary: #a1a1a6;
    --text-tertiary: #6e6e73;
    --pill-bg: #f5f5f7;
    --pill-fg: #000000;
    --ok: #30d158;
    --ok-soft: rgba(48, 209, 88, 0.15);
    --warn: #ff9f0a;
    --warn-soft: rgba(255, 159, 10, 0.15);
    --err: #ff453a;
    --err-soft: rgba(255, 69, 58, 0.15);
    --shadow-sm: 0 1px 2px rgba(0, 0, 0, 0.35);
    --shadow-md: 0 14px 36px rgba(0, 0, 0, 0.45);
    --shadow-phone: 0 28px 64px rgba(0, 0, 0, 0.7), 0 0 0 1px rgba(255, 255, 255, 0.08);
  }

  * { box-sizing: border-box; }
  html, body {
    margin: 0;
    padding: 0;
    background: var(--bg);
    color: var(--text);
    font-family: var(--sans);
    -webkit-font-smoothing: antialiased;
    -moz-osx-font-smoothing: grayscale;
    line-height: 1.45;
  }
  .hidden { display: none !important; }
  .mono {
    font-family: var(--mono);
    font-variant-numeric: tabular-nums;
  }

  /* Scrollbars */
  ::-webkit-scrollbar { width: 6px; height: 6px; }
  ::-webkit-scrollbar-track { background: transparent; }
  ::-webkit-scrollbar-thumb { background: var(--border-strong); border-radius: 999px; }

  /* Controls */
  button, select, input {
    font-family: inherit;
    color: var(--text);
  }
  button {
    cursor: pointer;
    border: 1px solid transparent;
    border-radius: 999px;
    font-weight: 500;
    font-size: 13px;
    padding: 7px 14px;
    background: transparent;
    transition: background 0.16s ease, opacity 0.16s ease, transform 0.12s ease, border-color 0.16s ease;
    display: inline-flex;
    align-items: center;
    justify-content: center;
    gap: 6px;
    white-space: nowrap;
  }
  button:active { transform: scale(0.98); }
  button:disabled { opacity: 0.45; cursor: not-allowed; transform: none; }
  button.btn-solid {
    background: var(--pill-bg);
    color: var(--pill-fg);
    font-weight: 600;
  }
  button.btn-solid:hover:not(:disabled) { opacity: 0.88; }
  button.btn-ghost {
    background: var(--bg-subtle);
    color: var(--text);
    border-color: var(--border);
  }
  button.btn-ghost:hover:not(:disabled) { background: var(--bg-hover); }
  button.btn-sm {
    padding: 5px 10px;
    font-size: 11.5px;
  }

  input[type="password"], input[type="search"], input[type="text"], select {
    background: var(--bg-subtle);
    border: 1px solid var(--border);
    border-radius: 12px;
    padding: 9px 12px;
    font-size: 13.5px;
    outline: none;
    transition: border-color 0.16s ease, background 0.16s ease;
  }
  input:focus, select:focus {
    border-color: var(--text-secondary);
    background: var(--bg-elevated);
  }

  /* Auth Lock View */
  .auth-wrap {
    min-height: 100vh;
    display: grid;
    place-items: center;
    padding: 24px;
  }
  .auth-card {
    width: 100%;
    max-width: 400px;
    background: var(--bg-elevated);
    border: 1px solid var(--border);
    border-radius: 24px;
    padding: 32px 28px;
    box-shadow: var(--shadow-md);
    text-align: center;
  }
  .auth-mark {
    width: 52px;
    height: 52px;
    margin: 0 auto 18px;
    border-radius: 16px;
    background: var(--pill-bg);
    color: var(--pill-fg);
    display: grid;
    place-items: center;
    font-size: 20px;
    font-weight: 700;
    letter-spacing: -0.04em;
  }
  .auth-card h1 {
    margin: 0 0 8px;
    font-size: 22px;
    font-weight: 600;
    letter-spacing: -0.02em;
  }
  .auth-card p {
    margin: 0 0 24px;
    font-size: 13.5px;
    color: var(--text-secondary);
  }
  .auth-field {
    text-align: left;
    margin-bottom: 16px;
  }
  .auth-field label {
    display: block;
    font-size: 12px;
    font-weight: 600;
    color: var(--text-secondary);
    margin-bottom: 6px;
  }
  .auth-field input {
    width: 100%;
    padding: 12px 14px;
  }
  .auth-submit {
    width: 100%;
    padding: 12px 18px;
    font-size: 14px;
    border-radius: 12px;
  }
  .error-banner {
    margin-top: 14px;
    padding: 10px 12px;
    border-radius: 12px;
    background: var(--err-soft);
    color: var(--err);
    font-size: 12.5px;
    text-align: left;
  }

  /* Topbar */
  .topbar {
    position: sticky;
    top: 0;
    z-index: 30;
    backdrop-filter: blur(18px);
    -webkit-backdrop-filter: blur(18px);
    background: color-mix(in srgb, var(--bg-elevated) 84%, transparent);
    border-bottom: 1px solid var(--border);
  }
  .topbar-inner {
    max-width: 1440px;
    margin: 0 auto;
    padding: 12px 24px;
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    justify-content: space-between;
    gap: 12px;
  }
  .brand-group {
    display: flex;
    align-items: center;
    gap: 12px;
    flex-wrap: wrap;
  }
  .brand-title {
    font-size: 16px;
    font-weight: 600;
    letter-spacing: -0.02em;
  }
  .live-pill {
    display: inline-flex;
    align-items: center;
    gap: 7px;
    padding: 4px 11px;
    border-radius: 999px;
    background: var(--bg-subtle);
    border: 1px solid var(--border);
    font-size: 12px;
    font-weight: 500;
    color: var(--text-secondary);
  }
  .dot {
    width: 7px;
    height: 7px;
    border-radius: 50%;
    background: var(--text-tertiary);
    flex-shrink: 0;
  }
  .dot.online { background: var(--ok); box-shadow: 0 0 0 3px var(--ok-soft); }
  .dot.warn { background: var(--warn); box-shadow: 0 0 0 3px var(--warn-soft); }
  .dot.err { background: var(--err); box-shadow: 0 0 0 3px var(--err-soft); }

  .top-actions {
    display: flex;
    align-items: center;
    gap: 8px;
    flex-wrap: wrap;
  }
  .rel-select {
    min-width: 220px;
    max-width: 320px;
    border-radius: 999px;
    padding: 6px 14px;
    font-size: 12.5px;
    font-weight: 500;
  }
  .seg-group {
    display: inline-flex;
    padding: 3px;
    border-radius: 999px;
    background: var(--bg-subtle);
    border: 1px solid var(--border);
    gap: 2px;
  }
  .seg-btn {
    border-radius: 999px;
    padding: 5px 12px;
    font-size: 12px;
    font-weight: 500;
    color: var(--text-secondary);
    border: none;
  }
  .seg-btn.active {
    background: var(--bg-elevated);
    color: var(--text);
    box-shadow: var(--shadow-sm);
    font-weight: 600;
  }

  /* Main Container */
  .container {
    max-width: 1440px;
    margin: 0 auto;
    padding: 20px 24px 56px;
    display: flex;
    flex-direction: column;
    gap: 22px;
  }

  /* KPI Strip */
  .kpi-grid {
    display: grid;
    grid-template-columns: repeat(4, minmax(0, 1fr));
    gap: 12px;
  }
  @media (max-width: 900px) {
    .kpi-grid { grid-template-columns: repeat(2, minmax(0, 1fr)); }
  }
  .kpi-card {
    background: var(--bg-elevated);
    border: 1px solid var(--border);
    border-radius: 18px;
    padding: 15px 18px;
    display: flex;
    align-items: baseline;
    justify-content: space-between;
    gap: 12px;
    box-shadow: var(--shadow-sm);
  }
  .kpi-label {
    font-size: 12px;
    font-weight: 500;
    color: var(--text-secondary);
  }
  .kpi-sub {
    font-size: 11px;
    color: var(--text-tertiary);
    margin-top: 2px;
  }
  .kpi-val {
    font-size: 24px;
    font-weight: 600;
    letter-spacing: -0.03em;
    font-variant-numeric: tabular-nums;
  }

  /* Emulated Devices Stage */
  .stage-header {
    display: flex;
    align-items: center;
    justify-content: space-between;
    flex-wrap: wrap;
    gap: 10px;
  }
  .stage-title {
    font-size: 15px;
    font-weight: 600;
    letter-spacing: -0.015em;
  }
  .stage-sub {
    font-size: 12.5px;
    color: var(--text-secondary);
  }
  .devices-stage {
    display: grid;
    grid-template-columns: repeat(2, minmax(0, 1fr));
    gap: 24px;
    align-items: start;
  }
  @media (max-width: 1020px) {
    .devices-stage { grid-template-columns: 1fr; }
  }

  /* Emulated Device Hardware Frame (Apple Monochrome) */
  .phone-shell {
    background: var(--bezel);
    border-radius: 44px;
    padding: 11px;
    box-shadow: var(--shadow-phone);
    border: 1px solid var(--bezel-ring);
    position: relative;
  }
  .phone-screen {
    background: var(--screen-bg);
    border-radius: 34px;
    overflow: hidden;
    display: flex;
    flex-direction: column;
    height: 610px;
    border: 1px solid var(--border);
  }
  .phone-statusbar {
    padding: 11px 22px 6px;
    display: flex;
    align-items: center;
    justify-content: space-between;
    font-size: 11.5px;
    font-weight: 600;
    color: var(--text);
    position: relative;
    flex-shrink: 0;
  }
  .dynamic-island {
    width: 96px;
    height: 24px;
    background: #000000;
    border-radius: 999px;
    display: flex;
    align-items: center;
    justify-content: flex-end;
    padding-right: 8px;
    border: 1px solid rgba(255, 255, 255, 0.10);
  }
  .island-lens {
    width: 8px;
    height: 8px;
    border-radius: 50%;
    background: #1c1c22;
    box-shadow: inset 0 0 2px rgba(255, 255, 255, 0.2);
  }
  .phone-head {
    padding: 8px 18px 12px;
    border-bottom: 1px solid var(--border);
    display: flex;
    flex-direction: column;
    gap: 10px;
    flex-shrink: 0;
    background: var(--screen-bg);
  }
  .phone-identity {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 10px;
  }
  .phone-name {
    font-size: 17px;
    font-weight: 600;
    letter-spacing: -0.02em;
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }
  .phone-sub {
    font-size: 11.5px;
    color: var(--text-secondary);
    display: flex;
    align-items: center;
    gap: 6px;
    margin-top: 1px;
  }
  .role-pill {
    font-size: 10px;
    font-weight: 700;
    letter-spacing: 0.06em;
    padding: 3px 8px;
    border-radius: 999px;
    border: 1px solid var(--border-strong);
    color: var(--text);
    background: var(--screen-subtle);
    flex-shrink: 0;
  }
  .phone-tabs-row {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 8px;
  }
  .phone-seg {
    flex: 1;
    display: grid;
    grid-template-columns: repeat(3, 1fr);
    padding: 3px;
    border-radius: 11px;
    background: var(--screen-subtle);
    border: 1px solid var(--border);
    gap: 2px;
  }
  .phone-seg button {
    border-radius: 8px;
    padding: 6px 8px;
    font-size: 12px;
    font-weight: 500;
    color: var(--text-secondary);
    border: none;
  }
  .phone-seg button.active {
    background: var(--bg-elevated);
    color: var(--text);
    font-weight: 600;
    box-shadow: var(--shadow-sm);
  }
  .phone-viewport {
    flex: 1;
    overflow-y: auto;
    padding: 12px 14px 18px;
    background: var(--screen-subtle);
  }
  .phone-homebar {
    height: 18px;
    display: grid;
    place-items: center;
    background: var(--screen-subtle);
    flex-shrink: 0;
  }
  .phone-homebar::after {
    content: "";
    width: 112px;
    height: 4px;
    border-radius: 999px;
    background: var(--border-strong);
  }

  /* In-Phone Notification Cards */
  .p-stack {
    display: flex;
    flex-direction: column;
    gap: 9px;
  }
  .p-notif {
    background: var(--bg-elevated);
    border: 1px solid var(--border);
    border-radius: 16px;
    padding: 11px 13px;
    display: flex;
    flex-direction: column;
    gap: 4px;
    box-shadow: var(--shadow-sm);
  }
  .p-notif-top {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 8px;
    font-size: 11px;
    color: var(--text-secondary);
  }
  .p-notif-app {
    font-weight: 600;
    color: var(--text-secondary);
    text-transform: uppercase;
    letter-spacing: 0.03em;
    font-size: 10.5px;
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }
  .p-notif-title {
    font-size: 13.5px;
    font-weight: 600;
    color: var(--text);
    word-break: break-word;
  }
  .p-notif-body {
    font-size: 12.5px;
    color: var(--text-secondary);
    white-space: pre-wrap;
    word-break: break-word;
    line-height: 1.38;
  }
  .p-notif-foot {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 6px;
    margin-top: 3px;
    font-size: 10.5px;
    color: var(--text-tertiary);
  }

  /* In-Phone Calls List */
  .p-call {
    background: var(--bg-elevated);
    border: 1px solid var(--border);
    border-radius: 14px;
    padding: 10px 12px;
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 10px;
  }
  .p-call-main {
    min-width: 0;
  }
  .p-call-name {
    font-size: 13.5px;
    font-weight: 600;
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }
  .p-call-name.missed { color: var(--err); }
  .p-call-sub {
    font-size: 11.5px;
    color: var(--text-secondary);
    margin-top: 1px;
  }
  .p-call-right {
    text-align: right;
    flex-shrink: 0;
  }

  /* In-Phone Gallery Grid */
  .gallery-bar {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 8px;
    margin-bottom: 10px;
  }
  .gallery-bar-info {
    font-size: 11.5px;
    color: var(--text-secondary);
  }
  .media-grid {
    display: grid;
    grid-template-columns: repeat(3, minmax(0, 1fr));
    gap: 8px;
  }
  .media-tile {
    position: relative;
    aspect-ratio: 1 / 1;
    border-radius: 12px;
    overflow: hidden;
    background: var(--bg-elevated);
    border: 1px solid var(--border);
    cursor: pointer;
    display: flex;
    align-items: center;
    justify-content: center;
  }
  .media-tile img {
    width: 100%;
    height: 100%;
    object-fit: cover;
    display: block;
    transition: transform 0.2s ease;
  }
  .media-tile:hover img { transform: scale(1.04); }
  .media-fallback {
    font-size: 11px;
    color: var(--text-tertiary);
    padding: 6px;
    text-align: center;
    word-break: break-all;
  }
  .media-badge-top {
    position: absolute;
    top: 6px;
    right: 6px;
    padding: 2px 6px;
    border-radius: 999px;
    font-size: 9.5px;
    font-weight: 600;
    background: rgba(0, 0, 0, 0.72);
    color: #ffffff;
    backdrop-filter: blur(6px);
  }
  .media-badge-top.ready { background: rgba(29, 29, 31, 0.85); border: 1px solid rgba(255, 255, 255, 0.28); }
  .media-badge-top.pending { background: rgba(178, 80, 0, 0.88); }
  .media-badge-top.failed { background: rgba(201, 52, 43, 0.88); }
  .media-badge-kind {
    position: absolute;
    top: 6px;
    left: 6px;
    padding: 2px 6px;
    border-radius: 999px;
    font-size: 9.5px;
    font-weight: 600;
    background: rgba(0, 0, 0, 0.68);
    color: #ffffff;
  }
  .media-tile-foot {
    position: absolute;
    left: 0;
    right: 0;
    bottom: 0;
    padding: 18px 7px 6px;
    background: linear-gradient(to top, rgba(0, 0, 0, 0.78), transparent);
    color: #ffffff;
    font-size: 10px;
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 4px;
  }
  .media-tile-name {
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }

  /* Badges */
  .badge {
    display: inline-flex;
    align-items: center;
    gap: 4px;
    padding: 2px 8px;
    border-radius: 999px;
    font-size: 10.5px;
    font-weight: 600;
    border: 1px solid var(--border);
    background: var(--bg-subtle);
    color: var(--text-secondary);
  }
  .badge.solid {
    background: var(--pill-bg);
    color: var(--pill-fg);
    border-color: transparent;
  }
  .badge.ok {
    background: var(--ok-soft);
    color: var(--ok);
    border-color: transparent;
  }
  .badge.warn {
    background: var(--warn-soft);
    color: var(--warn);
    border-color: transparent;
  }
  .badge.err {
    background: var(--err-soft);
    color: var(--err);
    border-color: transparent;
  }

  /* Unified Console Panel */
  .console-panel {
    background: var(--bg-elevated);
    border: 1px solid var(--border);
    border-radius: 22px;
    overflow: hidden;
    box-shadow: var(--shadow-sm);
  }
  .console-top {
    padding: 14px 18px;
    border-bottom: 1px solid var(--border);
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    justify-content: space-between;
    gap: 12px;
  }
  .console-filters {
    padding: 10px 18px;
    border-bottom: 1px solid var(--border);
    background: var(--bg-subtle);
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    justify-content: space-between;
    gap: 10px;
  }
  .pill-row {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    gap: 6px;
  }
  .filter-pill {
    padding: 5px 12px;
    border-radius: 999px;
    font-size: 12px;
    font-weight: 500;
    border: 1px solid var(--border);
    background: var(--bg-elevated);
    color: var(--text-secondary);
  }
  .filter-pill.active {
    background: var(--pill-bg);
    color: var(--pill-fg);
    border-color: transparent;
    font-weight: 600;
  }
  .console-search {
    min-width: 240px;
    flex: 1;
    max-width: 340px;
    padding: 7px 12px;
    font-size: 12.5px;
    border-radius: 999px;
    background: var(--bg-elevated);
  }
  .console-body {
    max-height: 560px;
    overflow-y: auto;
  }

  /* Tables & Rows */
  .activity-row {
    padding: 13px 18px;
    border-bottom: 1px solid var(--border);
    display: flex;
    flex-direction: column;
    gap: 6px;
  }
  .activity-row:last-child { border-bottom: none; }
  .activity-head {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    justify-content: space-between;
    gap: 8px;
  }
  .activity-title {
    font-size: 14px;
    font-weight: 600;
  }
  .activity-body {
    font-size: 13px;
    color: var(--text-secondary);
    white-space: pre-wrap;
    word-break: break-word;
  }

  table.mono-table {
    width: 100%;
    border-collapse: collapse;
    font-size: 12.5px;
  }
  table.mono-table th {
    text-align: left;
    padding: 10px 16px;
    font-size: 11px;
    font-weight: 600;
    text-transform: uppercase;
    letter-spacing: 0.04em;
    color: var(--text-secondary);
    border-bottom: 1px solid var(--border);
    background: var(--bg-elevated);
    position: sticky;
    top: 0;
    z-index: 2;
  }
  table.mono-table td {
    padding: 10px 16px;
    border-bottom: 1px solid var(--border);
    vertical-align: middle;
  }
  table.mono-table tr:last-child td { border-bottom: none; }
  table.mono-table tr:hover td { background: var(--bg-subtle); }

  .vault-thumb {
    width: 42px;
    height: 42px;
    border-radius: 8px;
    object-fit: cover;
    background: var(--bg-subtle);
    border: 1px solid var(--border);
    display: inline-block;
    vertical-align: middle;
  }

  .wire-row {
    padding: 9px 18px;
    border-bottom: 1px solid var(--border);
    display: grid;
    grid-template-columns: 92px 175px 150px 1fr auto;
    gap: 10px;
    align-items: center;
    font-size: 12px;
  }
  @media (max-width: 900px) {
    .wire-row {
      grid-template-columns: 1fr;
      gap: 4px;
    }
  }
  .wire-row:last-child { border-bottom: none; }

  .empty-state {
    padding: 44px 20px;
    text-align: center;
    color: var(--text-tertiary);
    font-size: 13px;
  }

  /* Modal Lightbox */
  .modal-backdrop {
    position: fixed;
    inset: 0;
    z-index: 60;
    background: rgba(0, 0, 0, 0.72);
    backdrop-filter: blur(10px);
    -webkit-backdrop-filter: blur(10px);
    display: grid;
    place-items: center;
    padding: 20px;
  }
  .modal-card {
    width: 100%;
    max-width: 780px;
    max-height: 90vh;
    background: var(--bg-elevated);
    border: 1px solid var(--border-strong);
    border-radius: 24px;
    overflow: hidden;
    display: flex;
    flex-direction: column;
    box-shadow: 0 30px 90px rgba(0, 0, 0, 0.45);
  }
  .modal-head {
    padding: 14px 18px;
    border-bottom: 1px solid var(--border);
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 12px;
  }
  .modal-title {
    font-size: 14.5px;
    font-weight: 600;
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }
  .modal-stage {
    flex: 1;
    min-height: 260px;
    max-height: 62vh;
    background: #000000;
    display: grid;
    place-items: center;
    overflow: hidden;
    position: relative;
  }
  .modal-stage img, .modal-stage video {
    max-width: 100%;
    max-height: 62vh;
    object-fit: contain;
    display: block;
  }
  .modal-placeholder {
    color: #d1d1d6;
    text-align: center;
    padding: 28px;
    max-width: 380px;
    display: flex;
    flex-direction: column;
    align-items: center;
    gap: 12px;
    font-size: 13px;
  }
  .modal-foot {
    padding: 14px 18px;
    border-top: 1px solid var(--border);
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    justify-content: space-between;
    gap: 12px;
  }
  .modal-meta {
    font-size: 12px;
    color: var(--text-secondary);
  }
</style>
</head>
<body>
  <section id="authView" class="auth-wrap">
    <div class="auth-card">
      <div class="auth-mark">PB</div>
      <h1 id="authHeading">PhoneBridge Studio</h1>
      <p id="authSubtitle">Checking server lock configuration...</p>
      <form id="authForm">
        <div class="auth-field">
          <label for="passcodeInput" id="passcodeLabel">Monitor Passcode</label>
          <input id="passcodeInput" type="password" minlength="4" maxlength="128" autocomplete="current-password" required placeholder="Enter passcode" />
        </div>
        <button type="submit" class="btn-solid auth-submit" id="authSubmitBtn">Unlock Studio</button>
      </form>
      <div id="authError" class="error-banner hidden"></div>
    </div>
  </section>

  <section id="appView" class="hidden">
    <header class="topbar">
      <div class="topbar-inner">
        <div class="brand-group">
          <span class="brand-title">PhoneBridge</span>
          <span class="live-pill">
            <span id="wsDot" class="dot"></span>
            <span id="wsLabel">Connecting</span>
          </span>
          <select id="relSelect" class="rel-select" aria-label="Active connection"></select>
        </div>

        <div class="top-actions">
          <div class="seg-group" id="themeSwitch" role="group" aria-label="Theme">
            <button type="button" class="seg-btn active" data-theme-choice="auto">Auto</button>
            <button type="button" class="seg-btn" data-theme-choice="light">Light</button>
            <button type="button" class="seg-btn" data-theme-choice="dark">Dark</button>
          </div>
          <button id="refreshBtn" class="btn-ghost" type="button">Refresh</button>
          <button id="logoutBtn" class="btn-ghost" type="button">Lock</button>
        </div>
      </div>
    </header>

    <main class="container">
      <section class="kpi-grid">
        <div class="kpi-card">
          <div>
            <div class="kpi-label">Connections</div>
            <div class="kpi-sub" id="kpiSocketsSub">0 live sockets</div>
          </div>
          <div class="kpi-val" id="kpiRels">0</div>
        </div>
        <div class="kpi-card">
          <div>
            <div class="kpi-label">Notifications</div>
            <div class="kpi-sub" id="kpiDeliveredSub">0 delivered · 0 replies</div>
          </div>
          <div class="kpi-val" id="kpiNotifs">0</div>
        </div>
        <div class="kpi-card">
          <div>
            <div class="kpi-label">Call Logs</div>
            <div class="kpi-sub">Primary &amp; Secondary</div>
          </div>
          <div class="kpi-val" id="kpiCalls">0</div>
        </div>
        <div class="kpi-card">
          <div>
            <div class="kpi-label">Cached Media</div>
            <div class="kpi-sub" id="kpiStorageSub">Ready for instant download</div>
          </div>
          <div class="kpi-val" id="kpiMedia">0</div>
        </div>
      </section>

      <section>
        <div class="stage-header" style="margin-bottom: 14px;">
          <div>
            <div class="stage-title">Emulated Paired Devices</div>
            <div class="stage-sub" id="stageRelLabel">Select or pair a connection to inspect both devices in real time.</div>
          </div>
        </div>

        <div class="devices-stage">
          <!-- Emulated Primary Device -->
          <div class="phone-shell">
            <div class="phone-screen">
              <div class="phone-statusbar">
                <span class="mono phone-clock">--:--</span>
                <div class="dynamic-island"><span class="island-lens"></span></div>
                <span class="mono" id="primaryWsState">OFFLINE</span>
              </div>
              <div class="phone-head">
                <div class="phone-identity">
                  <div style="min-width:0;">
                    <div class="phone-name" id="primaryDeviceName">Primary Phone</div>
                    <div class="phone-sub">
                      <span class="dot" id="primaryOnlineDot"></span>
                      <span id="primarySubText">Waiting for paired primary device</span>
                    </div>
                  </div>
                  <span class="role-pill">PRIMARY</span>
                </div>
                <div class="phone-tabs-row">
                  <div class="phone-seg" id="primaryPhoneTabs">
                    <button type="button" class="active" data-ptab="notifications">Notifications</button>
                    <button type="button" data-ptab="calls">Calls</button>
                    <button type="button" data-ptab="gallery">Gallery</button>
                  </div>
                </div>
              </div>
              <div class="phone-viewport" id="primaryViewport"></div>
              <div class="phone-homebar"></div>
            </div>
          </div>

          <!-- Emulated Secondary Device -->
          <div class="phone-shell">
            <div class="phone-screen">
              <div class="phone-statusbar">
                <span class="mono phone-clock">--:--</span>
                <div class="dynamic-island"><span class="island-lens"></span></div>
                <span class="mono" id="secondaryWsState">OFFLINE</span>
              </div>
              <div class="phone-head">
                <div class="phone-identity">
                  <div style="min-width:0;">
                    <div class="phone-name" id="secondaryDeviceName">Secondary Phone</div>
                    <div class="phone-sub">
                      <span class="dot" id="secondaryOnlineDot"></span>
                      <span id="secondarySubText">Waiting for paired secondary device</span>
                    </div>
                  </div>
                  <span class="role-pill">SECONDARY</span>
                </div>
                <div class="phone-tabs-row">
                  <div class="phone-seg" id="secondaryPhoneTabs">
                    <button type="button" class="active" data-stab="notifications">Notifications</button>
                    <button type="button" data-stab="calls">Calls</button>
                    <button type="button" data-stab="gallery">Gallery</button>
                  </div>
                </div>
              </div>
              <div class="phone-viewport" id="secondaryViewport"></div>
              <div class="phone-homebar"></div>
            </div>
          </div>
        </div>
      </section>

      <!-- Unified Server Console -->
      <section class="console-panel">
        <div class="console-top">
          <div class="seg-group" id="consoleTabs">
            <button type="button" class="seg-btn active" data-ctab="activity">Live Activity</button>
            <button type="button" class="seg-btn" data-ctab="calls">Call Logs</button>
            <button type="button" class="seg-btn" data-ctab="vault">Media Vault</button>
            <button type="button" class="seg-btn" data-ctab="wire">Wire Logs</button>
          </div>
          <span class="stage-sub mono" id="consoleCountLabel">0 items</span>
        </div>

        <div class="console-filters">
          <div class="pill-row" id="consoleSubFilters"></div>
          <input id="consoleSearch" class="console-search" type="search" placeholder="Filter events, contacts, numbers, media, logs..." />
        </div>

        <div class="console-body" id="consoleBody"></div>
      </section>
    </main>
  </section>

  <!-- Media Preview & Download Modal -->
  <div id="mediaModal" class="modal-backdrop hidden" role="dialog" aria-modal="true">
    <div class="modal-card">
      <div class="modal-head">
        <div style="min-width:0; display:flex; align-items:center; gap:8px;">
          <span class="badge solid" id="modalRoleBadge">PRIMARY</span>
          <span class="modal-title" id="modalTitle">Media Preview</span>
        </div>
        <button type="button" class="btn-ghost btn-sm" id="modalCloseBtn">Close</button>
      </div>
      <div class="modal-stage" id="modalStage"></div>
      <div class="modal-foot">
        <div class="modal-meta mono" id="modalMeta">-</div>
        <div style="display:flex; align-items:center; gap:8px;">
          <button type="button" class="btn-ghost btn-sm hidden" id="modalRetryBtn">Request From Phone</button>
          <button type="button" class="btn-solid btn-sm" id="modalDownloadBtn">Download Original</button>
        </div>
      </div>
    </div>
  </div>

<script>
(() => {
  const state = {
    token: null,
    configured: false,
    overview: null,
    selectedRelId: '',
    feedItems: [],
    callLogs: [],
    locations: { PRIMARY: null, SECONDARY: null },
    mediaCatalog: { PRIMARY: { items: [], cached_count: 0, item_count: 0 }, SECONDARY: { items: [], cached_count: 0, item_count: 0 } },
    trafficLogs: [],
    phoneTab: { PRIMARY: 'notifications', SECONDARY: 'notifications' },
    consoleTab: 'activity',
    activityRole: 'ALL',
    activityType: 'ALL',
    callRole: 'ALL',
    callType: 'ALL',
    vaultRole: 'ALL',
    vaultOnlyReady: false,
    search: '',
    ws: null,
    reconnectTimer: null,
    pingTimer: null,
    modalItem: null,
    modalRole: null,
    modalBlobUrl: null,
    mediaPollTimers: {},
  };

  const authView = document.getElementById('authView');
  const appView = document.getElementById('appView');
  const authHeading = document.getElementById('authHeading');
  const authSubtitle = document.getElementById('authSubtitle');
  const passcodeLabel = document.getElementById('passcodeLabel');
  const passcodeInput = document.getElementById('passcodeInput');
  const authSubmitBtn = document.getElementById('authSubmitBtn');
  const authError = document.getElementById('authError');
  const authForm = document.getElementById('authForm');

  const wsDot = document.getElementById('wsDot');
  const wsLabel = document.getElementById('wsLabel');
  const relSelect = document.getElementById('relSelect');
  const themeSwitch = document.getElementById('themeSwitch');
  const refreshBtn = document.getElementById('refreshBtn');
  const logoutBtn = document.getElementById('logoutBtn');

  const kpiRels = document.getElementById('kpiRels');
  const kpiSocketsSub = document.getElementById('kpiSocketsSub');
  const kpiNotifs = document.getElementById('kpiNotifs');
  const kpiDeliveredSub = document.getElementById('kpiDeliveredSub');
  const kpiCalls = document.getElementById('kpiCalls');
  const kpiMedia = document.getElementById('kpiMedia');
  const kpiStorageSub = document.getElementById('kpiStorageSub');
  const stageRelLabel = document.getElementById('stageRelLabel');

  const primaryDeviceName = document.getElementById('primaryDeviceName');
  const primaryOnlineDot = document.getElementById('primaryOnlineDot');
  const primarySubText = document.getElementById('primarySubText');
  const primaryWsState = document.getElementById('primaryWsState');
  const primaryPhoneTabs = document.getElementById('primaryPhoneTabs');
  const primaryViewport = document.getElementById('primaryViewport');

  const secondaryDeviceName = document.getElementById('secondaryDeviceName');
  const secondaryOnlineDot = document.getElementById('secondaryOnlineDot');
  const secondarySubText = document.getElementById('secondarySubText');
  const secondaryWsState = document.getElementById('secondaryWsState');
  const secondaryPhoneTabs = document.getElementById('secondaryPhoneTabs');
  const secondaryViewport = document.getElementById('secondaryViewport');

  const consoleTabs = document.getElementById('consoleTabs');
  const consoleSubFilters = document.getElementById('consoleSubFilters');
  const consoleSearch = document.getElementById('consoleSearch');
  const consoleCountLabel = document.getElementById('consoleCountLabel');
  const consoleBody = document.getElementById('consoleBody');

  const mediaModal = document.getElementById('mediaModal');
  const modalRoleBadge = document.getElementById('modalRoleBadge');
  const modalTitle = document.getElementById('modalTitle');
  const modalStage = document.getElementById('modalStage');
  const modalMeta = document.getElementById('modalMeta');
  const modalCloseBtn = document.getElementById('modalCloseBtn');
  const modalRetryBtn = document.getElementById('modalRetryBtn');
  const modalDownloadBtn = document.getElementById('modalDownloadBtn');

  function el(tag, className, text) {
    const node = document.createElement(tag);
    if (className) node.className = className;
    if (text !== undefined && text !== null) node.textContent = String(text);
    return node;
  }

  function fmtClock(ms) {
    if (!ms) return '--:--';
    return new Date(ms).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });
  }

  function fmtTimeSec(ms) {
    if (!ms) return '-';
    return new Date(ms).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', second: '2-digit' });
  }

  function fmtDateTime(ms) {
    if (!ms) return '-';
    return new Date(ms).toLocaleString([], { month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit' });
  }

  function fmtDuration(sec) {
    const s = Math.max(0, Number(sec || 0));
    const m = Math.floor(s / 60);
    const r = s % 60;
    return m > 0 ? (m + 'm ' + r + 's') : (r + 's');
  }

  function fmtBytes(bytes) {
    const b = Number(bytes || 0);
    if (b <= 0) return '0 B';
    if (b < 1024) return b + ' B';
    if (b < 1048576) return (b / 1024).toFixed(1) + ' KB';
    return (b / 1048576).toFixed(2) + ' MB';
  }

  function thumbSrc(raw) {
    if (!raw) return '';
    return raw.startsWith('data:') ? raw : ('data:image/jpeg;base64,' + raw);
  }

  function updateClocks() {
    const nowText = new Date().toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });
    for (const c of document.querySelectorAll('.phone-clock')) c.textContent = nowText;
  }
  updateClocks();
  setInterval(updateClocks, 15000);

  // Theme management
  function applyTheme(choice) {
    const val = (choice === 'light' || choice === 'dark') ? choice : 'auto';
    if (val === 'auto') {
      document.documentElement.removeAttribute('data-theme');
    } else {
      document.documentElement.setAttribute('data-theme', val);
    }
    try { localStorage.setItem('pb_monitor_theme', val); } catch (_) {}
    for (const btn of themeSwitch.querySelectorAll('button')) {
      btn.classList.toggle('active', btn.dataset.themeChoice === val);
    }
  }
  try {
    applyTheme(localStorage.getItem('pb_monitor_theme') || 'auto');
  } catch (_) { applyTheme('auto'); }

  themeSwitch.addEventListener('click', (ev) => {
    const btn = ev.target.closest('button[data-theme-choice]');
    if (!btn) return;
    applyTheme(btn.dataset.themeChoice);
  });

  function showAuthError(msg) {
    if (!msg) {
      authError.classList.add('hidden');
      authError.textContent = '';
      return;
    }
    authError.textContent = msg;
    authError.classList.remove('hidden');
  }

  async function apiFetch(url, options = {}) {
    const headers = Object.assign({}, options.headers || {});
    if (state.token) headers['Authorization'] = 'Bearer ' + state.token;
    const resp = await fetch(url, Object.assign({}, options, { headers }));
    if (resp.status === 401 && state.token) {
      lockSession('Session expired. Enter passcode to unlock.');
      throw new Error('Unauthorized');
    }
    return resp;
  }

  async function initAuthStatus() {
    showAuthError('');
    try {
      const resp = await fetch('/v1/monitor/auth/status');
      const data = await resp.json();
      state.configured = Boolean(data.configured);
      if (state.configured) {
        authHeading.textContent = 'Unlock PhoneBridge';
        authSubtitle.textContent = 'Enter your monitor passcode to inspect both paired phones, media, calls, and live logs.';
        passcodeLabel.textContent = 'Monitor Passcode';
        authSubmitBtn.textContent = 'Unlock Studio';
      } else {
        authHeading.textContent = 'Set Up Monitor Passcode';
        authSubtitle.textContent = 'Create a passcode to protect remote access to your connected devices and media.';
        passcodeLabel.textContent = 'Create Passcode';
        authSubmitBtn.textContent = 'Save Passcode & Open';
      }
    } catch (_) {
      showAuthError('Unable to reach relay server.');
    }
  }

  authForm.addEventListener('submit', async (ev) => {
    ev.preventDefault();
    showAuthError('');
    const passcode = passcodeInput.value;
    if (!passcode || passcode.length < 4) {
      showAuthError('Passcode must be at least 4 characters.');
      return;
    }
    const endpoint = state.configured ? '/v1/monitor/auth/login' : '/v1/monitor/auth/setup';
    try {
      const resp = await fetch(endpoint, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ passcode }),
      });
      const body = await resp.json();
      if (!resp.ok) {
        if (resp.status === 409) await initAuthStatus();
        showAuthError(body.message || 'Authentication failed.');
        return;
      }
      state.token = body.token;
      state.configured = true;
      passcodeInput.value = '';
      authView.classList.add('hidden');
      appView.classList.remove('hidden');
      await refreshAll();
      connectWs();
    } catch (_) {
      showAuthError('Network error communicating with relay.');
    }
  });

  function clearMediaTimers() {
    for (const k of Object.keys(state.mediaPollTimers)) {
      clearInterval(state.mediaPollTimers[k]);
      delete state.mediaPollTimers[k];
    }
  }

  function lockSession(msg) {
    state.token = null;
    clearMediaTimers();
    closeModal();
    if (state.ws) { try { state.ws.close(); } catch (_) {} state.ws = null; }
    if (state.reconnectTimer) { clearTimeout(state.reconnectTimer); state.reconnectTimer = null; }
    if (state.pingTimer) { clearInterval(state.pingTimer); state.pingTimer = null; }
    appView.classList.add('hidden');
    authView.classList.remove('hidden');
    initAuthStatus().then(() => { if (msg) showAuthError(msg); });
  }

  logoutBtn.addEventListener('click', async () => {
    try { await apiFetch('/v1/monitor/auth/logout', { method: 'POST' }); } catch (_) {}
    lockSession('');
  });

  refreshBtn.addEventListener('click', () => refreshAll());

  relSelect.addEventListener('change', async () => {
    state.selectedRelId = relSelect.value;
    await Promise.all([loadFeed(), loadCallLogs(), loadAllMediaCatalogs(), loadLocations()]);
    renderAll();
  });

  primaryPhoneTabs.addEventListener('click', (ev) => {
    const btn = ev.target.closest('button[data-ptab]');
    if (!btn) return;
    state.phoneTab.PRIMARY = btn.dataset.ptab;
    for (const b of primaryPhoneTabs.querySelectorAll('button')) b.classList.toggle('active', b === btn);
    renderPhone('PRIMARY');
  });

  secondaryPhoneTabs.addEventListener('click', (ev) => {
    const btn = ev.target.closest('button[data-stab]');
    if (!btn) return;
    state.phoneTab.SECONDARY = btn.dataset.stab;
    for (const b of secondaryPhoneTabs.querySelectorAll('button')) b.classList.toggle('active', b === btn);
    renderPhone('SECONDARY');
  });

  consoleTabs.addEventListener('click', (ev) => {
    const btn = ev.target.closest('button[data-ctab]');
    if (!btn) return;
    state.consoleTab = btn.dataset.ctab;
    for (const b of consoleTabs.querySelectorAll('button')) b.classList.toggle('active', b === btn);
    renderConsoleFilters();
    renderConsole();
  });

  let searchTimer = null;
  consoleSearch.addEventListener('input', () => {
    state.search = consoleSearch.value;
    if (searchTimer) clearTimeout(searchTimer);
    searchTimer = setTimeout(() => {
      renderConsole();
    }, 120);
  });

  async function refreshAll() {
    await loadOverview();
    await Promise.all([loadFeed(), loadCallLogs(), loadTraffic(), loadAllMediaCatalogs(), loadLocations()]);
    renderAll();
  }

  async function loadOverview() {
    const resp = await apiFetch('/v1/monitor/overview');
    if (!resp.ok) return;
    state.overview = await resp.json();
    const rels = state.overview.relationships || [];
    if (!state.selectedRelId || !rels.some(r => r.relationship_id === state.selectedRelId)) {
      const active = rels.find(r => r.status === 'ACTIVE') || rels[0];
      state.selectedRelId = active ? active.relationship_id : '';
    }
    renderOverview();
  }

  async function loadFeed() {
    const params = new URLSearchParams({ limit: '200' });
    if (state.selectedRelId) params.set('relationship_id', state.selectedRelId);
    const resp = await apiFetch('/v1/monitor/feed?' + params.toString());
    if (!resp.ok) return;
    const data = await resp.json();
    state.feedItems = data.items || [];
  }

  async function loadCallLogs() {
    const params = new URLSearchParams({ limit: '250' });
    if (state.selectedRelId) params.set('relationship_id', state.selectedRelId);
    const resp = await apiFetch('/v1/monitor/call-logs?' + params.toString());
    if (!resp.ok) return;
    const data = await resp.json();
    state.callLogs = data.calls || [];
  }

  async function loadTraffic() {
    const resp = await apiFetch('/v1/monitor/traffic?limit=200');
    if (!resp.ok) return;
    const data = await resp.json();
    state.trafficLogs = data.logs || [];
  }

  async function loadMediaCatalog(role) {
    if (!state.selectedRelId) {
      state.mediaCatalog[role] = { items: [], cached_count: 0, item_count: 0 };
      return;
    }
    const params = new URLSearchParams({ relationship_id: state.selectedRelId, role });
    const resp = await apiFetch('/v1/monitor/media/catalog?' + params.toString());
    if (!resp.ok) return;
    state.mediaCatalog[role] = await resp.json();
  }

  async function loadAllMediaCatalogs() {
    await Promise.all([loadMediaCatalog('PRIMARY'), loadMediaCatalog('SECONDARY')]);
  }

  async function loadLocations() {
    state.locations = { PRIMARY: null, SECONDARY: null };
    if (!state.selectedRelId) return;
    const params = new URLSearchParams({ relationship_id: state.selectedRelId });
    const resp = await apiFetch('/v1/monitor/locations?' + params.toString());
    if (!resp.ok) return;
    const data = await resp.json();
    for (const loc of (data.locations || [])) {
      if (loc.device_role === 'PRIMARY' || loc.device_role === 'SECONDARY') {
        state.locations[loc.device_role] = loc;
      }
    }
  }

  function currentRel() {
    const rels = (state.overview && state.overview.relationships) || [];
    return rels.find(r => r.relationship_id === state.selectedRelId) || null;
  }

  function renderOverview() {
    const ov = state.overview;
    if (!ov) return;
    const m = ov.metrics || {};
    const totalNotifs = (m.primary_total || 0) + (m.secondary_archived || 0) + (m.replies_total || 0);
    kpiRels.textContent = m.active_rels ?? 0;
    kpiSocketsSub.textContent = (ov.active_ws_connections ?? 0) + ' live sockets';
    kpiNotifs.textContent = totalNotifs;
    kpiDeliveredSub.textContent = (m.primary_delivered || 0) + ' delivered · ' + (m.replies_total || 0) + ' replies · ' + (m.offloaded_events_total || 0) + ' offloaded';
    kpiMedia.textContent = m.media_cached_count ?? 0;
    if (kpiStorageSub) {
      kpiStorageSub.textContent = fmtBytes((m.db_size_bytes || 0) + (m.media_disk_bytes || 0)) + ' server storage';
    }

    relSelect.replaceChildren();
    const rels = ov.relationships || [];
    if (rels.length === 0) {
      const opt = el('option', '', 'No paired connections yet');
      opt.value = '';
      relSelect.appendChild(opt);
      relSelect.disabled = true;
    } else {
      relSelect.disabled = false;
      for (const r of rels) {
        const opt = el(
          'option',
          '',
          r.primary_name + ' ⇄ ' + r.secondary_name + (r.status === 'ACTIVE' ? '' : ' (' + r.status + ')')
        );
        opt.value = r.relationship_id;
        relSelect.appendChild(opt);
      }
      relSelect.value = state.selectedRelId;
    }

    const rel = currentRel();
    if (!rel) {
      stageRelLabel.textContent = 'Pair Primary and Secondary Android devices to start live mirroring.';
      primaryDeviceName.textContent = 'Primary Phone';
      primaryOnlineDot.className = 'dot';
      primarySubText.textContent = 'Not paired';
      primaryWsState.textContent = 'OFFLINE';
      secondaryDeviceName.textContent = 'Secondary Phone';
      secondaryOnlineDot.className = 'dot';
      secondarySubText.textContent = 'Not paired';
      secondaryWsState.textContent = 'OFFLINE';
    } else {
      stageRelLabel.textContent =
        'Connection ' + rel.relationship_id.slice(0, 8) + ' · Epoch ' + rel.key_epoch + ' · ' + rel.status;
      const fmtLocSuffix = (role) => {
        const loc = state.locations && state.locations[role];
        if (!loc || loc.latitude === null || loc.latitude === undefined) return '';
        return ' · ' + Number(loc.latitude).toFixed(4) + ', ' + Number(loc.longitude).toFixed(4);
      };
      primaryDeviceName.textContent = rel.primary_name;
      primaryOnlineDot.className = 'dot ' + (rel.primary_online ? 'online' : '');
      primarySubText.textContent = (rel.primary_online ? 'Connected via WebSocket' : 'Standby / Polling') + fmtLocSuffix('PRIMARY');
      primaryWsState.textContent = rel.primary_online ? 'LIVE' : 'STANDBY';

      secondaryDeviceName.textContent = rel.secondary_name;
      secondaryOnlineDot.className = 'dot ' + (rel.secondary_online ? 'online' : '');
      secondarySubText.textContent = (rel.secondary_online ? 'Connected via WebSocket' : 'Standby / Polling') + fmtLocSuffix('SECONDARY');
      secondaryWsState.textContent = rel.secondary_online ? 'LIVE' : 'STANDBY';
    }
  }

  function renderAll() {
    renderOverview();
    kpiCalls.textContent = state.callLogs.length;
    renderPhone('PRIMARY');
    renderPhone('SECONDARY');
    renderConsoleFilters();
    renderConsole();
  }

  function itemsForPhone(role) {
    if (role === 'PRIMARY') {
      return state.feedItems.filter(it => it.stream === 'PRIMARY_TO_SECONDARY');
    }
    return state.feedItems.filter(it => it.stream === 'SECONDARY_ARCHIVE' || it.stream === 'SECONDARY_TO_PRIMARY');
  }

  function callsForPhone(role) {
    return state.callLogs.filter(c => c.source_role === role);
  }

  function renderPhone(role) {
    const viewport = role === 'PRIMARY' ? primaryViewport : secondaryViewport;
    const tab = state.phoneTab[role];
    viewport.replaceChildren();

    if (tab === 'notifications') {
      const list = itemsForPhone(role).filter(it => it.payload_type !== 'CALL_LOG');
      if (list.length === 0) {
        viewport.appendChild(el('div', 'empty-state', 'No notifications captured for this device yet.'));
        return;
      }
      const stack = el('div', 'p-stack');
      for (const it of list.slice(0, 80)) {
        const card = el('div', 'p-notif');
        const top = el('div', 'p-notif-top');
        const appLabel = it.source_app_name || it.source_package || it.payload_type || 'Notification';
        top.appendChild(el('span', 'p-notif-app', appLabel));
        top.appendChild(el('span', 'mono', fmtClock(it.captured_at || it.accepted_at)));
        card.appendChild(top);

        card.appendChild(el('div', 'p-notif-title', it.readable ? (it.title || '(No title)') : 'Encrypted Envelope'));
        if (it.readable && it.body) {
          card.appendChild(el('div', 'p-notif-body', it.body));
        } else if (!it.readable) {
          card.appendChild(el('div', 'p-notif-body mono', 'SHA ' + (it.ciphertext_hash || '').slice(0, 18)));
        }
        if (it.calendar_location) {
          card.appendChild(el('div', 'p-notif-foot', 'Location: ' + it.calendar_location));
        }

        const foot = el('div', 'p-notif-foot');
        foot.appendChild(el('span', 'mono', '#' + it.sequence_number + ' · ' + (it.payload_type || 'NOTIFICATION')));
        let statusText = it.status || '';
        let statusCls = 'badge';
        if (it.status === 'DEVICE_RECEIVED' || it.status === 'SENT_ON_PRIMARY') {
          statusText = it.status === 'SENT_ON_PRIMARY' ? 'Sent' : 'Delivered';
          statusCls = 'badge ok';
        } else if (it.stream === 'SECONDARY_TO_PRIMARY') {
          statusText = 'Reply · ' + (it.status || 'PENDING');
          statusCls = 'badge solid';
        } else if (it.status === 'ARCHIVED_SERVER_ONLY') {
          statusText = 'Archived';
        } else {
          statusText = 'Relayed';
          statusCls = 'badge warn';
        }
        foot.appendChild(el('span', statusCls, statusText));
        card.appendChild(foot);
        stack.appendChild(card);
      }
      viewport.appendChild(stack);
    } else if (tab === 'calls') {
      const list = callsForPhone(role);
      if (list.length === 0) {
        viewport.appendChild(el('div', 'empty-state', 'No call logs synced from this device yet.'));
        return;
      }
      const stack = el('div', 'p-stack');
      for (const c of list.slice(0, 100)) {
        const row = el('div', 'p-call');
        const main = el('div', 'p-call-main');
        const nameNode = el('div', 'p-call-name' + (c.call_type === 'MISSED' ? ' missed' : ''), c.contact_name || c.phone_number);
        const subText = (c.contact_name ? c.phone_number + ' · ' : '') + c.call_type + (c.duration_seconds > 0 ? ' · ' + fmtDuration(c.duration_seconds) : '');
        main.appendChild(nameNode);
        main.appendChild(el('div', 'p-call-sub', subText));

        const right = el('div', 'p-call-right');
        right.appendChild(el('div', 'mono', fmtClock(c.call_timestamp)));
        right.appendChild(el('div', 'p-call-sub', fmtDateTime(c.call_timestamp).split(',')[0]));

        row.append(main, right);
        stack.appendChild(row);
      }
      viewport.appendChild(stack);
    } else if (tab === 'gallery') {
      const cat = state.mediaCatalog[role] || { items: [], cached_count: 0, item_count: 0 };
      const bar = el('div', 'gallery-bar');
      bar.appendChild(
        el(
          'span',
          'gallery-bar-info mono',
          cat.items.length + ' items · ' + (cat.cached_count || 0) + ' ready'
        )
      );
      const refBtn = el('button', 'btn-ghost btn-sm', cat.refresh_pending ? 'Refreshing...' : 'Refresh Gallery');
      refBtn.type = 'button';
      refBtn.disabled = !state.selectedRelId;
      refBtn.addEventListener('click', () => triggerMediaRefresh(role, refBtn));
      bar.appendChild(refBtn);
      viewport.appendChild(bar);

      if (!state.selectedRelId) {
        viewport.appendChild(el('div', 'empty-state', 'No active connection selected.'));
        return;
      }
      if (!cat.items || cat.items.length === 0) {
        viewport.appendChild(el('div', 'empty-state', 'No gallery metadata yet. Tap "Refresh Gallery" while the phone is online.'));
        return;
      }

      const grid = el('div', 'media-grid');
      for (const item of cat.items.slice(0, 90)) {
        const tile = el('div', 'media-tile');
        const src = thumbSrc(item.thumbnail_b64);
        if (src) {
          const img = document.createElement('img');
          img.src = src;
          img.alt = item.file_name || 'Media thumbnail';
          tile.appendChild(img);
        } else {
          tile.appendChild(el('div', 'media-fallback', item.file_name || item.media_type));
        }

        if (item.media_type === 'VIDEO') {
          tile.appendChild(el('span', 'media-badge-kind', 'VIDEO'));
        }

        let badgeText = 'Fetch';
        let badgeCls = 'media-badge-top';
        if (item.fetch_status === 'READY' && item.downloadable) {
          badgeText = 'Ready';
          badgeCls = 'media-badge-top ready';
        } else if (item.fetch_status === 'PENDING') {
          badgeText = 'Fetching';
          badgeCls = 'media-badge-top pending';
        } else if (item.fetch_status === 'FAILED') {
          badgeText = 'Retry';
          badgeCls = 'media-badge-top failed';
        }
        tile.appendChild(el('span', badgeCls, badgeText));

        const foot = el('div', 'media-tile-foot');
        foot.appendChild(el('span', 'media-tile-name', item.file_name));
        foot.appendChild(el('span', 'mono', fmtBytes(item.size_bytes)));
        tile.appendChild(foot);

        tile.addEventListener('click', () => openMediaItem(role, item));
        grid.appendChild(tile);
      }
      viewport.appendChild(grid);
    }
  }

  async function triggerMediaRefresh(role, btnEl) {
    if (!state.selectedRelId) return;
    if (btnEl) {
      btnEl.disabled = true;
      btnEl.textContent = 'Requesting...';
    }
    try {
      await apiFetch('/v1/monitor/media/refresh', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ relationship_id: state.selectedRelId, role }),
      });
      setTimeout(() => loadMediaCatalog(role).then(() => renderAll()), 1800);
    } finally {
      if (btnEl) {
        btnEl.disabled = false;
        btnEl.textContent = 'Refresh Gallery';
      }
    }
  }

  async function requestMediaFromPhone(role, item) {
    if (!state.selectedRelId) return;
    item.fetch_status = 'PENDING';
    renderPhone(role);
    if (state.consoleTab === 'vault') renderConsole();

    const resp = await apiFetch('/v1/monitor/media/request', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ relationship_id: state.selectedRelId, role, media_id: item.media_id }),
    });
    if (!resp.ok) return;
    const data = await resp.json();
    if (data.status === 'READY') {
      await loadMediaCatalog(role);
      renderAll();
      if (state.modalItem && state.modalItem.media_id === item.media_id && state.modalRole === role) {
        const updated = (state.mediaCatalog[role].items || []).find(x => x.media_id === item.media_id) || item;
        await renderModalContent(role, updated);
      }
      return;
    }

    const pollKey = role + ':' + item.media_id;
    if (state.mediaPollTimers[pollKey]) clearInterval(state.mediaPollTimers[pollKey]);
    let tries = 0;
    state.mediaPollTimers[pollKey] = setInterval(async () => {
      tries += 1;
      if (tries > 45 || !state.token) {
        clearInterval(state.mediaPollTimers[pollKey]);
        delete state.mediaPollTimers[pollKey];
        return;
      }
      const stResp = await apiFetch(
        '/v1/monitor/media/status/' + encodeURIComponent(item.media_id) +
        '?relationship_id=' + encodeURIComponent(state.selectedRelId) +
        '&role=' + encodeURIComponent(role)
      );
      if (!stResp.ok) return;
      const st = await stResp.json();
      if (st.status === 'READY' || st.status === 'FAILED') {
        clearInterval(state.mediaPollTimers[pollKey]);
        delete state.mediaPollTimers[pollKey];
        await loadMediaCatalog(role);
        await loadOverview();
        renderAll();
        if (state.modalItem && state.modalItem.media_id === item.media_id && state.modalRole === role) {
          const updated = (state.mediaCatalog[role].items || []).find(x => x.media_id === item.media_id) || item;
          await renderModalContent(role, updated);
        }
      }
    }, 1500);
  }

  async function fetchAuthBlobUrl(role, mediaId, disposition) {
    const url =
      '/v1/monitor/media/download/' + encodeURIComponent(mediaId) +
      '?relationship_id=' + encodeURIComponent(state.selectedRelId) +
      '&role=' + encodeURIComponent(role) +
      '&disposition=' + encodeURIComponent(disposition);
    const resp = await apiFetch(url);
    if (!resp.ok) throw new Error('Download failed (' + resp.status + ')');
    const blob = await resp.blob();
    return URL.createObjectURL(blob);
  }

  async function triggerOriginalDownload(role, item) {
    if (!item.downloadable && item.fetch_status !== 'READY') {
      await openMediaItem(role, item);
      return;
    }
    const blobUrl = await fetchAuthBlobUrl(role, item.media_id, 'attachment');
    const a = document.createElement('a');
    a.href = blobUrl;
    a.download = item.file_name || ('media_' + item.media_id);
    document.body.appendChild(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(blobUrl), 10000);
  }

  function closeModal() {
    mediaModal.classList.add('hidden');
    modalStage.replaceChildren();
    if (state.modalBlobUrl) {
      URL.revokeObjectURL(state.modalBlobUrl);
      state.modalBlobUrl = null;
    }
    state.modalItem = null;
    state.modalRole = null;
  }
  modalCloseBtn.addEventListener('click', closeModal);
  mediaModal.addEventListener('click', (ev) => {
    if (ev.target === mediaModal) closeModal();
  });

  async function openMediaItem(role, item) {
    state.modalRole = role;
    state.modalItem = item;
    mediaModal.classList.remove('hidden');
    await renderModalContent(role, item);
    if (!item.downloadable && item.fetch_status !== 'READY' && item.fetch_status !== 'PENDING') {
      await requestMediaFromPhone(role, item);
      await renderModalContent(role, item);
    }
  }

  async function renderModalContent(role, item) {
    modalRoleBadge.textContent = role;
    modalTitle.textContent = item.file_name || item.media_id;
    modalMeta.textContent =
      (item.media_type || 'MEDIA') + ' · ' + fmtBytes(item.server_byte_size || item.size_bytes) +
      (item.width && item.height ? (' · ' + item.width + '×' + item.height) : '') +
      ' · ' + fmtDateTime(item.taken_at_epoch_ms);

    if (state.modalBlobUrl) {
      URL.revokeObjectURL(state.modalBlobUrl);
      state.modalBlobUrl = null;
    }
    modalStage.replaceChildren();

    if (item.downloadable || item.fetch_status === 'READY') {
      modalRetryBtn.classList.add('hidden');
      modalDownloadBtn.disabled = false;
      modalDownloadBtn.textContent = 'Download Original';
      modalDownloadBtn.onclick = () => triggerOriginalDownload(role, item);

      const loading = el('div', 'modal-placeholder', 'Decrypting preview from server cache...');
      modalStage.appendChild(loading);
      try {
        const blobUrl = await fetchAuthBlobUrl(role, item.media_id, 'inline');
        state.modalBlobUrl = blobUrl;
        modalStage.replaceChildren();
        if ((item.mime_type || '').startsWith('video/') || item.media_type === 'VIDEO') {
          const vid = document.createElement('video');
          vid.src = blobUrl;
          vid.controls = true;
          vid.autoplay = false;
          modalStage.appendChild(vid);
        } else {
          const img = document.createElement('img');
          img.src = blobUrl;
          img.alt = item.file_name || 'Media preview';
          modalStage.appendChild(img);
        }
      } catch (err) {
        modalStage.replaceChildren(el('div', 'modal-placeholder', 'Preview unavailable: ' + err.message));
      }
    } else {
      modalDownloadBtn.disabled = true;
      modalDownloadBtn.textContent = item.fetch_status === 'PENDING' ? 'Fetching from phone...' : 'Waiting for upload';
      modalRetryBtn.classList.remove('hidden');
      modalRetryBtn.textContent = item.fetch_status === 'PENDING' ? 'Re-request Upload' : 'Fetch From Phone';
      modalRetryBtn.onclick = () => requestMediaFromPhone(role, item);

      const box = el('div', 'modal-placeholder');
      const previewThumb = thumbSrc(item.thumbnail_b64);
      if (previewThumb) {
        const tImg = document.createElement('img');
        tImg.src = previewThumb;
        tImg.style.maxHeight = '180px';
        tImg.style.borderRadius = '12px';
        tImg.style.opacity = '0.65';
        box.appendChild(tImg);
      }
      const msg =
        item.fetch_status === 'PENDING'
          ? 'Requested original media from ' + role.toLowerCase() + ' phone. Waiting for device upload...'
          : (item.fetch_status === 'FAILED'
            ? ('Upload failed: ' + (item.error_reason || 'Device offline or permission denied'))
            : 'Original file resides on the phone. Tap "Fetch From Phone" to upload and download.');
      box.appendChild(el('div', '', msg));
      modalStage.appendChild(box);
    }
  }

  // Console Filters & Rendering
  function renderConsoleFilters() {
    consoleSubFilters.replaceChildren();
    const addPill = (label, active, onClick) => {
      const b = el('button', 'filter-pill' + (active ? ' active' : ''), label);
      b.type = 'button';
      b.addEventListener('click', onClick);
      consoleSubFilters.appendChild(b);
    };

    if (state.consoleTab === 'activity') {
      addPill('All Devices', state.activityRole === 'ALL', () => { state.activityRole = 'ALL'; renderConsoleFilters(); renderConsole(); });
      addPill('Primary', state.activityRole === 'PRIMARY', () => { state.activityRole = 'PRIMARY'; renderConsoleFilters(); renderConsole(); });
      addPill('Secondary', state.activityRole === 'SECONDARY', () => { state.activityRole = 'SECONDARY'; renderConsoleFilters(); renderConsole(); });
      addPill('All Types', state.activityType === 'ALL', () => { state.activityType = 'ALL'; renderConsoleFilters(); renderConsole(); });
      addPill('Notifications', state.activityType === 'NOTIFICATION', () => { state.activityType = 'NOTIFICATION'; renderConsoleFilters(); renderConsole(); });
      addPill('Call Events', state.activityType === 'CALL_LOG', () => { state.activityType = 'CALL_LOG'; renderConsoleFilters(); renderConsole(); });
      addPill('Calendar', state.activityType === 'CALENDAR_EVENT', () => { state.activityType = 'CALENDAR_EVENT'; renderConsoleFilters(); renderConsole(); });
      addPill('Replies', state.activityType === 'REPLY_COMMAND', () => { state.activityType = 'REPLY_COMMAND'; renderConsoleFilters(); renderConsole(); });
    } else if (state.consoleTab === 'calls') {
      addPill('Both Devices', state.callRole === 'ALL', () => { state.callRole = 'ALL'; renderConsoleFilters(); renderConsole(); });
      addPill('Primary', state.callRole === 'PRIMARY', () => { state.callRole = 'PRIMARY'; renderConsoleFilters(); renderConsole(); });
      addPill('Secondary', state.callRole === 'SECONDARY', () => { state.callRole = 'SECONDARY'; renderConsoleFilters(); renderConsole(); });
      addPill('All Calls', state.callType === 'ALL', () => { state.callType = 'ALL'; renderConsoleFilters(); renderConsole(); });
      addPill('Incoming', state.callType === 'INCOMING', () => { state.callType = 'INCOMING'; renderConsoleFilters(); renderConsole(); });
      addPill('Outgoing', state.callType === 'OUTGOING', () => { state.callType = 'OUTGOING'; renderConsoleFilters(); renderConsole(); });
      addPill('Missed', state.callType === 'MISSED', () => { state.callType = 'MISSED'; renderConsoleFilters(); renderConsole(); });
    } else if (state.consoleTab === 'vault') {
      addPill('Both Devices', state.vaultRole === 'ALL', () => { state.vaultRole = 'ALL'; renderConsoleFilters(); renderConsole(); });
      addPill('Primary Media', state.vaultRole === 'PRIMARY', () => { state.vaultRole = 'PRIMARY'; renderConsoleFilters(); renderConsole(); });
      addPill('Secondary Media', state.vaultRole === 'SECONDARY', () => { state.vaultRole = 'SECONDARY'; renderConsoleFilters(); renderConsole(); });
      addPill('Ready Only', state.vaultOnlyReady, () => { state.vaultOnlyReady = !state.vaultOnlyReady; renderConsoleFilters(); renderConsole(); });
    } else if (state.consoleTab === 'wire') {
      addPill('Live Relay Stream (' + state.trafficLogs.length + ')', true, () => {});
    }
  }

  function renderConsole() {
    consoleBody.replaceChildren();
    const q = state.search.trim().toLowerCase();

    if (state.consoleTab === 'activity') {
      const items = state.feedItems.filter(it => {
        if (state.activityRole !== 'ALL' && it.source_role !== state.activityRole) return false;
        if (state.activityType !== 'ALL' && it.payload_type !== state.activityType) return false;
        if (!q) return true;
        return (
          (it.title || '').toLowerCase().includes(q) ||
          (it.body || '').toLowerCase().includes(q) ||
          (it.source_app_name || '').toLowerCase().includes(q) ||
          (it.source_package || '').toLowerCase().includes(q) ||
          (it.source_device_name || '').toLowerCase().includes(q) ||
          (it.call_number || '').toLowerCase().includes(q) ||
          (it.call_contact_name || '').toLowerCase().includes(q)
        );
      });
      consoleCountLabel.textContent = items.length + ' event' + (items.length === 1 ? '' : 's');
      if (items.length === 0) {
        consoleBody.appendChild(el('div', 'empty-state', 'No matching live events found.'));
        return;
      }
      for (const it of items) {
        const row = el('div', 'activity-row');
        const head = el('div', 'activity-head');
        const left = el('div', 'pill-row');
        left.appendChild(el('span', 'badge solid', it.source_role || 'DEVICE'));
        left.appendChild(el('span', 'badge', (it.source_device_name || 'Device') + ' · #' + it.sequence_number));
        left.appendChild(el('span', 'badge', it.payload_type || 'NOTIFICATION'));
        if (it.source_app_name || it.source_package) {
          left.appendChild(el('span', 'badge', it.source_app_name || it.source_package));
        }

        const right = el('div', 'pill-row');
        const stCls = (it.status === 'DEVICE_RECEIVED' || it.status === 'SENT_ON_PRIMARY') ? 'badge ok' : (it.status === 'SERVER_ACCEPTED' || it.status === 'PENDING' ? 'badge warn' : 'badge');
        right.appendChild(el('span', stCls, it.status));
        right.appendChild(el('span', 'mono kpi-sub', fmtDateTime(it.captured_at || it.accepted_at)));
        head.append(left, right);
        row.appendChild(head);

        row.appendChild(el('div', 'activity-title', it.readable ? (it.title || '(No title)') : 'Encrypted E2EE Envelope'));
        if (it.readable && it.body) {
          row.appendChild(el('div', 'activity-body', it.body));
        } else if (!it.readable) {
          row.appendChild(el('div', 'activity-body mono', 'Ciphertext SHA-256: ' + (it.ciphertext_hash || '').slice(0, 32)));
        }
        consoleBody.appendChild(row);
      }
    } else if (state.consoleTab === 'calls') {
      const calls = state.callLogs.filter(c => {
        if (state.callRole !== 'ALL' && c.source_role !== state.callRole) return false;
        if (state.callType !== 'ALL' && c.call_type !== state.callType) return false;
        if (!q) return true;
        return (
          (c.phone_number || '').toLowerCase().includes(q) ||
          (c.contact_name || '').toLowerCase().includes(q) ||
          (c.source_device_name || '').toLowerCase().includes(q) ||
          (c.call_type || '').toLowerCase().includes(q)
        );
      });
      consoleCountLabel.textContent = calls.length + ' call' + (calls.length === 1 ? '' : 's');
      if (calls.length === 0) {
        consoleBody.appendChild(el('div', 'empty-state', 'No call logs synced yet.'));
        return;
      }
      const tbl = el('table', 'mono-table');
      const thead = document.createElement('thead');
      const htr = document.createElement('tr');
      for (const h of ['Device', 'Contact / Number', 'Type', 'Duration', 'Time']) htr.appendChild(el('th', '', h));
      thead.appendChild(htr);
      tbl.appendChild(thead);

      const tbody = document.createElement('tbody');
      for (const c of calls) {
        const tr = document.createElement('tr');
        const tdDev = document.createElement('td');
        tdDev.appendChild(el('span', 'badge solid', c.source_role));
        tdDev.appendChild(document.createTextNode(' ' + (c.source_device_name || '')));
        tr.appendChild(tdDev);

        const tdWho = document.createElement('td');
        tdWho.appendChild(el('div', '', c.contact_name || c.phone_number));
        if (c.contact_name) tdWho.appendChild(el('div', 'mono kpi-sub', c.phone_number));
        tr.appendChild(tdWho);

        const tdType = document.createElement('td');
        const tCls = c.call_type === 'MISSED' ? 'badge err' : (c.call_type === 'OUTGOING' ? 'badge ok' : 'badge');
        tdType.appendChild(el('span', tCls, c.call_type));
        tr.appendChild(tdType);

        tr.appendChild(el('td', 'mono', c.duration_seconds > 0 ? fmtDuration(c.duration_seconds) : '-'));
        tr.appendChild(el('td', 'mono', fmtDateTime(c.call_timestamp)));
        tbody.appendChild(tr);
      }
      tbl.appendChild(tbody);
      consoleBody.appendChild(tbl);
    } else if (state.consoleTab === 'vault') {
      const combined = [];
      for (const r of ['PRIMARY', 'SECONDARY']) {
        if (state.vaultRole !== 'ALL' && state.vaultRole !== r) continue;
        for (const it of (state.mediaCatalog[r]?.items || [])) {
          if (state.vaultOnlyReady && !(it.downloadable || it.fetch_status === 'READY')) continue;
          if (q && !(it.file_name || '').toLowerCase().includes(q) && !(it.mime_type || '').toLowerCase().includes(q)) continue;
          combined.push({ role: r, item: it });
        }
      }
      combined.sort((a, b) => (b.item.taken_at_epoch_ms || 0) - (a.item.taken_at_epoch_ms || 0));
      consoleCountLabel.textContent = combined.length + ' file' + (combined.length === 1 ? '' : 's');
      if (combined.length === 0) {
        consoleBody.appendChild(el('div', 'empty-state', 'No media items match the current filter.'));
        return;
      }
      const tbl = el('table', 'mono-table');
      const thead = document.createElement('thead');
      const htr = document.createElement('tr');
      for (const h of ['Preview', 'File', 'Device', 'Size', 'Status', 'Actions']) htr.appendChild(el('th', '', h));
      thead.appendChild(htr);
      tbl.appendChild(thead);

      const tbody = document.createElement('tbody');
      for (const entry of combined.slice(0, 150)) {
        const { role, item } = entry;
        const tr = document.createElement('tr');
        const tdThumb = document.createElement('td');
        const src = thumbSrc(item.thumbnail_b64);
        if (src) {
          const img = document.createElement('img');
          img.className = 'vault-thumb';
          img.src = src;
          img.alt = item.file_name;
          tdThumb.appendChild(img);
        } else {
          tdThumb.appendChild(el('span', 'badge', item.media_type));
        }
        tr.appendChild(tdThumb);

        const tdFile = document.createElement('td');
        tdFile.appendChild(el('div', '', item.file_name));
        tdFile.appendChild(el('div', 'mono kpi-sub', item.mime_type || item.media_type));
        tr.appendChild(tdFile);

        const tdRole = document.createElement('td');
        tdRole.appendChild(el('span', 'badge solid', role));
        tr.appendChild(tdRole);

        tr.appendChild(el('td', 'mono', fmtBytes(item.server_byte_size || item.size_bytes)));

        const tdStat = document.createElement('td');
        const ready = item.downloadable || item.fetch_status === 'READY';
        const stCls = ready ? 'badge ok' : (item.fetch_status === 'PENDING' ? 'badge warn' : (item.fetch_status === 'FAILED' ? 'badge err' : 'badge'));
        tdStat.appendChild(el('span', stCls, ready ? 'READY' : item.fetch_status));
        tr.appendChild(tdStat);

        const tdAct = document.createElement('td');
        const actWrap = el('div', 'pill-row');
        const prevBtn = el('button', 'btn-ghost btn-sm', ready ? 'Preview' : (item.fetch_status === 'PENDING' ? 'Waiting...' : 'Fetch'));
        prevBtn.type = 'button';
        prevBtn.addEventListener('click', () => openMediaItem(role, item));
        actWrap.appendChild(prevBtn);

        if (ready) {
          const dlBtn = el('button', 'btn-solid btn-sm', 'Download');
          dlBtn.type = 'button';
          dlBtn.addEventListener('click', () => triggerOriginalDownload(role, item));
          actWrap.appendChild(dlBtn);
        }
        tdAct.appendChild(actWrap);
        tr.appendChild(tdAct);
        tbody.appendChild(tr);
      }
      tbl.appendChild(tbody);
      consoleBody.appendChild(tbl);
    } else if (state.consoleTab === 'wire') {
      const logs = state.trafficLogs.filter(l => {
        if (!q) return true;
        return (
          (l.direction || '').toLowerCase().includes(q) ||
          (l.method_or_type || '').toLowerCase().includes(q) ||
          (l.device_name || '').toLowerCase().includes(q) ||
          (l.status || '').toLowerCase().includes(q) ||
          (l.summary || '').toLowerCase().includes(q)
        );
      });
      consoleCountLabel.textContent = logs.length + ' frame' + (logs.length === 1 ? '' : 's');
      if (logs.length === 0) {
        consoleBody.appendChild(el('div', 'empty-state', 'Waiting for live server wire traffic...'));
        return;
      }
      for (const l of logs) {
        const row = el('div', 'wire-row');
        row.appendChild(el('span', 'mono kpi-sub', fmtTimeSec(l.timestamp)));
        row.appendChild(el('span', 'badge', l.direction || '-'));
        row.appendChild(el('span', 'mono', l.method_or_type || '-'));
        row.appendChild(el('span', '', (l.device_name ? ('[' + l.device_name + '] ') : '') + (l.summary || '')));
        row.appendChild(el('span', 'badge', l.status || '-'));
        consoleBody.appendChild(row);
      }
    }
  }

  async function connectWs() {
    if (!state.token) return;
    if (state.ws) { try { state.ws.close(); } catch (_) {} state.ws = null; }
    try {
      const resp = await apiFetch('/v1/monitor/ws-ticket', { method: 'POST' });
      if (!resp.ok) throw new Error('ticket failed');
      const { ticket } = await resp.json();
      const proto = window.location.protocol === 'https:' ? 'wss:' : 'ws:';
      const ws = new WebSocket(proto + '//' + window.location.host + '/v1/monitor/ws?ticket=' + encodeURIComponent(ticket));
      state.ws = ws;

      ws.onopen = () => {
        wsDot.className = 'dot online';
        wsLabel.textContent = 'Live Stream';
        if (state.pingTimer) clearInterval(state.pingTimer);
        state.pingTimer = setInterval(() => {
          if (ws.readyState === WebSocket.OPEN) ws.send(JSON.stringify({ type: 'PING' }));
        }, 25000);
      };

      ws.onmessage = (ev) => {
        try {
          const msg = JSON.parse(ev.data);
          if (msg.type === 'NOTIFICATION' && msg.item) {
            if (!state.selectedRelId || msg.item.relationship_id === state.selectedRelId) {
              state.feedItems = [msg.item, ...state.feedItems.filter(x => x.event_id !== msg.item.event_id)].slice(0, 220);
              if (msg.item.payload_type === 'CALL_LOG') {
                loadCallLogs().then(() => renderAll());
              } else {
                renderAll();
              }
            }
            loadOverview().then(() => renderOverview());
          } else if (msg.type === 'RECEIPT' && msg.event_id) {
            state.feedItems = state.feedItems.map(it =>
              it.event_id === msg.event_id
                ? Object.assign({}, it, { status: msg.status || 'DEVICE_RECEIVED', recipient_received_at: msg.recipient_received_at })
                : it
            );
            renderAll();
            loadOverview().then(() => renderOverview());
          } else if (msg.type === 'TRAFFIC' && msg.log) {
            state.trafficLogs = [msg.log, ...state.trafficLogs].slice(0, 250);
            if (state.consoleTab === 'wire') renderConsole();
          } else if (msg.type === 'DEVICE_UPDATE') {
            loadOverview().then(() => renderOverview());
          } else if (msg.type === 'LOCATION' && (!state.selectedRelId || msg.relationship_id === state.selectedRelId)) {
            if (msg.device_role === 'PRIMARY' || msg.device_role === 'SECONDARY') {
              state.locations[msg.device_role] = msg;
              renderOverview();
            }
          } else if (msg.type === 'MEDIA_CATALOG_UPDATED' || msg.type === 'MEDIA_STATUS') {
            if (!state.selectedRelId || msg.relationship_id === state.selectedRelId) {
              const targetRole = msg.device_role === 'SECONDARY' ? 'SECONDARY' : 'PRIMARY';
              loadMediaCatalog(targetRole).then(async () => {
                await loadOverview();
                renderAll();
                if (
                  msg.type === 'MEDIA_STATUS' &&
                  state.modalItem &&
                  state.modalRole === targetRole &&
                  state.modalItem.media_id === msg.media_id
                ) {
                  const updated = (state.mediaCatalog[targetRole].items || []).find(x => x.media_id === msg.media_id);
                  if (updated) await renderModalContent(targetRole, updated);
                }
              });
            }
          }
        } catch (_) {}
      };

      ws.onclose = () => {
        wsDot.className = 'dot warn';
        wsLabel.textContent = 'Reconnecting...';
        if (state.pingTimer) { clearInterval(state.pingTimer); state.pingTimer = null; }
        if (state.token) state.reconnectTimer = setTimeout(connectWs, 3000);
      };
    } catch (_) {
      wsDot.className = 'dot warn';
      wsLabel.textContent = 'Polling fallback';
      if (state.token) state.reconnectTimer = setTimeout(connectWs, 5000);
    }
  }

  initAuthStatus();
})();
</script>
</body>
</html>
"""


@app.get("/", response_class=HTMLResponse)
@app.get("/monitor", response_class=HTMLResponse)
async def monitor_frontend():
    return HTMLResponse(
        content=MONITOR_HTML,
        headers={
            "Cache-Control": "no-store",
            "X-Content-Type-Options": "nosniff",
            "Referrer-Policy": "no-referrer",
            "Content-Security-Policy": (
                "default-src 'self'; "
                "script-src 'unsafe-inline'; "
                "style-src 'unsafe-inline'; "
                "connect-src 'self' ws: wss:; "
                "img-src 'self' data: blob:; "
                "media-src 'self' blob:;"
            ),
        },
    )

