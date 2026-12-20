#!/usr/bin/env python3
"""Testied Separated Remote Key-Custody Signing Service (KMS/HSM Architecture).

Implements the separated key-custody model documented on testied.risconlabs.com:
  - The hospital runs its medical-record ledger locally; ZERO raw medical records
    or patient PHI leave the hospital server.
  - Only fixed-size cryptographic hash extension requests cross to the separated
    Testied Key Management Service (KMS).
  - The KMS persists EVERY signed hash in a crash-safe SQLite WAL append-only
    signing log chained by SHA-256 (`log_seq`, `prev_log_hash`, `log_hash`).
  - Anti-Equivocation / Monotonic Extension Rule (fail-closed):
      * `seq == 0` requires `prev_record_hash == "0"*64` and no prior head.
      * `seq == last_seq + 1` AND `prev_record_hash == last_record_hash`.
      * Any attempt to re-sign an existing `seq` with a different hash, fork from
        an earlier `prev_record_hash`, skip sequence numbers, or roll back UTC
        timestamps beyond `max_clock_skew_sec` is REJECTED fail-closed, AND a
        signed `EQUIVOCATION_ALERT` record is permanently appended to the log.
      * Identical retries (`same seq, prev_record_hash, record_hash, scheme,
        purpose`) return the original receipt idempotently without re-signing.
  - Pluggable key backends: `LocalSoftwareKeyBackend` (explicitly marked
    `SOFTWARE_KEY_BACKEND_NOT_FIPS_HSM`), `PKCS11HSMBackend`, and `CloudKMSBackend`.
  - Dedicated key separation between record/checkpoint signing and signing-log
    attestation, plus optional NIST FIPS 204 `ML-DSA-65` hybrid co-signing.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import http.server
import json
import os
import re
import sqlite3
import threading
import urllib.error
import urllib.request
from abc import ABC, abstractmethod
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

try:
    import evidence_lock_v1 as elock
except ImportError:
    from tools import evidence_lock_v1 as elock  # type: ignore

try:
    import pqc_hybrid_signer as pqc
except ImportError:
    try:
        from tools import pqc_hybrid_signer as pqc  # type: ignore
    except ImportError:
        pqc = None  # type: ignore

SCHEMA_RECEIPT = "testied-remote-kms-receipt/v1"
SCHEMA_LOG_BUNDLE = "testied-remote-kms-signing-log/v1"
SIGN_DOMAIN = b"TESTIED-REMOTE-KMS-SIGN-V1\x00"
LOG_ATTEST_DOMAIN = b"TESTIED-REMOTE-KMS-LOG-ATTEST-V1\x00"

HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
SAFE_ID_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}$")
ZERO_HASH = "0" * 64
MAX_HTTP_BODY_BYTES = 8192

ALLOWED_COMMITMENT_SCHEMES = frozenset({
    "HMAC_SHA256_ENCLAVE_SALTED",
    "SALTED_SHA256_256BIT",
    "NON_PHI_SHA256_DRYLAB",
})
ALLOWED_SIGN_PURPOSES = frozenset({
    "RECORD_SIGNING",
    "CHECKPOINT_SIGNING",
})
ALLOWED_REQUEST_FIELDS = frozenset({
    "tenant_id",
    "ledger_id",
    "seq",
    "prev_record_hash",
    "record_hash",
    "commitment_scheme",
    "key_purpose",
    "timestamp_utc",
    "include_pqc_hybrid",
})


class RemoteKMSError(ValueError):
    """Fail-closed error carrying a machine-readable rejection code."""

    def __init__(self, code: str, message: str = "", *, http_status: int = 400, details: Optional[Dict[str, Any]] = None) -> None:
        super().__init__(message or code)
        self.code = code
        self.http_status = http_status
        self.details = details or {}


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _parse_utc_iso(ts: str) -> float:
    if not isinstance(ts, str) or not ts.endswith("Z"):
        raise RemoteKMSError("INVALID_TIMESTAMP_UTC", "timestamp_utc must be RFC3339 UTC ending with Z")
    try:
        dt = datetime.fromisoformat(ts[:-1] + "+00:00")
    except ValueError as exc:
        raise RemoteKMSError("INVALID_TIMESTAMP_UTC", f"invalid ISO-8601 timestamp: {exc}") from exc
    return dt.timestamp()


def _len_prefix(b: bytes) -> bytes:
    return len(b).to_bytes(4, "big") + b


def _canonical_json(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def _sha256_hex(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def build_sign_transcript(
    *,
    event_type: str,
    tenant_id: str,
    ledger_id: str,
    seq: int,
    prev_record_hash: str,
    record_hash: str,
    commitment_scheme: str,
    key_purpose: str,
    log_seq: int,
    prev_log_hash: str,
    key_id: str,
    timestamp_utc: str,
    signed_at_utc: str,
) -> bytes:
    """Length-prefixed domain-separated transcript immune to delimiter collision."""
    fields = [
        event_type,
        tenant_id,
        ledger_id,
        str(seq),
        prev_record_hash,
        record_hash,
        commitment_scheme,
        key_purpose,
        str(log_seq),
        prev_log_hash,
        key_id,
        timestamp_utc,
        signed_at_utc,
    ]
    return SIGN_DOMAIN + b"".join(_len_prefix(f.encode("utf-8")) for f in fields)


def compute_log_entry_hash(entry_core: Dict[str, Any]) -> str:
    """Deterministic SHA-256 chain hash over canonical log entry fields."""
    ordered_keys = (
        "log_seq",
        "prev_log_hash",
        "event_type",
        "tenant_id",
        "ledger_id",
        "record_seq",
        "prev_record_hash",
        "record_hash",
        "commitment_scheme",
        "key_purpose",
        "key_id",
        "timestamp_utc",
        "signed_at_utc",
        "signature_ed25519_b64",
    )
    parts = [b"TESTIED-REMOTE-KMS-LOG-ENTRY-V1\x00"]
    for k in ordered_keys:
        val = str(entry_core[k]).encode("utf-8")
        parts.append(_len_prefix(k.encode("ascii")) + _len_prefix(val))
    return _sha256_hex(b"".join(parts))


# ---------------------------------------------------------------------------
# Pluggable Key Backends (Software Dev/Test, PKCS#11 HSM, Cloud KMS)
# ---------------------------------------------------------------------------

class KeyBackend(ABC):
    """Abstract non-exportable signing backend contract."""

    backend_class: str = "ABSTRACT"
    fips_140_3_validated: bool = False

    @abstractmethod
    def key_id(self, purpose: str) -> str:
        ...

    @abstractmethod
    def public_key_pem(self, purpose: str) -> str:
        ...

    @abstractmethod
    def sign_ed25519(self, purpose: str, message: bytes) -> bytes:
        ...

    def sign_pqc_hybrid(self, purpose: str, message: bytes) -> Optional[Dict[str, Any]]:
        return None

    def backend_metadata(self) -> Dict[str, Any]:
        return {
            "backend_class": self.backend_class,
            "fips_140_3_validated": self.fips_140_3_validated,
        }


class LocalSoftwareKeyBackend(KeyBackend):
    """Deterministic/ephemeral Ed25519 (+ optional ML-DSA-65) software backend.

    Explicitly tagged `SOFTWARE_KEY_BACKEND_NOT_FIPS_HSM` so production deployments
    never confuse software testing keys with FIPS 140-3 Level 3 HSM custody.
    """

    backend_class = "SOFTWARE_KEY_BACKEND_NOT_FIPS_HSM"
    fips_140_3_validated = False

    def __init__(
        self,
        *,
        seed_material: Optional[bytes] = None,
        enable_pqc_hybrid: bool = False,
    ) -> None:
        self._keys: Dict[str, Ed25519PrivateKey] = {}
        self._pqc_keys: Dict[str, Dict[str, Any]] = {}
        for purpose in ("RECORD_SIGNING", "CHECKPOINT_SIGNING", "SIGNING_LOG_ATTESTATION"):
            if seed_material is not None:
                derived = hashlib.sha256(seed_material + b":" + purpose.encode("ascii")).digest()
                self._keys[purpose] = Ed25519PrivateKey.from_private_bytes(derived)
            else:
                self._keys[purpose] = Ed25519PrivateKey.generate()
        self._enable_pqc_hybrid = bool(enable_pqc_hybrid and pqc is not None)
        if self._enable_pqc_hybrid:
            self._pqc_keys["RECORD_SIGNING"] = pqc.generate_hybrid_keypair(include_slh_dsa=False)

    def _require_purpose(self, purpose: str) -> Ed25519PrivateKey:
        if purpose not in self._keys:
            raise RemoteKMSError("DISALLOWED_KEY_PURPOSE", f"unsupported key purpose: {purpose}", http_status=403)
        return self._keys[purpose]

    def public_key_pem(self, purpose: str) -> str:
        priv = self._require_purpose(purpose)
        return priv.public_key().public_bytes(
            serialization.Encoding.PEM,
            serialization.PublicFormat.SubjectPublicKeyInfo,
        ).decode("ascii")

    def key_id(self, purpose: str) -> str:
        pem = self.public_key_pem(purpose).encode("ascii")
        return f"ed25519:{purpose.lower()}:{_sha256_hex(pem)[:16]}"

    def sign_ed25519(self, purpose: str, message: bytes) -> bytes:
        priv = self._require_purpose(purpose)
        return priv.sign(message)

    def sign_pqc_hybrid(self, purpose: str, message: bytes) -> Optional[Dict[str, Any]]:
        if not self._enable_pqc_hybrid or pqc is None:
            return None
        kp = self._pqc_keys.get(purpose)
        if kp is None:
            kp = pqc.generate_hybrid_keypair(include_slh_dsa=False)
            self._pqc_keys[purpose] = kp
        return pqc.sign_hybrid(
            message,
            kp,
            key_scope="SOFTWARE-TEST-HYBRID-NOT-FIPS-HSM",
            subject_label=f"remote-kms:{purpose.lower()}",
        )


class PKCS11HSMBackend(KeyBackend):
    """Production PKCS#11 HSM adapter contract (fail-closed when HSM library absent)."""

    backend_class = "PKCS11_HSM_ADAPTER"
    fips_140_3_validated = False  # Only true when backed by CMVP-listed hardware module

    def __init__(self, *, module_path: str, token_label: str, key_uri_map: Dict[str, str]) -> None:
        if not module_path or not Path(module_path).exists():
            raise RemoteKMSError("HSM_MODULE_NOT_FOUND", f"PKCS#11 shared library missing: {module_path}")
        if not token_label or not SAFE_ID_RE.fullmatch(token_label):
            raise RemoteKMSError("INVALID_HSM_TOKEN_LABEL", "invalid PKCS#11 token label")
        for purpose, uri in key_uri_map.items():
            if not isinstance(uri, str) or not uri.startswith("pkcs11:"):
                raise RemoteKMSError("INVALID_PKCS11_URI", f"invalid PKCS#11 URI for {purpose}")
        self._module_path = module_path
        self._token_label = token_label
        self._key_uri_map = dict(key_uri_map)

    def key_id(self, purpose: str) -> str:
        if purpose not in self._key_uri_map:
            raise RemoteKMSError("DISALLOWED_KEY_PURPOSE", f"no PKCS#11 key configured for {purpose}")
        return f"pkcs11:{self._token_label}:{_sha256_hex(self._key_uri_map[purpose].encode('utf-8'))[:16]}"

    def public_key_pem(self, purpose: str) -> str:
        raise RemoteKMSError("HSM_RUNTIME_DRIVER_REQUIRED", "python-pkcs11 driver required for live HSM access")

    def sign_ed25519(self, purpose: str, message: bytes) -> bytes:
        raise RemoteKMSError("HSM_RUNTIME_DRIVER_REQUIRED", "python-pkcs11 driver required for live HSM access")


class CloudKMSBackend(KeyBackend):
    """Managed Cloud KMS / CloudHSM adapter contract (AWS KMS / GCP Cloud KMS / Azure KV)."""

    backend_class = "CLOUD_KMS_ADAPTER"
    fips_140_3_validated = False

    ALLOWED_PROVIDERS = frozenset({"aws-kms", "gcp-kms", "azure-keyvault"})

    def __init__(self, *, provider: str, key_resource_map: Dict[str, str]) -> None:
        if provider not in self.ALLOWED_PROVIDERS:
            raise RemoteKMSError("UNSUPPORTED_CLOUD_KMS_PROVIDER", f"provider must be one of {sorted(self.ALLOWED_PROVIDERS)}")
        if not key_resource_map:
            raise RemoteKMSError("EMPTY_KMS_KEY_MAP", "at least one key resource must be configured")
        self._provider = provider
        self._key_resource_map = dict(key_resource_map)

    def key_id(self, purpose: str) -> str:
        if purpose not in self._key_resource_map:
            raise RemoteKMSError("DISALLOWED_KEY_PURPOSE", f"no Cloud KMS key mapped for {purpose}")
        return f"{self._provider}:{_sha256_hex(self._key_resource_map[purpose].encode('utf-8'))[:16]}"

    def public_key_pem(self, purpose: str) -> str:
        raise RemoteKMSError("CLOUD_KMS_SDK_REQUIRED", f"{self._provider} SDK & live credentials required")

    def sign_ed25519(self, purpose: str, message: bytes) -> bytes:
        raise RemoteKMSError("CLOUD_KMS_SDK_REQUIRED", f"{self._provider} SDK & live credentials required")


# ---------------------------------------------------------------------------
# Separated Remote Key-Custody Signing Service (SQLite WAL Append-Only Log)
# ---------------------------------------------------------------------------

class RemoteKMSSigningService:
    """Crash-safe, non-equivocating remote signing service with append-only audit log."""

    def __init__(
        self,
        db_path: Path,
        backend: KeyBackend,
        *,
        max_clock_skew_sec: float = 5.0,
        tenant_tokens: Optional[Dict[str, str]] = None,
    ) -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self.backend = backend
        self.max_clock_skew_sec = float(max_clock_skew_sec)
        self._tenant_tokens: Dict[str, str] = dict(tenant_tokens or {})
        self._lock = threading.RLock()
        self._conn = sqlite3.connect(str(self.db_path), check_same_thread=False, isolation_level=None)
        self._conn.row_factory = sqlite3.Row
        self._init_db()

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    def _init_db(self) -> None:
        with self._lock:
            cur = self._conn.cursor()
            cur.execute("PRAGMA journal_mode=WAL;")
            cur.execute("PRAGMA synchronous=FULL;")
            cur.execute("PRAGMA foreign_keys=ON;")
            cur.executescript(
                """
                CREATE TABLE IF NOT EXISTS ledger_heads (
                    tenant_id TEXT NOT NULL,
                    ledger_id TEXT NOT NULL,
                    last_seq INTEGER NOT NULL,
                    last_record_hash TEXT NOT NULL,
                    last_timestamp_utc TEXT NOT NULL,
                    last_log_seq INTEGER NOT NULL,
                    updated_at_utc TEXT NOT NULL,
                    PRIMARY KEY (tenant_id, ledger_id)
                );

                CREATE TABLE IF NOT EXISTS signing_log (
                    log_seq INTEGER PRIMARY KEY AUTOINCREMENT,
                    prev_log_hash TEXT NOT NULL,
                    log_hash TEXT NOT NULL,
                    event_type TEXT NOT NULL,
                    tenant_id TEXT NOT NULL,
                    ledger_id TEXT NOT NULL,
                    record_seq INTEGER NOT NULL,
                    prev_record_hash TEXT NOT NULL,
                    record_hash TEXT NOT NULL,
                    commitment_scheme TEXT NOT NULL,
                    key_purpose TEXT NOT NULL,
                    key_id TEXT NOT NULL,
                    timestamp_utc TEXT NOT NULL,
                    signed_at_utc TEXT NOT NULL,
                    signature_ed25519_b64 TEXT NOT NULL,
                    pqc_receipt_json TEXT
                );

                CREATE INDEX IF NOT EXISTS idx_signing_log_ledger_seq
                    ON signing_log (tenant_id, ledger_id, record_seq, event_type);

                CREATE TABLE IF NOT EXISTS equivocation_alerts (
                    alert_seq INTEGER PRIMARY KEY AUTOINCREMENT,
                    detected_at_utc TEXT NOT NULL,
                    tenant_id TEXT NOT NULL,
                    ledger_id TEXT NOT NULL,
                    rejected_code TEXT NOT NULL,
                    submitted_seq INTEGER NOT NULL,
                    submitted_prev_hash TEXT NOT NULL,
                    submitted_record_hash TEXT NOT NULL,
                    expected_seq INTEGER NOT NULL,
                    expected_prev_hash TEXT NOT NULL,
                    existing_record_hash TEXT
                );
                """
            )

    def authorize_tenant(self, tenant_id: str, bearer_token: Optional[str]) -> None:
        if not self._tenant_tokens:
            return
        expected = self._tenant_tokens.get(tenant_id)
        if not expected or not isinstance(bearer_token, str):
            raise RemoteKMSError("UNAUTHORIZED_TENANT", "invalid or missing bearer token", http_status=401)
        if not hmac.compare_digest(expected.encode("utf-8"), bearer_token.encode("utf-8")):
            raise RemoteKMSError("UNAUTHORIZED_TENANT", "invalid bearer token", http_status=401)

    def _validate_request(self, req: Dict[str, Any]) -> Dict[str, Any]:
        if not isinstance(req, dict):
            raise RemoteKMSError("INVALID_REQUEST", "request must be a JSON object")
        unknown = set(req.keys()) - ALLOWED_REQUEST_FIELDS
        if unknown:
            raise RemoteKMSError(
                "UNEXPECTED_REQUEST_FIELDS",
                f"disallowed extra fields (zero-PHI boundary): {sorted(unknown)}",
            )

        tenant_id = req.get("tenant_id")
        ledger_id = req.get("ledger_id")
        if not isinstance(tenant_id, str) or not SAFE_ID_RE.fullmatch(tenant_id):
            raise RemoteKMSError("INVALID_TENANT_ID", "tenant_id must match ^[A-Za-z0-9._-]{1,64}$")
        if not isinstance(ledger_id, str) or not SAFE_ID_RE.fullmatch(ledger_id):
            raise RemoteKMSError("INVALID_LEDGER_ID", "ledger_id must match ^[A-Za-z0-9._-]{1,64}$")

        seq = req.get("seq")
        if not isinstance(seq, int) or isinstance(seq, bool) or seq < 0:
            raise RemoteKMSError("INVALID_SEQ", "seq must be a non-negative integer")

        prev_hash = req.get("prev_record_hash")
        rec_hash = req.get("record_hash")
        if not isinstance(prev_hash, str) or not HEX64_RE.fullmatch(prev_hash):
            raise RemoteKMSError("INVALID_PREV_RECORD_HASH", "prev_record_hash must be 64 lowercase hex")
        if not isinstance(rec_hash, str) or not HEX64_RE.fullmatch(rec_hash):
            raise RemoteKMSError("INVALID_RECORD_HASH", "record_hash must be 64 lowercase hex")

        scheme = req.get("commitment_scheme", "HMAC_SHA256_ENCLAVE_SALTED")
        if scheme not in ALLOWED_COMMITMENT_SCHEMES:
            raise RemoteKMSError(
                "DISALLOWED_COMMITMENT_SCHEME",
                f"commitment_scheme rejected (raw/unsalted PHI prohibited): {scheme}",
                http_status=403,
            )

        purpose = req.get("key_purpose", "RECORD_SIGNING")
        if purpose not in ALLOWED_SIGN_PURPOSES:
            raise RemoteKMSError(
                "DISALLOWED_KEY_PURPOSE",
                f"key_purpose rejected by key-separation policy: {purpose}",
                http_status=403,
            )

        ts_utc = req.get("timestamp_utc")
        ts_epoch = _parse_utc_iso(ts_utc)
        include_pqc = bool(req.get("include_pqc_hybrid", False))

        return {
            "tenant_id": tenant_id,
            "ledger_id": ledger_id,
            "seq": seq,
            "prev_record_hash": prev_hash,
            "record_hash": rec_hash,
            "commitment_scheme": scheme,
            "key_purpose": purpose,
            "timestamp_utc": ts_utc,
            "ts_epoch": ts_epoch,
            "include_pqc_hybrid": include_pqc,
        }

    def _get_last_log_state(self, cur: sqlite3.Cursor) -> Tuple[int, str]:
        row = cur.execute(
            "SELECT log_seq, log_hash FROM signing_log ORDER BY log_seq DESC LIMIT 1"
        ).fetchone()
        if row is None:
            return 0, ZERO_HASH
        return int(row["log_seq"]), str(row["log_hash"])

    def _append_log_entry(
        self,
        cur: sqlite3.Cursor,
        *,
        event_type: str,
        tenant_id: str,
        ledger_id: str,
        record_seq: int,
        prev_record_hash: str,
        record_hash: str,
        commitment_scheme: str,
        key_purpose: str,
        timestamp_utc: str,
        signed_at_utc: str,
        include_pqc_hybrid: bool = False,
    ) -> Dict[str, Any]:
        last_log_seq, prev_log_hash = self._get_last_log_state(cur)
        next_log_seq = last_log_seq + 1
        signing_purpose = "SIGNING_LOG_ATTESTATION" if event_type == "EQUIVOCATION_ALERT" else key_purpose
        kid = self.backend.key_id(signing_purpose)
        transcript = build_sign_transcript(
            event_type=event_type,
            tenant_id=tenant_id,
            ledger_id=ledger_id,
            seq=record_seq,
            prev_record_hash=prev_record_hash,
            record_hash=record_hash,
            commitment_scheme=commitment_scheme,
            key_purpose=signing_purpose,
            log_seq=next_log_seq,
            prev_log_hash=prev_log_hash,
            key_id=kid,
            timestamp_utc=timestamp_utc,
            signed_at_utc=signed_at_utc,
        )
        sig_bytes = self.backend.sign_ed25519(signing_purpose, transcript)
        sig_b64 = base64.b64encode(sig_bytes).decode("ascii")
        pqc_receipt = self.backend.sign_pqc_hybrid(signing_purpose, transcript) if include_pqc_hybrid else None

        entry_core = {
            "log_seq": next_log_seq,
            "prev_log_hash": prev_log_hash,
            "event_type": event_type,
            "tenant_id": tenant_id,
            "ledger_id": ledger_id,
            "record_seq": record_seq,
            "prev_record_hash": prev_record_hash,
            "record_hash": record_hash,
            "commitment_scheme": commitment_scheme,
            "key_purpose": signing_purpose,
            "key_id": kid,
            "timestamp_utc": timestamp_utc,
            "signed_at_utc": signed_at_utc,
            "signature_ed25519_b64": sig_b64,
        }
        log_hash = compute_log_entry_hash(entry_core)

        cur.execute(
            """
            INSERT INTO signing_log (
                log_seq, prev_log_hash, log_hash, event_type, tenant_id, ledger_id,
                record_seq, prev_record_hash, record_hash, commitment_scheme,
                key_purpose, key_id, timestamp_utc, signed_at_utc,
                signature_ed25519_b64, pqc_receipt_json
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                next_log_seq,
                prev_log_hash,
                log_hash,
                event_type,
                tenant_id,
                ledger_id,
                record_seq,
                prev_record_hash,
                record_hash,
                commitment_scheme,
                signing_purpose,
                kid,
                timestamp_utc,
                signed_at_utc,
                sig_b64,
                json.dumps(pqc_receipt, sort_keys=True) if pqc_receipt is not None else None,
            ),
        )
        entry_core["log_hash"] = log_hash
        entry_core["pqc_hybrid_receipt"] = pqc_receipt
        return entry_core

    def _record_equivocation(
        self,
        cur: sqlite3.Cursor,
        *,
        code: str,
        v: Dict[str, Any],
        expected_seq: int,
        expected_prev_hash: str,
        existing_record_hash: Optional[str],
    ) -> None:
        now_utc = _utc_now_iso()
        cur.execute(
            """
            INSERT INTO equivocation_alerts (
                detected_at_utc, tenant_id, ledger_id, rejected_code,
                submitted_seq, submitted_prev_hash, submitted_record_hash,
                expected_seq, expected_prev_hash, existing_record_hash
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                now_utc,
                v["tenant_id"],
                v["ledger_id"],
                code,
                v["seq"],
                v["prev_record_hash"],
                v["record_hash"],
                expected_seq,
                expected_prev_hash,
                existing_record_hash,
            ),
        )
        # Also append a signed tamper-evident alert entry to signing_log so equivocation
        # attempts themselves cannot be silently erased from the audit history.
        self._append_log_entry(
            cur,
            event_type="EQUIVOCATION_ALERT",
            tenant_id=v["tenant_id"],
            ledger_id=v["ledger_id"],
            record_seq=v["seq"],
            prev_record_hash=v["prev_record_hash"],
            record_hash=v["record_hash"],
            commitment_scheme=v["commitment_scheme"],
            key_purpose="SIGNING_LOG_ATTESTATION",
            timestamp_utc=v["timestamp_utc"],
            signed_at_utc=now_utc,
            include_pqc_hybrid=False,
        )

    def _row_to_receipt(self, row: Dict[str, Any], *, idempotent_replay: bool) -> Dict[str, Any]:
        pqc_obj = row.get("pqc_hybrid_receipt")
        if pqc_obj is None and row.get("pqc_receipt_json"):
            pqc_obj = json.loads(row["pqc_receipt_json"])
        return {
            "schema": SCHEMA_RECEIPT,
            "status": "SIGNED",
            "idempotent_replay": idempotent_replay,
            "backend": self.backend.backend_metadata(),
            "event_type": row["event_type"],
            "tenant_id": row["tenant_id"],
            "ledger_id": row["ledger_id"],
            "seq": int(row["record_seq"]),
            "prev_record_hash": row["prev_record_hash"],
            "record_hash": row["record_hash"],
            "commitment_scheme": row["commitment_scheme"],
            "key_purpose": row["key_purpose"],
            "key_id": row["key_id"],
            "timestamp_utc": row["timestamp_utc"],
            "signed_at_utc": row["signed_at_utc"],
            "log_seq": int(row["log_seq"]),
            "prev_log_hash": row["prev_log_hash"],
            "log_hash": row["log_hash"],
            "signature_ed25519_b64": row["signature_ed25519_b64"],
            "public_key_pem": self.backend.public_key_pem(row["key_purpose"]),
            "pqc_hybrid_receipt": pqc_obj,
        }

    def sign_hash_extension(self, req: Dict[str, Any], *, bearer_token: Optional[str] = None) -> Dict[str, Any]:
        """Validate monotonic extension against persistent signing log, sign, and append."""
        v = self._validate_request(req)
        self.authorize_tenant(v["tenant_id"], bearer_token)

        with self._lock:
            cur = self._conn.cursor()
            cur.execute("BEGIN IMMEDIATE;")
            try:
                head = cur.execute(
                    "SELECT * FROM ledger_heads WHERE tenant_id = ? AND ledger_id = ?",
                    (v["tenant_id"], v["ledger_id"]),
                ).fetchone()

                if head is None:
                    if v["seq"] != 0:
                        self._record_equivocation(
                            cur,
                            code="GENESIS_SEQ_MUST_BE_ZERO",
                            v=v,
                            expected_seq=0,
                            expected_prev_hash=ZERO_HASH,
                            existing_record_hash=None,
                        )
                        cur.execute("COMMIT;")
                        raise RemoteKMSError(
                            "GENESIS_SEQ_MUST_BE_ZERO",
                            f"first record for ledger {v['ledger_id']} must have seq=0, got {v['seq']}",
                            http_status=409,
                        )
                    if v["prev_record_hash"] != ZERO_HASH:
                        self._record_equivocation(
                            cur,
                            code="GENESIS_PREV_HASH_MUST_BE_ZERO",
                            v=v,
                            expected_seq=0,
                            expected_prev_hash=ZERO_HASH,
                            existing_record_hash=None,
                        )
                        cur.execute("COMMIT;")
                        raise RemoteKMSError(
                            "GENESIS_PREV_HASH_MUST_BE_ZERO",
                            "genesis record must have prev_record_hash=0*64",
                            http_status=409,
                        )
                else:
                    last_seq = int(head["last_seq"])
                    last_hash = str(head["last_record_hash"])
                    last_ts = _parse_utc_iso(str(head["last_timestamp_utc"]))

                    if v["seq"] <= last_seq:
                        existing = cur.execute(
                            """
                            SELECT * FROM signing_log
                            WHERE tenant_id = ? AND ledger_id = ? AND record_seq = ?
                              AND event_type = 'SIGNED_EXTENSION'
                            LIMIT 1
                            """,
                            (v["tenant_id"], v["ledger_id"], v["seq"]),
                        ).fetchone()
                        if (
                            existing is not None
                            and existing["prev_record_hash"] == v["prev_record_hash"]
                            and existing["record_hash"] == v["record_hash"]
                            and existing["commitment_scheme"] == v["commitment_scheme"]
                            and existing["key_purpose"] == v["key_purpose"]
                            and existing["timestamp_utc"] == v["timestamp_utc"]
                        ):
                            cur.execute("COMMIT;")
                            return self._row_to_receipt(dict(existing), idempotent_replay=True)

                        self._record_equivocation(
                            cur,
                            code="FORK_EQUIVOCATION_REJECTED",
                            v=v,
                            expected_seq=last_seq + 1,
                            expected_prev_hash=last_hash,
                            existing_record_hash=str(existing["record_hash"]) if existing else None,
                        )
                        cur.execute("COMMIT;")
                        raise RemoteKMSError(
                            "FORK_EQUIVOCATION_REJECTED",
                            f"cannot re-sign or fork already-signed seq={v['seq']} (head={last_seq})",
                            http_status=409,
                            details={"expected_seq": last_seq + 1, "head_record_hash": last_hash},
                        )

                    if v["seq"] > last_seq + 1:
                        self._record_equivocation(
                            cur,
                            code="GAP_SKIP_REJECTED",
                            v=v,
                            expected_seq=last_seq + 1,
                            expected_prev_hash=last_hash,
                            existing_record_hash=None,
                        )
                        cur.execute("COMMIT;")
                        raise RemoteKMSError(
                            "GAP_SKIP_REJECTED",
                            f"non-contiguous seq={v['seq']}, expected {last_seq + 1}",
                            http_status=409,
                        )

                    if v["prev_record_hash"] != last_hash:
                        self._record_equivocation(
                            cur,
                            code="BRANCH_FORK_REJECTED",
                            v=v,
                            expected_seq=last_seq + 1,
                            expected_prev_hash=last_hash,
                            existing_record_hash=last_hash,
                        )
                        cur.execute("COMMIT;")
                        raise RemoteKMSError(
                            "BRANCH_FORK_REJECTED",
                            f"prev_record_hash does not extend last signed hash for seq={last_seq}",
                            http_status=409,
                            details={"expected_prev_record_hash": last_hash},
                        )

                    if v["ts_epoch"] < last_ts - self.max_clock_skew_sec:
                        self._record_equivocation(
                            cur,
                            code="TIMESTAMP_ROLLBACK_REJECTED",
                            v=v,
                            expected_seq=last_seq + 1,
                            expected_prev_hash=last_hash,
                            existing_record_hash=last_hash,
                        )
                        cur.execute("COMMIT;")
                        raise RemoteKMSError(
                            "TIMESTAMP_ROLLBACK_REJECTED",
                            f"timestamp {v['timestamp_utc']} regresses before {head['last_timestamp_utc']}",
                            http_status=409,
                        )

                now_utc = _utc_now_iso()
                entry = self._append_log_entry(
                    cur,
                    event_type="SIGNED_EXTENSION",
                    tenant_id=v["tenant_id"],
                    ledger_id=v["ledger_id"],
                    record_seq=v["seq"],
                    prev_record_hash=v["prev_record_hash"],
                    record_hash=v["record_hash"],
                    commitment_scheme=v["commitment_scheme"],
                    key_purpose=v["key_purpose"],
                    timestamp_utc=v["timestamp_utc"],
                    signed_at_utc=now_utc,
                    include_pqc_hybrid=v["include_pqc_hybrid"],
                )
                cur.execute(
                    """
                    INSERT INTO ledger_heads (
                        tenant_id, ledger_id, last_seq, last_record_hash,
                        last_timestamp_utc, last_log_seq, updated_at_utc
                    ) VALUES (?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT(tenant_id, ledger_id) DO UPDATE SET
                        last_seq = excluded.last_seq,
                        last_record_hash = excluded.last_record_hash,
                        last_timestamp_utc = excluded.last_timestamp_utc,
                        last_log_seq = excluded.last_log_seq,
                        updated_at_utc = excluded.updated_at_utc
                    """,
                    (
                        v["tenant_id"],
                        v["ledger_id"],
                        v["seq"],
                        v["record_hash"],
                        v["timestamp_utc"],
                        entry["log_seq"],
                        now_utc,
                    ),
                )
                cur.execute("COMMIT;")
                return self._row_to_receipt(entry, idempotent_replay=False)
            except RemoteKMSError:
                raise
            except Exception:
                cur.execute("ROLLBACK;")
                raise

    def export_signing_log_bundle(self, *, tenant_id: Optional[str] = None) -> Dict[str, Any]:
        """Export full append-only signing log + signed log-head attestation for offline audit."""
        with self._lock:
            cur = self._conn.cursor()
            rows = [dict(r) for r in cur.execute("SELECT * FROM signing_log ORDER BY log_seq ASC").fetchall()]
            if tenant_id is not None:
                alerts = [
                    dict(r)
                    for r in cur.execute(
                        "SELECT * FROM equivocation_alerts WHERE tenant_id = ? ORDER BY alert_seq ASC",
                        (tenant_id,),
                    ).fetchall()
                ]
            else:
                alerts = [dict(r) for r in cur.execute("SELECT * FROM equivocation_alerts ORDER BY alert_seq ASC").fetchall()]

        entries: List[Dict[str, Any]] = []
        for r in rows:
            pqc_obj = json.loads(r["pqc_receipt_json"]) if r["pqc_receipt_json"] else None
            entries.append({
                "log_seq": int(r["log_seq"]),
                "prev_log_hash": r["prev_log_hash"],
                "log_hash": r["log_hash"],
                "event_type": r["event_type"],
                "tenant_id": r["tenant_id"],
                "ledger_id": r["ledger_id"],
                "record_seq": int(r["record_seq"]),
                "prev_record_hash": r["prev_record_hash"],
                "record_hash": r["record_hash"],
                "commitment_scheme": r["commitment_scheme"],
                "key_purpose": r["key_purpose"],
                "key_id": r["key_id"],
                "timestamp_utc": r["timestamp_utc"],
                "signed_at_utc": r["signed_at_utc"],
                "signature_ed25519_b64": r["signature_ed25519_b64"],
                "pqc_hybrid_receipt": pqc_obj,
            })

        head_seq = entries[-1]["log_seq"] if entries else 0
        head_hash = entries[-1]["log_hash"] if entries else ZERO_HASH
        exported_at = _utc_now_iso()
        attest_msg = (
            LOG_ATTEST_DOMAIN
            + _len_prefix(str(head_seq).encode("ascii"))
            + _len_prefix(head_hash.encode("ascii"))
            + _len_prefix(exported_at.encode("ascii"))
        )
        attest_sig = base64.b64encode(self.backend.sign_ed25519("SIGNING_LOG_ATTESTATION", attest_msg)).decode("ascii")

        public_keys = {
            purpose: {
                "key_id": self.backend.key_id(purpose),
                "public_key_pem": self.backend.public_key_pem(purpose),
            }
            for purpose in ("RECORD_SIGNING", "CHECKPOINT_SIGNING", "SIGNING_LOG_ATTESTATION")
        }

        return {
            "schema": SCHEMA_LOG_BUNDLE,
            "backend": self.backend.backend_metadata(),
            "exported_at_utc": exported_at,
            "log_size": head_seq,
            "log_head_hash": head_hash,
            "log_attestation_signature_ed25519_b64": attest_sig,
            "public_keys": public_keys,
            "entries": entries,
            "equivocation_alerts": alerts,
        }


# ---------------------------------------------------------------------------
# Independent Offline Verifiers (Zero Network Egress)
# ---------------------------------------------------------------------------

def _load_ed25519_pub(pem_str: str) -> Ed25519PublicKey:
    pub = serialization.load_pem_public_key(pem_str.encode("ascii"))
    if not isinstance(pub, Ed25519PublicKey):
        raise ValueError("PUBLIC_KEY_NOT_ED25519")
    return pub


def verify_remote_signing_receipt(
    receipt: Dict[str, Any],
    *,
    trusted_public_key_pem: Optional[str] = None,
) -> Dict[str, Any]:
    """Verify a single Remote KMS signed receipt offline."""
    errors: List[str] = []
    if receipt.get("schema") != SCHEMA_RECEIPT:
        errors.append("invalid_schema")
    pub_pem = trusted_public_key_pem or receipt.get("public_key_pem")
    if not isinstance(pub_pem, str):
        return {"valid": False, "errors": errors + ["missing_public_key_pem"]}

    try:
        transcript = build_sign_transcript(
            event_type=receipt["event_type"],
            tenant_id=receipt["tenant_id"],
            ledger_id=receipt["ledger_id"],
            seq=int(receipt["seq"]),
            prev_record_hash=receipt["prev_record_hash"],
            record_hash=receipt["record_hash"],
            commitment_scheme=receipt["commitment_scheme"],
            key_purpose=receipt["key_purpose"],
            log_seq=int(receipt["log_seq"]),
            prev_log_hash=receipt["prev_log_hash"],
            key_id=receipt["key_id"],
            timestamp_utc=receipt["timestamp_utc"],
            signed_at_utc=receipt["signed_at_utc"],
        )
        pub = _load_ed25519_pub(pub_pem)
        sig = base64.b64decode(receipt["signature_ed25519_b64"], validate=True)
        pub.verify(sig, transcript)
    except (KeyError, ValueError, InvalidSignature) as exc:
        errors.append(f"ed25519_verify_failed:{exc.__class__.__name__}")

    try:
        entry_core = {
            "log_seq": int(receipt["log_seq"]),
            "prev_log_hash": receipt["prev_log_hash"],
            "event_type": receipt["event_type"],
            "tenant_id": receipt["tenant_id"],
            "ledger_id": receipt["ledger_id"],
            "record_seq": int(receipt["seq"]),
            "prev_record_hash": receipt["prev_record_hash"],
            "record_hash": receipt["record_hash"],
            "commitment_scheme": receipt["commitment_scheme"],
            "key_purpose": receipt["key_purpose"],
            "key_id": receipt["key_id"],
            "timestamp_utc": receipt["timestamp_utc"],
            "signed_at_utc": receipt["signed_at_utc"],
            "signature_ed25519_b64": receipt["signature_ed25519_b64"],
        }
        expected_log_hash = compute_log_entry_hash(entry_core)
        if expected_log_hash != receipt.get("log_hash"):
            errors.append("log_hash_mismatch")
    except Exception as exc:
        errors.append(f"log_hash_compute_failed:{exc.__class__.__name__}")

    if receipt.get("pqc_hybrid_receipt") is not None and pqc is not None:
        pqc_res = pqc.verify_hybrid(transcript, receipt["pqc_hybrid_receipt"])
        if not pqc_res.get("valid"):
            errors.append(f"pqc_hybrid_invalid:{pqc_res.get('errors')}")

    return {"valid": len(errors) == 0, "errors": errors}


def verify_remote_signing_log(
    bundle: Dict[str, Any],
    *,
    trusted_public_keys: Optional[Dict[str, str]] = None,
) -> Dict[str, Any]:
    """Verify the complete exported Remote KMS append-only signing log offline.

    Checks:
      1. Log-head attestation signature by dedicated `SIGNING_LOG_ATTESTATION` key.
      2. Strict 1..N contiguous `log_seq` and unbroken `prev_log_hash -> log_hash` chain.
      3. Every entry's Ed25519 (and optional ML-DSA-65 hybrid) signature.
      4. Per-`(tenant_id, ledger_id)` strict monotonic `record_seq` & hash-extension invariant
         across all `SIGNED_EXTENSION` entries (proves KMS itself never signed a fork!).
    """
    errors: List[str] = []
    if bundle.get("schema") != SCHEMA_LOG_BUNDLE:
        errors.append("invalid_log_bundle_schema")

    pkeys_src = bundle.get("public_keys") or {}
    pub_map: Dict[str, str] = {}
    for purpose in ("RECORD_SIGNING", "CHECKPOINT_SIGNING", "SIGNING_LOG_ATTESTATION"):
        if trusted_public_keys and purpose in trusted_public_keys:
            pub_map[purpose] = trusted_public_keys[purpose]
        elif purpose in pkeys_src and isinstance(pkeys_src[purpose], dict):
            pub_map[purpose] = pkeys_src[purpose]["public_key_pem"]

    entries = bundle.get("entries")
    if not isinstance(entries, list):
        return {"valid": False, "errors": errors + ["entries_not_list"]}

    expected_prev_log_hash = ZERO_HASH
    ledger_heads: Dict[Tuple[str, str], Tuple[int, str]] = {}
    signed_extensions = 0
    equivocation_alerts_in_log = 0

    for idx, entry in enumerate(entries, start=1):
        if int(entry.get("log_seq", -1)) != idx:
            errors.append(f"log_seq_discontinuity_at_{idx}")
        if entry.get("prev_log_hash") != expected_prev_log_hash:
            errors.append(f"prev_log_hash_mismatch_at_{idx}")

        expected_hash = compute_log_entry_hash(entry)
        if expected_hash != entry.get("log_hash"):
            errors.append(f"log_hash_mismatch_at_{idx}")
        expected_prev_log_hash = str(entry.get("log_hash", ""))

        purpose = entry.get("key_purpose", "")
        pub_pem = pub_map.get(purpose)
        if not pub_pem:
            errors.append(f"missing_pubkey_for_purpose_{purpose}_at_{idx}")
        else:
            transcript = build_sign_transcript(
                event_type=entry["event_type"],
                tenant_id=entry["tenant_id"],
                ledger_id=entry["ledger_id"],
                seq=int(entry["record_seq"]),
                prev_record_hash=entry["prev_record_hash"],
                record_hash=entry["record_hash"],
                commitment_scheme=entry["commitment_scheme"],
                key_purpose=purpose,
                log_seq=int(entry["log_seq"]),
                prev_log_hash=entry["prev_log_hash"],
                key_id=entry["key_id"],
                timestamp_utc=entry["timestamp_utc"],
                signed_at_utc=entry["signed_at_utc"],
            )
            try:
                _load_ed25519_pub(pub_pem).verify(
                    base64.b64decode(entry["signature_ed25519_b64"], validate=True),
                    transcript,
                )
            except Exception as exc:
                errors.append(f"entry_sig_invalid_at_{idx}:{exc.__class__.__name__}")

            if entry.get("pqc_hybrid_receipt") is not None and pqc is not None:
                pr = pqc.verify_hybrid(transcript, entry["pqc_hybrid_receipt"])
                if not pr.get("valid"):
                    errors.append(f"entry_pqc_invalid_at_{idx}:{pr.get('errors')}")

        ev = entry.get("event_type")
        if ev == "SIGNED_EXTENSION":
            signed_extensions += 1
            key = (entry["tenant_id"], entry["ledger_id"])
            rseq = int(entry["record_seq"])
            prev_rh = entry["prev_record_hash"]
            rh = entry["record_hash"]
            if key not in ledger_heads:
                if rseq != 0 or prev_rh != ZERO_HASH:
                    errors.append(f"kms_signed_invalid_genesis_at_{idx}")
                ledger_heads[key] = (rseq, rh)
            else:
                last_s, last_h = ledger_heads[key]
                if rseq != last_s + 1 or prev_rh != last_h:
                    errors.append(f"kms_equivocation_detected_at_{idx}:{key}:expected={last_s + 1},got={rseq}")
                ledger_heads[key] = (rseq, rh)
        elif ev == "EQUIVOCATION_ALERT":
            equivocation_alerts_in_log += 1
        else:
            errors.append(f"unknown_event_type_at_{idx}:{ev}")

    if len(entries) != int(bundle.get("log_size", -1)):
        errors.append("log_size_mismatch")
    if expected_prev_log_hash != bundle.get("log_head_hash"):
        errors.append("log_head_hash_mismatch")

    attest_pub = pub_map.get("SIGNING_LOG_ATTESTATION")
    if not attest_pub:
        errors.append("missing_log_attestation_pubkey")
    else:
        attest_msg = (
            LOG_ATTEST_DOMAIN
            + _len_prefix(str(bundle.get("log_size")).encode("ascii"))
            + _len_prefix(str(bundle.get("log_head_hash")).encode("ascii"))
            + _len_prefix(str(bundle.get("exported_at_utc")).encode("ascii"))
        )
        try:
            _load_ed25519_pub(attest_pub).verify(
                base64.b64decode(bundle["log_attestation_signature_ed25519_b64"], validate=True),
                attest_msg,
            )
        except Exception as exc:
            errors.append(f"log_attestation_sig_invalid:{exc.__class__.__name__}")

    return {
        "valid": len(errors) == 0,
        "log_size": len(entries),
        "signed_extensions": signed_extensions,
        "equivocation_alerts_in_log": equivocation_alerts_in_log,
        "ledgers_verified": len(ledger_heads),
        "errors": errors,
    }


# ---------------------------------------------------------------------------
# Loopback HTTP JSON-RPC Server & Hospital Client
# ---------------------------------------------------------------------------

class RemoteKMSHTTPServer:
    """Loopback HTTP server exposing POST /v1/sign, GET /v1/log, GET /v1/health."""

    def __init__(self, service: RemoteKMSSigningService, host: str = "127.0.0.1", port: int = 0) -> None:
        self.service = service

        class Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
                return

            def _send_json(self, status: int, obj: Dict[str, Any]) -> None:
                body = json.dumps(obj, sort_keys=True, ensure_ascii=False).encode("utf-8")
                self.send_response(status)
                self.send_header("Content-Type", "application/json; charset=utf-8")
                self.send_header("Content-Length", str(len(body)))
                self.send_header("Cache-Control", "no-store")
                self.end_headers()
                self.wfile.write(body)

            def _bearer(self) -> Optional[str]:
                auth = self.headers.get("Authorization", "")
                if auth.startswith("Bearer "):
                    return auth[7:].strip()
                return None

            def do_GET(self) -> None:
                if self.path == "/v1/health":
                    self._send_json(200, {"ok": True, "backend": service.backend.backend_metadata()})
                    return
                if self.path == "/v1/log":
                    self._send_json(200, service.export_signing_log_bundle())
                    return
                self._send_json(404, {"error": "NOT_FOUND"})

            def do_POST(self) -> None:
                if self.path != "/v1/sign":
                    self._send_json(404, {"error": "NOT_FOUND"})
                    return
                try:
                    raw_len = int(self.headers.get("Content-Length", "0"))
                except ValueError:
                    self._send_json(400, {"error": "INVALID_CONTENT_LENGTH"})
                    return
                if raw_len <= 0 or raw_len > MAX_HTTP_BODY_BYTES:
                    self._send_json(413, {"error": "PAYLOAD_SIZE_REJECTED", "max_bytes": MAX_HTTP_BODY_BYTES})
                    return
                raw = self.rfile.read(raw_len)
                try:
                    payload = elock.strict_json_loads(raw)
                except elock.EvidenceLockError as exc:
                    self._send_json(400, {"error": "STRICT_JSON_REJECTED", "detail": str(exc)})
                    return
                try:
                    receipt = service.sign_hash_extension(payload, bearer_token=self._bearer())
                    self._send_json(200, receipt)
                except RemoteKMSError as exc:
                    self._send_json(exc.http_status, {"error": exc.code, "message": str(exc), "details": exc.details})

        self._httpd = http.server.ThreadingHTTPServer((host, port), Handler)
        self.host, self.port = self._httpd.server_address
        self._thread = threading.Thread(target=self._httpd.serve_forever, daemon=True)

    @property
    def base_url(self) -> str:
        return f"http://{self.host}:{self.port}"

    def start(self) -> None:
        self._thread.start()

    def stop(self) -> None:
        self._httpd.shutdown()
        self._httpd.server_close()


class RemoteKMSClient:
    """Hospital-side client sending ONLY record hashes (never raw clinical records)."""

    def __init__(self, base_url: str, *, bearer_token: Optional[str] = None, timeout_sec: float = 5.0) -> None:
        self.base_url = base_url.rstrip("/")
        self.bearer_token = bearer_token
        self.timeout_sec = timeout_sec

    def sign_hash(self, request_payload: Dict[str, Any]) -> Tuple[int, Dict[str, Any]]:
        body = _canonical_json(request_payload)
        headers = {"Content-Type": "application/json"}
        if self.bearer_token:
            headers["Authorization"] = f"Bearer {self.bearer_token}"
        req = urllib.request.Request(f"{self.base_url}/v1/sign", data=body, headers=headers, method="POST")
        try:
            with urllib.request.urlopen(req, timeout=self.timeout_sec) as resp:
                return resp.status, json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as err:
            try:
                return err.code, json.loads(err.read().decode("utf-8"))
            finally:
                err.close()

    def fetch_signing_log(self) -> Dict[str, Any]:
        req = urllib.request.Request(f"{self.base_url}/v1/log", method="GET")
        with urllib.request.urlopen(req, timeout=self.timeout_sec) as resp:
            return json.loads(resp.read().decode("utf-8"))


if __name__ == "__main__":
    import tempfile

    with tempfile.TemporaryDirectory() as td:
        svc = RemoteKMSSigningService(
            Path(td) / "kms.sqlite3",
            LocalSoftwareKeyBackend(seed_material=b"testied-demo-remote-kms-seed-v1"),
        )
        try:
            h0 = _sha256_hex(b"hospital-enclave-hmac-record-0")
            r0 = svc.sign_hash_extension({
                "tenant_id": "demo-hospital-a",
                "ledger_id": "ward-01",
                "seq": 0,
                "prev_record_hash": ZERO_HASH,
                "record_hash": h0,
                "commitment_scheme": "HMAC_SHA256_ENCLAVE_SALTED",
                "key_purpose": "RECORD_SIGNING",
                "timestamp_utc": "2026-12-20T00:00:00Z",
            })
            h1 = _sha256_hex(b"hospital-enclave-hmac-record-1")
            r1 = svc.sign_hash_extension({
                "tenant_id": "demo-hospital-a",
                "ledger_id": "ward-01",
                "seq": 1,
                "prev_record_hash": h0,
                "record_hash": h1,
                "commitment_scheme": "HMAC_SHA256_ENCLAVE_SALTED",
                "key_purpose": "RECORD_SIGNING",
                "timestamp_utc": "2026-12-20T00:01:00Z",
            })
            bundle = svc.export_signing_log_bundle()
            ver = verify_remote_signing_log(bundle)
            print(json.dumps({"r0_log_seq": r0["log_seq"], "r1_log_seq": r1["log_seq"], "log_verified": ver}, indent=2))
        finally:
            svc.close()
