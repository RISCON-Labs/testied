#!/usr/bin/env python3
"""Deployable Multi-Institution C2SP `tlog-witness` HTTP Node Daemon (SQLite WAL).

Supports BOTH:
  1. Standard `c2sp.org/tlog-witness` ASCII wire protocol (`POST /add-checkpoint`):
     - Request: `old <size>\\n<base64_rfc6962_proof_lines>\\n\\n<signed_checkpoint_note>`
     - Verifies origin log Ed25519 note signature (`403` on unknown origin / bad sig)
     - Enforces exact `old <size>` match against persisted head (`409 Conflict` with
       `Content-Type: text/x.tlog.size` and `<persisted_size>\\n`)
     - Verifies `RFC 6962 §2.1.2` Merkle consistency proof on growth (`422` on historical tamper)
     - Returns `200 OK` with `c2sp.org/tlog-cosignature` (`— <witness_name> <b64>\\n`)
     - 100% wire-interoperable with Transparency.dev `OmniWitness` clients
  2. Backward-compatible JSON `/add-checkpoint` for local unit suites (`Content-Type: application/json`)
"""
from __future__ import annotations

import argparse
import base64
import http.server
import json
import os
import sqlite3
import struct
import sys
import threading
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, NoEncryption, PrivateFormat, load_pem_private_key

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))

import tlog_witness_protocol as tw  # noqa: E402


class WitnessConflictError(PermissionError):
    """HTTP 409 Conflict carrying persisted tree size for `text/x.tlog.size` response."""

    def __init__(self, persisted_size: int, message: str) -> None:
        super().__init__(message)
        self.persisted_size = persisted_size


class WitnessConsistencyError(ValueError):
    """HTTP 422 Unprocessable Entity when RFC 6962 consistency proof fails."""


class WitnessAuthError(PermissionError):
    """HTTP 403 Forbidden when origin is untrusted or log signature fails."""


class PersistentWitnessStore:
    """Crash-safe SQLite WAL persistent monotonic witness state."""

    def __init__(
        self,
        db_path: Path,
        slot: tw.WitnessSlot,
        priv_key: Ed25519PrivateKey,
        *,
        trusted_logs: Optional[Dict[str, Tuple[str, bytes]]] = None,
    ) -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self.slot = slot
        self._priv = priv_key
        self._lock = threading.Lock()
        self.trusted_logs: Dict[str, Tuple[str, bytes]] = dict(trusted_logs or {})
        with self._connect() as conn:
            conn.execute("""
                CREATE TABLE IF NOT EXISTS witness_heads (
                    origin TEXT PRIMARY KEY,
                    tree_size INTEGER NOT NULL,
                    root_hash_hex TEXT NOT NULL,
                    timestamp_sec INTEGER NOT NULL
                )
            """)

    def add_trusted_log(self, origin: str, log_key_name: str, log_pubkey_bytes: bytes) -> None:
        with self._lock:
            self.trusted_logs[origin] = (log_key_name, log_pubkey_bytes)

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.db_path), timeout=10.0)
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA synchronous=FULL")
        return conn

    def get_head(self, origin: str) -> Optional[Tuple[int, str, int]]:
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT tree_size, root_hash_hex, timestamp_sec FROM witness_heads WHERE origin = ?",
                (origin,),
            ).fetchone()
            return (int(row[0]), str(row[1]), int(row[2])) if row else None

    def cosign_checkpoint(self, origin: str, tree_size: int, root_hash_hex: str, timestamp_sec: int) -> Dict[str, Any]:
        """Legacy JSON cosign path enforcing monotonic tree size & non-equivocation."""
        root_bytes = bytes.fromhex(root_hash_hex)
        if len(root_bytes) != 32:
            raise ValueError("ROOT_HASH_MUST_BE_32_BYTES")
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT tree_size, root_hash_hex, timestamp_sec FROM witness_heads WHERE origin = ?",
                (origin,),
            ).fetchone()
            if row is not None:
                prev_size, prev_root, prev_ts = int(row[0]), str(row[1]), int(row[2])
                if tree_size < prev_size:
                    raise WitnessConflictError(prev_size, f"ROLLBACK_REJECTED:prev={prev_size},got={tree_size}")
                if tree_size == prev_size and root_hash_hex != prev_root:
                    raise WitnessConflictError(prev_size, f"SPLIT_VIEW_EQUIVOCATION_REJECTED:size={tree_size}")
                if timestamp_sec < prev_ts:
                    raise PermissionError(f"REPLAY_STALE_TIMESTAMP_REJECTED:prev={prev_ts},got={timestamp_sec}")

            note_body = tw.format_checkpoint_note_body(origin, tree_size, root_bytes)
            msg = tw.cosignature_v1_signing_message(timestamp_sec, note_body)
            sig = self._priv.sign(msg)
            payload = self.slot.key_id_4b + struct.pack(">Q", timestamp_sec) + sig

            conn.execute(
                """INSERT INTO witness_heads (origin, tree_size, root_hash_hex, timestamp_sec)
                   VALUES (?, ?, ?, ?)
                   ON CONFLICT(origin) DO UPDATE SET
                     tree_size=excluded.tree_size,
                     root_hash_hex=excluded.root_hash_hex,
                     timestamp_sec=excluded.timestamp_sec""",
                (origin, tree_size, root_hash_hex, timestamp_sec),
            )
            return {
                "slot_id": self.slot.slot_id,
                "witness_name": self.slot.witness_name,
                "operator_org": self.slot.operator_org,
                "key_id_hex": self.slot.key_id_4b.hex(),
                "timestamp_sec": timestamp_sec,
                "cosignature_b64": base64.b64encode(payload).decode("ascii"),
                "signature_line": f"\u2014 {self.slot.witness_name} {base64.b64encode(payload).decode('ascii')}",
            }

    def cosign_c2sp_request(self, raw_text: str, *, now_sec: Optional[int] = None) -> str:
        """Standard c2sp.org/tlog-witness POST /add-checkpoint handler with RFC 6962 proof verification."""
        old_size, proof_hashes, note_text = tw.parse_c2sp_add_checkpoint_request(raw_text)
        try:
            origin, new_size, new_root, note_body = tw.parse_and_verify_checkpoint_note(note_text, self.trusted_logs)
        except PermissionError as exc:
            raise WitnessAuthError(str(exc)) from exc

        new_root_hex = new_root.hex()
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT tree_size, root_hash_hex, timestamp_sec FROM witness_heads WHERE origin = ?",
                (origin,),
            ).fetchone()
            persisted_size = int(row[0]) if row is not None else 0
            persisted_root = bytes.fromhex(str(row[1])) if row is not None else hashlib_empty()
            prev_ts = int(row[2]) if row is not None else 0

            # C2SP tlog-witness spec: old_size MUST equal persisted tree size (0 if never seen)
            if old_size != persisted_size:
                raise WitnessConflictError(persisted_size, f"OLD_SIZE_MISMATCH:persisted={persisted_size},got={old_size}")

            if new_size < persisted_size:
                raise WitnessConflictError(persisted_size, f"ROLLBACK_REJECTED:persisted={persisted_size},got={new_size}")

            if new_size == persisted_size:
                if row is not None and new_root != persisted_root:
                    raise WitnessConflictError(persisted_size, f"SPLIT_VIEW_EQUIVOCATION_REJECTED:size={new_size}")
                if proof_hashes:
                    raise WitnessConsistencyError("UNEXPECTED_PROOF_FOR_UNCHANGED_SIZE")
            elif old_size == 0:
                if proof_hashes:
                    raise WitnessConsistencyError("UNEXPECTED_PROOF_FOR_BOOTSTRAP_OLD_0")
            else:
                # Strict RFC 6962 §2.1.2 consistency proof verification blocks historical rewrite under growth
                if not tw.verify_rfc6962_consistency(persisted_size, persisted_root, new_size, new_root, proof_hashes):
                    raise WitnessConsistencyError("RFC6962_CONSISTENCY_PROOF_INVALID")

            ts_sec = int(now_sec if now_sec is not None else time.time())
            if ts_sec < prev_ts:
                ts_sec = prev_ts

            msg = tw.cosignature_v1_signing_message(ts_sec, note_body)
            sig = self._priv.sign(msg)
            payload = self.slot.key_id_4b + struct.pack(">Q", ts_sec) + sig

            conn.execute(
                """INSERT INTO witness_heads (origin, tree_size, root_hash_hex, timestamp_sec)
                   VALUES (?, ?, ?, ?)
                   ON CONFLICT(origin) DO UPDATE SET
                     tree_size=excluded.tree_size,
                     root_hash_hex=excluded.root_hash_hex,
                     timestamp_sec=excluded.timestamp_sec""",
                (origin, new_size, new_root_hex, ts_sec),
            )
            return f"\u2014 {self.slot.witness_name} {base64.b64encode(payload).decode('ascii')}\n"


def hashlib_empty() -> bytes:
    import hashlib
    return hashlib.sha256(b"").digest()


def create_witness_http_server(
    host: str,
    port: int,
    store: PersistentWitnessStore,
) -> http.server.ThreadingHTTPServer:
    class Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return

        def _send_json(self, code: int, obj: Dict[str, Any]) -> None:
            raw = json.dumps(obj, ensure_ascii=False).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def _send_text(self, code: int, text: str, content_type: str = "text/plain; charset=utf-8") -> None:
            raw = text.encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def do_GET(self) -> None:  # noqa: N802
            if self.path == "/healthz":
                self._send_json(200, {
                    "ok": True,
                    "protocol": "c2sp.org/tlog-witness",
                    "slot_id": store.slot.slot_id,
                    "operator_org": store.slot.operator_org,
                    "trusted_log_count": len(store.trusted_logs),
                })
            elif self.path == "/vkey":
                self._send_json(200, {
                    "slot_id": store.slot.slot_id,
                    "witness_name": store.slot.witness_name,
                    "operator_org": store.slot.operator_org,
                    "vkey": store.slot.vkey_string(),
                    "protocol": "c2sp.org/tlog-witness",
                })
            else:
                self._send_json(404, {"error": "not_found"})

        def do_POST(self) -> None:  # noqa: N802
            if self.path != "/add-checkpoint":
                self._send_json(404, {"error": "not_found"})
                return
            try:
                length = int(self.headers.get("Content-Length", "0"))
                if length <= 0 or length > 65536:
                    self._send_json(400, {"error": "invalid_content_length"})
                    return
                raw_text = self.rfile.read(length).decode("utf-8")
                ctype = (self.headers.get("Content-Type") or "").lower()

                # Standard C2SP ASCII wire format when body starts with "old " or non-JSON content type
                if raw_text.startswith("old ") and "application/json" not in ctype:
                    cosig_line = store.cosign_c2sp_request(raw_text)
                    self._send_text(200, cosig_line, "text/plain; charset=utf-8")
                    return

                # Backward-compatible JSON request path
                body = json.loads(raw_text)
                cosig = store.cosign_checkpoint(
                    origin=str(body["origin"]),
                    tree_size=int(body["tree_size"]),
                    root_hash_hex=str(body["root_hash_hex"]),
                    timestamp_sec=int(body["timestamp_sec"]),
                )
                self._send_json(200, cosig)
            except WitnessAuthError as exc:
                self._send_text(403, f"{exc}\n")
            except WitnessConflictError as exc:
                # Standard c2sp.org/tlog-witness 409 response format:
                # Content-Type: text/x.tlog.size, body: "<decimal_tree_size>\n"
                ctype = (self.headers.get("Content-Type") or "").lower()
                if "application/json" in ctype:
                    self._send_json(409, {"error": str(exc), "persisted_tree_size": exc.persisted_size})
                else:
                    self._send_text(409, f"{exc.persisted_size}\n", "text/x.tlog.size")
            except WitnessConsistencyError as exc:
                self._send_text(422, f"{exc}\n")
            except PermissionError as exc:
                self._send_json(409, {"error": str(exc)})
            except Exception as exc:
                self._send_json(400, {"error": str(exc)})

    return http.server.ThreadingHTTPServer((host, port), Handler)


def _load_or_create_key(key_path: Path) -> Ed25519PrivateKey:
    if key_path.exists():
        key = load_pem_private_key(key_path.read_bytes(), password=None)
        if not isinstance(key, Ed25519PrivateKey):
            raise ValueError("WITNESS_KEY_MUST_BE_ED25519")
        return key
    key_path.parent.mkdir(parents=True, exist_ok=True)
    key = Ed25519PrivateKey.generate()
    pem = key.private_bytes(Encoding.PEM, PrivateFormat.PKCS8, NoEncryption())
    key_path.write_bytes(pem)
    os.chmod(key_path, 0o600)
    return key


def main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser(description="Testied C2SP tlog-witness HTTP Daemon")
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=8787)
    ap.add_argument("--db", default="/var/lib/testied-witness/witness.sqlite3")
    ap.add_argument("--key", default="/var/lib/testied-witness/witness_ed25519.pem")
    ap.add_argument("--slot-id", default="partner-witness-01")
    ap.add_argument("--witness-name", default="witness.partner-hospital.example/testied")
    ap.add_argument("--operator-org", default="Partner Hospital IT Security")
    ap.add_argument("--logs-json", default="", help="Optional JSON file mapping origin -> {key_name, pubkey_b64}")
    args = ap.parse_args(argv)

    priv = _load_or_create_key(Path(args.key))
    pub = tw.ed25519_pubkey_bytes(priv)
    kid = tw.c2sp_key_hash_v1(args.witness_name, 0x04, pub)
    slot = tw.WitnessSlot(
        slot_id=args.slot_id,
        witness_name=args.witness_name,
        role="PARTNER_HOSPITAL_SLOT",
        operator_org=args.operator_org,
        pubkey_bytes=pub,
        key_id_4b=kid,
    )
    trusted: Dict[str, Tuple[str, bytes]] = {}
    if args.logs_json:
        cfg = json.loads(Path(args.logs_json).read_text(encoding="utf-8"))
        for origin, info in cfg.items():
            trusted[origin] = (str(info["key_name"]), base64.b64decode(info["pubkey_b64"]))

    store = PersistentWitnessStore(Path(args.db), slot, priv, trusted_logs=trusted)
    srv = create_witness_http_server(args.host, args.port, store)
    print(json.dumps({
        "status": "LISTENING",
        "bind": f"http://{args.host}:{args.port}",
        "vkey": slot.vkey_string(),
        "protocol": "c2sp.org/tlog-witness",
    }, ensure_ascii=False), flush=True)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        srv.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
