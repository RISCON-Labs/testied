#!/usr/bin/env python3
"""Deployable Multi-Institution C2SP `tlog-witness` HTTP Node Daemon (SQLite WAL).

Allows >=3 administratively independent partner hospitals/consortia to run their own
C2SP `tlog-cosignature/v1` witness nodes (`POST /add-checkpoint`, `GET /vkey`, `GET /healthz`),
upgrading Testied's 3-of-4 witness quorum from single-operator simulation to genuine
multi-institution non-equivocation.
"""
from __future__ import annotations

import base64
import http.server
import json
import sqlite3
import struct
import sys
import threading
from pathlib import Path
from typing import Any, Dict, Optional, Tuple

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))

import tlog_witness_protocol as tw  # noqa: E402


class PersistentWitnessStore:
    """Crash-safe SQLite WAL persistent monotonic witness state."""

    def __init__(self, db_path: Path, slot: tw.WitnessSlot, priv_key: Ed25519PrivateKey) -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self.slot = slot
        self._priv = priv_key
        self._lock = threading.Lock()
        with self._connect() as conn:
            conn.execute("""
                CREATE TABLE IF NOT EXISTS witness_heads (
                    origin TEXT PRIMARY KEY,
                    tree_size INTEGER NOT NULL,
                    root_hash_hex TEXT NOT NULL,
                    timestamp_sec INTEGER NOT NULL
                )
            """)

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.db_path), timeout=10.0)
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA synchronous=FULL")
        return conn

    def cosign_checkpoint(self, origin: str, tree_size: int, root_hash_hex: str, timestamp_sec: int) -> Dict[str, Any]:
        root_bytes = bytes.fromhex(root_hash_hex)
        if len(root_bytes) != 32:
            raise ValueError("ROOT_HASH_MUST_BE_32_BYTES")
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT tree_size, root_hash_hex, timestamp_sec FROM witness_heads WHERE origin = ?",
                (origin,),
            ).fetchone()
            if row is not None:
                prev_size, prev_root, prev_ts = row
                if tree_size < prev_size:
                    raise PermissionError(f"ROLLBACK_REJECTED:prev={prev_size},got={tree_size}")
                if tree_size == prev_size and root_hash_hex != prev_root:
                    raise PermissionError(f"SPLIT_VIEW_EQUIVOCATION_REJECTED:size={tree_size}")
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
            }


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

        def do_GET(self) -> None:  # noqa: N802
            if self.path == "/healthz":
                self._send_json(200, {"ok": True, "slot_id": store.slot.slot_id, "operator_org": store.slot.operator_org})
            elif self.path == "/vkey":
                self._send_json(200, {
                    "slot_id": store.slot.slot_id,
                    "witness_name": store.slot.witness_name,
                    "operator_org": store.slot.operator_org,
                    "vkey": store.slot.vkey_string(),
                })
            else:
                self._send_json(404, {"error": "not_found"})

        def do_POST(self) -> None:  # noqa: N802
            if self.path != "/add-checkpoint":
                self._send_json(404, {"error": "not_found"})
                return
            try:
                length = int(self.headers.get("Content-Length", "0"))
                if length <= 0 or length > 8192:
                    self._send_json(400, {"error": "invalid_content_length"})
                    return
                body = json.loads(self.rfile.read(length).decode("utf-8"))
                cosig = store.cosign_checkpoint(
                    origin=str(body["origin"]),
                    tree_size=int(body["tree_size"]),
                    root_hash_hex=str(body["root_hash_hex"]),
                    timestamp_sec=int(body["timestamp_sec"]),
                )
                self._send_json(200, cosig)
            except PermissionError as exc:
                self._send_json(409, {"error": str(exc)})
            except Exception as exc:
                self._send_json(400, {"error": str(exc)})

    return http.server.ThreadingHTTPServer((host, port), Handler)
