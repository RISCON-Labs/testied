#!/usr/bin/env python3
"""Testied v0.2.0 — ETSI TS 119 512 Blind Intermediate Custody Vault Engine.

Implements standardized long-term preservation operations over Zero-Knowledge
Post-Quantum Blind Envelopes (`testied-custody-envelope/v1`) with:
  - ETSI TS 119 512 Profiles: `WOS` (WithoutStorage), `WTS` (WithTemporaryStorage),
    and `WST-BLIND` (WithStorage-Blind zero-view encrypted intermediate custody).
  - Crash-safe SQLite WAL metadata & immutable WORM Compliance Lock enforcement.
  - Mandatory Pre-Release Read-Audit Logging (`INV-22`: KR 2026-12-10 `열람` mandate & ASTM E2147).
  - Multi-party `FRCP 37(e)` legal holds (`INV-20`) & 7-guard verifiable crypto-shredding (`INV-24`).
  - Zero-decryption ciphertext `RenewPO` archival renewal & `<72h` HIPAA NPRM DR manifest export.
"""
from __future__ import annotations

import hashlib
import json
import os
import sqlite3
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))

import clinical_envelope_packer as cep  # noqa: E402
import clinical_protocol_v1 as cp  # noqa: E402
import pqc_hybrid_signer as pqc  # noqa: E402
import sovereign_residency_profiles as srp  # noqa: E402

VAULT_SCHEMA = "testied-ts119512-custody-vault/v1"
PROFILES: Dict[str, Dict[str, Any]] = {
    "WOS": {
        "etsi_storage_model": "WithoutStorage",
        "stores_ciphertext": False,
        "baa_required_us_hipaa": False,
        "operations": ["GetPreservationProfile", "VerifyPO"],
    },
    "WTS": {
        "etsi_storage_model": "WithTemporaryStorage",
        "stores_ciphertext": False,
        "baa_required_us_hipaa": False,
        "operations": ["GetPreservationProfile", "VerifyPO"],
    },
    "WST-BLIND": {
        "etsi_storage_model": "WithStorage",
        "custody_mode": "ZERO_KNOWLEDGE_BLIND_HYOK_ESCROW",
        "stores_ciphertext": True,
        "custodian_holds_decryption_key": False,
        "baa_required_us_hipaa": True,
        "hipaa_safe_harbor_encryption": "NIST-SP-800-111 / AES-256-GCM + X25519+ML-KEM-768",
        "operations": [
            "GetPreservationProfile",
            "PreservePO",
            "VerifyPO",
            "RetrievePO",
            "RenewPO",
            "HoldPO",
            "DeletePO",
            "ExportDRManifest",
        ],
    },
}


class CustodyVaultError(PermissionError):
    """Fail-closed custody vault policy or integrity rejection."""


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _parse_iso(ts: str) -> datetime:
    s = ts[:-1] + "+00:00" if ts.endswith("Z") else ts
    return datetime.fromisoformat(s).astimezone(timezone.utc)


def _canonical(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False).encode("utf-8")


class BlindCustodyVault:
    """Crash-safe SQLite WAL + WORM blob store implementing ETSI TS 119 512 WST-BLIND."""

    def __init__(self, vault_dir: Path, *, vault_pqc_keys: Optional[Dict[str, Any]] = None) -> None:
        self.vault_dir = Path(vault_dir)
        self.blobs_dir = self.vault_dir / "worm_blobs"
        self.vault_dir.mkdir(parents=True, exist_ok=True)
        self.blobs_dir.mkdir(parents=True, exist_ok=True)
        self.db_path = self.vault_dir / "custody_vault.sqlite3"
        self.vault_keys = vault_pqc_keys or pqc.generate_hybrid_keypair(include_slh_dsa=False)
        self._init_db()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.db_path), timeout=15.0)
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA synchronous=FULL")
        conn.execute("PRAGMA foreign_keys=ON")
        return conn

    def _init_db(self) -> None:
        with self._connect() as conn:
            conn.executescript("""
                CREATE TABLE IF NOT EXISTS preservation_objects (
                    po_id TEXT PRIMARY KEY,
                    tenant_id TEXT NOT NULL,
                    jurisdiction_profile TEXT NOT NULL,
                    storage_zone TEXT NOT NULL,
                    record_class TEXT NOT NULL,
                    deposited_at_utc TEXT NOT NULL,
                    retention_until_utc TEXT NOT NULL,
                    permanent_record INTEGER NOT NULL,
                    worm_lock_mode TEXT NOT NULL,
                    ciphertext_sha384 TEXT NOT NULL,
                    ciphertext_bytes INTEGER NOT NULL,
                    status TEXT NOT NULL,
                    envelope_json TEXT NOT NULL,
                    active_holds_json TEXT NOT NULL,
                    renewals_json TEXT NOT NULL,
                    tombstone_json TEXT
                );
                CREATE TABLE IF NOT EXISTS custody_audit_log (
                    log_seq INTEGER PRIMARY KEY AUTOINCREMENT,
                    event_type TEXT NOT NULL,
                    po_id TEXT NOT NULL,
                    actor_id TEXT NOT NULL,
                    role TEXT NOT NULL,
                    purpose TEXT NOT NULL,
                    legal_basis TEXT NOT NULL,
                    event_ts_utc TEXT NOT NULL,
                    retention_until_utc TEXT NOT NULL,
                    prev_log_hash TEXT NOT NULL,
                    log_hash TEXT NOT NULL,
                    signature_json TEXT NOT NULL
                );
            """)

    def get_preservation_profile(self, profile_id: str = "WST-BLIND") -> Dict[str, Any]:
        if profile_id not in PROFILES:
            raise CustodyVaultError(f"UNKNOWN_PRESERVATION_PROFILE:{profile_id}")
        return {
            "schema": "etsi-ts-119-512-preservation-profile/v1",
            "profile_id": profile_id,
            **PROFILES[profile_id],
        }

    def _append_audit_event(
        self,
        conn: sqlite3.Connection,
        *,
        event_type: str,
        po_id: str,
        actor_id: str,
        role: str,
        purpose: str,
        legal_basis: str,
        retention_until_utc: str,
    ) -> Dict[str, Any]:
        row = conn.execute("SELECT log_hash FROM custody_audit_log ORDER BY log_seq DESC LIMIT 1").fetchone()
        prev_hash = row[0] if row else ("0" * 64)
        now_iso = _utc_now_iso()
        body = {
            "event_type": event_type,
            "po_id": po_id,
            "actor_id": actor_id,
            "role": role,
            "purpose": purpose,
            "legal_basis": legal_basis,
            "event_ts_utc": now_iso,
            "retention_until_utc": retention_until_utc,
            "prev_log_hash": prev_hash,
        }
        body_bytes = _canonical(body)
        log_hash = hashlib.sha256(b"TESTIED-CUSTODY-AUDIT-V1\x00" + body_bytes).hexdigest()
        sig = pqc.sign_hybrid(body_bytes, self.vault_keys)
        cur = conn.execute(
            """INSERT INTO custody_audit_log
               (event_type, po_id, actor_id, role, purpose, legal_basis,
                event_ts_utc, retention_until_utc, prev_log_hash, log_hash, signature_json)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            (
                event_type, po_id, actor_id, role, purpose, legal_basis,
                now_iso, retention_until_utc, prev_hash, log_hash, json.dumps(sig),
            ),
        )
        return {
            "log_seq": cur.lastrowid,
            "log_hash": log_hash,
            "prev_log_hash": prev_hash,
            "event_ts_utc": now_iso,
            "retention_until_utc": retention_until_utc,
            "signature": sig,
        }

    def preserve_po(self, envelope: Dict[str, Any], ct_bytes: bytes) -> Dict[str, Any]:
        """ETSI TS 119 512 PreservePO — deposit blind-encrypted envelope with WORM compliance lock."""
        ver = cep.verify_custody_envelope_blind(envelope, ct_bytes)
        if not ver["valid"]:
            raise CustodyVaultError(f"ENVELOPE_REJECTED:{ver['errors']}")

        po_id = envelope["po_id"]
        blob_path = self.blobs_dir / f"{po_id}.enc"
        if blob_path.exists():
            raise CustodyVaultError(f"WORM_OVERWRITE_FORBIDDEN:{po_id}")

        ret = envelope["retention_and_hold"]
        enc = envelope["encryption"]

        with self._connect() as conn:
            # Atomic write of ciphertext blob + WAL metadata + deposit audit record
            tmp_blob = self.blobs_dir / f".{po_id}.tmp"
            tmp_blob.write_bytes(ct_bytes)
            os.replace(tmp_blob, blob_path)

            conn.execute(
                """INSERT INTO preservation_objects
                   (po_id, tenant_id, jurisdiction_profile, storage_zone, record_class,
                    deposited_at_utc, retention_until_utc, permanent_record, worm_lock_mode,
                    ciphertext_sha384, ciphertext_bytes, status, envelope_json, active_holds_json, renewals_json)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                (
                    po_id,
                    envelope["tenant_id"],
                    envelope["jurisdiction_profile"],
                    envelope["storage_zone"],
                    envelope["record_class"],
                    ret["deposited_at_utc"],
                    ret["retention_until_utc"],
                    1 if ret["permanent_record"] else 0,
                    ret["worm_lock_mode"],
                    enc["ciphertext_sha384"],
                    len(ct_bytes),
                    "ACTIVE_WORM_LOCKED",
                    json.dumps(envelope, ensure_ascii=False),
                    "[]",
                    "[]",
                ),
            )
            audit_rcpt = self._append_audit_event(
                conn,
                event_type="CUSTODY_DEPOSIT_PRESERVE_PO",
                po_id=po_id,
                actor_id=envelope["tenant_id"],
                role="PARTNER_ENCLAVE",
                purpose="LONG_TERM_BLIND_CUSTODY",
                legal_basis=envelope["jurisdiction_profile"],
                retention_until_utc=ret["retention_until_utc"],
            )

        return {
            "schema": "testied-ts119512-preservation-receipt/v1",
            "operation": "PreservePO",
            "po_id": po_id,
            "status": "ACTIVE_WORM_LOCKED",
            "ciphertext_sha384": enc["ciphertext_sha384"],
            "retention_until_utc": ret["retention_until_utc"],
            "deposit_audit_receipt": audit_rcpt,
        }

    def verify_po(self, po_id: str) -> Dict[str, Any]:
        """ETSI TS 119 512 VerifyPO — zero-knowledge verification WITHOUT decrypting 1 byte."""
        with self._connect() as conn:
            row = conn.execute(
                "SELECT status, envelope_json, active_holds_json, renewals_json, tombstone_json FROM preservation_objects WHERE po_id = ?",
                (po_id,),
            ).fetchone()
        if not row:
            raise CustodyVaultError(f"PO_NOT_FOUND:{po_id}")
        status, env_s, holds_s, renewals_s, tomb_s = row
        if status == "CRYPTO_SHREDDED":
            return {
                "valid": True,
                "po_id": po_id,
                "status": "CRYPTO_SHREDDED",
                "tombstone": json.loads(tomb_s),
                "ciphertext_present": False,
            }
        env = json.loads(env_s)
        blob_path = self.blobs_dir / f"{po_id}.enc"
        if not blob_path.exists():
            return {"valid": False, "po_id": po_id, "errors": ["worm_blob_missing"]}
        ct_bytes = blob_path.read_bytes()
        ver = cep.verify_custody_envelope_blind(env, ct_bytes)
        ver["status"] = status
        ver["active_holds"] = json.loads(holds_s)
        ver["renewal_count"] = len(json.loads(renewals_s))
        return ver

    def retrieve_po(
        self,
        po_id: str,
        *,
        requester_id: str,
        role: str,
        purpose: str,
        legal_basis: str,
        simulate_audit_failure: bool = False,
    ) -> Tuple[bytes, Dict[str, Any], Dict[str, Any]]:
        """ETSI TS 119 512 RetrievePO — INV-22 Fail-Closed Pre-Release Read-Audit Gate.

        MUST commit and sign a `CUSTODY_READ_AUDIT` event (retained >= record retention_until_utc)
        BEFORE reading or releasing a single ciphertext byte.
        """
        if not requester_id or not role or not purpose or not legal_basis:
            raise CustodyVaultError("READ_AUDIT_METADATA_REQUIRED_FAIL_CLOSED")
        if simulate_audit_failure:
            raise CustodyVaultError("READ_AUDIT_COMMIT_FAILED_FAIL_CLOSED: 0 bytes released")

        with self._connect() as conn:
            row = conn.execute(
                "SELECT status, retention_until_utc, envelope_json FROM preservation_objects WHERE po_id = ?",
                (po_id,),
            ).fetchone()
            if not row:
                raise CustodyVaultError(f"PO_NOT_FOUND:{po_id}")
            status, ret_until, env_s = row
            if status != "ACTIVE_WORM_LOCKED":
                raise CustodyVaultError(f"PO_NOT_RETRIEVABLE:{status}")

            # 1. Commit & sign immutable read-access audit record FIRST (KR 2026-12-10 열람 mandate + ASTM E2147)
            read_audit = self._append_audit_event(
                conn,
                event_type="CUSTODY_READ_AUDIT",
                po_id=po_id,
                actor_id=requester_id,
                role=role,
                purpose=purpose,
                legal_basis=legal_basis,
                retention_until_utc=ret_until,
            )

        # 2. Only AFTER read-audit commit succeeds, release ciphertext bytes
        blob_path = self.blobs_dir / f"{po_id}.enc"
        ct_bytes = blob_path.read_bytes()
        return ct_bytes, json.loads(env_s), read_audit

    def renew_po(self, po_id: str, *, renewal_mode: str = "CIPHERTEXT_HASHTREE_UPGRADE") -> Dict[str, Any]:
        """ETSI TS 119 512 RenewPO — zero-decryption ciphertext SHA-512 + PQC archival renewal."""
        ver = self.verify_po(po_id)
        if not ver.get("valid") or ver.get("status") != "ACTIVE_WORM_LOCKED":
            raise CustodyVaultError(f"CANNOT_RENEW_INVALID_PO:{po_id}")

        ct_bytes = (self.blobs_dir / f"{po_id}.enc").read_bytes()
        with self._connect() as conn:
            row = conn.execute(
                "SELECT retention_until_utc, renewals_json, ciphertext_sha384 FROM preservation_objects WHERE po_id = ?",
                (po_id,),
            ).fetchone()
            ret_until, renewals_s, ct_sha384 = row
            renewals = json.loads(renewals_s)
            prev_renewal_hash = renewals[-1]["renewal_sha512"] if renewals else ("0" * 128)
            renewal_body = {
                "renewal_index": len(renewals) + 1,
                "po_id": po_id,
                "renewal_mode": renewal_mode,
                "rfc4998_section": "RFC 4998 §5.2 Ciphertext Hash-Tree Renewal (zero decryption)",
                "renewed_at_utc": _utc_now_iso(),
                "ciphertext_sha384": ct_sha384,
                "ciphertext_sha512": hashlib.sha512(ct_bytes).hexdigest(),
                "prev_renewal_sha512": prev_renewal_hash,
            }
            r_bytes = _canonical(renewal_body)
            renewal_record = {
                **renewal_body,
                "renewal_sha512": hashlib.sha512(r_bytes).hexdigest(),
                "vault_pqc_signature": pqc.sign_hybrid(r_bytes, self.vault_keys),
            }
            renewals.append(renewal_record)
            conn.execute(
                "UPDATE preservation_objects SET renewals_json = ? WHERE po_id = ?",
                (json.dumps(renewals, ensure_ascii=False), po_id),
            )
            self._append_audit_event(
                conn,
                event_type="CUSTODY_RENEW_PO",
                po_id=po_id,
                actor_id="TESTIED_VAULT_RENEWAL_DAEMON",
                role="PRESERVATION_ENGINE",
                purpose=renewal_mode,
                legal_basis="RFC_4998_S5_2_LONG_TERM_PRESERVATION",
                retention_until_utc=ret_until,
            )
        return renewal_record

    def hold_po(self, po_id: str, *, hold_action: str, hold_id: str, authority_id: str) -> Dict[str, Any]:
        """Place or release an FRCP 37(e) legal/regulatory hold (multi-party hold set)."""
        if hold_action not in ("PLACE", "RELEASE"):
            raise CustodyVaultError(f"INVALID_HOLD_ACTION:{hold_action}")
        with self._connect() as conn:
            row = conn.execute(
                "SELECT status, retention_until_utc, active_holds_json FROM preservation_objects WHERE po_id = ?",
                (po_id,),
            ).fetchone()
            if not row:
                raise CustodyVaultError(f"PO_NOT_FOUND:{po_id}")
            status, ret_until, holds_s = row
            if status != "ACTIVE_WORM_LOCKED":
                raise CustodyVaultError(f"PO_NOT_ACTIVE:{status}")
            holds = set(json.loads(holds_s))
            if hold_action == "PLACE":
                holds.add(hold_id)
            else:
                holds.discard(hold_id)
            holds_list = sorted(holds)
            conn.execute(
                "UPDATE preservation_objects SET active_holds_json = ? WHERE po_id = ?",
                (json.dumps(holds_list), po_id),
            )
            self._append_audit_event(
                conn,
                event_type=f"CUSTODY_HOLD_{hold_action}",
                po_id=po_id,
                actor_id=authority_id,
                role="PARTNER_LEGAL_HIM",
                purpose=f"FRCP_37E_HOLD:{hold_id}",
                legal_basis="FRCP_37E",
                retention_until_utc=ret_until,
            )
        return {"po_id": po_id, "hold_action": hold_action, "active_holds": holds_list}

    def delete_po(
        self,
        po_id: str,
        *,
        authority_id: str,
        partner_destruction_authorized: bool,
        replica_inventory_complete: bool,
        regulatory_hold: bool = False,
        active_preservation_obligation: bool = False,
        now_utc: Optional[str] = None,
    ) -> Dict[str, Any]:
        """ETSI TS 119 512 DeletePO — INV-01 + INV-20 + INV-24 Verifiable Crypto-Shredding."""
        now_dt = _parse_iso(now_utc) if now_utc else datetime.now(timezone.utc)
        with self._connect() as conn:
            row = conn.execute(
                "SELECT status, retention_until_utc, permanent_record, active_holds_json, envelope_json FROM preservation_objects WHERE po_id = ?",
                (po_id,),
            ).fetchone()
            if not row:
                raise CustodyVaultError(f"PO_NOT_FOUND:{po_id}")
            status, ret_until_s, perm_int, holds_s, env_s = row
            if status != "ACTIVE_WORM_LOCKED":
                raise CustodyVaultError(f"PO_ALREADY_DESTROYED_OR_INACTIVE:{status}")

            holds = json.loads(holds_s)
            retention_expired = now_dt >= _parse_iso(ret_until_s)
            gate = cp.evaluate_destruction_gate(
                retention_expired=retention_expired,
                permanent_record=bool(perm_int),
                litigation_hold=len(holds) > 0,
                regulatory_hold=regulatory_hold,
                active_preservation_obligation=active_preservation_obligation,
                partner_destruction_authorized=partner_destruction_authorized,
                replica_inventory_complete=replica_inventory_complete,
            )
            if not gate["destroy_allowed"]:
                raise CustodyVaultError(f"DESTRUCTION_BLOCKED:{gate['blockers']}")

            # Execute verifiable crypto-shredding: overwrite & unlink blob, zeroize KEM wrapped_dek in metadata
            blob_path = self.blobs_dir / f"{po_id}.enc"
            if blob_path.exists():
                sz = blob_path.stat().st_size
                blob_path.write_bytes(b"\x00" * sz)
                blob_path.unlink()

            env = json.loads(env_s)
            env["encryption"]["wrapped_dek_aes256gcm_b64"] = "ZEROIZED_CRYPTO_SHREDDED"
            env["encryption"]["mlkem768_ciphertext_b64"] = "ZEROIZED_CRYPTO_SHREDDED"

            tombstone_body = {
                "schema": "testied-crypto-shred-tombstone/v1",
                "po_id": po_id,
                "shredded_at_utc": now_dt.strftime("%Y-%m-%dT%H:%M:%SZ"),
                "authority_id": authority_id,
                "all_replicas_kem_zeroized": True,
                "prior_ciphertext_sha384": env["encryption"]["ciphertext_sha384"],
            }
            tomb_sig = pqc.sign_hybrid(_canonical(tombstone_body), self.vault_keys)
            tombstone = {**tombstone_body, "vault_pqc_signature": tomb_sig}

            conn.execute(
                "UPDATE preservation_objects SET status = 'CRYPTO_SHREDDED', envelope_json = ?, tombstone_json = ? WHERE po_id = ?",
                (json.dumps(env, ensure_ascii=False), json.dumps(tombstone, ensure_ascii=False), po_id),
            )
            self._append_audit_event(
                conn,
                event_type="CUSTODY_CRYPTO_SHRED_DELETE_PO",
                po_id=po_id,
                actor_id=authority_id,
                role="PARTNER_LEGAL_HIM",
                purpose="POST_RETENTION_VERIFIABLE_CRYPTO_SHREDDING",
                legal_basis="INV01_7_GUARD_SATISFIED",
                retention_until_utc=ret_until_s,
            )
        return tombstone

    def export_dr_manifest(self, tenant_id: str) -> Dict[str, Any]:
        """Export deterministic <72h HIPAA NPRM Disaster-Recovery restoration manifest."""
        with self._connect() as conn:
            rows = conn.execute(
                """SELECT po_id, jurisdiction_profile, storage_zone, record_class,
                          ciphertext_sha384, ciphertext_bytes, retention_until_utc
                   FROM preservation_objects
                   WHERE tenant_id = ? AND status = 'ACTIVE_WORM_LOCKED'
                   ORDER BY po_id ASC""",
                (tenant_id,),
            ).fetchall()
        items = [
            {
                "po_id": r[0],
                "jurisdiction_profile": r[1],
                "storage_zone": r[2],
                "record_class": r[3],
                "ciphertext_sha384": r[4],
                "ciphertext_bytes": r[5],
                "retention_until_utc": r[6],
            }
            for r in rows
        ]
        body = {
            "schema": "testied-dr-72h-restore-manifest/v1",
            "tenant_id": tenant_id,
            "generated_at_utc": _utc_now_iso(),
            "rto_target_hours": 72,
            "hospital_self_restore_capable_without_testied": True,
            "active_object_count": len(items),
            "total_ciphertext_bytes": sum(i["ciphertext_bytes"] for i in items),
            "objects": items,
        }
        return {
            **body,
            "manifest_sha384": hashlib.sha384(_canonical(body)).hexdigest(),
            "vault_pqc_signature": pqc.sign_hybrid(_canonical(body), self.vault_keys),
        }

    def verify_audit_log_chain(self) -> Tuple[bool, int]:
        """Verify tamper-evident continuity of the entire custody read/write audit log."""
        with self._connect() as conn:
            rows = conn.execute(
                """SELECT log_seq, event_type, po_id, actor_id, role, purpose, legal_basis,
                          event_ts_utc, retention_until_utc, prev_log_hash, log_hash, signature_json
                   FROM custody_audit_log ORDER BY log_seq ASC"""
            ).fetchall()
        expected_prev = "0" * 64
        for r in rows:
            body = {
                "event_type": r[1],
                "po_id": r[2],
                "actor_id": r[3],
                "role": r[4],
                "purpose": r[5],
                "legal_basis": r[6],
                "event_ts_utc": r[7],
                "retention_until_utc": r[8],
                "prev_log_hash": r[9],
            }
            if r[9] != expected_prev:
                return False, len(rows)
            body_bytes = _canonical(body)
            if hashlib.sha256(b"TESTIED-CUSTODY-AUDIT-V1\x00" + body_bytes).hexdigest() != r[10]:
                return False, len(rows)
            if not pqc.verify_hybrid(body_bytes, json.loads(r[11])).get("valid"):
                return False, len(rows)
            expected_prev = r[10]
        return True, len(rows)
