#!/usr/bin/env python3
"""Partner-BYOS Sovereign WORM Storage Driver (Testied v0.3.0.0).

Eliminates third-party hosting certification bottlenecks on Day 1 under a Peer-to-Peer
Co-Custody model: partner hospitals mount their OWN already-certified sovereign WORM
buckets (AWS S3 Object Lock COMPLIANCE, Azure Immutable Blob WORM, GCS Bucket Lock, or
domestic POSIX WORM storage) as the ciphertext persistence target for Testied's
zero-knowledge (`0 key shares`) preservation engine.

Honesty invariant (`INV-27`):
  - RISCON Labs NEVER claims external hosting certifications it does not hold.
  - Physical hosting certifications (`HDS v2.0`, `HIPAA BAA Storage`, `ISO 27001`,
    `KR MOHW Art. 23 domestic facility`) are attributed strictly to the partner's BYOS
    storage target via explicit attestation metadata.
"""
from __future__ import annotations

import hashlib
import json
import os
import stat
import sys
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))

import sovereign_residency_profiles as srp  # noqa: E402

SCHEMA = "testied-partner-byos-worm/v1"
SUPPORTED_PROVIDERS = {
    "S3_OBJECT_LOCK_COMPLIANCE",
    "AZURE_IMMUTABLE_BLOB_WORM",
    "GCS_BUCKET_LOCK",
    "POSIX_IMMUTABLE_WORM",
}


class ByosWormError(PermissionError):
    """Fail-closed Partner-BYOS WORM storage or residency enforcement error."""


def _parse_iso(ts: str) -> datetime:
    s = ts[:-1] + "+00:00" if ts.endswith("Z") else ts
    return datetime.fromisoformat(s).astimezone(timezone.utc)


def _utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


@dataclass(frozen=True)
class ByosTargetConfig:
    provider_type: str
    bucket_or_container: str
    jurisdiction_profile: str
    storage_zone: str
    partner_owner_org: str
    partner_certifications: List[str]
    worm_mode: str = "COMPLIANCE"

    def validate(self) -> None:
        if self.provider_type not in SUPPORTED_PROVIDERS:
            raise ByosWormError(f"UNSUPPORTED_BYOS_PROVIDER:{self.provider_type}")
        if self.worm_mode != "COMPLIANCE":
            raise ByosWormError(f"WORM_MODE_MUST_BE_COMPLIANCE:{self.worm_mode}")
        try:
            srp.validate_residency_target(
                profile_id=self.jurisdiction_profile,
                storage_zone=self.storage_zone,
                worm_lock_mode=self.worm_mode,
            )
        except Exception as exc:
            raise ByosWormError(f"BYOS_RESIDENCY_REJECTED:{exc}") from exc


def build_cloud_worm_put_headers(
    provider_type: str,
    retention_until_utc: str,
    *,
    legal_hold: bool = False,
    ciphertext_sha256_b64: Optional[str] = None,
) -> Dict[str, str]:
    """Build exact production HTTP WORM headers for partner cloud Object Lock APIs."""
    if provider_type == "S3_OBJECT_LOCK_COMPLIANCE":
        hdrs = {
            "x-amz-object-lock-mode": "COMPLIANCE",
            "x-amz-object-lock-retain-until-date": retention_until_utc,
            "x-amz-object-lock-legal-hold": "ON" if legal_hold else "OFF",
        }
        if ciphertext_sha256_b64:
            hdrs["x-amz-checksum-sha256"] = ciphertext_sha256_b64
        return hdrs
    if provider_type == "AZURE_IMMUTABLE_BLOB_WORM":
        return {
            "x-ms-immutability-policy-mode": "Locked",
            "x-ms-immutability-policy-until-date": retention_until_utc,
            "x-ms-legal-hold": "true" if legal_hold else "false",
        }
    if provider_type == "GCS_BUCKET_LOCK":
        return {
            "x-goog-retention-mode": "Locked",
            "x-goog-retain-until-time": retention_until_utc,
            "x-goog-object-temporary-hold": "true" if legal_hold else "false",
        }
    if provider_type == "POSIX_IMMUTABLE_WORM":
        return {
            "x-testied-worm-mode": "COMPLIANCE",
            "x-testied-retain-until": retention_until_utc,
            "x-testied-legal-hold": "ON" if legal_hold else "OFF",
        }
    raise ByosWormError(f"UNSUPPORTED_BYOS_PROVIDER:{provider_type}")


class LocalByosWormAdapter:
    """Crash-safe dry-lab Partner-BYOS WORM adapter enforcing COMPLIANCE immutability."""

    def __init__(self, root_dir: Path, config: ByosTargetConfig) -> None:
        config.validate()
        self.root_dir = Path(root_dir)
        self.root_dir.mkdir(parents=True, exist_ok=True)
        self.config = config

    def _blob_path(self, po_id: str) -> Path:
        safe = "".join(ch for ch in po_id if ch.isalnum() or ch in ("-", "_"))
        if not safe or safe != po_id:
            raise ByosWormError(f"INVALID_PO_ID:{po_id}")
        return self.root_dir / f"{safe}.enc"

    def _meta_path(self, po_id: str) -> Path:
        return self.root_dir / f"{po_id}.worm.json"

    def put_worm_object(
        self,
        po_id: str,
        ciphertext_bytes: bytes,
        *,
        retention_until_utc: str,
        permanent_record: bool = False,
        legal_hold: bool = False,
        jurisdiction_profile: str,
        storage_zone: str,
    ) -> Dict[str, Any]:
        if jurisdiction_profile != self.config.jurisdiction_profile or storage_zone != self.config.storage_zone:
            raise ByosWormError(
                f"TARGET_ZONE_MISMATCH:expected={self.config.jurisdiction_profile}/{self.config.storage_zone},"
                f"got={jurisdiction_profile}/{storage_zone}"
            )
        try:
            srp.validate_residency_target(
                profile_id=jurisdiction_profile,
                storage_zone=storage_zone,
                worm_lock_mode=self.config.worm_mode,
            )
        except Exception as exc:
            raise ByosWormError(f"RESIDENCY_BLOCKED:{exc}") from exc

        blob = self._blob_path(po_id)
        meta_p = self._meta_path(po_id)
        if blob.exists() or meta_p.exists():
            raise ByosWormError(f"WORM_OVERWRITE_BLOCKED:{po_id}")

        ct_sha384 = hashlib.sha384(ciphertext_bytes).hexdigest()
        tmp = self.root_dir / f".{po_id}.tmp"
        tmp.write_bytes(ciphertext_bytes)
        os.replace(tmp, blob)
        os.chmod(blob, stat.S_IRUSR | stat.S_IRGRP | stat.S_IROTH)

        headers = build_cloud_worm_put_headers(
            self.config.provider_type,
            retention_until_utc,
            legal_hold=legal_hold,
        )
        meta = {
            "schema": SCHEMA,
            "po_id": po_id,
            "provider_type": self.config.provider_type,
            "bucket_or_container": self.config.bucket_or_container,
            "partner_owner_org": self.config.partner_owner_org,
            "jurisdiction_profile": jurisdiction_profile,
            "storage_zone": storage_zone,
            "worm_mode": self.config.worm_mode,
            "deposited_at_utc": _utc_now(),
            "retention_until_utc": retention_until_utc,
            "permanent_record": bool(permanent_record),
            "legal_hold": bool(legal_hold),
            "ciphertext_bytes": len(ciphertext_bytes),
            "ciphertext_sha384": ct_sha384,
            "cloud_headers": headers,
            "status": "LOCKED",
        }
        meta_p.write_text(json.dumps(meta, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        return meta

    def get_worm_object(self, po_id: str) -> bytes:
        blob = self._blob_path(po_id)
        meta_p = self._meta_path(po_id)
        if not blob.exists() or not meta_p.exists():
            raise ByosWormError(f"WORM_OBJECT_NOT_FOUND:{po_id}")
        meta = json.loads(meta_p.read_text(encoding="utf-8"))
        if meta.get("status") != "LOCKED":
            raise ByosWormError(f"WORM_OBJECT_NOT_LOCKED:{po_id}:{meta.get('status')}")
        data = blob.read_bytes()
        if hashlib.sha384(data).hexdigest() != meta["ciphertext_sha384"]:
            raise ByosWormError(f"WORM_BITROT_OR_TAMPER_DETECTED:{po_id}")
        return data

    def set_legal_hold(self, po_id: str, legal_hold: bool) -> Dict[str, Any]:
        meta_p = self._meta_path(po_id)
        if not meta_p.exists():
            raise ByosWormError(f"WORM_OBJECT_NOT_FOUND:{po_id}")
        meta = json.loads(meta_p.read_text(encoding="utf-8"))
        meta["legal_hold"] = bool(legal_hold)
        meta["cloud_headers"] = build_cloud_worm_put_headers(
            self.config.provider_type,
            meta["retention_until_utc"],
            legal_hold=bool(legal_hold),
        )
        meta_p.write_text(json.dumps(meta, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        return meta

    def crypto_shred_object(
        self,
        po_id: str,
        *,
        now_utc: str,
        all_7_guards_passed: bool,
    ) -> Dict[str, Any]:
        blob = self._blob_path(po_id)
        meta_p = self._meta_path(po_id)
        if not meta_p.exists():
            raise ByosWormError(f"WORM_OBJECT_NOT_FOUND:{po_id}")
        meta = json.loads(meta_p.read_text(encoding="utf-8"))
        if meta.get("permanent_record"):
            raise ByosWormError("PERMANENT_RECORD_CANNOT_BE_SHREDDED")
        if meta.get("legal_hold"):
            raise ByosWormError("ACTIVE_LEGAL_HOLD_BLOCKS_SHRED")
        if _parse_iso(now_utc) < _parse_iso(meta["retention_until_utc"]):
            raise ByosWormError("WORM_RETENTION_UNEXPIRED_BLOCKS_SHRED")
        if not all_7_guards_passed:
            raise ByosWormError("SEVEN_GUARD_DESTRUCTION_GATE_INCOMPLETE")

        zeroized_bytes = 0
        if blob.exists():
            os.chmod(blob, stat.S_IRUSR | stat.S_IWUSR)
            size = blob.stat().st_size
            blob.write_bytes(b"\x00" * size)
            blob.unlink()
            zeroized_bytes = size

        meta["status"] = "CRYPTO_SHREDDED"
        meta["shredded_at_utc"] = now_utc
        meta["zeroized_bytes"] = zeroized_bytes
        meta_p.write_text(json.dumps(meta, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        return meta

    def attest_certification_boundary(self) -> Dict[str, Any]:
        """Emit honest INV-27 certification boundary separating RISCON software from Partner-BYOS hosting."""
        return {
            "schema": "testied-byos-certification-boundary/v1",
            "riscon_holds_external_hosting_cert": False,
            "riscon_external_certs_status": {
                "SOC_2_TYPE_II": "NOT_YET_CERTIFIED",
                "ISO_IEC_27001_2022": "NOT_YET_CERTIFIED",
                "FRANCE_HDS_V2": "NOT_YET_CERTIFIED",
                "EU_EIDAS2_QTSP": "NOT_YET_CERTIFIED",
                "KR_CSAP_ISMS_P": "NOT_YET_CERTIFIED",
            },
            "partner_byos_provides_certified_worm": len(self.config.partner_certifications) > 0,
            "partner_byos_owner_org": self.config.partner_owner_org,
            "partner_byos_provider": self.config.provider_type,
            "partner_byos_certifications": list(self.config.partner_certifications),
            "jurisdiction_profile": self.config.jurisdiction_profile,
            "storage_zone": self.config.storage_zone,
            "custodian_holds_decryption_key": False,
        }
