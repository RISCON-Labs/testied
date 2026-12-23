#!/usr/bin/env python3
"""Sovereign Data Residency & Extraterritorial Isolation Policy Gate (INV-23)."""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Dict, List

ROOT = Path(__file__).resolve().parent.parent
DEFAULT_PROFILES_PATH = ROOT / "data/custody/residency_profiles.json"

SCHEMA = "testied-sovereign-residency-profiles/v1"


class ResidencyViolationError(PermissionError):
    """Raised fail-closed when a storage target violates sovereign residency rules."""


def load_residency_profiles(path: Path = DEFAULT_PROFILES_PATH) -> Dict[str, Any]:
    doc = json.loads(path.read_text(encoding="utf-8"))
    if doc.get("schema") != SCHEMA:
        raise ValueError(f"INVALID_RESIDENCY_SCHEMA:{doc.get('schema')}")
    return doc["profiles"]


def validate_residency_target(
    *,
    profile_id: str,
    storage_zone: str,
    target_extraterritorial_exposed: bool = False,
    worm_lock_mode: str = "COMPLIANCE",
    geo_replica_count: int = 2,
    rto_hours: float = 24.0,
    profiles: Dict[str, Any] | None = None,
) -> Dict[str, Any]:
    profs = profiles if profiles is not None else load_residency_profiles()
    if profile_id not in profs:
        raise ResidencyViolationError(f"UNKNOWN_JURISDICTION_PROFILE:{profile_id}")
    prof = profs[profile_id]
    violations: List[str] = []

    if storage_zone not in prof["allowed_storage_zones"]:
        violations.append(f"DISALLOWED_STORAGE_ZONE:{storage_zone}:allowed={prof['allowed_storage_zones']}")
    if prof["forbid_extraterritorial_control"] and target_extraterritorial_exposed:
        violations.append("EXTRATERRITORIAL_LAW_EXPOSURE_FORBIDDEN")
    if worm_lock_mode != prof["worm_lock_mode_required"]:
        violations.append(f"WORM_LOCK_MODE_INSUFFICIENT:{worm_lock_mode}!={prof['worm_lock_mode_required']}")
    if geo_replica_count < int(prof["min_geo_replicas"]):
        violations.append(f"GEO_REPLICAS_BELOW_MIN:{geo_replica_count}<{prof['min_geo_replicas']}")
    if rto_hours > float(prof["max_rto_hours"]):
        violations.append(f"RTO_EXCEEDS_MAX:{rto_hours}>{prof['max_rto_hours']}")

    if violations:
        raise ResidencyViolationError("; ".join(violations))

    return {
        "valid": True,
        "profile_id": profile_id,
        "jurisdiction": prof["jurisdiction"],
        "storage_zone": storage_zone,
        "worm_lock_mode": worm_lock_mode,
        "geo_replica_count": geo_replica_count,
        "rto_hours": rto_hours,
        "mandatory_read_audit_log": prof["mandatory_read_audit_log"],
        "read_audit_retention_matches_record": prof["read_audit_retention_matches_record"],
        "min_retention_years": prof["min_retention_years"],
    }
