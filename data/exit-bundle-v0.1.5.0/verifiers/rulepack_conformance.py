#!/usr/bin/env python3
"""Partner Rulepack Authoring & Conformance Validator + Multi-Jurisdiction Precedence Resolver (INV-12).

Under Testied's Peer-to-Peer Co-Protocol, RISCON Labs does NOT author authoritative foreign
regulations. Instead, RISCON supplies this open schema conformance validator and non-authoritative
structural skeletons so partner hospitals in US/EU/UK/KR/JP/SG can author, sign, and verify their
own jurisdictional rulepacks and institutional policy parameters.
"""
from __future__ import annotations

import json
import re
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional

ROOT = Path(__file__).resolve().parent.parent
REQUIRED_SCHEMA = "testied-jurisdiction-rulepack/v1"
REQUIRED_OWNERSHIP = "PARTNER_OWNED_JURISDICTION_ADAPTER"
REQUIRED_RELATIONSHIP = "PEER_TO_PEER_CO_PROTOCOL_NOT_VENDOR_CLIENT"
ALLOWED_AUTHORITY_STATUSES = frozenset({
    "NON_AUTHORITATIVE_REFERENCE",
    "NON_AUTHORITATIVE_SKELETON_PARTNER_MUST_AUTHOR",
    "PARTNER_HOSPITAL_SIGNED_POLICY",
})
OVERCLAIM_RE = re.compile(
    r"\b(HIPAA\s+Compliant|HIPAA\s+Exempt|eIDAS\s+Qualified|ONC\s+Certified|FDA\s+Cleared|CE\s+Marked|Court-Proof|Tamper-Proof)\b",
    re.IGNORECASE,
)


def validate_rulepack_conformance(path: Path) -> Dict[str, Any]:
    errors: List[str] = []
    raw = path.read_text(encoding="utf-8")
    try:
        doc = json.loads(raw)
    except Exception as exc:
        return {"valid": False, "path": str(path), "errors": [f"invalid_json:{exc}"]}

    if doc.get("schema") != REQUIRED_SCHEMA:
        errors.append(f"invalid_schema:{doc.get('schema')}")
    if doc.get("ownership_boundary") != REQUIRED_OWNERSHIP:
        errors.append("missing_partner_owned_jurisdiction_adapter")
    if doc.get("relationship") != REQUIRED_RELATIONSHIP:
        errors.append("missing_peer_to_peer_relationship")
    if doc.get("authority_status") not in ALLOWED_AUTHORITY_STATUSES:
        errors.append(f"invalid_authority_status:{doc.get('authority_status')}")
    for req in ("rulepack_id", "jurisdiction", "statute_ref", "verified_date_utc", "record_types", "modes"):
        if not doc.get(req):
            errors.append(f"missing_required_field:{req}")
    if OVERCLAIM_RE.search(raw):
        errors.append("forbidden_regulatory_overclaim_detected")

    return {
        "valid": len(errors) == 0,
        "rulepack_id": doc.get("rulepack_id"),
        "jurisdiction": doc.get("jurisdiction"),
        "authority_status": doc.get("authority_status"),
        "errors": errors,
    }


def resolve_strictest_ceiling(
    *,
    federal_max_hours: Optional[float] = None,
    state_max_hours: Optional[float] = None,
    hospital_policy_max_hours: Optional[float] = None,
) -> Dict[str, Any]:
    """INV-12: Effective multi-jurisdiction ceiling is strictly min() across all supplied applicable caps."""
    candidates = {}
    for name, val in (
        ("federal", federal_max_hours),
        ("state", state_max_hours),
        ("hospital_policy", hospital_policy_max_hours),
    ):
        if val is not None:
            if val <= 0:
                raise ValueError(f"NON_POSITIVE_CEILING:{name}={val}")
            candidates[name] = float(val)
    if not candidates:
        return {
            "resolved": False,
            "effective_max_hours": None,
            "governing_source": None,
            "verdict_tier": "EVIDENCE_INCOMPLETE",
        }
    governing_source = min(candidates, key=lambda k: candidates[k])
    return {
        "resolved": True,
        "effective_max_hours": candidates[governing_source],
        "governing_source": governing_source,
        "all_candidates": candidates,
        "verdict_tier": "POLICY_RESOLVED_STRICTEST_WINS",
    }


def main() -> int:
    packs = sorted((ROOT / "rules").rglob("*.json"))
    results = [validate_rulepack_conformance(p) for p in packs]
    all_ok = len(results) > 0 and all(r["valid"] for r in results)
    print(json.dumps({"ok": all_ok, "checked": len(results), "results": results}, indent=2, ensure_ascii=False))
    return 0 if all_ok else 1


if __name__ == "__main__":
    sys.exit(main())
