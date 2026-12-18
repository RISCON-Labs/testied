#!/usr/bin/env python3
"""Testied Clinical Protocol v1:
  1. Salted / HMAC-SHA256 leaf commitment engine & Track A/B/C policy gate (`testied-commitment/v1`)
  2. Append-only Clinical Amendment & Dual-View reconstruction (`testied-clinical-amendment/v1`)
  3. Legal Hold (FRCP 37(e)) x Crypto-Shredding deterministic destruction gate (`testied-retention-gate/v1`)
  4. Partner-Owned Multi-Jurisdiction Rule Pack evaluator (`testied-jurisdiction-rulepack/v1`,
     with US CMS 42 CFR §482.13(e)-(g) and KR Annex 7 dry-lab reference packs)

Operating Premise (Peer-to-Peer Co-Protocol):
  RISCON Labs operates 100% dry-lab neutral cryptographic/formal verification protocols and open
  rulepack interfaces. Multi-jurisdictional legal interpretation, patient consent, enclave hosting,
  and wet-lab clinical operations remain strictly owned by each partner institution.
"""
from __future__ import annotations

import datetime
import hashlib
import hmac
import json
import secrets
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

ROOT = Path(__file__).resolve().parent.parent

COMMITMENT_SCHEMA = "testied-commitment/v1"
AMENDMENT_SCHEMA = "testied-clinical-amendment/v1"
RULEPACK_SCHEMA = "testied-jurisdiction-rulepack/v1"

PEER_RELATIONSHIP = "PEER_TO_PEER_CO_PROTOCOL_NOT_VENDOR_CLIENT"
PARTNER_RULEPACK_OWNERSHIP = "PARTNER_OWNED_JURISDICTION_ADAPTER"

ALLOWED_TRACKS = ("TRACK_A1_NON_PATIENT", "TRACK_A2_PARTNER_ENCLAVE_ROOT", "TRACK_B_CO_CUSTODY", "TRACK_C_RESTRICTED")

TRACK_C_FORBIDDEN_CATEGORIES = frozenset({
    "PSYCHOTHERAPY_NOTES_164_508_A2",
    "SUD_42_CFR_PART_2_RAW",
    "GENOMIC_RAW_FASTQ_BAM_VCF",
    "COC_IDENTIFIABLE_RESEARCH_RAW",
    "MINOR_CONFIDENTIAL_CARE",
    "OR_VIDEO_RAW",
})

AMENDMENT_EVENT_TYPES = frozenset({
    "ORIGINAL",
    "LATE_ENTRY",
    "ADDENDUM",
    "CORRECTION",
    "ENTERED_IN_ERROR",
    "AMENDMENT_REQUESTED",
    "AMENDMENT_ACCEPTED",
    "AMENDMENT_DENIED",
    "STATEMENT_OF_DISAGREEMENT",
    "REBUTTAL",
    "RECIPIENT_NOTIFICATION",
    "SUPERSEDED",
})


def canonical_bytes(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False).encode("utf-8")


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


# ---------------------------------------------------------------------------
# 1. Salted / Partner-Keyed HMAC Leaf Commitment & Track A/B/C Policy Gate
# ---------------------------------------------------------------------------

def build_leaf_commitment(
    record: Dict[str, Any],
    *,
    track: str,
    record_category: str,
    commitment_scheme: str,
    partner_hmac_key: Optional[bytes] = None,
    leaf_salt: Optional[bytes] = None,
) -> Dict[str, Any]:
    """Build a fail-closed leaf commitment enforcing Track A/B/C & anti-dictionary-attack rules.

    - Track C categories are hard-blocked from Track A (A1 or A2).
    - Patient-derived tracks (A2, B) forbid unkeyed/unsalted `PLAINTEXT-SHA256`.
    - Explicitly declares that salting/HMAC mitigates dictionary guessing ONLY and does NOT constitute
      HIPAA §164.514(b) de-identification (partner's privacy/legal office remains sole authority).
    """
    if track not in ALLOWED_TRACKS:
        raise ValueError(f"UNKNOWN_TRACK:{track}")

    if record_category in TRACK_C_FORBIDDEN_CATEGORIES and track in (
        "TRACK_A1_NON_PATIENT",
        "TRACK_A2_PARTNER_ENCLAVE_ROOT",
    ):
        raise PermissionError(f"TRACK_C_FORBIDDEN_ON_TRACK_A:{record_category}")

    patient_derived = track in ("TRACK_A2_PARTNER_ENCLAVE_ROOT", "TRACK_B_CO_CUSTODY")
    if patient_derived and commitment_scheme == "PLAINTEXT-SHA256":
        raise PermissionError("PLAINTEXT_HASH_FORBIDDEN_FOR_PATIENT_DERIVED")

    payload = canonical_bytes(record)
    domain = f"TESTIED-LEAF:{commitment_scheme}\x00".encode("ascii")

    if commitment_scheme == "HMAC-SHA256-PARTNER-KEYED-V1":
        if not isinstance(partner_hmac_key, (bytes, bytearray)) or len(partner_hmac_key) < 32:
            raise ValueError("PARTNER_HMAC_KEY_MUST_BE_AT_LEAST_32_BYTES")
        digest = hmac.new(bytes(partner_hmac_key), domain + payload, hashlib.sha256).hexdigest()
        opening_material_location = "PARTNER_ENCLAVE_ONLY_NEVER_TRANSMITTED_TO_RISCON"
        salt_hex = None
    elif commitment_scheme == "SALTED-SHA256-256BIT-V1":
        salt = bytes(leaf_salt) if leaf_salt is not None else secrets.token_bytes(32)
        if len(salt) < 32:
            raise ValueError("LEAF_SALT_MUST_BE_AT_LEAST_32_BYTES")
        digest = sha256_hex(domain + salt + payload)
        opening_material_location = "PARTNER_ENCLAVE_ONLY_NEVER_TRANSMITTED_TO_RISCON"
        salt_hex = salt.hex()
    elif commitment_scheme == "PLAINTEXT-SHA256":
        if track != "TRACK_A1_NON_PATIENT":
            raise PermissionError("PLAINTEXT_SHA256_ALLOWED_ONLY_ON_TRACK_A1_NON_PATIENT")
        digest = sha256_hex(domain + payload)
        opening_material_location = "PUBLIC_NON_PATIENT_ARTIFACT"
        salt_hex = None
    else:
        raise ValueError(f"UNSUPPORTED_COMMITMENT_SCHEME:{commitment_scheme}")

    return {
        "schema": COMMITMENT_SCHEMA,
        "relationship": PEER_RELATIONSHIP,
        "track": track,
        "record_category": record_category,
        "commitment_scheme": commitment_scheme,
        "commitment_digest": digest,
        "opening_material_location": opening_material_location,
        "external_transmission_scope": (
            "PARTNER_LOG_ONLY_TREE_HEAD_CHECKPOINT_EXTERNAL"
            if patient_derived
            else "NON_PATIENT_LEAF_AND_TREE_HEAD_EXTERNAL_OK"
        ),
        "salting_is_not_hipaa_deidentification": True,
        "jurisdiction_clearance_owner": "PARTNER_INSTITUTION",
        # Local enclave receipt retains salt_hex strictly inside partner boundary; export strips it.
        "_partner_local_salt_hex": salt_hex,
    }


def export_witness_commitment(local_commitment: Dict[str, Any]) -> Dict[str, Any]:
    """Strip any partner-local opening material before logging inside the partner operational boundary."""
    out = {k: v for k, v in local_commitment.items() if not k.startswith("_")}
    return out


def export_external_checkpoint_root(commitments: List[Dict[str, Any]], *, batch_id: str) -> Dict[str, Any]:
    """Aggregate partner-local commitments into an aggregate tree head so no individual patient-derived
    commitment leaf leaves the partner operational log (HIPAA BA / GDPR pseudonymization defense)."""
    if not commitments:
        raise ValueError("EMPTY_COMMITMENT_BATCH")
    digests = sorted(c["commitment_digest"] for c in commitments)
    tree_head = sha256_hex(
        ("TESTIED-ENCLAVE-TREE-HEAD-V1\x00" + "\n".join(digests)).encode("ascii")
    )
    return {
        "schema": "testied-enclave-tree-head/v1",
        "relationship": PEER_RELATIONSHIP,
        "batch_id": batch_id,
        "leaf_count": len(digests),
        "tree_head_sha256": tree_head,
        "contains_individual_patient_commitments": False,
        "external_transmission_scope": "TREE_HEAD_CHECKPOINT_ONLY",
    }


# ---------------------------------------------------------------------------
# 2. Append-Only Clinical Amendment & Dual-View Reconstruction
# ---------------------------------------------------------------------------

class AmendmentLedger:
    """Append-only clinical record & amendment chain (`testied-clinical-amendment/v1`).

    Preserves immutable historical evidence while deterministically computing Current Clinical View.
    Aligned across HIPAA 45 CFR §164.526, GDPR Art. 16/89, EU EHDS, and Korean Medical Service Act Art. 22.
    """

    def __init__(self) -> None:
        self.events: List[Dict[str, Any]] = []
        self._by_id: Dict[str, Dict[str, Any]] = {}

    def append(
        self,
        *,
        event_id: str,
        event_type: str,
        record_id: str,
        content: Dict[str, Any],
        author_role: str,
        effective_at_utc: str,
        recorded_at_utc: str,
        reason_code: str = "",
        target_event_id: Optional[str] = None,
        target_event_digest: Optional[str] = None,
        authorization_ref: str = "",
    ) -> Dict[str, Any]:
        if event_type not in AMENDMENT_EVENT_TYPES:
            raise ValueError(f"UNSUPPORTED_AMENDMENT_EVENT_TYPE:{event_type}")
        if event_id in self._by_id:
            raise ValueError(f"DUPLICATE_EVENT_ID:{event_id}")

        if event_type in ("ORIGINAL", "LATE_ENTRY"):
            if target_event_id is not None:
                raise ValueError(f"{event_type}_MUST_NOT_SPECIFY_TARGET_EVENT")
        else:
            if not target_event_id or target_event_id not in self._by_id:
                raise ValueError(f"ORPHAN_AMENDMENT_MISSING_TARGET:{target_event_id}")
            target = self._by_id[target_event_id]
            if target["record_id"] != record_id:
                raise ValueError("AMENDMENT_RECORD_ID_MISMATCH")
            if target_event_digest and target_event_digest != target["event_digest"]:
                raise ValueError("AMENDMENT_TARGET_DIGEST_MISMATCH")
            target_event_digest = target["event_digest"]

        prev_digest = self.events[-1]["event_digest"] if self.events else ("0" * 64)
        content_digest = sha256_hex(canonical_bytes(content))
        body = {
            "schema": AMENDMENT_SCHEMA,
            "seq": len(self.events) + 1,
            "event_id": event_id,
            "event_type": event_type,
            "record_id": record_id,
            "content": content,
            "content_digest": content_digest,
            "target_event_id": target_event_id,
            "target_event_digest": target_event_digest,
            "reason_code": reason_code,
            "author_role": author_role,
            "effective_at_utc": effective_at_utc,
            "recorded_at_utc": recorded_at_utc,
            "authorization_ref": authorization_ref,
            "prev_event_digest": prev_digest,
        }
        event_digest = sha256_hex(canonical_bytes(body))
        full = dict(body, event_digest=event_digest)
        self.events.append(full)
        self._by_id[event_id] = full
        return full

    def verify_chain(self) -> Tuple[bool, List[str]]:
        errors: List[str] = []
        seen: Dict[str, Dict[str, Any]] = {}
        prev = "0" * 64
        for idx, ev in enumerate(self.events, 1):
            if ev.get("seq") != idx:
                errors.append(f"seq_mismatch:{idx}")
            if ev.get("prev_event_digest") != prev:
                errors.append(f"prev_digest_mismatch:{idx}")
            body = {k: v for k, v in ev.items() if k != "event_digest"}
            expected_content_digest = sha256_hex(canonical_bytes(ev.get("content")))
            if ev.get("content_digest") != expected_content_digest:
                errors.append(f"content_digest_mismatch:{idx}")
            expected_digest = sha256_hex(canonical_bytes(body))
            if ev.get("event_digest") != expected_digest:
                errors.append(f"event_digest_mismatch:{idx}")
            tid = ev.get("target_event_id")
            if tid is not None:
                if tid not in seen:
                    errors.append(f"dangling_target:{idx}:{tid}")
                elif ev.get("target_event_digest") != seen[tid]["event_digest"]:
                    errors.append(f"target_digest_tampered:{idx}:{tid}")
            seen[ev["event_id"]] = ev
            prev = ev["event_digest"]
        return len(errors) == 0, errors

    def reconstruct_views(self) -> Dict[str, Any]:
        """Deterministically derive Historical Evidence View and Current Clinical View."""
        ok, errs = self.verify_chain()
        if not ok:
            raise ValueError(f"CANNOT_RECONSTRUCT_TAMPERED_CHAIN:{errs}")

        historical_by_record: Dict[str, List[Dict[str, Any]]] = {}
        current_by_record: Dict[str, Dict[str, Any]] = {}

        for ev in self.events:
            rid = ev["record_id"]
            historical_by_record.setdefault(rid, []).append(ev)
            et = ev["event_type"]
            if et in ("ORIGINAL", "LATE_ENTRY"):
                current_by_record[rid] = {
                    "record_id": rid,
                    "status": "ACTIVE",
                    "active_event_id": ev["event_id"],
                    "active_content": ev["content"],
                    "is_late_entry": et == "LATE_ENTRY",
                    "addenda": [],
                    "statements_of_disagreement": [],
                    "rebuttals": [],
                    "notifications_sent": [],
                    "superseded_event_ids": [],
                }
            elif et in ("CORRECTION", "AMENDMENT_ACCEPTED", "SUPERSEDED"):
                cur = current_by_record[rid]
                cur["superseded_event_ids"].append(cur["active_event_id"])
                cur["active_event_id"] = ev["event_id"]
                cur["active_content"] = ev["content"]
                cur["status"] = "ACTIVE_AMENDED"
            elif et == "ADDENDUM":
                current_by_record[rid]["addenda"].append({
                    "event_id": ev["event_id"],
                    "recorded_at_utc": ev["recorded_at_utc"],
                    "content": ev["content"],
                })
            elif et == "ENTERED_IN_ERROR":
                cur = current_by_record[rid]
                cur["superseded_event_ids"].append(cur["active_event_id"])
                cur["status"] = "ENTERED_IN_ERROR_RETRACTED"
                cur["active_event_id"] = ev["event_id"]
                cur["active_content"] = None
                cur["error_tombstone"] = {
                    "reason_code": ev["reason_code"],
                    "recorded_at_utc": ev["recorded_at_utc"],
                    "historical_events_preserved": len(historical_by_record[rid]),
                }
            elif et == "STATEMENT_OF_DISAGREEMENT":
                current_by_record[rid]["statements_of_disagreement"].append({
                    "event_id": ev["event_id"],
                    "recorded_at_utc": ev["recorded_at_utc"],
                    "content": ev["content"],
                })
            elif et == "REBUTTAL":
                current_by_record[rid]["rebuttals"].append({
                    "event_id": ev["event_id"],
                    "recorded_at_utc": ev["recorded_at_utc"],
                    "content": ev["content"],
                })
            elif et == "RECIPIENT_NOTIFICATION":
                current_by_record[rid]["notifications_sent"].append({
                    "event_id": ev["event_id"],
                    "recorded_at_utc": ev["recorded_at_utc"],
                    "content": ev["content"],
                })
            # AMENDMENT_REQUESTED and AMENDMENT_DENIED remain in historical view without replacing clinical text

        return {
            "schema": AMENDMENT_SCHEMA,
            "chain_valid": True,
            "total_events": len(self.events),
            "historical_evidence_view": historical_by_record,
            "current_clinical_view": current_by_record,
        }


# ---------------------------------------------------------------------------
# 3. Legal Hold (FRCP 37(e)) x Crypto-Shredding Deterministic Gate
# ---------------------------------------------------------------------------

def evaluate_destruction_gate(
    *,
    retention_expired: bool,
    permanent_record: bool,
    litigation_hold: bool,
    regulatory_hold: bool,
    active_preservation_obligation: bool,
    partner_destruction_authorized: bool,
    replica_inventory_complete: bool,
) -> Dict[str, Any]:
    """Fail-closed destruction / crypto-shredding gate preventing FRCP 37(e) spoliation & permanent-record loss."""
    blockers: List[str] = []
    if not retention_expired:
        blockers.append("RETENTION_NOT_EXPIRED")
    if permanent_record:
        blockers.append("PERMANENT_RECORD_EXEMPT_FROM_AUTO_SHRED")
    if litigation_hold:
        blockers.append("ACTIVE_LITIGATION_HOLD_FRCP_37E")
    if regulatory_hold:
        blockers.append("ACTIVE_REGULATORY_HOLD")
    if active_preservation_obligation:
        blockers.append("ACTIVE_PRESERVATION_OBLIGATION")
    if not partner_destruction_authorized:
        blockers.append("PARTNER_DESTRUCTION_AUTHORITY_MISSING")
    if not replica_inventory_complete:
        blockers.append("REPLICA_INVENTORY_INCOMPLETE")

    allowed = len(blockers) == 0
    return {
        "schema": "testied-retention-gate/v1",
        "relationship": PEER_RELATIONSHIP,
        "destroy_allowed": allowed,
        "verdict": "DESTROY_ALLOWED" if allowed else "DESTROY_BLOCKED",
        "blockers": blockers,
    }


# ---------------------------------------------------------------------------
# 4. Partner-Owned Multi-Jurisdiction Rule Pack Evaluator (US 42 CFR §482.13 + KR Annex 7)
# ---------------------------------------------------------------------------

def _parse_iso_utc(ts: Optional[str]) -> Optional[datetime.datetime]:
    if not ts:
        return None
    s = ts.strip()
    if s.endswith("Z"):
        s = s[:-1] + "+00:00"
    return datetime.datetime.fromisoformat(s).astimezone(datetime.timezone.utc)


def load_rulepack(path: Path) -> Dict[str, Any]:
    pack = json.loads(path.read_text(encoding="utf-8"))
    if pack.get("schema") != RULEPACK_SCHEMA:
        raise ValueError(f"INVALID_RULEPACK_SCHEMA:{pack.get('schema')}")
    if pack.get("ownership_boundary") != PARTNER_RULEPACK_OWNERSHIP:
        raise ValueError("RULEPACK_MUST_DECLARE_PARTNER_OWNED_JURISDICTION_ADAPTER")
    if pack.get("relationship") != PEER_RELATIONSHIP:
        raise ValueError("RULEPACK_MUST_DECLARE_PEER_TO_PEER_CO_PROTOCOL")
    return pack


def evaluate_restraint_episode_against_rulepack(
    episode: Dict[str, Any],
    rulepack: Dict[str, Any],
) -> Dict[str, Any]:
    """Evaluate a restraint/seclusion episode against any partner-owned jurisdiction rulepack.

    Gap-as-gap principle: missing required clinical/statutory items are sealed explicitly as compliance
    gaps — NEVER backfilled with defaults. Does NOT provide legal advice or regulatory certification.
    """
    gaps: List[Dict[str, str]] = []
    mode_name = episode.get("mode", "")
    modes = rulepack.get("modes") or {}
    if mode_name not in modes:
        gaps.append({"code": "UNKNOWN_RULEPACK_MODE", "detail": f"mode={mode_name} not defined in {rulepack['rulepack_id']}"})
        mode_cfg = {}
    else:
        mode_cfg = modes[mode_name]

    # 1. Prohibitions (e.g., PRN / standing orders under 42 CFR §482.13(e)(6))
    if (rulepack.get("prohibitions") or {}).get("prn_or_standing_order_prohibited"):
        if episode.get("is_prn_or_standing_order") is True:
            gaps.append({
                "code": "PRN_OR_STANDING_ORDER_PROHIBITED",
                "detail": f"PRN or standing order used in violation of {rulepack['statute_ref']}",
            })

    # 2. Required common fields
    for field in rulepack.get("required_common_fields") or []:
        val = episode.get(field)
        if val is None or val == "" or val == [] or val is False:
            gaps.append({"code": f"MISSING_REQUIRED_FIELD:{field}", "detail": f"Required item '{field}' absent; sealed as gap."})

    # 3. Order duration ceiling: federal age-stratified ceiling OR partner hospital_policy_parameter
    age = episode.get("patient_age_years")
    start_dt = _parse_iso_utc(episode.get("start_time_utc"))
    end_dt = _parse_iso_utc(episode.get("end_time_utc"))
    renewal_governed_by = mode_cfg.get("renewal_governed_by", "STATUTORY_OR_TEMPLATE")
    max_hours = None
    ceiling_source = None
    if renewal_governed_by == "HOSPITAL_POLICY":
        partner_max = episode.get("hospital_policy_max_hours")
        if partner_max is None:
            gaps.append({
                "code": "HOSPITAL_POLICY_PARAMETER_UNSUPPLIED",
                "detail": (
                    f"{mode_cfg.get('statute_clause')} delegates renewal ceilings to hospital policy; "
                    "supply partner-approved `hospital_policy_max_hours` (no uniform federal cap)."
                ),
            })
        elif not isinstance(partner_max, (int, float)) or partner_max <= 0:
            gaps.append({
                "code": "INVALID_HOSPITAL_POLICY_PARAMETER",
                "detail": f"hospital_policy_max_hours must be positive numeric; got {partner_max!r}",
            })
        else:
            max_hours = float(partner_max)
            ceiling_source = "PARTNER_HOSPITAL_POLICY"
    elif age is not None and mode_cfg.get("max_order_hours_by_age"):
        for bracket in mode_cfg["max_order_hours_by_age"]:
            lo = bracket["min_age"]
            hi = bracket["max_age"]
            if age >= lo and (hi is None or age <= hi):
                max_hours = bracket["max_hours"]
                ceiling_source = "STATUTORY_AGE_BRACKET"
                break
    elif mode_cfg.get("max_order_hours_by_age"):
        gaps.append({"code": "MISSING_PATIENT_AGE_FOR_ORDER_LIMIT", "detail": "patient_age_years missing; cannot verify age-bracket ceiling."})

    order_duration_hours = None
    if start_dt and end_dt:
        order_duration_hours = round((end_dt - start_dt).total_seconds() / 3600.0, 4)
        if order_duration_hours < 0:
            gaps.append({"code": "NEGATIVE_EPISODE_DURATION", "detail": "end_time_utc precedes start_time_utc."})
        elif max_hours is not None and order_duration_hours > max_hours and not episode.get("renewal_orders_recorded"):
            gap_code = (
                "ORDER_DURATION_EXCEEDS_HOSPITAL_POLICY_LIMIT"
                if ceiling_source == "PARTNER_HOSPITAL_POLICY"
                else "ORDER_DURATION_EXCEEDS_STATUTORY_LIMIT"
            )
            gaps.append({
                "code": gap_code,
                "detail": f"duration={order_duration_hours}h exceeds {max_hours}h ceiling ({mode_cfg.get('statute_clause')}, source={ceiling_source}) without recorded renewal.",
            })

    # 4. 1-hour face-to-face evaluation check (42 CFR §482.13(e)(12))
    f2f_limit_min = mode_cfg.get("face_to_face_required_within_minutes")
    if f2f_limit_min is not None:
        f2f_dt = _parse_iso_utc(episode.get("face_to_face_eval_time_utc"))
        if f2f_dt is None:
            gaps.append({
                "code": "MISSING_FACE_TO_FACE_EVALUATION",
                "detail": f"Face-to-face evaluation within {f2f_limit_min} min required ({mode_cfg.get('statute_clause')}).",
            })
        elif start_dt is not None:
            elapsed_min = round((f2f_dt - start_dt).total_seconds() / 60.0, 2)
            if elapsed_min > f2f_limit_min:
                gaps.append({
                    "code": "LATE_FACE_TO_FACE_EVALUATION",
                    "detail": f"Face-to-face evaluation occurred at +{elapsed_min} min (limit {f2f_limit_min} min).",
                })

    # 5. Death reporting check (42 CFR §482.13(g))
    death_cfg = rulepack.get("death_reporting") or {}
    death_trigger = episode.get("death_trigger")
    if death_trigger and death_trigger in (death_cfg.get("reportable_triggers") or []):
        if not episode.get("cms_death_report_time_utc"):
            gaps.append({
                "code": "MISSING_STATUTORY_DEATH_REPORT",
                "detail": f"Trigger '{death_trigger}' requires statutory death report timestamp ({death_cfg.get('statute_clause')}).",
            })

    return {
        "schema": "testied-rulepack-evaluation/v1",
        "rulepack_id": rulepack["rulepack_id"],
        "authority_status": rulepack.get("authority_status", "NON_AUTHORITATIVE_REFERENCE"),
        "partner_approval_status": rulepack.get("partner_approval_status", "UNAPPROVED_DRYLAB_TEMPLATE"),
        "jurisdiction": rulepack["jurisdiction"],
        "ownership_boundary": rulepack["ownership_boundary"],
        "relationship": rulepack["relationship"],
        "mode": mode_name,
        "renewal_governed_by": renewal_governed_by,
        "ceiling_source": ceiling_source,
        "age_bracket_max_hours": max_hours if ceiling_source == "STATUTORY_AGE_BRACKET" else None,
        "effective_max_hours": max_hours,
        "observed_duration_hours": order_duration_hours,
        "compliance_gaps": gaps,
        "has_gaps": len(gaps) > 0,
        "verdict_tier": (
            "EVIDENCE_INCOMPLETE"
            if any(g["code"].startswith("HOSPITAL_POLICY_PARAMETER_") or g["code"].startswith("MISSING_") for g in gaps)
            else ("POLICY_SATISFIED" if len(gaps) == 0 else "POLICY_GAP_RECORDED")
        ),
        "seal_note": "Neutral gap-as-gap record; legal compliance determination remains with partner hospital & regulators.",
    }
