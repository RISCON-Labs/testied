#!/usr/bin/env python3
"""Testied Evidence Lock v1 — Fail-Closed Offline Audit Evidence & Scope Verifier.

Stdlib-only (`python3 -I` safe, zero external dependencies, zero network egress).

Enforces the 7-field immutable evidence-lock contract on offline Exit Bundles:
  1. `workflow_sha256`    — pins the exact verification workflow specification
  2. `scope_sha256`       — pins a machine-validated authorization scope (rejects human-only claims)
  3. `raw_sha256`         — SHA-256 over the exact raw artifact bytes (dir_fd + O_NOFOLLOW)
  4. `metadata_sha256`    — SHA-256 over canonicalized metadata (strictly separated from raw bytes)
  5. `environment_sha256` — pins verifier/runtime environment identity for reproducibility
  6. `control_ref`        — binds every PASS record to an equivalent rejected negative control
  7. `verdict` / `reason` — locked strictly to Testied's native enum {"PASS", "HOLD", "BLOCK"}

Additional fail-closed defenses:
  - Verbatim byte-range quote verification against raw artifact bytes (zero paraphrase drift)
  - Duplicate-key-rejecting strict JSON parser + post-decode NFKC Track-C hard block
    (defeats JSON Unicode escape and raw-byte parser differentials)
  - 4-byte length-prefixed canonical lock digest (immune to delimiter boundary-shift collisions)
  - Environment- and revision-bound negative trace validation with explicit expiry checks
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import stat
import unicodedata
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

SCHEMA_ID = "testied-evidence-lock/v1"
NEG_TRACE_SCHEMA_ID = "testied-negative-trace/v1"
NATIVE_VERDICT_ENUM = ("PASS", "HOLD", "BLOCK")
HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
SAFE_REL_SEG_RE = re.compile(r"^[A-Za-z0-9._-]{1,128}$")
MAX_ARTIFACT_BYTES = 16 * 1024 * 1024  # 16 MiB hard cap

# Track-C sensitive regulatory markers checked strictly AFTER full JSON decode + NFKC + invisible strip + skeleton
TRACK_C_MARKERS = (
    "42_cfr_part_2",
    "42 cfr part 2",
    "42cfrpart2",
    "psychotherapy_notes",
    "raw_genomic_sequence",
    "sud_part2_restricted",
)
TRACK_C_SKELETONS = (
    "42cfrpart2",
    "psychotherapynotes",
    "rawgenomicsequence",
    "sudpart2restricted",
)
SUBSTANTIVE_NEG_CONTROL_PREFIXES = (
    "raw_sha256_mismatch",
    "quote_",
    "track_c_hard_block:",
    "json_strict_parse_error:",
)
STRUCTURAL_CONTROL_ERRORS = (
    "record_not_object",
    "schema_mismatch",
    "verdict_enum_invalid",
    "reason_invalid",
    "scope_invalid:",
    "scope_sha256_mismatch",
    "workflow_sha256_mismatch",
    "environment_sha256_mismatch",
    "artifact_out_of_machine_scope",
    "raw_read_error:",
    "metadata_missing_or_invalid",
    "metadata_sha256_mismatch",
    "quotes_not_list",
    "lock_sha256_mismatch",
)


class EvidenceLockError(ValueError):
    """Raised when an evidence artifact, scope, or lock violates fail-closed invariants."""


def _is_strict_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _is_hex64(value: Any) -> bool:
    return isinstance(value, str) and bool(HEX64_RE.fullmatch(value))


def _len_prefix(data: bytes) -> bytes:
    return len(data).to_bytes(4, "big") + data


def canonical_json_bytes(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def strict_json_loads(raw_bytes: bytes, *, allow_utf8_bom: bool = False) -> Any:
    """Decode UTF-8 JSON while failing closed on duplicate object keys or non-standard constants."""

    def _reject_dups(pairs: List[Tuple[str, Any]]) -> Dict[str, Any]:
        out: Dict[str, Any] = {}
        for k, v in pairs:
            if k in out:
                raise EvidenceLockError(f"duplicate_json_key:{k}")
            out[k] = v
        return out

    def _reject_const(tok: str) -> Any:
        raise EvidenceLockError(f"non_standard_json_constant:{tok}")

    try:
        text = raw_bytes.decode("utf-8-sig" if allow_utf8_bom else "utf-8")
        return json.loads(text, object_pairs_hook=_reject_dups, parse_constant=_reject_const)
    except EvidenceLockError:
        raise
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise EvidenceLockError(f"invalid_json:{exc.__class__.__name__}") from exc


def contains_track_c_marker(parsed_obj: Any) -> Optional[str]:
    """Recursively scan fully decoded strings after NFKC, stripping Cf/Cc/Mn/Me/Cs, and skeleton matching."""
    stack = [parsed_obj]
    while stack:
        cur = stack.pop()
        if isinstance(cur, str):
            norm = unicodedata.normalize("NFKC", cur)
            # Strip invisible format/control, combining marks, and variation selectors (U+FE00..FE0F, U+E0100..E01EF, U+200B, etc.)
            cleaned = "".join(
                ch for ch in norm if unicodedata.category(ch) not in ("Cf", "Cc", "Mn", "Me", "Cs")
            ).casefold()
            collapsed = re.sub(r"[\s\-]+", "_", cleaned)
            skeleton = re.sub(r"[^a-z0-9]+", "", cleaned)
            for marker in TRACK_C_MARKERS:
                if marker in cleaned or marker in collapsed:
                    return marker
            for skel in TRACK_C_SKELETONS:
                if skel in skeleton:
                    return skel
        elif isinstance(cur, dict):
            for k, v in cur.items():
                stack.append(k)
                stack.append(v)
        elif isinstance(cur, list):
            stack.extend(cur)
    return None


def safe_read_relative_bytes(base_dir: Path, rel_path: str, max_bytes: int = MAX_ARTIFACT_BYTES) -> bytes:
    """Read a relative path strictly inside base_dir using dir_fd + O_NOFOLLOW (zero TOCTOU/symlink escape)."""
    if not isinstance(rel_path, str) or not rel_path or rel_path.startswith("/") or "\\" in rel_path:
        raise EvidenceLockError("invalid_relative_path")
    segments = rel_path.split("/")
    for seg in segments:
        if seg in ("", ".", "..") or not SAFE_REL_SEG_RE.fullmatch(seg):
            raise EvidenceLockError(f"unsafe_path_segment:{seg}")

    base_resolved = base_dir.resolve(strict=True)
    dir_fd = os.open(base_resolved, os.O_RDONLY | os.O_DIRECTORY)
    try:
        cur_fd = dir_fd
        opened_fds: List[int] = []
        try:
            for seg in segments[:-1]:
                next_fd = os.open(seg, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=cur_fd)
                opened_fds.append(next_fd)
                cur_fd = next_fd
            file_fd = os.open(segments[-1], os.O_RDONLY | os.O_NOFOLLOW, dir_fd=cur_fd)
            try:
                st = os.fstat(file_fd)
                if not stat.S_ISREG(st.st_mode):
                    raise EvidenceLockError("not_regular_file")
                if st.st_size > max_bytes:
                    raise EvidenceLockError("artifact_exceeds_max_bytes")
                chunks: List[bytes] = []
                total = 0
                while True:
                    chunk = os.read(file_fd, 65536)
                    if not chunk:
                        break
                    total += len(chunk)
                    if total > max_bytes:
                        raise EvidenceLockError("artifact_grew_past_max_bytes")
                    chunks.append(chunk)
                return b"".join(chunks)
            finally:
                os.close(file_fd)
        finally:
            for fd in reversed(opened_fds):
                os.close(fd)
    except OSError as exc:
        raise EvidenceLockError(f"artifact_open_failed:{exc.errno}") from exc
    finally:
        os.close(dir_fd)


def validate_machine_scope(scope_bytes: bytes) -> Dict[str, Any]:
    """Require an explicit machine-enforceable scope (denies human-only / empty target claims)."""
    obj = strict_json_loads(scope_bytes)
    if not isinstance(obj, dict):
        raise EvidenceLockError("scope_must_be_object")
    eng_id = obj.get("engagement_id")
    auth_ref = obj.get("authorization_ref")
    mode = obj.get("enforcement_mode")
    targets = obj.get("allowed_targets")
    if not isinstance(eng_id, str) or not eng_id.strip():
        raise EvidenceLockError("scope_missing_engagement_id")
    if not isinstance(auth_ref, str) or not auth_ref.strip():
        raise EvidenceLockError("scope_missing_authorization_ref")
    if mode != "machine_enforced":
        raise EvidenceLockError("scope_not_machine_enforced")
    if not isinstance(targets, list) or not targets:
        raise EvidenceLockError("scope_missing_allowed_targets")
    for t in targets:
        if not isinstance(t, str) or not t.strip() or t.strip() in ("*", "/*"):
            raise EvidenceLockError("scope_invalid_target_entry")
    return obj


def compute_environment_sha256(env_descriptor: Dict[str, Any]) -> str:
    if not isinstance(env_descriptor, dict) or not env_descriptor:
        raise EvidenceLockError("invalid_environment_descriptor")
    for req_key in ("verifier_id", "verifier_version", "runtime_mode"):
        val = env_descriptor.get(req_key)
        if not isinstance(val, str) or not val.strip():
            raise EvidenceLockError(f"environment_missing_{req_key}")
    return sha256_bytes(canonical_json_bytes(env_descriptor))


def compute_lock_digest(record: Dict[str, Any]) -> str:
    """Compute unambiguous 4-byte length-prefixed canonical SHA-256 over locked core fields."""
    ordered_fields = [
        ("schema", str(record.get("schema", "")).encode("utf-8")),
        ("artifact_path", str(record.get("artifact_path", "")).encode("utf-8")),
        ("workflow_sha256", str(record.get("workflow_sha256", "")).encode("utf-8")),
        ("scope_sha256", str(record.get("scope_sha256", "")).encode("utf-8")),
        ("raw_sha256", str(record.get("raw_sha256", "")).encode("utf-8")),
        ("metadata_sha256", str(record.get("metadata_sha256", "")).encode("utf-8")),
        ("environment_sha256", str(record.get("environment_sha256", "")).encode("utf-8")),
        ("control_ref", canonical_json_bytes(record.get("control_ref"))),
        ("quotes", canonical_json_bytes(record.get("quotes", []))),
        ("verdict", str(record.get("verdict", "")).encode("utf-8")),
        ("reason", canonical_json_bytes(record.get("reason", []))),
    ]
    buf = bytearray()
    for name, val in ordered_fields:
        buf.extend(_len_prefix(name.encode("utf-8")))
        buf.extend(_len_prefix(val))
    return sha256_bytes(bytes(buf))


def build_evidence_lock(
    base_dir: Path,
    artifact_path: str,
    workflow_bytes: bytes,
    scope_bytes: bytes,
    env_descriptor: Dict[str, Any],
    metadata: Dict[str, Any],
    control_ref: Optional[Dict[str, Any]] = None,
    quote_spans: Optional[List[Tuple[int, int]]] = None,
    verdict: str = "PASS",
    reason: Optional[List[str]] = None,
) -> Dict[str, Any]:
    """Create a canonical, self-contained Evidence Lock record for an offline bundle artifact."""
    if verdict not in NATIVE_VERDICT_ENUM:
        raise EvidenceLockError(f"invalid_verdict_enum:{verdict}")
    validate_machine_scope(scope_bytes)
    raw = safe_read_relative_bytes(base_dir, artifact_path)
    quotes: List[Dict[str, Any]] = []
    for off, length in (quote_spans or []):
        if not _is_strict_int(off) or not _is_strict_int(length) or off < 0 or length <= 0 or off + length > len(raw):
            raise EvidenceLockError("invalid_quote_span")
        slice_bytes = raw[off : off + length]
        quotes.append({
            "offset": off,
            "length": length,
            "quote_sha256": sha256_bytes(slice_bytes),
            "quote_hex": slice_bytes.hex(),
        })

    record: Dict[str, Any] = {
        "schema": SCHEMA_ID,
        "artifact_path": artifact_path,
        "workflow_sha256": sha256_bytes(workflow_bytes),
        "scope_sha256": sha256_bytes(scope_bytes),
        "raw_sha256": sha256_bytes(raw),
        "metadata_sha256": sha256_bytes(canonical_json_bytes(metadata)),
        "environment_sha256": compute_environment_sha256(env_descriptor),
        "metadata": metadata,
        "control_ref": control_ref,
        "quotes": quotes,
        "verdict": verdict,
        "reason": list(reason or (["VERIFIED_CLEAN"] if verdict == "PASS" else ["UNSPECIFIED"])),
    }
    record["lock_sha256"] = compute_lock_digest(record)
    return record


def verify_evidence_lock(
    record: Dict[str, Any],
    base_dir: Path,
    *,
    expected_workflow_sha256: str,
    scope_bytes: bytes,
    expected_environment_sha256: str,
    check_track_c_if_json: bool = True,
    _verify_nested_control: bool = True,
) -> Dict[str, Any]:
    """Fail-closed verification of a Testied Evidence Lock v1 record against raw disk bytes."""
    errors: List[str] = []

    if not isinstance(record, dict):
        return {"valid": False, "verdict": "BLOCK", "errors": ["record_not_object"]}
    if record.get("schema") != SCHEMA_ID:
        errors.append("schema_mismatch")

    # 1. Native verdict enum lock
    verdict = record.get("verdict")
    if verdict not in NATIVE_VERDICT_ENUM:
        errors.append("verdict_enum_invalid")
    reason = record.get("reason")
    if not isinstance(reason, list) or not reason or not all(isinstance(r, str) and r.strip() for r in reason):
        errors.append("reason_invalid")

    # 2. Machine-enforced scope check + scope_sha256 pin
    try:
        scope_obj = validate_machine_scope(scope_bytes)
        expected_scope_sha = sha256_bytes(scope_bytes)
    except EvidenceLockError as exc:
        scope_obj = None
        expected_scope_sha = ""
        errors.append(f"scope_invalid:{exc}")

    if not _is_hex64(record.get("scope_sha256")) or record.get("scope_sha256") != expected_scope_sha:
        errors.append("scope_sha256_mismatch")

    # 3. Workflow snapshot pin
    if not _is_hex64(expected_workflow_sha256):
        errors.append("expected_workflow_sha256_invalid")
    elif not _is_hex64(record.get("workflow_sha256")) or record.get("workflow_sha256") != expected_workflow_sha256:
        errors.append("workflow_sha256_mismatch")

    # 4. Environment pin
    if not _is_hex64(expected_environment_sha256):
        errors.append("expected_environment_sha256_invalid")
    elif not _is_hex64(record.get("environment_sha256")) or record.get("environment_sha256") != expected_environment_sha256:
        errors.append("environment_sha256_mismatch")

    # 5. Scope allowlist containment check + safe raw artifact read
    art_path = record.get("artifact_path")
    if scope_obj is not None and isinstance(art_path, str):
        allowed = scope_obj.get("allowed_targets") or []
        if not any(art_path == t or art_path.startswith(t.rstrip("/") + "/") for t in allowed):
            errors.append("artifact_out_of_machine_scope")

    raw_bytes: Optional[bytes] = None
    try:
        raw_bytes = safe_read_relative_bytes(base_dir, art_path)  # type: ignore[arg-type]
    except EvidenceLockError as exc:
        errors.append(f"raw_read_error:{exc}")

    if raw_bytes is not None:
        actual_raw_sha = sha256_bytes(raw_bytes)
        if not _is_hex64(record.get("raw_sha256")) or record.get("raw_sha256") != actual_raw_sha:
            errors.append("raw_sha256_mismatch")

    # 6. Metadata canonical digest (strictly independent from raw_sha256)
    meta = record.get("metadata")
    if not isinstance(meta, dict):
        errors.append("metadata_missing_or_invalid")
    else:
        actual_meta_sha = sha256_bytes(canonical_json_bytes(meta))
        if not _is_hex64(record.get("metadata_sha256")) or record.get("metadata_sha256") != actual_meta_sha:
            errors.append("metadata_sha256_mismatch")

    # 7. Verbatim byte-range quote verification
    quotes = record.get("quotes")
    if not isinstance(quotes, list):
        errors.append("quotes_not_list")
    elif raw_bytes is not None:
        for idx, q in enumerate(quotes):
            if not isinstance(q, dict):
                errors.append(f"quote_{idx}_not_object")
                continue
            off, length = q.get("offset"), q.get("length")
            qsha, qhex = q.get("quote_sha256"), q.get("quote_hex")
            if not _is_strict_int(off) or not _is_strict_int(length) or off < 0 or length <= 0:
                errors.append(f"quote_{idx}_invalid_span")
                continue
            if off + length > len(raw_bytes):
                errors.append(f"quote_{idx}_out_of_bounds")
                continue
            actual_slice = raw_bytes[off : off + length]
            if not _is_hex64(qsha) or sha256_bytes(actual_slice) != qsha:
                errors.append(f"quote_{idx}_sha256_mismatch")
            if not isinstance(qhex, str) or actual_slice.hex() != qhex:
                errors.append(f"quote_{idx}_verbatim_bytes_mismatch")

    # 8. Equivalent negative control binding (mandatory for PASS verdicts; anti-self-claim)
    ctrl = record.get("control_ref")
    if verdict == "PASS":
        if not isinstance(ctrl, dict):
            errors.append("control_ref_missing_for_pass")
        else:
            cid = ctrl.get("control_id")
            cpath = ctrl.get("control_path")
            csha = ctrl.get("control_raw_sha256")
            cexp = ctrl.get("expected_verdict")
            cobs = ctrl.get("observed_verdict")
            c_rec = ctrl.get("control_lock_record")
            if not isinstance(cid, str) or not cid.strip():
                errors.append("control_ref_missing_id")
            if not _is_hex64(csha):
                errors.append("control_ref_invalid_sha256")
            if cexp != "BLOCK" or cobs != "BLOCK":
                errors.append("control_ref_must_be_rejected_negative_control")
            if isinstance(cpath, str) and cpath:
                if cpath == art_path or (raw_bytes is not None and csha == sha256_bytes(raw_bytes)):
                    errors.append("control_ref_self_reference_denied")
                try:
                    c_bytes = safe_read_relative_bytes(base_dir, cpath)
                    if sha256_bytes(c_bytes) != csha:
                        errors.append("control_ref_file_sha256_mismatch")
                except EvidenceLockError as exc:
                    errors.append(f"control_ref_read_error:{exc}")
            else:
                errors.append("control_ref_missing_path")
            # Actively verify embedded negative-control lock record is structurally well-formed
            # and fails closed ONLY on substantive artifact integrity/content errors (anti-garbage-control)
            if _verify_nested_control:
                if not isinstance(c_rec, dict):
                    errors.append("control_ref_missing_verifiable_lock_record")
                elif c_rec.get("artifact_path") != cpath:
                    errors.append("control_ref_lock_record_path_mismatch")
                elif c_rec.get("verdict") != "BLOCK":
                    errors.append("control_ref_lock_record_verdict_must_be_block")
                else:
                    neg_res = verify_evidence_lock(
                        c_rec,
                        base_dir,
                        expected_workflow_sha256=expected_workflow_sha256,
                        scope_bytes=scope_bytes,
                        expected_environment_sha256=expected_environment_sha256,
                        check_track_c_if_json=check_track_c_if_json,
                        _verify_nested_control=False,
                    )
                    if neg_res["valid"] or neg_res["verdict"] != "BLOCK":
                        errors.append("control_ref_negative_control_unexpectedly_passed")
                    else:
                        neg_errs = neg_res.get("errors") or []
                        has_structural = any(
                            any(e == s or e.startswith(s) for s in STRUCTURAL_CONTROL_ERRORS)
                            for e in neg_errs
                        )
                        has_substantive = any(
                            any(e == p or e.startswith(p) for p in SUBSTANTIVE_NEG_CONTROL_PREFIXES)
                            for e in neg_errs
                        )
                        if has_structural or not has_substantive:
                            errors.append("control_ref_malformed_control_record")

    # 9. Post-decode strict JSON & Track-C regulatory hard-block across UTF-8/BOM, UTF-16(BOM/LE/BE), UTF-32(BOM)
    if check_track_c_if_json and raw_bytes is not None and isinstance(art_path, str):
        decoded_candidates: List[Tuple[str, str]] = []
        if raw_bytes.startswith((b"\xff\xfe\x00\x00", b"\x00\x00\xfe\xff")):
            try:
                decoded_candidates.append(("utf-32", raw_bytes.decode("utf-32")))
            except UnicodeDecodeError:
                pass
        elif raw_bytes.startswith((b"\xff\xfe", b"\xfe\xff")):
            try:
                decoded_candidates.append(("utf-16", raw_bytes.decode("utf-16")))
            except UnicodeDecodeError:
                pass
        else:
            try:
                decoded_candidates.append(("utf-8-sig", raw_bytes.decode("utf-8-sig")))
            except UnicodeDecodeError:
                pass
            # Also detect BOM-less UTF-16LE / UTF-16BE JSON or text (NUL-interleaved ASCII)
            if len(raw_bytes) >= 4 and len(raw_bytes) % 2 == 0 and b"\x00" in raw_bytes[:16]:
                for enc in ("utf-16-le", "utf-16-be"):
                    try:
                        cand = raw_bytes.decode(enc)
                        if cand.lstrip().startswith(("{", "[")) or "\\u" in cand or "cfr" in cand.lower():
                            decoded_candidates.append((enc, cand))
                    except UnicodeDecodeError:
                        pass

        is_json_ext = art_path.lower().endswith(".json")
        if is_json_ext and not decoded_candidates:
            errors.append("json_strict_parse_error:invalid_json:UnicodeDecodeError")

        track_c_flagged = False
        json_parse_failed = False
        for _enc, text_cand in decoded_candidates:
            looks_json = is_json_ext or text_cand.lstrip().startswith(("{", "["))
            if looks_json:
                try:
                    parsed = strict_json_loads(text_cand.encode("utf-8"), allow_utf8_bom=True)
                    tc_hit = contains_track_c_marker(parsed)
                    if tc_hit is not None and not track_c_flagged:
                        errors.append(f"track_c_hard_block:{tc_hit}")
                        track_c_flagged = True
                except EvidenceLockError as exc:
                    if not json_parse_failed:
                        errors.append(f"json_strict_parse_error:{exc}")
                        json_parse_failed = True
            else:
                # Defense-in-depth scan on both raw decoded text and \uXXXX-unescaped text
                unescaped = re.sub(
                    r"\\u([0-9a-fA-F]{4})",
                    lambda m: chr(int(m.group(1), 16)),
                    text_cand,
                )
                tc_hit = contains_track_c_marker(text_cand) or contains_track_c_marker(unescaped)
                if tc_hit is not None and not track_c_flagged:
                    errors.append(f"track_c_hard_block:{tc_hit}")
                    track_c_flagged = True

    # 10. Overall length-prefixed lock digest check
    expected_lock_sha = compute_lock_digest(record)
    if not _is_hex64(record.get("lock_sha256")) or record.get("lock_sha256") != expected_lock_sha:
        errors.append("lock_sha256_mismatch")

    valid = len(errors) == 0
    return {
        "valid": valid,
        "verdict": verdict if valid else "BLOCK",
        "errors": errors,
        "lock_sha256": expected_lock_sha,
    }


def verify_negative_trace(
    trace: Dict[str, Any],
    *,
    expected_environment_sha256: str,
    expected_target_revision: str,
    current_epoch_s: int,
) -> Dict[str, Any]:
    """Validate an environment- and revision-bound negative observation trace."""
    errors: List[str] = []
    if not isinstance(trace, dict) or trace.get("schema") != NEG_TRACE_SCHEMA_ID:
        return {"valid": False, "verdict": "BLOCK", "errors": ["invalid_negative_trace_schema"]}
    if not _is_hex64(trace.get("environment_sha256")) or trace.get("environment_sha256") != expected_environment_sha256:
        errors.append("negative_trace_environment_mismatch")
    if trace.get("target_revision") != expected_target_revision:
        errors.append("negative_trace_revision_mismatch")
    exp_s = trace.get("expires_at_epoch_s")
    if not _is_strict_int(exp_s) or not _is_strict_int(current_epoch_s) or current_epoch_s >= exp_s:
        errors.append("negative_trace_expired")
    if not isinstance(trace.get("observation"), str) or not trace["observation"].strip():
        errors.append("negative_trace_missing_observation")
    valid = len(errors) == 0
    return {"valid": valid, "verdict": "HOLD" if valid else "BLOCK", "errors": errors}
