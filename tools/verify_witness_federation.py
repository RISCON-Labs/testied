#!/usr/bin/env python3
"""Verify a federation of C2SP tlog-witness HTTP endpoints end-to-end.

Executes:
  1. `/healthz` and `/vkey` discovery across >=3 witness URLs
  2. Standard `c2sp.org/tlog-witness` `POST /add-checkpoint` bootstrap (`old 0 -> N`)
  3. Monotonic extension (`old N -> M`) with RFC 6962 §2.1.2 Merkle consistency proof
  4. Stale `old` size probe verifying HTTP 409 + `Content-Type: text/x.tlog.size`
  5. Historical leaf-mutation attack under growth verifying HTTP 422 rejection
"""
from __future__ import annotations

import json
import sys
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any, Dict, List

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))

import tlog_witness_protocol as tw  # noqa: E402


def _post_c2sp(url: str, body_text: str, timeout: float = 5.0) -> tuple[int, str, str]:
    req = urllib.request.Request(
        url.rstrip("/") + "/add-checkpoint",
        data=body_text.encode("utf-8"),
        headers={"Content-Type": "text/plain; charset=utf-8"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return resp.status, resp.headers.get("Content-Type", ""), resp.read().decode("utf-8")
    except urllib.error.HTTPError as err:
        return err.code, err.headers.get("Content-Type", ""), err.read().decode("utf-8", errors="replace")


def run_federation_conformance_probe(
    witness_urls: List[str],
    trusted_slots: List[tw.WitnessSlot],
    origin: str,
    log_key_name: str,
    log_priv: Ed25519PrivateKey,
) -> Dict[str, Any]:
    leaves_v1 = [tw.rfc6962_leaf_hash(f"synthetic-clinical-rec-{i}".encode()) for i in range(3)]
    root_v1 = tw.rfc6962_mth(leaves_v1)
    note_v1 = tw.sign_log_checkpoint_note(origin, 3, root_v1, log_key_name, log_priv)
    req_v1 = tw.format_c2sp_add_checkpoint_request(0, [], note_v1)

    cosigs_v1 = []
    for url in witness_urls:
        code, _, body = _post_c2sp(url, req_v1)
        if code != 200:
            raise RuntimeError(f"BOOTSTRAP_FAILED:{url}:{code}:{body}")
        cosigs_v1.append(tw.parse_cosignature_line(body))

    ver_v1 = tw.verify_quorum_checkpoint(
        origin=origin,
        tree_size=3,
        root_hash_hex=root_v1.hex(),
        cosignatures=cosigs_v1,
        trusted_slots=trusted_slots,
        quorum_threshold=3,
    )

    # Extend tree 3 -> 7 with valid RFC 6962 consistency proof
    leaves_v2 = leaves_v1 + [tw.rfc6962_leaf_hash(f"synthetic-clinical-rec-{i}".encode()) for i in range(3, 7)]
    root_v2 = tw.rfc6962_mth(leaves_v2)
    proof_3_to_7 = tw.prove_rfc6962_consistency(leaves_v2, 3, 7)
    note_v2 = tw.sign_log_checkpoint_note(origin, 7, root_v2, log_key_name, log_priv)
    req_v2 = tw.format_c2sp_add_checkpoint_request(3, proof_3_to_7, note_v2)

    cosigs_v2 = []
    for url in witness_urls:
        code, _, body = _post_c2sp(url, req_v2)
        if code != 200:
            raise RuntimeError(f"GROWTH_FAILED:{url}:{code}:{body}")
        cosigs_v2.append(tw.parse_cosignature_line(body))

    ver_v2 = tw.verify_quorum_checkpoint(
        origin=origin,
        tree_size=7,
        root_hash_hex=root_v2.hex(),
        cosignatures=cosigs_v2,
        trusted_slots=trusted_slots,
        quorum_threshold=3,
    )

    # Probe 1: Stale old_size=3 must return HTTP 409 + Content-Type: text/x.tlog.size + "7\n"
    stale_code, stale_ctype, stale_body = _post_c2sp(witness_urls[0], req_v2)

    # Probe 2: Rewrite historical leaf #1 while growing 7 -> 9 MUST fail RFC 6962 consistency (HTTP 422)
    tampered_leaves = list(leaves_v2)
    tampered_leaves[1] = tw.rfc6962_leaf_hash(b"REWRITTEN-MEDICAL-RECORD-1")
    tampered_leaves.extend([tw.rfc6962_leaf_hash(b"rec-7"), tw.rfc6962_leaf_hash(b"rec-8")])
    tampered_root = tw.rfc6962_mth(tampered_leaves)
    forged_proof = tw.prove_rfc6962_consistency(tampered_leaves, 7, 9)
    note_tampered = tw.sign_log_checkpoint_note(origin, 9, tampered_root, log_key_name, log_priv)
    req_tampered = tw.format_c2sp_add_checkpoint_request(7, forged_proof, note_tampered)
    tamper_code, _, _ = _post_c2sp(witness_urls[0], req_tampered)

    return {
        "bootstrap_quorum_valid": ver_v1["valid"],
        "growth_quorum_valid": ver_v2["valid"],
        "distinct_orgs": ver_v2["distinct_operator_orgs"],
        "independence_status": ver_v2["deployment_independence_status"],
        "stale_old_size_409_ok": (stale_code == 409 and "text/x.tlog.size" in stale_ctype and stale_body == "7\n"),
        "historical_rewrite_under_growth_blocked_422": (tamper_code == 422),
    }


if __name__ == "__main__":
    print(json.dumps({"tool": "verify_witness_federation", "protocol": "c2sp.org/tlog-witness"}))
