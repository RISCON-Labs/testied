#!/usr/bin/env python3
"""Package allowlisted public ERS, DSI, TSA public CA pins, and Negative Test Vectors for v0.1.4.0.

Safety guarantees:
- Strict allowlist only: 0 secrets, 0 private keys, 0 salts, 0 real patient data, 0 unconsented personal names.
- Generates deterministic positive + negative test corpus under `public/data/verification-corpus/`
  so external hospital engineers can verify BOTH passing bundles and expected failure vectors offline.
"""
from __future__ import annotations

import hashlib
import json
import re
import shutil
import sys
from pathlib import Path
from typing import Any, Dict, List

ROOT = Path(__file__).resolve().parent.parent
PUB = ROOT / "public"

sys.path.insert(0, str(ROOT / "tools"))
import ers_rfc4998 as ers  # noqa: E402
import build_dsi_assurance_pack as dsi  # noqa: E402

SECRET_OR_LEAK_PATTERNS = [
    re.compile(r"BEGIN\s+(?:RSA\s+|EC\s+|OPENSSH\s+)?PRIVATE\s+KEY"),
    re.compile(r"_partner_local_salt_hex"),
    re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    re.compile(r"\bghp_[A-Za-z0-9]{36}\b"),
    re.compile(r"\bsk-[A-Za-z0-9]{20,}\b"),
    re.compile(r"\bMayo\s+Clinic\b|\bJohns\s+Hopkins\b|\bCleveland\s+Clinic\b", re.IGNORECASE),
]


def sha256_file(p: Path) -> str:
    return hashlib.sha256(p.read_bytes()).hexdigest()


def scan_public_files(paths: List[Path]) -> List[str]:
    hits: List[str] = []
    for p in paths:
        if p.suffix.lower() in (".ers", ".woff2", ".mp4", ".spz", ".png", ".jpg"):
            continue
        txt = p.read_text(encoding="utf-8", errors="replace")
        for rx in SECRET_OR_LEAK_PATTERNS:
            m = rx.search(txt)
            if m:
                hits.append(f"{p.relative_to(ROOT)} matched {rx.pattern}: {m.group(0)}")
    return hits


def build_public_corpus() -> Dict[str, Any]:
    pub_ers = PUB / "data" / "ers"
    pub_dsi = PUB / "data" / "dsi"
    pub_tsa = PUB / "data" / "keys" / "tsa"
    pub_cor = PUB / "data" / "verification-corpus"
    for d in (pub_ers, pub_dsi, pub_tsa, pub_cor):
        d.mkdir(parents=True, exist_ok=True)

    staged: List[Path] = []

    # 1. Stage allowlisted public ERS DER + manifests
    for fname in (
        "sample-ledger-renewal.ers",
        "sample-ledger-renewal.ers.json",
        "delivery-sample-renewal.ers",
        "delivery-sample-renewal.ers.json",
    ):
        src = ROOT / "data" / "ers" / fname
        dst = pub_ers / fname
        shutil.copy2(src, dst)
        staged.append(dst)

    # 2. Stage allowlisted public TSA CA certificates (public X.509 certs ONLY)
    for fname in (
        "freetsa_cacert.pub.pem",
        "freetsa_tsa.crt",
        "digicert_root_g4.pub.pem",
        "certum_trusted_network_ca.pub.pem",
    ):
        src = ROOT / "data" / "keys" / "tsa" / fname
        dst = pub_tsa / fname
        shutil.copy2(src, dst)
        staged.append(dst)

    # 3. Stage allowlisted DSI exemplar bundle (0 PHI, self-attested dry-lab exemplar)
    dsi_src = ROOT / "data" / "dsi" / "galenos-dsi-assurance-evidence-v1.json"
    dsi_dst = pub_dsi / "galenos-dsi-assurance-evidence-v1.json"
    shutil.copy2(dsi_src, dsi_dst)
    staged.append(dsi_dst)

    # 4. Build deterministic Negative Test Vectors
    # NEG-01: 1-byte tampered ward sample ledger
    orig_ward = (PUB / "data" / "sample-ledger.json").read_text(encoding="utf-8")
    tampered_ward = orig_ward.replace("No fall, no injury", "No fall, no injurx", 1)
    assert tampered_ward != orig_ward
    neg1_p = pub_cor / "neg01-tampered-ward-ledger.json"
    neg1_p.write_text(tampered_ward, encoding="utf-8")
    staged.append(neg1_p)

    # NEG-02: Truncated ERS DER (only Chain 0, missing SHA-384 Chain 1 Hash-Tree Renewal)
    er = ers.decode_evidence_record((ROOT / "data/ers/sample-ledger-renewal.ers").read_bytes())
    c0_raw_stamps = []
    # Re-encode Chain 0 only via ers encoder
    ats0 = er["chains"][0]["stamps"][0]
    ats1 = er["chains"][0]["stamps"][1]
    ats0_der = ers.encode_archive_timestamp(alg=None, reduced_hashtree=None, timestamp_token_der=ats0["timestamp_token_der"])
    ats1_der = ers.encode_archive_timestamp(alg="sha256", reduced_hashtree=ats1["reduced_hashtree"], timestamp_token_der=ats1["timestamp_token_der"])
    neg2_der = ers.encode_evidence_record(digest_algorithms=["sha256"], chains=[[ats0_der, ats1_der]])
    neg2_p = pub_cor / "neg02-truncated-chain1.ers"
    neg2_p.write_bytes(neg2_der)
    staged.append(neg2_p)

    # NEG-04: Forged DSI bundle attempting HOLD -> PASS upgrade on B03
    dsi_forged = json.loads(dsi_src.read_text(encoding="utf-8"))
    dsi_forged["tracks"][0]["headline_verdict"] = "PASS"
    neg4_p = pub_cor / "neg04-dsi-headline-upgrade.json"
    neg4_p.write_text(json.dumps(dsi_forged, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    staged.append(neg4_p)

    # NEG-05: Forged DSI bundle setting burned_holdout_reinference_executed=true on B03
    dsi_burned = json.loads(dsi_src.read_text(encoding="utf-8"))
    dsi_burned["tracks"][0]["burned_holdout_reinference_executed"] = True
    neg5_p = pub_cor / "neg05-dsi-burned-reinference.json"
    neg5_p.write_text(json.dumps(dsi_burned, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    staged.append(neg5_p)

    # Verify all positive and negative vectors execute as expected right now
    pos_ers = ers.verify_ers_bundle(PUB / "data/sample-ledger.json", pub_ers / "sample-ledger-renewal.ers")
    pos_dsi = dsi.verify_dsi_pack(dsi_dst)
    res_neg1 = ers.verify_ers_bundle(neg1_p, pub_ers / "sample-ledger-renewal.ers")
    res_neg2 = ers.verify_ers_bundle(PUB / "data/sample-ledger.json", neg2_p)
    res_neg3 = ers.verify_ers_bundle(
        PUB / "data/sample-ledger.json",
        pub_ers / "sample-ledger-renewal.ers",
        digicert_ca_path=pub_tsa / "certum_trusted_network_ca.pub.pem",  # intentional wrong trust anchor
    )
    res_neg4 = dsi.verify_dsi_pack(neg4_p)
    res_neg5 = dsi.verify_dsi_pack(neg5_p)

    assert pos_ers["valid"] is True, pos_ers["errors"]
    assert pos_dsi["valid"] is True, pos_dsi["errors"]
    assert res_neg1["valid"] is False
    assert res_neg2["valid"] is False
    assert res_neg3["valid"] is False
    assert res_neg4["valid"] is False
    assert res_neg5["valid"] is False

    manifest = {
        "schema": "testied-verification-corpus/v1",
        "contains_phi": False,
        "contains_secrets": False,
        "attestation_mode": "SYNTHETIC_AND_PUBLIC_DRYLAB_VECTORS",
        "positive_vectors": [
            {
                "id": "POS-01-WARD-ERS",
                "type": "RFC4998_ERS",
                "ledger": "/data/sample-ledger.json",
                "ers": "/data/ers/sample-ledger-renewal.ers",
                "ers_sha256": sha256_file(pub_ers / "sample-ledger-renewal.ers"),
                "expected_integrity_valid": True,
                "expected_trust_validated": "PARTIAL_HISTORICAL_REVOCATION_UNVERIFIED",
                "expected_policy_satisfied": "NON_QUALIFIED_DRYLAB_ONLY",
                "expected_evidence_incomplete": True,
            },
            {
                "id": "POS-02-DELIVERY-ERS",
                "type": "RFC4998_ERS",
                "ledger": "/data/delivery-sample.json",
                "ers": "/data/ers/delivery-sample-renewal.ers",
                "ers_sha256": sha256_file(pub_ers / "delivery-sample-renewal.ers"),
                "expected_integrity_valid": True,
                "expected_trust_validated": "PARTIAL_HISTORICAL_REVOCATION_UNVERIFIED",
                "expected_policy_satisfied": "NON_QUALIFIED_DRYLAB_ONLY",
                "expected_evidence_incomplete": True,
            },
            {
                "id": "POS-03-GALENOS-DSI-EXEMPLAR",
                "type": "GALENOS_DSI_EXEMPLAR",
                "bundle": "/data/dsi/galenos-dsi-assurance-evidence-v1.json",
                "bundle_sha256": sha256_file(dsi_dst),
                "merkle_root": pos_dsi["merkle_root"],
                "expected_integrity_valid": True,
                "expected_trust_validated": "SELF_ATTESTED_DRYLAB_ONLY",
                "expected_policy_satisfied": "HOLD_WITH_FAIL_GATES_PRESERVED",
                "expected_evidence_incomplete": True,
            },
        ],
        "negative_vectors": [
            {
                "id": "NEG-01-LEDGER-1BYTE-TAMPER",
                "type": "RFC4998_ERS",
                "ledger": "/data/verification-corpus/neg01-tampered-ward-ledger.json",
                "ers": "/data/ers/sample-ledger-renewal.ers",
                "expected_integrity_valid": False,
                "expected_errors": res_neg1["errors"],
            },
            {
                "id": "NEG-02-TRUNCATED-ERS-CHAIN",
                "type": "RFC4998_ERS",
                "ledger": "/data/sample-ledger.json",
                "ers": "/data/verification-corpus/neg02-truncated-chain1.ers",
                "expected_integrity_valid": False,
                "expected_errors": res_neg2["errors"],
            },
            {
                "id": "NEG-03-WRONG-TRUST-ANCHOR",
                "type": "RFC4998_ERS",
                "ledger": "/data/sample-ledger.json",
                "ers": "/data/ers/sample-ledger-renewal.ers",
                "wrong_digicert_ca": "/data/keys/tsa/certum_trusted_network_ca.pub.pem",
                "expected_integrity_valid": False,
                "expected_errors": res_neg3["errors"],
            },
            {
                "id": "NEG-04-DSI-HEADLINE-UPGRADE",
                "type": "GALENOS_DSI_EXEMPLAR",
                "bundle": "/data/verification-corpus/neg04-dsi-headline-upgrade.json",
                "expected_integrity_valid": False,
                "expected_errors": res_neg4["errors"],
            },
            {
                "id": "NEG-05-DSI-BURNED-REINFERENCE",
                "type": "GALENOS_DSI_EXEMPLAR",
                "bundle": "/data/verification-corpus/neg05-dsi-burned-reinference.json",
                "expected_integrity_valid": False,
                "expected_errors": res_neg5["errors"],
            },
        ],
    }
    cor_manifest_p = pub_cor / "corpus-manifest.json"
    cor_manifest_p.write_text(json.dumps(manifest, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    staged.append(cor_manifest_p)

    leaks = scan_public_files(staged)
    if leaks:
        raise RuntimeError(f"PUBLIC_ALLOWLIST_LEAK_DETECTED: {leaks}")

    return {"ok": True, "staged_files": len(staged), "leaks": 0, "manifest": str(cor_manifest_p)}


if __name__ == "__main__":
    print(json.dumps(build_public_corpus(), indent=2, ensure_ascii=False))
