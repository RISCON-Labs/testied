#!/usr/bin/env python3
"""Build a self-contained, air-gapped Independent Exit Bundle for partner institutions.

Design principle (Peer-to-Peer Co-Protocol):
  Even if RISCON Labs' website, servers, or original TSA disappear, a partner institution
  retains a complete standalone archive containing the independent verifiers, archived TSA CA
  roots, RFC 4998 ERS DERs, DSI exemplar, FHIR R4 synthetic fixture, Z3 formal receipt,
  SHA-256 manifest, and an offline `REPRODUCE.sh` script (One-Day Institutional Reproduction Kit).

Contains ZERO secrets, ZERO private keys, ZERO real patient PHI.
"""
from __future__ import annotations

import hashlib
import json
import shutil
import sys
from pathlib import Path
from typing import Any, Dict, List

ROOT = Path(__file__).resolve().parent.parent

EXIT_ALLOWLIST = [
    ("public/verify/testied_verify.py", "verifiers/testied_verify.py"),
    ("tools/ers_rfc4998.py", "verifiers/ers_rfc4998.py"),
    ("tools/verify_ers_independent.py", "verifiers/verify_ers_independent.py"),
    ("tools/build_dsi_assurance_pack.py", "verifiers/build_dsi_assurance_pack.py"),
    ("tools/clinical_protocol_v1.py", "verifiers/clinical_protocol_v1.py"),
    ("tools/fhir_r4_adapter.py", "verifiers/fhir_r4_adapter.py"),
    ("tools/pqc_hybrid_signer.py", "verifiers/pqc_hybrid_signer.py"),
    ("tools/rulepack_conformance.py", "verifiers/rulepack_conformance.py"),
    ("tools/evidence_lock_v1.py", "verifiers/evidence_lock_v1.py"),
    ("tools/remote_kms_signer.py", "verifiers/remote_kms_signer.py"),
    ("tools/blind_custody_crypto.py", "verifiers/blind_custody_crypto.py"),
    ("tools/sovereign_residency_profiles.py", "verifiers/sovereign_residency_profiles.py"),
    ("tools/clinical_envelope_packer.py", "verifiers/clinical_envelope_packer.py"),
    ("tools/custody_vault_ts119512.py", "verifiers/custody_vault_ts119512.py"),
    ("tools/tlog_witness_protocol.py", "verifiers/tlog_witness_protocol.py"),
    ("tools/witness_node_server.py", "verifiers/witness_node_server.py"),
    ("tools/verify_witness_federation.py", "verifiers/verify_witness_federation.py"),
    ("tools/partner_byos_worm.py", "verifiers/partner_byos_worm.py"),
    ("tools/hsm_share_provider.py", "verifiers/hsm_share_provider.py"),
    ("tools/smart_fhir_bulk_connector.py", "verifiers/smart_fhir_bulk_connector.py"),
    ("tools/ots_bitcoin_anchor.py", "verifiers/ots_bitcoin_anchor.py"),
    ("tools/build_oscal_assurance_bundle.py", "verifiers/build_oscal_assurance_bundle.py"),
    ("deploy/witness/Dockerfile", "governance/witness-turnkey/Dockerfile"),
    ("deploy/witness/docker-compose.witness.yml", "governance/witness-turnkey/docker-compose.witness.yml"),
    ("deploy/witness/testied-witness.service", "governance/witness-turnkey/testied-witness.service"),
    ("deploy/witness/README.md", "governance/witness-turnkey/README.md"),
    ("LICENSE", "governance/LICENSE"),
    ("SBOM.spdx.json", "governance/SBOM.spdx.json"),
    ("SECURITY.md", "governance/SECURITY.md"),
    ("docs/RESPONSIBILITY_BOUNDARY_v1.md", "governance/RESPONSIBILITY_BOUNDARY_v1.md"),
    ("docs/THIRD_PARTY_CUSTODIAN_ARCHITECTURE_v1.md", "governance/THIRD_PARTY_CUSTODIAN_ARCHITECTURE_v1.md"),
    ("docs/CUSTODIAN_LAST_MILE_V0_3_SPEC.md", "governance/CUSTODIAN_LAST_MILE_V0_3_SPEC.md"),
    ("docs/NO_VIEW_CO_CUSTODY_ADDENDUM_v1.md", "governance/NO_VIEW_CO_CUSTODY_ADDENDUM_v1.md"),
    ("data/procurement/ciso-custody-readiness-v0.2.0.json", "governance/ciso-custody-readiness-v0.2.0.json"),
    ("data/procurement/oscal-component-definition-v0.3.0.json", "governance/oscal-component-definition-v0.3.0.json"),
    ("data/procurement/oscal-assessment-results-v0.3.0.json", "governance/oscal-assessment-results-v0.3.0.json"),
    ("data/custody/residency_profiles.json", "rulepacks-non-authoritative/residency_profiles.json"),
    ("public/data/verification-corpus/synthetic-blind-custody-envelope.json", "corpus/synthetic-blind-custody-envelope.json"),
    ("public/data/verification-corpus/synthetic-blind-custody.enc", "corpus/synthetic-blind-custody.enc"),
    ("public/data/verification-corpus/bitcoin-anchor-headers.json", "corpus/bitcoin-anchor-headers.json"),
    ("public/data/verification-corpus/s-20261222-6732-v0.2.0.0-btc981148.ots", "corpus/s-20261222-6732-v0.2.0.0-btc981148.ots"),
    ("public/data/verification-corpus/s-20261222-6732-target-hash.txt", "corpus/s-20261222-6732-target-hash.txt"),
    ("public/data/pqc/pqc-hybrid-demo-receipt.json", "evidence/pqc-hybrid-demo-receipt.json"),
    ("public/data/sample-ledger.json", "evidence/sample-ledger.json"),
    ("public/data/delivery-sample.json", "evidence/delivery-sample.json"),
    ("public/data/clinical-sandbox-checkpoint.json", "evidence/clinical-sandbox-checkpoint.json"),
    ("public/data/ers/sample-ledger-renewal.ers", "evidence/sample-ledger-renewal.ers"),
    ("public/data/ers/sample-ledger-renewal.ers.json", "evidence/sample-ledger-renewal.ers.json"),
    ("public/data/ers/delivery-sample-renewal.ers", "evidence/delivery-sample-renewal.ers"),
    ("public/data/ers/delivery-sample-renewal.ers.json", "evidence/delivery-sample-renewal.ers.json"),
    ("public/data/dsi/galenos-dsi-assurance-evidence-v1.json", "evidence/galenos-dsi-assurance-evidence-v1.json"),
    ("public/data/verification-corpus/corpus-manifest.json", "corpus/corpus-manifest.json"),
    ("public/data/verification-corpus/neg01-tampered-ward-ledger.json", "corpus/neg01-tampered-ward-ledger.json"),
    ("public/data/verification-corpus/neg02-truncated-chain1.ers", "corpus/neg02-truncated-chain1.ers"),
    ("public/data/verification-corpus/neg04-dsi-headline-upgrade.json", "corpus/neg04-dsi-headline-upgrade.json"),
    ("public/data/verification-corpus/neg05-dsi-burned-reinference.json", "corpus/neg05-dsi-burned-reinference.json"),
    ("public/data/verification-corpus/synthetic-fhir-r4-bundle.json", "corpus/synthetic-fhir-r4-bundle.json"),
    ("public/data/keys/tsa/freetsa_cacert.pub.pem", "trust-anchors/freetsa_cacert.pub.pem"),
    ("public/data/keys/tsa/freetsa_tsa.crt", "trust-anchors/freetsa_tsa.crt"),
    ("public/data/keys/tsa/digicert_root_g4.pub.pem", "trust-anchors/digicert_root_g4.pub.pem"),
    ("public/data/keys/tsa/certum_trusted_network_ca.pub.pem", "trust-anchors/certum_trusted_network_ca.pub.pem"),
    ("data/formal/z3-invariants-receipt.json", "formal/z3-invariants-receipt.json"),
    ("rules/us/cms/42cfr482_13.json", "rulepacks-non-authoritative/us-cms-42cfr482_13.json"),
    ("rules/kr/mohw/medical_act_annex7.json", "rulepacks-non-authoritative/kr-mohw-annex7.json"),
]

REPRODUCE_SH = """#!/usr/bin/env bash
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
echo "=== Testied Independent Exit Bundle — Offline Air-Gapped Verification ==="
echo "Zero network egress required. Verifying SHA-256 manifest..."
python3 - "$HERE" <<'PY'
import hashlib, json, sys
from pathlib import Path
root = Path(sys.argv[1])
m = json.loads((root / "MANIFEST.json").read_text(encoding="utf-8"))
for item in m["files"]:
    p = root / item["path"]
    h = hashlib.sha256(p.read_bytes()).hexdigest()
    assert h == item["sha256"], f"SHA256 mismatch: {item['path']}"
print(f"MANIFEST_OK: {len(m['files'])} files matched SHA-256")
PY

echo "--- 1. Verify RFC 4998 ERS Ward Renewal (Primary Stdlib+OpenSSL Verifier) ---"
python3 - "$HERE" <<'PY'
import sys
from pathlib import Path
root = Path(sys.argv[1])
sys.path.insert(0, str(root / "verifiers"))
import ers_rfc4998 as ers
res = ers.verify_ers_bundle(
    root / "evidence/sample-ledger.json",
    root / "evidence/sample-ledger-renewal.ers",
    freetsa_ca_path=root / "trust-anchors/freetsa_cacert.pub.pem",
    freetsa_tsa_crt_path=root / "trust-anchors/freetsa_tsa.crt",
    digicert_ca_path=root / "trust-anchors/digicert_root_g4.pub.pem",
    certum_ca_path=root / "trust-anchors/certum_trusted_network_ca.pub.pem",
)
assert res["valid"], res["errors"]
print("ERS_WARD_OK:", res["verdict_tiers"])
neg = ers.verify_ers_bundle(
    root / "corpus/neg01-tampered-ward-ledger.json",
    root / "evidence/sample-ledger-renewal.ers",
    freetsa_ca_path=root / "trust-anchors/freetsa_cacert.pub.pem",
    freetsa_tsa_crt_path=root / "trust-anchors/freetsa_tsa.crt",
    digicert_ca_path=root / "trust-anchors/digicert_root_g4.pub.pem",
    certum_ca_path=root / "trust-anchors/certum_trusted_network_ca.pub.pem",
)
assert not neg["valid"], "Negative tamper vector MUST fail"
print("ERS_NEG01_REJECTED_OK:", len(neg["errors"]), "errors")
PY

echo "--- 2. Verify GALENOS DSI Reference Exemplar + Negative Vectors ---"
python3 - "$HERE" <<'PY'
import sys
from pathlib import Path
root = Path(sys.argv[1])
sys.path.insert(0, str(root / "verifiers"))
import build_dsi_assurance_pack as dsi
res = dsi.verify_dsi_pack(root / "evidence/galenos-dsi-assurance-evidence-v1.json")
assert res["valid"], res["errors"]
print("DSI_EXEMPLAR_OK:", res["merkle_root"], res["verdict_tiers"])
neg = dsi.verify_dsi_pack(root / "corpus/neg04-dsi-headline-upgrade.json")
assert not neg["valid"], "DSI headline upgrade MUST fail"
print("DSI_NEG04_REJECTED_OK:", neg["errors"])
PY

echo "--- 3. Verify Evidence Lock v1 (Raw/Metadata Dual-Hash + Verbatim Quote + Machine Scope) ---"
python3 - "$HERE" <<'PY'
import json, sys
from pathlib import Path
root = Path(sys.argv[1])
sys.path.insert(0, str(root / "verifiers"))
import evidence_lock_v1 as elock
wf = b"testied-exit-bundle-evidence-lock-workflow/v1"
scope = json.dumps({
    "engagement_id": "testied-offline-exit-bundle",
    "authorization_ref": "PEER-TO-PEER-OFFLINE-VERIFICATION",
    "enforcement_mode": "machine_enforced",
    "allowed_targets": ["evidence/", "corpus/", "formal/"],
}, sort_keys=True).encode("utf-8")
env = {"verifier_id": "testied-evidence-lock", "verifier_version": "1.0.0", "runtime_mode": "offline_airgapped"}
neg_sha = elock.sha256_bytes((root / "corpus/neg01-tampered-ward-ledger.json").read_bytes())
neg_lock = elock.build_evidence_lock(
    root, "corpus/neg01-tampered-ward-ledger.json", wf, scope, env,
    metadata={"artifact": "neg01-tampered-ward-ledger", "expected": "tampered"},
    verdict="BLOCK", reason=["TAMPERED_NEGATIVE_CONTROL"],
)
# Bind raw_sha256 to clean sample-ledger so the tampered corpus file fails raw verification dynamically
neg_lock["raw_sha256"] = elock.sha256_bytes((root / "evidence/sample-ledger.json").read_bytes())
neg_lock["lock_sha256"] = elock.compute_lock_digest(neg_lock)
rec = elock.build_evidence_lock(
    root, "evidence/sample-ledger.json", wf, scope, env,
    metadata={"artifact": "sample-ledger", "tier": "clinical_ward"},
    control_ref={
        "control_id": "neg01-tampered-ward-ledger",
        "control_path": "corpus/neg01-tampered-ward-ledger.json",
        "control_raw_sha256": neg_sha,
        "expected_verdict": "BLOCK",
        "observed_verdict": "BLOCK",
        "control_lock_record": neg_lock,
    },
    quote_spans=[(0, 32)],
)
res = elock.verify_evidence_lock(
    rec, root,
    expected_workflow_sha256=elock.sha256_bytes(wf),
    scope_bytes=scope,
    expected_environment_sha256=elock.compute_environment_sha256(env),
)
assert res["valid"] and res["verdict"] == "PASS", res["errors"]
print("EVIDENCE_LOCK_V1_OK:", res["lock_sha256"][:16])
PY

echo "--- 4. Verify Separated Remote KMS Non-Equivocating Signing Log Offline ---"
python3 - "$HERE" <<'PY'
import hashlib, sys, tempfile
from pathlib import Path
root = Path(sys.argv[1])
sys.path.insert(0, str(root / "verifiers"))
import remote_kms_signer as rkms
with tempfile.TemporaryDirectory() as td:
    svc = rkms.RemoteKMSSigningService(Path(td) / "kms.db", rkms.LocalSoftwareKeyBackend(seed_material=b"exit-bundle-seed"))
    h0 = hashlib.sha256(b"ward-rec-0").hexdigest()
    h1 = hashlib.sha256(b"ward-rec-1").hexdigest()
    svc.sign_hash_extension({"tenant_id": "hosp-exit", "ledger_id": "ward-1", "seq": 0, "prev_record_hash": rkms.ZERO_HASH, "record_hash": h0, "commitment_scheme": "HMAC_SHA256_ENCLAVE_SALTED", "key_purpose": "RECORD_SIGNING", "timestamp_utc": "2026-12-20T00:00:00Z"})
    svc.sign_hash_extension({"tenant_id": "hosp-exit", "ledger_id": "ward-1", "seq": 1, "prev_record_hash": h0, "record_hash": h1, "commitment_scheme": "HMAC_SHA256_ENCLAVE_SALTED", "key_purpose": "RECORD_SIGNING", "timestamp_utc": "2026-12-20T00:01:00Z"})
    fork_blocked = False
    try:
        svc.sign_hash_extension({"tenant_id": "hosp-exit", "ledger_id": "ward-1", "seq": 1, "prev_record_hash": h0, "record_hash": hashlib.sha256(b"fork").hexdigest(), "commitment_scheme": "HMAC_SHA256_ENCLAVE_SALTED", "key_purpose": "RECORD_SIGNING", "timestamp_utc": "2026-12-20T00:01:00Z"})
    except rkms.RemoteKMSError as exc:
        fork_blocked = exc.code == "FORK_EQUIVOCATION_REJECTED"
    assert fork_blocked, "Fork attempt MUST be blocked"
    ver = rkms.verify_remote_signing_log(svc.export_signing_log_bundle())
    svc.close()
    assert ver["valid"] and ver["equivocation_alerts_in_log"] == 1, ver
    print("REMOTE_KMS_OFFLINE_OK:", ver["signed_extensions"], "signed,", ver["equivocation_alerts_in_log"], "fork alert")
PY

echo "--- 5. Verify Air-Gapped Bitcoin Mainnet Block #981,148 OpenTimestamps PoW Anchor ---"
python3 "$HERE/verifiers/testied_verify.py" \
  "$HERE/corpus/s-20261222-6732-target-hash.txt" \
  --ots "$HERE/corpus/s-20261222-6732-v0.2.0.0-btc981148.ots" \
  --btc-headers "$HERE/corpus/bitcoin-anchor-headers.json" \
  --json

echo "EXIT_BUNDLE_ALL_CHECKS_PASS"
"""


def build_exit_bundle(out_dir: Path) -> Dict[str, Any]:
    out_dir.mkdir(parents=True, exist_ok=True)
    files_meta: List[Dict[str, Any]] = []
    for src_rel, dst_rel in EXIT_ALLOWLIST:
        src = ROOT / src_rel
        dst = out_dir / dst_rel
        if not src.exists():
            raise FileNotFoundError(f"Missing exit-bundle source: {src_rel}")
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(src, dst)
        data = dst.read_bytes()
        files_meta.append({
            "path": dst_rel,
            "bytes": len(data),
            "sha256": hashlib.sha256(data).hexdigest(),
        })

    repro_p = out_dir / "REPRODUCE.sh"
    repro_p.write_text(REPRODUCE_SH, encoding="utf-8")
    repro_p.chmod(0o755)

    manifest = {
        "schema": "testied-independent-exit-bundle/v1",
        "relationship": "PEER_TO_PEER_CO_PROTOCOL_NOT_VENDOR_CLIENT",
        "requires_riscon_servers": False,
        "contains_phi": False,
        "contains_secrets": False,
        "purpose": "One-Day Institutional Reproduction Kit & Independent Exit Bundle — verify all positive/negative clinical evidence offline with zero dependency on RISCON Labs.",
        "files": files_meta,
    }
    (out_dir / "MANIFEST.json").write_text(json.dumps(manifest, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return {"ok": True, "out_dir": str(out_dir), "file_count": len(files_meta)}


if __name__ == "__main__":
    target = Path(sys.argv[1]) if len(sys.argv) > 1 else (ROOT / "data/exit-bundle-v0.3.0.0")
    print(json.dumps(build_exit_bundle(target), indent=2, ensure_ascii=False))
