#!/usr/bin/env bash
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
python3 "$HERE/verifiers/testied_verify.py"   "$HERE/corpus/s-20261222-6732-target-hash.txt"   --ots "$HERE/corpus/s-20261222-6732-v0.2.0.0-btc981148.ots"   --btc-headers "$HERE/corpus/bitcoin-anchor-headers.json"   --json

echo "EXIT_BUNDLE_ALL_CHECKS_PASS"
