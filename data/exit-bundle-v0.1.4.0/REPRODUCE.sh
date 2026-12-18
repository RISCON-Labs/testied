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

echo "EXIT_BUNDLE_ALL_CHECKS_PASS"
