#!/usr/bin/env python3
"""TESTIED Phase 13-4 RFC-6962 Merkle Dossier, Dual-TSA Anchoring & Ed25519 Release Signing (`python3 -I` safe)."""
from __future__ import annotations

import argparse
import copy
import datetime
import hashlib
import hmac
import json
import os
import re
import secrets
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools" / "phase"))
import ed25519_pure  # noqa: E402

KEYCHAIN_SERVICE = "testied-release-ed25519-v1"
KEYCHAIN_ACCOUNT = "riscon-testied-release"
KEY_ID = "testied-release-ed25519-v1"
FREETSA_URL = "https://freetsa.org/tsr"
DIGICERT_URL = "http://timestamp.digicert.com"
HEX64_RE = re.compile(r"\A[0-9a-f]{64}\Z")
HEX128_RE = re.compile(r"\A[0-9a-f]{128}\Z")
_TS_TIME_RE = re.compile(r"Time stamp:\s+([A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}\s+\d{4}\s+GMT)")
_TS_POLICY_RE = re.compile(r"Policy OID:\s+([0-9A-Za-z._-]+)")
_TS_ALGO_RE = re.compile(r"Hash Algorithm:\s+([A-Za-z0-9-]+)")


class TestiedReleaseError(ValueError):
    pass


def _is_strict_zero(v: object) -> bool:
    return type(v) is int and v == 0


def _sha256_file(p: Path) -> str:
    return hashlib.sha256(p.read_bytes()).hexdigest()


def _canon_bytes(o: object) -> bytes:
    return json.dumps(o, ensure_ascii=True, sort_keys=True, separators=(",", ":")).encode("utf-8")


def leaf_hash(rel: str, b: bytes) -> str:
    return hashlib.sha256(b"\x00" + rel.encode("utf-8") + b"\x00" + hashlib.sha256(b).digest()).hexdigest()


def node_hash(l_hex: str, r_hex: str) -> str:
    return hashlib.sha256(b"\x01" + bytes.fromhex(l_hex) + bytes.fromhex(r_hex)).hexdigest()


def build_rfc6962_tree(lhs: list[str]) -> tuple[str, list[list[dict[str, str]]]]:
    n = len(lhs)

    def _sub(lo: int, hi: int) -> str:
        if hi - lo == 1:
            return lhs[lo]
        k = 1 << ((hi - lo - 1).bit_length() - 1)
        return node_hash(_sub(lo, lo + k), _sub(lo + k, hi))

    def _prf(idx: int, lo: int, hi: int) -> list[dict[str, str]]:
        if hi - lo == 1:
            return []
        k = 1 << ((hi - lo - 1).bit_length() - 1)
        mid = lo + k
        if idx < mid:
            s = _prf(idx, lo, mid)
            s.append({"side": "right", "sha256": _sub(mid, hi)})
            return s
        s = _prf(idx, mid, hi)
        s.append({"side": "left", "sha256": _sub(lo, mid)})
        return s

    return _sub(0, n), [_prf(i, 0, n) for i in range(n)]


def verify_inclusion(rel: str, csha: str, proof: list[dict[str, str]], root_hex: str) -> bool:
    if not isinstance(csha, str) or not HEX64_RE.fullmatch(csha) or not isinstance(root_hex, str) or not HEX64_RE.fullmatch(root_hex):
        return False
    cur = hashlib.sha256(b"\x00" + rel.encode("utf-8") + b"\x00" + bytes.fromhex(csha)).hexdigest()
    for step in proof:
        if not isinstance(step, dict):
            return False
        side, sib = step.get("side"), step.get("sha256")
        if side not in ("left", "right") or not isinstance(sib, str) or not HEX64_RE.fullmatch(sib):
            return False
        cur = node_hash(cur, sib) if side == "right" else node_hash(sib, cur)
    return hmac.compare_digest(cur, root_hex)


def collect_paths(root: Path) -> list[str]:
    rels: set[str] = {
        "VERSION",
        "public/_headers",
        "public/index.html",
        "public/ko/index.html",
        "public/scripts/ledger-core.js",
        "public/scripts/verifier.js",
        "public/verify/testied_verify.py",
        "public/data/sample-ledger.json",
        "public/data/delivery-sample.json",
        "public/data/ltc-sample.json",
        "public/data/restraint-sample.json",
        "public/data/seclusion-sample.json",
        "public/data/cctv-sample.json",
        "public/data/sample-ledger-keyholder.json",
        "tools/check_site.mjs",
        "tools/phase/ed25519_pure.py",
        "tools/phase/bridge_ledger_v4.py",
        "tools/phase/verify_js_py_parity.py",
        "tools/phase/z3_chain_monotonicity.py",
        "tools/phase/redteam_testied_512.py",
        "tools/phase/build_testied_merkle_release.py",
        "data/keys/tsa/freetsa_cacert.pub.pem",
        "data/keys/tsa/freetsa_tsa.crt",
        "data/keys/tsa/digicert_root_g4.pub.pem",
        "data/phase13/testied-ledger-v4-bridge.json",
        "data/phase13/testied-js-py-parity-report.json",
        "data/phase13/testied-z3-formal-report.json",
        "data/phase13/testied-redteam-512-report.json",
    }
    return sorted(rels)


def _ensure_keychain_ed25519(pin_path: Path) -> tuple[bytes, bytes]:
    cp = subprocess.run(["security", "find-generic-password", "-s", KEYCHAIN_SERVICE, "-a", KEYCHAIN_ACCOUNT, "-w"], capture_output=True, text=True, check=False)
    if cp.returncode == 0 and len(cp.stdout.strip()) == 64:
        seed = bytes.fromhex(cp.stdout.strip())
    else:
        seed = secrets.token_bytes(32)
        subprocess.run(["security", "add-generic-password", "-U", "-s", KEYCHAIN_SERVICE, "-a", KEYCHAIN_ACCOUNT, "-w", seed.hex()], check=True, capture_output=True)
    pub = ed25519_pure.public_key_from_seed(seed)
    pin_path.parent.mkdir(parents=True, exist_ok=True)
    pin_path.write_text(json.dumps({
        "schema": "testied.release-key-pin.v1",
        "algorithm": "Ed25519-RFC8032",
        "key_id": KEY_ID,
        "keychain_service": KEYCHAIN_SERVICE,
        "keychain_account": KEYCHAIN_ACCOUNT,
        "public_key_hex": pub.hex(),
    }, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return seed, pub


def _fetch_tsr(url: str, digest_hex: str, out_p: Path) -> bytes:
    with tempfile.TemporaryDirectory(prefix="testied_tsq_") as td:
        tsq = Path(td) / "q.tsq"
        subprocess.run(["openssl", "ts", "-query", "-digest", digest_hex, "-sha256", "-cert", "-out", str(tsq)], check=True, capture_output=True)
        proc = subprocess.run(["curl", "-fsSL", "-m", "25", "-H", "Content-Type: application/timestamp-query", "--data-binary", f"@{tsq}", "-o", str(out_p), url], capture_output=True, text=True, check=False)
        if proc.returncode != 0:
            raise TestiedReleaseError(f"TSA request failed ({url}): {proc.stderr[:200]}")
        return out_p.read_bytes()


def verify_tsr(tsr_p: Path, digest_hex: str, ca_p: Path, unt_p: Path | None) -> dict[str, Any]:
    if not HEX64_RE.fullmatch(digest_hex):
        raise TestiedReleaseError("invalid digest_hex")
    raw = tsr_p.read_bytes()
    env = {**os.environ, "OPENSSL_CONF": "/dev/null"}
    with tempfile.TemporaryDirectory(prefix="testied_tsv_") as td_s:
        td = Path(td_s)
        t_tsr, t_ca = td / "t.tsr", td / "ca.pem"
        t_tsr.write_bytes(raw)
        t_ca.write_bytes(ca_p.read_bytes())
        cmd = ["openssl", "ts", "-verify", "-in", str(t_tsr), "-digest", digest_hex, "-CAfile", str(t_ca)]
        if unt_p is not None:
            t_u = td / "tsa.crt"
            t_u.write_bytes(unt_p.read_bytes())
            cmd.extend(["-untrusted", str(t_u)])
        vp = subprocess.run(cmd, capture_output=True, text=True, env=env, check=False)
        if vp.returncode != 0 or "Verification: OK" not in (vp.stdout + vp.stderr):
            raise TestiedReleaseError(f"TSA verify failed: {(vp.stderr or vp.stdout).strip()[:200]}")
        tp = subprocess.run(["openssl", "ts", "-reply", "-in", str(t_tsr), "-text"], capture_output=True, text=True, env=env, check=False)
        m_t, m_p, m_a = _TS_TIME_RE.search(tp.stdout), _TS_POLICY_RE.search(tp.stdout), _TS_ALGO_RE.search(tp.stdout)
        if not m_t or not m_p or not m_a or m_a.group(1).lower() not in ("sha256", "sha-256"):
            raise TestiedReleaseError("TSA reply incomplete")
        dt = datetime.datetime.strptime(re.sub(r"\s+", " ", m_t.group(1).strip()), "%b %d %H:%M:%S %Y GMT").replace(tzinfo=datetime.timezone.utc)
    return {"tsa_gen_time_utc": dt.strftime("%Y-%m-%dT%H:%M:%SZ"), "policy_oid": m_p.group(1).strip(), "tsr_sha256": hashlib.sha256(raw).hexdigest(), "verified": True}


def build_all(root: Path) -> dict[str, Any]:
    rels = collect_paths(root)
    leaves, lhs = [], []
    for idx, rel in enumerate(rels):
        b = (root / rel).read_bytes()
        csha, lsha = hashlib.sha256(b).hexdigest(), leaf_hash(rel, b)
        lhs.append(lsha)
        leaves.append({"index": idx, "path": rel, "bytes": len(b), "content_sha256": csha, "leaf_hash_sha256": lsha})
    mroot, proofs = build_rfc6962_tree(lhs)
    for e, pr in zip(leaves, proofs):
        e["inclusion_proof"] = pr
    ver = (root / "VERSION").read_text(encoding="utf-8").strip()
    rel_id = f"testied-{ver}+{mroot[:10]}"

    p13_dir = root / "data" / "phase13"
    p13_dir.mkdir(parents=True, exist_ok=True)
    dossier = {
        "schema": "testied.merkle-transparency-dossier.v1",
        "domain": "testied",
        "release_id": rel_id,
        "domain_separation": "RFC6962_0x00_LEAF_0x01_NODE",
        "leaf_count": len(leaves),
        "merkle_root_sha256": mroot,
        "leaves": leaves,
        "provenance": {"auto_executed": 0, "clinical_trials": 0, "composite_score": "none", "field_tests": 0, "human_auditor_decision": None, "physician_signoff": None, "regulatory_status": "NOT_CLEARED_DRY_LAB_ONLY"},
    }
    (p13_dir / "merkle-dossier.json").write_text(json.dumps(dossier, indent=2, sort_keys=True, ensure_ascii=False) + "\n", encoding="utf-8")

    anc_dir = p13_dir / "anchors"
    anc_dir.mkdir(parents=True, exist_ok=True)
    ft_p, dc_p = anc_dir / "freetsa-merkle-root.tsr", anc_dir / "digicert-merkle-root.tsr"
    _fetch_tsr(FREETSA_URL, mroot, ft_p)
    _fetch_tsr(DIGICERT_URL, mroot, dc_p)
    tsa_dir = root / "data" / "keys" / "tsa"
    ft_v = verify_tsr(ft_p, mroot, tsa_dir / "freetsa_cacert.pub.pem", tsa_dir / "freetsa_tsa.crt")
    dc_v = verify_tsr(dc_p, mroot, tsa_dir / "digicert_root_g4.pub.pem", None)
    tsa_doc = {
        "schema": "testied.phase13-tsa-anchors.v1",
        "all_verified": True,
        "release_id": rel_id,
        "anchored_merkle_root_sha256": mroot,
        "anchors": {
            "freetsa_rfc3161": {"tsr_file": "data/phase13/anchors/freetsa-merkle-root.tsr", "ca_cert_file": "data/keys/tsa/freetsa_cacert.pub.pem", "tsa_cert_file": "data/keys/tsa/freetsa_tsa.crt", **ft_v},
            "digicert_rfc3161": {"tsr_file": "data/phase13/anchors/digicert-merkle-root.tsr", "ca_cert_file": "data/keys/tsa/digicert_root_g4.pub.pem", **dc_v},
        },
        "provenance": {"auto_executed": 0, "clinical_trials": 0, "composite_score": "none", "field_tests": 0, "human_auditor_decision": None, "physician_signoff": None, "regulatory_status": "NOT_CLEARED_DRY_LAB_ONLY"},
    }
    (p13_dir / "phase13-tsa-anchors.json").write_text(json.dumps(tsa_doc, indent=2, sort_keys=True, ensure_ascii=False) + "\n", encoding="utf-8")

    seed, pub = _ensure_keychain_ed25519(root / "data" / "keys" / "release-pin.json")
    extras = ("data/phase13/merkle-dossier.json", "data/phase13/phase13-tsa-anchors.json", "data/phase13/anchors/freetsa-merkle-root.tsr", "data/phase13/anchors/digicert-merkle-root.tsr")
    sfiles = {r: _sha256_file(root / r) for r in (*rels, *extras)}
    payload = {
        "schema": "testied.signed-release-payload.v1",
        "domain": "testied",
        "phase": 9,
        "release_id": rel_id,
        "key_id": KEY_ID,
        "public_key_hex": pub.hex(),
        "merkle_root_sha256": mroot,
        "merkle_leaf_count": len(leaves),
        "signed_files_sha256": dict(sorted(sfiles.items())),
        "provenance": {"auto_executed": 0, "clinical_trials": 0, "composite_score": "none", "field_tests": 0, "human_auditor_decision": None, "physician_signoff": None, "regulatory_status": "NOT_CLEARED_DRY_LAB_ONLY"},
    }
    canon = _canon_bytes(payload)
    sig = ed25519_pure.sign(seed, canon)
    manifest = {
        "schema": "testied.signed-release-manifest.v1",
        "algorithm": "Ed25519-RFC8032",
        "key_id": KEY_ID,
        "public_key_hex": pub.hex(),
        "release_id": rel_id,
        "payload_sha256": hashlib.sha256(canon).hexdigest(),
        "signature_hex": sig.hex(),
        "payload": payload,
    }
    (p13_dir / "release-manifest.json").write_text(json.dumps(manifest, indent=2, sort_keys=True, ensure_ascii=False) + "\n", encoding="utf-8")
    return {"release_id": rel_id, "leaves": len(leaves), "merkle_root": mroot}


def verify_release(root: Path, manifest: dict[str, Any], pin: dict[str, Any], check_disk: bool = True) -> tuple[bool, str]:
    if manifest.get("algorithm") != "Ed25519-RFC8032" or manifest.get("public_key_hex") != pin.get("public_key_hex") or manifest.get("key_id") != pin.get("key_id"):
        return False, "KEY_PIN_MISMATCH"
    payload = manifest.get("payload")
    if not isinstance(payload, dict) or payload.get("release_id") != manifest.get("release_id") or payload.get("public_key_hex") != pin.get("public_key_hex"):
        return False, "WRAPPER_MISMATCH"
    prov = payload.get("provenance") or {}
    if not (_is_strict_zero(prov.get("auto_executed")) and _is_strict_zero(prov.get("clinical_trials")) and _is_strict_zero(prov.get("field_tests")) and prov.get("composite_score") == "none" and prov.get("physician_signoff") is None and prov.get("human_auditor_decision") is None and prov.get("regulatory_status") == "NOT_CLEARED_DRY_LAB_ONLY"):
        return False, "MED_GR_04_BREACH"
    canon = _canon_bytes(payload)
    if hashlib.sha256(canon).hexdigest() != manifest.get("payload_sha256"):
        return False, "PAYLOAD_SHA256_MISMATCH"
    pub_hex = pin.get("public_key_hex")
    sig_hex = manifest.get("signature_hex")
    if not isinstance(pub_hex, str) or not HEX64_RE.fullmatch(pub_hex) or not isinstance(sig_hex, str) or not HEX128_RE.fullmatch(sig_hex):
        return False, "SIGNATURE_OR_KEY_FORMAT_INVALID"
    if not ed25519_pure.verify(bytes.fromhex(pub_hex), canon, bytes.fromhex(sig_hex)):
        return False, "ED25519_INVALID"
    if check_disk:
        fmap = payload.get("signed_files_sha256")
        if not isinstance(fmap, dict):
            return False, "SIGNED_FILES_MALFORMED"
        rels = collect_paths(root)
        expected_signed = (*rels, "data/phase13/merkle-dossier.json", "data/phase13/phase13-tsa-anchors.json", "data/phase13/anchors/freetsa-merkle-root.tsr", "data/phase13/anchors/digicert-merkle-root.tsr")
        if set(fmap.keys()) != set(expected_signed):
            return False, "SIGNED_FILE_SET_MISMATCH"
        for rel in expected_signed:
            sha = fmap.get(rel)
            if not isinstance(sha, str) or not HEX64_RE.fullmatch(sha) or not (root / rel).is_file() or _sha256_file(root / rel) != sha:
                return False, f"FILE_MISMATCH:{rel}"
        dossier = json.loads((root / "data/phase13/merkle-dossier.json").read_text(encoding="utf-8"))
        mroot, leaves = dossier.get("merkle_root_sha256"), dossier.get("leaves")
        if not isinstance(mroot, str) or not HEX64_RE.fullmatch(mroot) or mroot != payload.get("merkle_root_sha256") or type(dossier.get("leaf_count")) is not int or dossier["leaf_count"] != len(rels) or not isinstance(leaves, list) or len(leaves) != len(rels) or len(rels) == 0:
            return False, "MERKLE_MISMATCH"
        for idx, (e, rel) in enumerate(zip(leaves, rels)):
            if not isinstance(e, dict) or e.get("index") != idx or e.get("path") != rel or e.get("content_sha256") != fmap[rel] or not verify_inclusion(rel, e["content_sha256"], e.get("inclusion_proof") or [], mroot):
                return False, f"MERKLE_PROOF_BAD:{rel}"
        tsa = json.loads((root / "data/phase13/phase13-tsa-anchors.json").read_text(encoding="utf-8"))
        if tsa.get("anchored_merkle_root_sha256") != mroot or tsa.get("all_verified") is not True:
            return False, "TSA_ROOT_DRIFT"
        ft, dc = tsa["anchors"]["freetsa_rfc3161"], tsa["anchors"]["digicert_rfc3161"]
        if ft.get("tsr_file") != "data/phase13/anchors/freetsa-merkle-root.tsr" or dc.get("tsr_file") != "data/phase13/anchors/digicert-merkle-root.tsr" or ft.get("ca_cert_file") != "data/keys/tsa/freetsa_cacert.pub.pem" or ft.get("tsa_cert_file") != "data/keys/tsa/freetsa_tsa.crt" or dc.get("ca_cert_file") != "data/keys/tsa/digicert_root_g4.pub.pem":
            return False, "TSA_NON_CANONICAL_CA"
        try:
            verify_tsr(root / ft["tsr_file"], mroot, root / ft["ca_cert_file"], root / ft["tsa_cert_file"])
            verify_tsr(root / dc["tsr_file"], mroot, root / dc["ca_cert_file"], None)
        except TestiedReleaseError as exc:
            return False, f"TSA_FAIL:{exc}"
    return True, "SIGNED_RELEASE_KEY"


def run_tamper_self_test(root: Path, man: dict[str, Any], pin: dict[str, Any]) -> int:
    caught = 0
    m1 = copy.deepcopy(man); b = bytearray(bytes.fromhex(m1["signature_hex"])); b[0] ^= 1; m1["signature_hex"] = b.hex()
    assert not verify_release(root, m1, pin, check_disk=False)[0]; caught += 1
    m2 = copy.deepcopy(man); m2["payload"]["phase"] = 99; m2["payload_sha256"] = hashlib.sha256(_canon_bytes(m2["payload"])).hexdigest()
    assert not verify_release(root, m2, pin, check_disk=False)[0]; caught += 1
    bp = copy.deepcopy(pin); bp["public_key_hex"] = "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"
    assert not verify_release(root, man, bp, check_disk=False)[0]; caught += 1
    m4 = copy.deepcopy(man); m4["release_id"] = "testied-9.9.9+0000000000"
    assert not verify_release(root, m4, pin, check_disk=False)[0]; caught += 1
    m5 = copy.deepcopy(man); m5["payload"]["provenance"]["auto_executed"] = False
    assert not verify_release(root, m5, pin, check_disk=False)[0]; caught += 1
    dossier = json.loads((root / "data/phase13/merkle-dossier.json").read_text(encoding="utf-8"))
    assert node_hash(dossier["leaves"][0]["leaf_hash_sha256"], dossier["leaves"][1]["leaf_hash_sha256"]) != leaf_hash("x", bytes.fromhex(dossier["leaves"][0]["leaf_hash_sha256"]) + bytes.fromhex(dossier["leaves"][1]["leaf_hash_sha256"])); caught += 1
    bad_proof = copy.deepcopy(dossier["leaves"][0]["inclusion_proof"]); bad_proof[0]["side"] = "bogus"
    assert not verify_inclusion(dossier["leaves"][0]["path"], dossier["leaves"][0]["content_sha256"], bad_proof, dossier["merkle_root_sha256"]); caught += 1
    assert not verify_inclusion(dossier["leaves"][0]["path"], dossier["leaves"][0]["content_sha256"] + "\n", dossier["leaves"][0]["inclusion_proof"], dossier["merkle_root_sha256"]); caught += 1
    # Strict signature hex format controls (trailing newline + malformed non-hex must return False without raising!)
    m_nl = copy.deepcopy(man); m_nl["signature_hex"] += "\n"
    assert verify_release(root, m_nl, pin, check_disk=False) == (False, "SIGNATURE_OR_KEY_FORMAT_INVALID"); caught += 1
    m_zz = copy.deepcopy(man); m_zz["signature_hex"] = "zz"
    assert verify_release(root, m_zz, pin, check_disk=False) == (False, "SIGNATURE_OR_KEY_FORMAT_INVALID"); caught += 1
    with tempfile.TemporaryDirectory() as td:
        raw = bytearray((root / "data/phase13/anchors/digicert-merkle-root.tsr").read_bytes()); raw[-8] ^= 1
        p = Path(td) / "b.tsr"; p.write_bytes(bytes(raw))
        try:
            verify_tsr(p, dossier["merkle_root_sha256"], root / "data/keys/tsa/digicert_root_g4.pub.pem", None)
        except TestiedReleaseError:
            caught += 1
        else:
            raise AssertionError("corrupt TSR accepted")
    return caught


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--verify", action="store_true")
    ap.add_argument("--tamper-self-test", action="store_true")
    args = ap.parse_args()
    if not args.verify:
        res = build_all(ROOT)
        print(f"TESTIED_MERKLE_RELEASE BUILT: release={res['release_id']} leaves={res['leaves']} root={res['merkle_root'][:16]}...")
    man = json.loads((ROOT / "data/phase13/release-manifest.json").read_text(encoding="utf-8"))
    pin = json.loads((ROOT / "data/keys/release-pin.json").read_text(encoding="utf-8"))
    ok, st = verify_release(ROOT, man, pin, check_disk=True)
    if not ok:
        raise SystemExit(f"TESTIED_RELEASE_VERIFY FAIL: {st}")
    neg = run_tamper_self_test(ROOT, man, pin) if args.tamper_self_test else 0
    print(f"TESTIED_RELEASE_VERIFY PASS: {st} (release={man['release_id']}, leaves={man['payload']['merkle_leaf_count']}, tamper_controls={neg}/11)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
