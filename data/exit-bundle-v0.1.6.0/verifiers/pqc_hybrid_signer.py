#!/usr/bin/env python3
"""Real Post-Quantum Hybrid Signer & Offline Verifier for Testied.

Combines:
  - Classical Ed25519 (RFC 8032)
  - Post-Quantum ML-DSA-65 (NIST FIPS 204, OID 2.16.840.1.101.3.4.3.18)
  - Optional archival SLH-DSA-SHA2-128s (NIST FIPS 205, stateless hash-based)

Uses native OpenSSL 3.5+/4.x (`openssl genpkey` / `openssl pkeyutl -rawin`).
Security design (INV-09 Dual-Unforgeability):
  - Both public keys' SHA-384 SPKI fingerprints are bound inside the domain-separated
    transcript before signing, preventing cross-key substitution or algorithm stripping.
  - Verification fails closed unless ALL required algorithms verify cleanly.
"""
from __future__ import annotations

import base64
import hashlib
import json
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

ROOT = Path(__file__).resolve().parent.parent
SCHEMA = "testied-pqc-hybrid-signature/v1"
HYBRID_DOMAIN = b"TESTIED-PQC-HYBRID-V1\x00"


def _run_openssl(args: List[str], *, check: bool = True) -> subprocess.CompletedProcess:
    proc = subprocess.run(["openssl"] + args, capture_output=True, timeout=30)
    if check and proc.returncode != 0:
        raise RuntimeError(f"openssl {' '.join(args)} failed: {proc.stderr.decode('utf-8', 'replace').strip()}")
    return proc


def openssl_version_string() -> str:
    return _run_openssl(["version"]).stdout.decode("utf-8", "replace").strip()


def spki_sha384_hex(pub_pem: str) -> str:
    with tempfile.TemporaryDirectory() as td:
        p_pem = Path(td) / "pub.pem"
        p_der = Path(td) / "pub.der"
        p_pem.write_text(pub_pem, encoding="utf-8")
        _run_openssl(["pkey", "-pubin", "-in", str(p_pem), "-outform", "DER", "-out", str(p_der)])
        return hashlib.sha384(p_der.read_bytes()).hexdigest()


def generate_hybrid_keypair(*, include_slh_dsa: bool = False) -> Dict[str, Any]:
    """Generate real Ed25519 + ML-DSA-65 (+ optional SLH-DSA-SHA2-128s) PEM keypairs via OpenSSL."""
    algs = [("ed25519", "ED25519"), ("ml_dsa_65", "ML-DSA-65")]
    if include_slh_dsa:
        algs.append(("slh_dsa_sha2_128s", "SLH-DSA-SHA2-128s"))

    keys: Dict[str, Any] = {"openssl_version": openssl_version_string()}
    with tempfile.TemporaryDirectory() as td:
        tdir = Path(td)
        for label, ossl_alg in algs:
            priv_p = tdir / f"{label}.key"
            pub_p = tdir / f"{label}.pub"
            _run_openssl(["genpkey", "-algorithm", ossl_alg, "-out", str(priv_p)])
            _run_openssl(["pkey", "-in", str(priv_p), "-pubout", "-out", str(pub_p)])
            pub_pem = pub_p.read_text(encoding="utf-8")
            keys[label] = {
                "algorithm": ossl_alg,
                "private_key_pem": priv_p.read_text(encoding="utf-8"),
                "public_key_pem": pub_pem,
                "spki_sha384": spki_sha384_hex(pub_pem),
            }
    return keys


def build_bound_transcript(
    payload_bytes: bytes,
    ed_pub_sha384: str,
    mldsa_pub_sha384: str,
    slh_pub_sha384: Optional[str] = None,
) -> bytes:
    """Domain-separated transcript binding all active public key fingerprints and payload digest."""
    payload_sha384 = hashlib.sha384(payload_bytes).hexdigest()
    parts = [
        HYBRID_DOMAIN,
        f"ed25519={ed_pub_sha384}\n".encode("ascii"),
        f"ml-dsa-65={mldsa_pub_sha384}\n".encode("ascii"),
    ]
    if slh_pub_sha384:
        parts.append(f"slh-dsa-sha2-128s={slh_pub_sha384}\n".encode("ascii"))
    parts.append(f"payload-sha384={payload_sha384}\n".encode("ascii"))
    parts.append(payload_bytes)
    return b"".join(parts)


def _ossl_raw_sign(priv_pem: str, msg_bytes: bytes) -> bytes:
    with tempfile.TemporaryDirectory() as td:
        tdir = Path(td)
        k_p = tdir / "k.pem"
        m_p = tdir / "m.bin"
        s_p = tdir / "s.bin"
        k_p.write_text(priv_pem, encoding="utf-8")
        m_p.write_bytes(msg_bytes)
        _run_openssl(["pkeyutl", "-sign", "-inkey", str(k_p), "-rawin", "-in", str(m_p), "-out", str(s_p)])
        return s_p.read_bytes()


def _ossl_raw_verify(pub_pem: str, msg_bytes: bytes, sig_bytes: bytes) -> bool:
    with tempfile.TemporaryDirectory() as td:
        tdir = Path(td)
        k_p = tdir / "pub.pem"
        m_p = tdir / "m.bin"
        s_p = tdir / "s.bin"
        k_p.write_text(pub_pem, encoding="utf-8")
        m_p.write_bytes(msg_bytes)
        s_p.write_bytes(sig_bytes)
        proc = _run_openssl(
            ["pkeyutl", "-verify", "-pubin", "-inkey", str(k_p), "-rawin", "-in", str(m_p), "-sigfile", str(s_p)],
            check=False,
        )
        return proc.returncode == 0 and b"Signature Verified Successfully" in proc.stdout


def sign_hybrid(
    payload_bytes: bytes,
    keypair: Dict[str, Any],
    *,
    key_scope: str = "DEMO-KEY-NOT-FOR-PRODUCTION",
    subject_label: str = "testied-checkpoint",
) -> Dict[str, Any]:
    """Produce a real dual-signature (Ed25519 + ML-DSA-65, optionally + SLH-DSA-SHA2-128s) receipt."""
    ed = keypair["ed25519"]
    ml = keypair["ml_dsa_65"]
    slh = keypair.get("slh_dsa_sha2_128s")

    transcript = build_bound_transcript(
        payload_bytes,
        ed["spki_sha384"],
        ml["spki_sha384"],
        slh["spki_sha384"] if slh else None,
    )
    ed_sig = _ossl_raw_sign(ed["private_key_pem"], transcript)
    ml_sig = _ossl_raw_sign(ml["private_key_pem"], transcript)

    signatures: Dict[str, Any] = {
        "ed25519": {
            "standard": "RFC 8032",
            "public_key_pem": ed["public_key_pem"],
            "spki_sha384": ed["spki_sha384"],
            "signature_bytes": len(ed_sig),
            "signature_b64": base64.b64encode(ed_sig).decode("ascii"),
        },
        "ml_dsa_65": {
            "standard": "NIST FIPS 204 (OID 2.16.840.1.101.3.4.3.18)",
            "public_key_pem": ml["public_key_pem"],
            "spki_sha384": ml["spki_sha384"],
            "signature_bytes": len(ml_sig),
            "signature_b64": base64.b64encode(ml_sig).decode("ascii"),
        },
    }

    if slh:
        slh_sig = _ossl_raw_sign(slh["private_key_pem"], transcript)
        signatures["slh_dsa_sha2_128s"] = {
            "standard": "NIST FIPS 205 (OID 2.16.840.1.101.3.4.3.20)",
            "public_key_pem": slh["public_key_pem"],
            "spki_sha384": slh["spki_sha384"],
            "signature_bytes": len(slh_sig),
            "signature_b64": base64.b64encode(slh_sig).decode("ascii"),
        }

    return {
        "schema": SCHEMA,
        "key_scope": key_scope,
        "subject_label": subject_label,
        "openssl_version": openssl_version_string(),
        "payload_bytes": len(payload_bytes),
        "payload_sha256": hashlib.sha256(payload_bytes).hexdigest(),
        "payload_sha384": hashlib.sha384(payload_bytes).hexdigest(),
        "dual_unforgeability_policy": "ALL_REQUIRED_ALGORITHMS_MUST_VERIFY",
        "signatures": signatures,
    }


def verify_hybrid(
    payload_bytes: bytes,
    receipt: Dict[str, Any],
    *,
    trusted_ed25519_pub_pem: Optional[str] = None,
    trusted_mldsa65_pub_pem: Optional[str] = None,
    trusted_slh_pub_pem: Optional[str] = None,
) -> Dict[str, Any]:
    """Fail-closed verifier requiring BOTH Ed25519 AND ML-DSA-65 (and SLH-DSA if present)."""
    errors: List[str] = []
    if receipt.get("schema") != SCHEMA:
        errors.append(f"invalid_schema:{receipt.get('schema')}")

    if hashlib.sha256(payload_bytes).hexdigest() != receipt.get("payload_sha256"):
        errors.append("payload_sha256_mismatch")
    if hashlib.sha384(payload_bytes).hexdigest() != receipt.get("payload_sha384"):
        errors.append("payload_sha384_mismatch")

    sigs = receipt.get("signatures") or {}
    if "ed25519" not in sigs or "ml_dsa_65" not in sigs:
        errors.append("missing_required_hybrid_component")
        return {"valid": False, "errors": errors, "algorithms_verified": []}

    ed_pub = trusted_ed25519_pub_pem or sigs["ed25519"]["public_key_pem"]
    ml_pub = trusted_mldsa65_pub_pem or sigs["ml_dsa_65"]["public_key_pem"]
    slh_block = sigs.get("slh_dsa_sha2_128s")
    slh_pub = (trusted_slh_pub_pem or slh_block["public_key_pem"]) if slh_block else None

    ed_fp = spki_sha384_hex(ed_pub)
    ml_fp = spki_sha384_hex(ml_pub)
    slh_fp = spki_sha384_hex(slh_pub) if slh_pub else None

    if ed_fp != sigs["ed25519"].get("spki_sha384"):
        errors.append("ed25519_pubkey_fingerprint_mismatch")
    if ml_fp != sigs["ml_dsa_65"].get("spki_sha384"):
        errors.append("ml_dsa_65_pubkey_fingerprint_mismatch")
    if slh_block and slh_fp != slh_block.get("spki_sha384"):
        errors.append("slh_dsa_pubkey_fingerprint_mismatch")

    transcript = build_bound_transcript(payload_bytes, ed_fp, ml_fp, slh_fp)

    verified_algs: List[str] = []
    for name, pub, block in (
        ("ed25519", ed_pub, sigs["ed25519"]),
        ("ml_dsa_65", ml_pub, sigs["ml_dsa_65"]),
    ):
        try:
            sig_raw = base64.b64decode(block["signature_b64"], validate=True)
        except Exception:
            errors.append(f"{name}_malformed_sig_b64")
            continue
        if _ossl_raw_verify(pub, transcript, sig_raw):
            verified_algs.append(name)
        else:
            errors.append(f"{name}_signature_invalid")

    if slh_block and slh_pub:
        try:
            slh_sig = base64.b64decode(slh_block["signature_b64"], validate=True)
            if _ossl_raw_verify(slh_pub, transcript, slh_sig):
                verified_algs.append("slh_dsa_sha2_128s")
            else:
                errors.append("slh_dsa_signature_invalid")
        except Exception:
            errors.append("slh_dsa_malformed_sig_b64")

    ok = len(errors) == 0
    return {
        "valid": ok,
        "schema": SCHEMA,
        "openssl_version": openssl_version_string(),
        "algorithms_verified": verified_algs,
        "verdict_tiers": {
            "INTEGRITY_VALID": ok,
            "TRUST_VALIDATED": (
                "HYBRID_PQC_DEMO_KEY_VERIFIED"
                if (ok and receipt.get("key_scope") == "DEMO-KEY-NOT-FOR-PRODUCTION")
                else ("HYBRID_PQC_VERIFIED" if ok else "FAILED")
            ),
            "POLICY_SATISFIED": "DUAL_UNFORGEABILITY_ED25519_AND_MLDSA65" if ok else "FAILED",
            "EVIDENCE_INCOMPLETE": receipt.get("key_scope") == "DEMO-KEY-NOT-FOR-PRODUCTION",
        },
        "errors": errors,
    }


def generate_public_demo_receipt() -> Dict[str, Any]:
    """Generate a public synthetic demo Ed25519 + ML-DSA-65 + SLH-DSA-SHA2-128s receipt over clinical-sandbox-root.json."""
    target = ROOT / "public/data/clinical-sandbox-root.json"
    payload = target.read_bytes()
    kp = generate_hybrid_keypair(include_slh_dsa=True)
    rec = sign_hybrid(
        payload,
        kp,
        key_scope="DEMO-KEY-NOT-FOR-PRODUCTION",
        subject_label="public/data/clinical-sandbox-root.json",
    )
    # Private keys are discarded immediately — ONLY public keys + signatures are written!
    out = ROOT / "public/data/pqc/pqc-hybrid-demo-receipt.json"
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(rec, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    ver = verify_hybrid(payload, rec)
    assert ver["valid"], ver["errors"]
    return {"ok": True, "out": str(out), "algorithms_verified": ver["algorithms_verified"]}


if __name__ == "__main__":
    print(json.dumps(generate_public_demo_receipt(), indent=2, ensure_ascii=False))
