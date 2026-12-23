#!/usr/bin/env python3
"""Independent 2nd-Implementation RFC 4998 Evidence Record Syntax (ERS) Verifier.

Uses `asn1crypto` explicit RFC 4998 ASN.1 schema definitions and RFC 3161 `TSTInfo`
parsing — sharing ZERO ASN.1 parsing or Merkle reduction code with `tools/ers_rfc4998.py`.

Run offline:
  uv run --offline --quiet --python 3.11 --with asn1crypto --with cryptography \
      python -B tools/verify_ers_independent.py \
      --ledger public/data/sample-ledger.json \
      --ers data/ers/sample-ledger-renewal.ers
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import json
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from asn1crypto import algos, cms, core, tsp

ROOT = Path(__file__).resolve().parent.parent
TSA_KEYS_DIR = ROOT / "data" / "keys" / "tsa"


# ---------------------------------------------------------------------------
# Strict RFC 4998 ASN.1 Module Definitions (Independent Schema via asn1crypto)
# ---------------------------------------------------------------------------

class PartialHashtree(core.SequenceOf):
    _child_spec = core.OctetString


class PartialHashtreeList(core.SequenceOf):
    _child_spec = PartialHashtree


class Attributes(core.SetOf):
    _child_spec = cms.CMSAttribute


class ArchiveTimeStamp(core.Sequence):
    _fields = [
        ("digestAlgorithm", algos.DigestAlgorithm, {"implicit": 0, "optional": True}),
        ("attributes", Attributes, {"implicit": 1, "optional": True}),
        ("reducedHashtree", PartialHashtreeList, {"implicit": 2, "optional": True}),
        ("timeStamp", cms.ContentInfo),
    ]


class ArchiveTimeStampChain(core.SequenceOf):
    _child_spec = ArchiveTimeStamp


class ArchiveTimeStampSequence(core.SequenceOf):
    _child_spec = ArchiveTimeStampChain


class CryptoInfos(core.SequenceOf):
    _child_spec = cms.CMSAttribute


class EncryptionInfo(core.Sequence):
    _fields = [
        ("encryptionInfoType", core.ObjectIdentifier),
        ("encryptionInfoValue", core.Any),
    ]


class DigestAlgorithms(core.SequenceOf):
    _child_spec = algos.DigestAlgorithm


class EvidenceRecord(core.Sequence):
    _fields = [
        ("version", core.Integer),
        ("digestAlgorithms", DigestAlgorithms),
        ("cryptoInfos", CryptoInfos, {"implicit": 0, "optional": True}),
        ("encryptionInfo", EncryptionInfo, {"implicit": 1, "optional": True}),
        ("archiveTimeStampSequence", ArchiveTimeStampSequence),
    ]


OID_TO_HASHLIB = {
    "2.16.840.1.101.3.4.2.1": "sha256",
    "2.16.840.1.101.3.4.2.2": "sha384",
    "2.16.840.1.101.3.4.2.3": "sha512",
}


def _hash(alg: str, data: bytes) -> bytes:
    return hashlib.new(alg, data).digest()


def _reduce_partial_hashtree(alg: str, rht: PartialHashtreeList) -> bytes:
    """RFC 4998 §4.2 reduced binary hash-tree calculation (independent implementation)."""
    levels = [[bytes(leaf.native) for leaf in grp] for grp in rht]
    if not levels or not levels[0]:
        raise ValueError("empty_reduced_hashtree")
    # First list: sort lexicographically, concatenate, hash
    cur = _hash(alg, b"".join(sorted(levels[0])))
    for level in levels[1:]:
        siblings = sorted([cur] + list(level))
        cur = _hash(alg, b"".join(siblings))
    return cur


def _extract_tst_info(ts_content_info: cms.ContentInfo) -> Dict[str, Any]:
    if ts_content_info["content_type"].native != "signed_data":
        raise ValueError(f"unexpected_cms_content_type:{ts_content_info['content_type'].native}")
    signed_data = ts_content_info["content"]
    eci = signed_data["encap_content_info"]
    if eci["content_type"].dotted != "1.2.840.113549.1.9.16.1.4":
        raise ValueError(f"unexpected_encap_oid:{eci['content_type'].dotted}")
    parsed_content = eci["content"].parsed
    tst = parsed_content if isinstance(parsed_content, tsp.TSTInfo) else tsp.TSTInfo.load(bytes(eci["content"].contents))
    mi = tst["message_imprint"]
    alg_oid = mi["hash_algorithm"]["algorithm"].dotted
    return {
        "alg": OID_TO_HASHLIB.get(alg_oid, alg_oid),
        "message_imprint": bytes(mi["hashed_message"].native),
        "gen_time_iso": tst["gen_time"].native.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "serial_number": int(tst["serial_number"].native),
        "policy_oid": tst["policy"].dotted,
    }


def _openssl_verify_ts(token_der: bytes, digest_hex: str, ca_file: Path, untrusted: Optional[Path] = None) -> Tuple[bool, str]:
    with tempfile.TemporaryDirectory() as td:
        tok_p = Path(td) / "token.tst"
        tok_p.write_bytes(token_der)
        cmd = ["openssl", "ts", "-verify", "-digest", digest_hex, "-token_in", "-in", str(tok_p), "-CAfile", str(ca_file)]
        if untrusted is not None:
            cmd.extend(["-untrusted", str(untrusted)])
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=15)
        if proc.returncode == 0 and "Verification: OK" in proc.stdout:
            return True, "OK"
        return False, (proc.stderr or proc.stdout).strip()[:200]


def verify_ers_independent(
    ledger_path: Path,
    ers_path: Path,
    *,
    freetsa_ca: Path = TSA_KEYS_DIR / "freetsa_cacert.pub.pem",
    freetsa_tsa_crt: Path = TSA_KEYS_DIR / "freetsa_tsa.crt",
    digicert_ca: Path = TSA_KEYS_DIR / "digicert_root_g4.pub.pem",
    certum_ca: Path = TSA_KEYS_DIR / "certum_trusted_network_ca.pub.pem",
) -> Dict[str, Any]:
    errors: List[str] = []
    checks: List[Dict[str, Any]] = []

    ledger_bytes = ledger_path.read_bytes()
    ledger = json.loads(ledger_bytes.decode("utf-8"))
    ers_der = ers_path.read_bytes()

    # 1. Strict ASN.1 schema load with trailing-bytes rejection
    try:
        er = EvidenceRecord.load(ers_der, strict=True)
        if er.dump() != ers_der:
            errors.append("non_canonical_der_reencoding_mismatch")
        checks.append({"check": "asn1crypto_strict_rfc4998_schema_load", "ok": er.dump() == ers_der})
    except Exception as exc:
        return {
            "valid": False,
            "verifier": "independent-asn1crypto-rfc4998/v1",
            "verdict_tiers": {
                "INTEGRITY_VALID": False,
                "TRUST_VALIDATED": "FAILED",
                "POLICY_SATISFIED": "FAILED",
                "EVIDENCE_INCOMPLETE": True,
            },
            "errors": [f"asn1_schema_load_failed:{exc}"],
            "checks": checks,
        }

    # 2. Version & DigestAlgorithms checks
    version = int(er["version"].native)
    if version != 1:
        errors.append(f"unexpected_ers_version:{version}")
    checks.append({"check": "ers_version_v1", "ok": version == 1})

    declared_algs = [OID_TO_HASHLIB.get(d["algorithm"].dotted, d["algorithm"].dotted) for d in er["digestAlgorithms"]]
    seq = er["archiveTimeStampSequence"]
    if len(seq) < 2:
        errors.append(f"incomplete_archive_timestamp_sequence:chains={len(seq)}")
        return {
            "valid": False,
            "verifier": "independent-asn1crypto-rfc4998/v1",
            "verdict_tiers": {
                "INTEGRITY_VALID": False,
                "TRUST_VALIDATED": "FAILED",
                "POLICY_SATISFIED": "FAILED",
                "EVIDENCE_INCOMPLETE": True,
            },
            "errors": errors,
            "checks": checks,
        }

    # 3. Chain 0: initial FreeTSA + DigiCert RFC 4998 §5.2 Timestamp Renewal
    chain0 = seq[0]
    if len(chain0) < 2:
        errors.append("chain0_missing_timestamp_renewal_stamp")
        return {
            "valid": False,
            "verifier": "independent-asn1crypto-rfc4998/v1",
            "verdict_tiers": {
                "INTEGRITY_VALID": False,
                "TRUST_VALIDATED": "FAILED",
                "POLICY_SATISFIED": "FAILED",
                "EVIDENCE_INCOMPLETE": True,
            },
            "errors": errors,
            "checks": checks,
        }

    ats0, ats1 = chain0[0], chain0[1]
    t0_der = ats0["timeStamp"].dump()
    t1_der = ats1["timeStamp"].dump()
    t0_info = _extract_tst_info(ats0["timeStamp"])
    t1_info = _extract_tst_info(ats1["timeStamp"])

    # Check ATS[0] matches ledger embedded checkpoint token
    expected_cp = base64.b64decode(ledger["checkpoint"]["tsa_token_b64"])
    cp_eq = t0_der == expected_cp
    if not cp_eq:
        errors.append("chain0_ats0_checkpoint_token_mismatch")
    checks.append({"check": "chain0_ats0_checkpoint_match", "ok": cp_eq})

    ok0, msg0 = _openssl_verify_ts(t0_der, t0_info["message_imprint"].hex(), freetsa_ca, freetsa_tsa_crt)
    if not ok0:
        errors.append(f"chain0_ats0_freetsa_verify_failed:{msg0}")
    checks.append({"check": "chain0_ats0_freetsa_verify", "ok": ok0, "gen_time": t0_info["gen_time_iso"]})

    # Verify ATS[1] reducedHashtree (SHA-256) covers ATS[0], ledger, archived FreeTSA certs
    alg1_oid = ats1["digestAlgorithm"]["algorithm"].dotted if ats1["digestAlgorithm"].native else "2.16.840.1.101.3.4.2.1"
    alg1 = OID_TO_HASHLIB.get(alg1_oid, alg1_oid)
    rht1 = ats1["reducedHashtree"]
    if rht1.native is None or len(rht1) == 0:
        errors.append("chain0_ats1_missing_reduced_hashtree")
    else:
        leaves1 = {bytes(x.native) for x in rht1[0]}
        req1 = {
            "ats0_token": _hash(alg1, t0_der),
            "ledger_bytes": _hash(alg1, ledger_bytes),
            "freetsa_ca": _hash(alg1, freetsa_ca.read_bytes()),
            "freetsa_tsa_crt": _hash(alg1, freetsa_tsa_crt.read_bytes()),
        }
        for name, digest in req1.items():
            present = digest in leaves1
            if not present:
                errors.append(f"chain0_ats1_missing_leaf:{name}")
            checks.append({"check": f"chain0_ats1_leaf:{name}", "ok": present})
        root1 = _reduce_partial_hashtree(alg1, rht1)
        imp1_ok = root1 == t1_info["message_imprint"]
        if not imp1_ok:
            errors.append("chain0_ats1_tstinfo_imprint_mismatch")
        ok1, msg1 = _openssl_verify_ts(t1_der, root1.hex(), digicert_ca)
        if not ok1:
            errors.append(f"chain0_ats1_digicert_verify_failed:{msg1}")
        checks.append({"check": "chain0_ats1_digicert_renewal", "ok": imp1_ok and ok1, "gen_time": t1_info["gen_time_iso"]})

    # RFC 4998 §5.1 chronological ordering inside chain 0
    order01 = t0_info["gen_time_iso"] < t1_info["gen_time_iso"]
    if not order01:
        errors.append("rfc4998_s5_1_non_ascending_chain0_times")
    checks.append({"check": "rfc4998_s5_1_chain0_ascending_time", "ok": order01})

    # 4. Chain 1: Certum RFC 4998 §5.2 Hash-Tree Renewal (SHA-384)
    chain1 = seq[1]
    if len(chain1) == 0:
        errors.append("chain1_empty")
    else:
        ats10 = chain1[0]
        alg10_oid = ats10["digestAlgorithm"]["algorithm"].dotted if ats10["digestAlgorithm"].native else "2.16.840.1.101.3.4.2.2"
        alg10 = OID_TO_HASHLIB.get(alg10_oid, alg10_oid)
        t10_der = ats10["timeStamp"].dump()
        t10_info = _extract_tst_info(ats10["timeStamp"])
        rht10 = ats10["reducedHashtree"]
        if rht10.native is None or len(rht10) == 0:
            errors.append("chain1_ats0_missing_reduced_hashtree")
        else:
            leaves10 = {bytes(x.native) for x in rht10[0]}
            chain0_der = chain0.dump()
            req10 = {
                "ledger_bytes_sha384": _hash(alg10, ledger_bytes),
                "prior_chain0_der_sha384": _hash(alg10, chain0_der),
                "digicert_ca_sha384": _hash(alg10, digicert_ca.read_bytes()),
                "freetsa_ca_sha384": _hash(alg10, freetsa_ca.read_bytes()),
            }
            for name, digest in req10.items():
                present = digest in leaves10
                if not present:
                    errors.append(f"chain1_ats0_missing_leaf:{name}")
                checks.append({"check": f"chain1_ats0_leaf:{name}", "ok": present})
            root10 = _reduce_partial_hashtree(alg10, rht10)
            imp10_ok = root10 == t10_info["message_imprint"]
            if not imp10_ok:
                errors.append("chain1_ats0_tstinfo_imprint_mismatch")
            ok10, msg10 = _openssl_verify_ts(t10_der, root10.hex(), certum_ca)
            if not ok10:
                errors.append(f"chain1_ats0_certum_verify_failed:{msg10}")
            checks.append({"check": "chain1_ats0_certum_hashtree_renewal", "ok": imp10_ok and ok10, "gen_time": t10_info["gen_time_iso"]})

            order_seq = t0_info["gen_time_iso"] < t10_info["gen_time_iso"]
            if not order_seq:
                errors.append("rfc4998_s5_1_non_ascending_sequence_times")
            checks.append({"check": "rfc4998_s5_1_sequence_ascending_time", "ok": order_seq})

    integrity_valid = len(errors) == 0
    return {
        "valid": integrity_valid,
        "verifier": "independent-asn1crypto-rfc4998/v1",
        "declared_algorithms": declared_algs,
        "chains_verified": len(seq),
        "verdict_tiers": {
            "INTEGRITY_VALID": integrity_valid,
            "TRUST_VALIDATED": "PARTIAL_HISTORICAL_REVOCATION_UNVERIFIED" if integrity_valid else "FAILED",
            "POLICY_SATISFIED": "NON_QUALIFIED_DRYLAB_ONLY" if integrity_valid else "FAILED",
            "EVIDENCE_INCOMPLETE": True,
            "evidence_incomplete_reasons": [
                "FREETSA_INITIAL_HISTORICAL_CRL_OCSP_NOT_ARCHIVED",
                "PUBLIC_NON_QUALIFIED_TSA_NOT_EIDAS_QTSP",
            ],
        },
        "errors": errors,
        "checks": checks,
    }


def main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser(description="Independent asn1crypto RFC 4998 ERS Verifier")
    ap.add_argument("--ledger", required=True, type=Path)
    ap.add_argument("--ers", required=True, type=Path)
    ap.add_argument("--freetsa-ca", type=Path, default=TSA_KEYS_DIR / "freetsa_cacert.pub.pem")
    ap.add_argument("--freetsa-tsa-crt", type=Path, default=TSA_KEYS_DIR / "freetsa_tsa.crt")
    ap.add_argument("--digicert-ca", type=Path, default=TSA_KEYS_DIR / "digicert_root_g4.pub.pem")
    ap.add_argument("--certum-ca", type=Path, default=TSA_KEYS_DIR / "certum_trusted_network_ca.pub.pem")
    args = ap.parse_args(argv)
    res = verify_ers_independent(
        args.ledger,
        args.ers,
        freetsa_ca=args.freetsa_ca,
        freetsa_tsa_crt=args.freetsa_tsa_crt,
        digicert_ca=args.digicert_ca,
        certum_ca=args.certum_ca,
    )
    print(json.dumps(res, indent=2, ensure_ascii=False))
    return 0 if res["valid"] else 1


if __name__ == "__main__":
    sys.exit(main())
