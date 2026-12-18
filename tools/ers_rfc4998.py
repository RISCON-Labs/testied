#!/usr/bin/env python3
"""RFC 4998 Evidence Record Syntax (ERS) Prototype & Verifier for Testied.

Implements deterministic ASN.1 DER encoding/decoding of RFC 4998 EvidenceRecord:
  - RFC 4998 §5.1 Syntax: ArchiveTimeStampSequence -> ArchiveTimeStampChain -> ArchiveTimeStamp
  - RFC 4998 §4.2 lexicographically sorted PartialHashtree Merkle reduction
  - RFC 4998 §5.2 Timestamp Renewal Generation (wrapping offline FreeTSA token + archived CA certs with DigiCert TSA)
  - RFC 4998 §5.2 Hash-Tree Renewal Generation (upgrading SHA-256 -> SHA-384 over original data + prior chain with Certum TSA)
  - 100% offline cryptographic verification via Python stdlib + OpenSSL CLI (`openssl ts -verify`)

Explicit Trust & Preservation Boundaries:
  - Public DigiCert / Certum RFC 3161 endpoints are NON-QUALIFIED timestamps (NOT eIDAS QTSP).
  - Renewal timestamps do NOT retroactively cure unverified revocation state (CRL/OCSP) of an earlier TSA.
  - Hash-tree renewal requires original archived data objects; for partner-keyed clinical commitments,
    hash-tree renewal executes inside the partner institution's enclave.

Zero external Python dependencies required (stdlib + system `openssl`).
Never modifies source ledgers (`public/data/*.json`) or `prod_engine/`.
"""
from __future__ import annotations

import argparse
import base64
import datetime
import hashlib
import json
import os
import re
import secrets
import subprocess
import sys
import tempfile
import urllib.request
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

ROOT = Path(__file__).resolve().parent.parent
TSA_KEYS_DIR = ROOT / "data" / "keys" / "tsa"

SCHEMA_VERSION = "testied-ers-rfc4998/v1"

HASH_OIDS: Dict[str, str] = {
    "sha256": "2.16.840.1.101.3.4.2.1",
    "sha384": "2.16.840.1.101.3.4.2.2",
    "sha512": "2.16.840.1.101.3.4.2.3",
}
OID_TO_HASH: Dict[str, str] = {v: k for k, v in HASH_OIDS.items()}

DIGICERT_TSA_URL = "http://timestamp.digicert.com"
CERTUM_TSA_URL = "http://time.certum.pl"


# ---------------------------------------------------------------------------
# Minimal strict ASN.1 DER encoder / decoder (RFC 4998 subset)
# ---------------------------------------------------------------------------

def _der_len(n: int) -> bytes:
    if n < 0:
        raise ValueError("negative DER length")
    if n < 0x80:
        return bytes([n])
    raw = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(raw)]) + raw


def der_tlv(tag: int, content: bytes) -> bytes:
    return bytes([tag]) + _der_len(len(content)) + content


def der_integer(val: int) -> bytes:
    if val == 0:
        return der_tlv(0x02, b"\x00")
    if val < 0:
        raise ValueError("only non-negative integers supported")
    raw = val.to_bytes((val.bit_length() + 7) // 8, "big")
    if raw[0] & 0x80:
        raw = b"\x00" + raw
    return der_tlv(0x02, raw)


def der_octet_string(data: bytes) -> bytes:
    return der_tlv(0x04, data)


def der_null() -> bytes:
    return b"\x05\x00"


def der_oid(oid_str: str) -> bytes:
    parts = [int(p) for p in oid_str.split(".")]
    if len(parts) < 2 or parts[0] > 2 or (parts[0] < 2 and parts[1] >= 40):
        raise ValueError(f"invalid OID: {oid_str}")
    out = bytearray([40 * parts[0] + parts[1]])
    for p in parts[2:]:
        if p == 0:
            out.append(0)
            continue
        chunks = []
        v = p
        while v > 0:
            chunks.append(v & 0x7F)
            v >>= 7
        chunks.reverse()
        for i, c in enumerate(chunks):
            out.append(c | (0x80 if i < len(chunks) - 1 else 0))
    return der_tlv(0x06, bytes(out))


def der_sequence(items: List[bytes]) -> bytes:
    return der_tlv(0x30, b"".join(items))


def der_alg_id(hash_name: str) -> bytes:
    if hash_name not in HASH_OIDS:
        raise ValueError(f"unsupported hash algorithm: {hash_name}")
    return der_sequence([der_oid(HASH_OIDS[hash_name]), der_null()])


def parse_tlv(data: bytes, offset: int = 0) -> Tuple[int, bytes, int, int]:
    """Return (tag, value_bytes, next_offset, total_tlv_start)."""
    if offset >= len(data):
        raise ValueError("unexpected EOF in DER")
    tag = data[offset]
    idx = offset + 1
    if idx >= len(data):
        raise ValueError("truncated DER length")
    first = data[idx]
    idx += 1
    if first < 0x80:
        length = first
    else:
        num_bytes = first & 0x7F
        if num_bytes == 0 or idx + num_bytes > len(data):
            raise ValueError("invalid/indefinite DER length")
        length = int.from_bytes(data[idx : idx + num_bytes], "big")
        idx += num_bytes
    end = idx + length
    if end > len(data):
        raise ValueError("DER value truncated")
    return tag, data[idx:end], end, offset


def parse_sequence_items(content: bytes) -> List[Tuple[int, bytes, bytes]]:
    """Return list of (tag, value_bytes, raw_tlv_bytes)."""
    items = []
    pos = 0
    while pos < len(content):
        tag, val, nxt, start = parse_tlv(content, pos)
        items.append((tag, val, content[start:nxt]))
        pos = nxt
    return items


def decode_oid(val: bytes) -> str:
    if not val:
        raise ValueError("empty OID")
    first = val[0]
    if first < 40:
        arcs = [0, first]
    elif first < 80:
        arcs = [1, first - 40]
    else:
        arcs = [2, first - 80]
    cur = 0
    for b in val[1:]:
        cur = (cur << 7) | (b & 0x7F)
        if not (b & 0x80):
            arcs.append(cur)
            cur = 0
    return ".".join(str(a) for a in arcs)


def decode_alg_id(content: bytes) -> str:
    items = parse_sequence_items(content)
    if not items or items[0][0] != 0x06:
        raise ValueError("AlgorithmIdentifier missing OID")
    oid = decode_oid(items[0][1])
    if oid not in OID_TO_HASH:
        raise ValueError(f"unknown hash OID: {oid}")
    return OID_TO_HASH[oid]


# ---------------------------------------------------------------------------
# RFC 4998 Merkle Hash Tree & EvidenceRecord DER Structures
# ---------------------------------------------------------------------------

def digest_bytes(alg: str, data: bytes) -> bytes:
    h = hashlib.new(alg)
    h.update(data)
    return h.digest()


def rfc4998_reduce_hashtree(alg: str, reduced_hashtree: List[List[bytes]]) -> bytes:
    """Reduce RFC 4998 §4.2 PartialHashtree sequence to a single root digest.

    Per RFC 4998 §4.2:
      - Level 0 contains the sorted hash values of data objects in a group (or leaves).
      - Each level's octet strings are sorted in ascending binary order, concatenated, and hashed.
      - For subsequent levels k >= 1, the computed hash from level k-1 is combined with the
        sibling hashes in level k (excluding duplicates if already present), sorted in ascending
        binary order, concatenated, and hashed.
    """
    if not reduced_hashtree:
        raise ValueError("reducedHashtree must not be empty")
    level0 = sorted(reduced_hashtree[0])
    if len(level0) == 1 and len(reduced_hashtree) == 1:
        return level0[0]
    cur = digest_bytes(alg, b"".join(level0))
    for level in reduced_hashtree[1:]:
        combined = list(level)
        if cur not in combined:
            combined.append(cur)
        combined.sort()
        cur = digest_bytes(alg, b"".join(combined))
    return cur


def encode_archive_timestamp(
    alg: Optional[str],
    reduced_hashtree: Optional[List[List[bytes]]],
    timestamp_token_der: bytes,
) -> bytes:
    """Encode RFC 4998 ArchiveTimeStamp ::= SEQUENCE."""
    fields: List[bytes] = []
    if alg is not None:
        # digestAlgorithm [0] IMPLICIT AlgorithmIdentifier OPTIONAL
        alg_inner = der_oid(HASH_OIDS[alg]) + der_null()
        fields.append(der_tlv(0xA0, alg_inner))
    if reduced_hashtree is not None:
        # reducedHashtree [2] IMPLICIT SEQUENCE OF PartialHashtree OPTIONAL
        partial_trees = [
            der_sequence([der_octet_string(h) for h in sorted(group)])
            for group in reduced_hashtree
        ]
        fields.append(der_tlv(0xA2, b"".join(partial_trees)))
    # timeStamp ContentInfo (raw RFC 3161 TimeStampToken DER)
    # Validate outermost tag is SEQUENCE (0x30)
    t, _, nxt, _ = parse_tlv(timestamp_token_der, 0)
    if t != 0x30 or nxt != len(timestamp_token_der):
        raise ValueError("timestamp_token_der must be a single ASN.1 DER ContentInfo SEQUENCE")
    fields.append(timestamp_token_der)
    return der_sequence(fields)


def encode_evidence_record(
    digest_algorithms: List[str],
    chains: List[List[bytes]],
) -> bytes:
    """Encode RFC 4998 EvidenceRecord ::= SEQUENCE."""
    ver = der_integer(1)
    algs_seq = der_sequence([der_alg_id(a) for a in digest_algorithms])
    chain_ders = [der_sequence(chain) for chain in chains]
    ats_seq = der_sequence(chain_ders)
    return der_sequence([ver, algs_seq, ats_seq])


def decode_evidence_record(der: bytes) -> Dict[str, Any]:
    """Decode RFC 4998 EvidenceRecord DER into structured dict for verification."""
    tag, content, nxt, _ = parse_tlv(der, 0)
    if tag != 0x30 or nxt != len(der):
        raise ValueError("EvidenceRecord must be a single DER SEQUENCE")
    top = parse_sequence_items(content)
    if len(top) < 3:
        raise ValueError("EvidenceRecord requires version, digestAlgorithms, archiveTimeStampSequence")
    if top[0][0] != 0x02 or int.from_bytes(top[0][1], "big") != 1:
        raise ValueError("EvidenceRecord version must be 1")
    if top[1][0] != 0x30:
        raise ValueError("digestAlgorithms must be SEQUENCE")
    algs = [decode_alg_id(val) for _, val, _ in parse_sequence_items(top[1][1])]

    # Last element (or after optional [0]/[1]) is archiveTimeStampSequence (0x30)
    ats_seq_item = None
    for item in top[2:]:
        if item[0] == 0x30:
            ats_seq_item = item
            break
    if ats_seq_item is None:
        raise ValueError("archiveTimeStampSequence missing")

    chains_out: List[Dict[str, Any]] = []
    for chain_idx, (ctag, cval, craw) in enumerate(parse_sequence_items(ats_seq_item[1])):
        if ctag != 0x30:
            raise ValueError(f"ArchiveTimeStampChain[{chain_idx}] must be SEQUENCE")
        stamps: List[Dict[str, Any]] = []
        for ats_idx, (atag, aval, araw) in enumerate(parse_sequence_items(cval)):
            if atag != 0x30:
                raise ValueError(f"ArchiveTimeStamp[{chain_idx}][{ats_idx}] must be SEQUENCE")
            afields = parse_sequence_items(aval)
            alg = None
            rht: Optional[List[List[bytes]]] = None
            ts_der: Optional[bytes] = None
            for ftag, fval, fraw in afields:
                if ftag == 0xA0:
                    alg = decode_alg_id(fval)
                elif ftag == 0xA1:
                    pass  # optional attributes
                elif ftag == 0xA2:
                    rht = []
                    for ptag, pval, _ in parse_sequence_items(fval):
                        if ptag != 0x30:
                            raise ValueError("PartialHashtree must be SEQUENCE")
                        hashes = []
                        for htag, hval, _ in parse_sequence_items(pval):
                            if htag != 0x04:
                                raise ValueError("PartialHashtree element must be OCTET STRING")
                            hashes.append(hval)
                        rht.append(hashes)
                elif ftag == 0x30:
                    ts_der = fraw
            if ts_der is None:
                raise ValueError(f"ArchiveTimeStamp[{chain_idx}][{ats_idx}] missing timeStamp")
            stamps.append({
                "alg": alg,
                "reduced_hashtree": rht,
                "timestamp_token_der": ts_der,
                "raw_ats_der": araw,
            })
        chains_out.append({
            "chain_index": chain_idx,
            "raw_chain_der": craw,
            "stamps": stamps,
        })
    return {"version": 1, "digest_algorithms": algs, "chains": chains_out}


# ---------------------------------------------------------------------------
# OpenSSL RFC 3161 TSA helpers (request, token extraction, verification)
# ---------------------------------------------------------------------------

def _run_openssl(args: List[str], input_bytes: Optional[bytes] = None) -> subprocess.CompletedProcess:
    return subprocess.run(
        ["openssl"] + args,
        input=input_bytes,
        capture_output=True,
        check=False,
    )


def request_rfc3161_token(
    digest: bytes,
    alg: str,
    tsa_url: str,
    timeout_sec: int = 20,
) -> Tuple[bytes, int, bytes]:
    """Request an RFC 3161 timestamp from a live TSA.

    Returns (token_der_content_info, nonce_int, full_tsr_der).
    """
    nonce = secrets.randbits(63)
    with tempfile.TemporaryDirectory() as td:
        tsq_path = os.path.join(td, "req.tsq")
        tsr_path = os.path.join(td, "resp.tsr")
        tok_path = os.path.join(td, "tok.der")
        # Build TSQ with explicit digest + cert request
        cmd = [
            "ts", "-query",
            f"-{alg}",
            "-digest", digest.hex(),
            "-cert",
            "-out", tsq_path,
        ]
        r = _run_openssl(cmd)
        if r.returncode != 0:
            raise RuntimeError(f"openssl ts -query failed: {r.stderr.decode('utf-8', 'replace')}")
        tsq_bytes = Path(tsq_path).read_bytes()
        req = urllib.request.Request(
            tsa_url,
            data=tsq_bytes,
            headers={
                "Content-Type": "application/timestamp-query",
                "User-Agent": "Testied-RFC4998-ERS/1.0",
            },
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=timeout_sec) as resp:
            tsr_bytes = resp.read()
        Path(tsr_path).write_bytes(tsr_bytes)

        # Extract ContentInfo TimeStampToken DER from TimeStampResp
        ext = _run_openssl(["ts", "-reply", "-in", tsr_path, "-token_out", "-out", tok_path])
        if ext.returncode != 0:
            raise RuntimeError(f"openssl ts -reply -token_out failed: {ext.stderr.decode('utf-8', 'replace')}")
        tok_bytes = Path(tok_path).read_bytes()

        # Parse nonce from reply text if present
        txt = _run_openssl(["ts", "-reply", "-in", tsr_path, "-text"]).stdout.decode("utf-8", "replace")
        m_nonce = re.search(r"Nonce:\s*0x([0-9A-Fa-f]+)", txt)
        parsed_nonce = int(m_nonce.group(1), 16) if m_nonce else nonce
        return tok_bytes, parsed_nonce, tsr_bytes


def inspect_tsa_token(token_der: bytes) -> Dict[str, Any]:
    """Parse imprint, hash alg, genTime, policy OID, and serial from RFC 3161 ContentInfo DER."""
    with tempfile.TemporaryDirectory() as td:
        tok_path = os.path.join(td, "tok.der")
        Path(tok_path).write_bytes(token_der)
        r = _run_openssl(["ts", "-reply", "-in", tok_path, "-token_in", "-text"])
        if r.returncode != 0:
            raise ValueError(f"invalid RFC 3161 token: {r.stderr.decode('utf-8', 'replace')}")
        text = r.stdout.decode("utf-8", "replace")
    m_alg = re.search(r"Hash Algorithm:\s*([A-Za-z0-9-]+)", text)
    m_time = re.search(r"Time stamp:\s*([A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}\s+\d{4}\s+GMT)", text)
    m_pol = re.search(r"Policy OID:\s*([0-9A-Za-z._-]+)", text)
    m_ser = re.search(r"Serial number:\s*0x([0-9A-Fa-f]+)", text)
    # Extract hex dump of Message data:
    imprint_hex = ""
    lines = text.splitlines()
    for i, ln in enumerate(lines):
        if "Message data:" in ln:
            hex_parts = []
            for sub in lines[i + 1 :]:
                m_hex = re.match(r"^\s+[0-9a-f]{4}\s+-\s+([0-9a-f\s-]+?)(?:\s{2,}.*)?$", sub)
                if not m_hex:
                    break
                hex_parts.extend(re.findall(r"[0-9a-f]{2}", m_hex.group(1)))
            imprint_hex = "".join(hex_parts)
            break
    alg_raw = (m_alg.group(1) if m_alg else "").lower().replace("-", "")
    gen_iso = None
    if m_time:
        dt = datetime.datetime.strptime(m_time.group(1), "%b %d %H:%M:%S %Y GMT").replace(
            tzinfo=datetime.timezone.utc
        )
        gen_iso = dt.strftime("%Y-%m-%dT%H:%M:%SZ")
    return {
        "hash_algorithm": alg_raw,
        "message_imprint_hex": imprint_hex,
        "gen_time_utc": gen_iso,
        "policy_oid": m_pol.group(1) if m_pol else None,
        "serial_hex": m_ser.group(1) if m_ser else None,
    }


def verify_tsa_token_openssl(
    token_der: bytes,
    expected_digest: bytes,
    ca_pem_path: Path,
    untrusted_cert_path: Optional[Path] = None,
) -> Tuple[bool, str]:
    """Verify RFC 3161 ContentInfo DER against expected digest and pinned CA certificate."""
    with tempfile.TemporaryDirectory() as td:
        tok_path = os.path.join(td, "tok.der")
        Path(tok_path).write_bytes(token_der)
        cmd = [
            "ts", "-verify",
            "-in", tok_path,
            "-token_in",
            "-digest", expected_digest.hex(),
            "-CAfile", str(ca_pem_path),
        ]
        if untrusted_cert_path and untrusted_cert_path.exists():
            cmd.extend(["-untrusted", str(untrusted_cert_path)])
        r = _run_openssl(cmd)
        out = (r.stdout + r.stderr).decode("utf-8", "replace").strip()
        ok = r.returncode == 0 and "Verification: OK" in out
        return ok, out


def check_cert_expiry_risk(ca_pem_path: Path, warn_days: int = 365) -> Dict[str, Any]:
    """Inspect pinned CA certificate notAfter date to support PRESERVATION_AT_RISK policy."""
    r = _run_openssl(["x509", "-in", str(ca_pem_path), "-noout", "-enddate", "-subject"])
    if r.returncode != 0:
        return {"ok": False, "status": "PRESERVATION_AT_RISK", "reason": "unreadable_ca_cert"}
    txt = r.stdout.decode("utf-8", "replace")
    m = re.search(r"notAfter=(.+)", txt)
    if not m:
        return {"ok": False, "status": "PRESERVATION_AT_RISK", "reason": "missing_notAfter"}
    end_str = m.group(1).strip()
    end_dt = datetime.datetime.strptime(end_str, "%b %d %H:%M:%S %Y GMT").replace(tzinfo=datetime.timezone.utc)
    now = datetime.datetime.now(datetime.timezone.utc)
    days_left = (end_dt - now).days
    at_risk = days_left < warn_days
    return {
        "ok": True,
        "not_after_utc": end_dt.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "days_remaining": days_left,
        "status": "PRESERVATION_AT_RISK" if at_risk else "HEALTHY",
    }


# ---------------------------------------------------------------------------
# Build real RFC 4998 Renewal Bundle for historical FreeTSA Testied ledgers
# ---------------------------------------------------------------------------

def _rel(p: Path) -> str:
    rp = p.resolve()
    try:
        return str(rp.relative_to(ROOT.resolve()))
    except ValueError:
        return rp.name


def build_freetsa_ers_renewal(
    ledger_path: Path,
    out_ers_path: Path,
    out_json_path: Path,
    freetsa_ca_path: Path = TSA_KEYS_DIR / "freetsa_cacert.pub.pem",
    freetsa_tsa_crt_path: Path = TSA_KEYS_DIR / "freetsa_tsa.crt",
    digicert_ca_path: Path = TSA_KEYS_DIR / "digicert_root_g4.pub.pem",
    certum_ca_path: Path = TSA_KEYS_DIR / "certum_trusted_network_ca.pub.pem",
    digicert_url: str = DIGICERT_TSA_URL,
    certum_url: str = CERTUM_TSA_URL,
) -> Dict[str, Any]:
    ledger_path = ledger_path.resolve()
    out_ers_path = out_ers_path.resolve()
    out_json_path = out_json_path.resolve()
    """Build a 2-chain RFC 4998 EvidenceRecord renewing a historical FreeTSA ledger.

    Chain 0 (SHA-256 — Timestamp Renewal, RFC 4998 §5.1):
      - ATS[0]: Original 2026-11-09 FreeTSA checkpoint TimeStampToken (verified offline against archived FreeTSA CA)
      - ATS[1]: Live DigiCert RFC 3161 Timestamp Renewal over:
                  [SHA-256(ATS[0].timeStamp), SHA-256(freetsa_cacert.pem), SHA-256(freetsa_tsa.crt),
                   SHA-256(each record's historical FreeTSA token), SHA-256(ledger_bytes)]
    Chain 1 (SHA-384 — Hash Tree Renewal / Algorithm Upgrade, RFC 4998 §5.2):
      - ATS[0]: Live Certum RFC 3161 Hash Tree Renewal (SHA-384) over:
                  [SHA-384(ledger_bytes), SHA-384(Chain 0 DER), SHA-384(digicert_root_g4.pem),
                   SHA-384(freetsa_cacert.pem)]
    """
    ledger_bytes = ledger_path.read_bytes()
    ledger = json.loads(ledger_bytes.decode("utf-8"))
    cp = ledger.get("checkpoint") or {}
    if not cp.get("tsa_token_b64"):
        raise ValueError(f"ledger {ledger_path} missing checkpoint.tsa_token_b64")

    orig_cp_token_der = base64.b64decode(cp["tsa_token_b64"])
    orig_cp_info = inspect_tsa_token(orig_cp_token_der)
    orig_cp_imprint = bytes.fromhex(orig_cp_info["message_imprint_hex"])
    ok_orig, msg_orig = verify_tsa_token_openssl(
        orig_cp_token_der, orig_cp_imprint, freetsa_ca_path, freetsa_tsa_crt_path
    )
    if not ok_orig:
        raise RuntimeError(f"historical FreeTSA checkpoint token failed baseline verify: {msg_orig}")

    # Collect record-level historical FreeTSA tokens and verify each against archived CA
    record_tokens_meta: List[Dict[str, Any]] = []
    record_token_sha256s: List[bytes] = []
    for rec in ledger.get("records", []):
        tb64 = rec.get("tsa_token_b64")
        if not tb64:
            continue
        tder = base64.b64decode(tb64)
        tinfo = inspect_tsa_token(tder)
        imp = bytes.fromhex(tinfo["message_imprint_hex"])
        ok_r, msg_r = verify_tsa_token_openssl(tder, imp, freetsa_ca_path, freetsa_tsa_crt_path)
        if not ok_r:
            raise RuntimeError(f"record seq={rec.get('seq')} FreeTSA verify failed: {msg_r}")
        tsha = digest_bytes("sha256", tder)
        record_token_sha256s.append(tsha)
        record_tokens_meta.append({
            "seq": rec.get("seq"),
            "record_hash": rec.get("record_hash"),
            "freetsa_gen_time_utc": tinfo["gen_time_utc"],
            "token_sha256": tsha.hex(),
            "openssl_verified_against_archived_freetsa_ca": True,
        })

    # Chain 0, ATS[0]: historical FreeTSA checkpoint token
    ats_0_0_der = encode_archive_timestamp(
        alg="sha256",
        reduced_hashtree=None,
        timestamp_token_der=orig_cp_token_der,
    )

    # Chain 0, ATS[1]: RFC 4998 §5.1 Timestamp Renewal (SHA-256) with DigiCert
    freetsa_ca_bytes = freetsa_ca_path.read_bytes()
    freetsa_tsa_bytes = freetsa_tsa_crt_path.read_bytes()
    renewal0_leaves = [
        digest_bytes("sha256", orig_cp_token_der),
        digest_bytes("sha256", ledger_bytes),
        digest_bytes("sha256", freetsa_ca_bytes),
        digest_bytes("sha256", freetsa_tsa_bytes),
    ] + record_token_sha256s
    # Deduplicate while preserving deterministic binary sort in RFC 4998 PartialHashtree
    renewal0_group = sorted(set(renewal0_leaves))
    renewal0_root = rfc4998_reduce_hashtree("sha256", [renewal0_group])

    digicert_tok_der, digicert_nonce, _ = request_rfc3161_token(renewal0_root, "sha256", digicert_url)
    digicert_info = inspect_tsa_token(digicert_tok_der)
    ok_dc, msg_dc = verify_tsa_token_openssl(digicert_tok_der, renewal0_root, digicert_ca_path)
    if not ok_dc:
        raise RuntimeError(f"DigiCert Timestamp Renewal verification failed: {msg_dc}")

    ats_0_1_der = encode_archive_timestamp(
        alg="sha256",
        reduced_hashtree=[renewal0_group],
        timestamp_token_der=digicert_tok_der,
    )
    chain0_der = der_sequence([ats_0_0_der, ats_0_1_der])

    # Chain 1, ATS[0]: RFC 4998 §5.2 Hash Tree Renewal (SHA-256 -> SHA-384) with Certum
    digicert_ca_bytes = digicert_ca_path.read_bytes()
    renewal1_group = sorted(set([
        digest_bytes("sha384", ledger_bytes),
        digest_bytes("sha384", chain0_der),
        digest_bytes("sha384", digicert_ca_bytes),
        digest_bytes("sha384", freetsa_ca_bytes),
    ]))
    renewal1_root = rfc4998_reduce_hashtree("sha384", [renewal1_group])

    certum_tok_der, certum_nonce, _ = request_rfc3161_token(renewal1_root, "sha384", certum_url)
    certum_info = inspect_tsa_token(certum_tok_der)
    ok_ct, msg_ct = verify_tsa_token_openssl(certum_tok_der, renewal1_root, certum_ca_path)
    if not ok_ct:
        raise RuntimeError(f"Certum Hash Tree Renewal verification failed: {msg_ct}")

    ats_1_0_der = encode_archive_timestamp(
        alg="sha384",
        reduced_hashtree=[renewal1_group],
        timestamp_token_der=certum_tok_der,
    )

    ers_der = encode_evidence_record(
        digest_algorithms=["sha256", "sha384"],
        chains=[[ats_0_0_der, ats_0_1_der], [ats_1_0_der]],
    )

    out_ers_path.parent.mkdir(parents=True, exist_ok=True)
    out_ers_path.write_bytes(ers_der)

    # Confirm openssl asn1parse accepts the generated DER cleanly
    asn1_chk = _run_openssl(["asn1parse", "-inform", "DER", "-in", str(out_ers_path)])
    if asn1_chk.returncode != 0:
        raise RuntimeError(f"openssl asn1parse rejected ERS DER: {asn1_chk.stderr.decode('utf-8', 'replace')}")

    manifest: Dict[str, Any] = {
        "schema": SCHEMA_VERSION,
        "standard": "IETF RFC 4998 (Evidence Record Syntax)",
        "governance_model": {
            "relationship": "PEER_TO_PEER_CO_PROTOCOL_NOT_VENDOR_CLIENT",
            "riscon_drylab_scope": "Neutral cryptographic preservation protocol, RFC 4998 ASN.1 DER engine, offline verifier, zero-private-dividend independent witnessing (0 wet-lab operations, 0 legal custody of raw hospital PHI).",
            "partner_jurisdiction_scope": "Partner institution directly resolves local jurisdiction law (HIPAA/MHRA/GDPR/eIDAS/HCSA/domestic law), patient consent, legal retention schedules, enclave hosting, and regulatory filings.",
        },
        "global_applicability": [
            "US: Minn. Stat. §145.32 / Minn. R. 4642.1000 permanent retention & FRE 902(13)/(14) authentication support",
            "EU: RFC 4998 structural alignment with eIDAS 2.0 (Reg. (EU) 2024/1183) archiving concepts (non-qualified public TSAs; partner selects QTSP)",
            "JP: 3 Ministries 2 Guidelines (authenticity, readability, preservability)",
            "SG: Healthcare Services Act (HCSA) lifetime + 6 years electronic retention",
            "KR: Medical Service Act Art. 22/23 long-term clinical evidence integrity",
        ],
        "trust_and_revocation_disclosure": {
            "tsa_qualification_scope": "PUBLIC_RFC3161_NON_QUALIFIED_NOT_EIDAS_QTSP",
            "initial_tsa_revocation_status": "FREETSA_OFFLINE_2026_12_07_NO_HISTORICAL_CRL_OCSP_ARCHIVED",
            "renewal_cures_unverified_initial_revocation": False,
            "partner_hash_tree_renewal_boundary": "RFC 4998 §5.2 Hash-Tree Renewal requires original archived objects; for partner-keyed commitments, renewal executes inside the partner enclave.",
        },
        "generated_at_utc": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "source_ledger": {
            "path": _rel(ledger_path),
            "bytes": len(ledger_bytes),
            "sha256": digest_bytes("sha256", ledger_bytes).hex(),
            "sha384": digest_bytes("sha384", ledger_bytes).hex(),
            "checkpoint_head_seq": cp.get("head_seq"),
            "checkpoint_head_hash": cp.get("head_hash"),
            "historical_freetsa_records_verified": len(record_tokens_meta),
        },
        "ers_der_file": {
            "path": _rel(out_ers_path),
            "bytes": len(ers_der),
            "sha256": digest_bytes("sha256", ers_der).hex(),
            "openssl_asn1parse_ok": True,
        },
        "renewal_chains": [
            {
                "chain_index": 0,
                "digest_algorithm": "sha256",
                "rfc4998_syntax_ref": "RFC 4998 §5.1 ArchiveTimeStampChain",
                "renewal_type": "INITIAL_PLUS_TIMESTAMP_RENEWAL_RFC4998_S5_2",
                "stamps": [
                    {
                        "ats_index": 0,
                        "role": "HISTORICAL_INITIAL_FREETSA_CHECKPOINT",
                        "authority": "FreeTSA (offline since 2026-12-07; verified via archived CA; no historical CRL/OCSP archived)",
                        "ca_file": _rel(freetsa_ca_path),
                        "untrusted_tsa_cert": _rel(freetsa_tsa_crt_path),
                        "gen_time_utc": orig_cp_info["gen_time_utc"],
                        "message_imprint_hex": orig_cp_info["message_imprint_hex"],
                        "token_sha256": digest_bytes("sha256", orig_cp_token_der).hex(),
                    },
                    {
                        "ats_index": 1,
                        "role": "TIMESTAMP_RENEWAL_RFC4998_S5_2",
                        "authority": "DigiCert RFC 3161 TSA (public non-qualified)",
                        "tsa_url": digicert_url,
                        "ca_file": _rel(digicert_ca_path),
                        "gen_time_utc": digicert_info["gen_time_utc"],
                        "policy_oid": digicert_info["policy_oid"],
                        "serial_hex": digicert_info["serial_hex"],
                        "nonce": digicert_nonce,
                        "reduced_hashtree_leaf_count": len(renewal0_group),
                        "root_digest_hex": renewal0_root.hex(),
                        "token_sha256": digest_bytes("sha256", digicert_tok_der).hex(),
                    },
                ],
                "chain_der_sha384": digest_bytes("sha384", chain0_der).hex(),
            },
            {
                "chain_index": 1,
                "digest_algorithm": "sha384",
                "rfc4998_syntax_ref": "RFC 4998 §5.1 ArchiveTimeStampSequence",
                "renewal_type": "HASH_TREE_RENEWAL_ALGO_UPGRADE_SHA256_TO_SHA384_RFC4998_S5_2",
                "stamps": [
                    {
                        "ats_index": 0,
                        "role": "HASH_TREE_RENEWAL_RFC4998_S5_2",
                        "authority": "Certum RFC 3161 TSA (public non-qualified)",
                        "tsa_url": certum_url,
                        "ca_file": _rel(certum_ca_path),
                        "gen_time_utc": certum_info["gen_time_utc"],
                        "policy_oid": certum_info["policy_oid"],
                        "serial_hex": certum_info["serial_hex"],
                        "nonce": certum_nonce,
                        "reduced_hashtree_leaf_count": len(renewal1_group),
                        "root_digest_hex": renewal1_root.hex(),
                        "token_sha256": digest_bytes("sha256", certum_tok_der).hex(),
                    }
                ],
            },
        ],
        "historical_record_tokens": record_tokens_meta,
        "validation_material_pins": {
            "freetsa_cacert_sha256": digest_bytes("sha256", freetsa_ca_bytes).hex(),
            "freetsa_tsa_crt_sha256": digest_bytes("sha256", freetsa_tsa_bytes).hex(),
            "digicert_root_g4_sha256": digest_bytes("sha256", digicert_ca_bytes).hex(),
            "certum_trusted_network_ca_sha256": digest_bytes("sha256", certum_ca_path.read_bytes()).hex(),
        },
        "preservation_health": {
            "freetsa_ca": check_cert_expiry_risk(freetsa_ca_path),
            "digicert_ca": check_cert_expiry_risk(digicert_ca_path),
            "certum_ca": check_cert_expiry_risk(certum_ca_path),
            "overall_status": "HEALTHY",
        },
    }
    if any(
        v.get("status") == "PRESERVATION_AT_RISK"
        for k, v in manifest["preservation_health"].items()
        if isinstance(v, dict)
    ):
        manifest["preservation_health"]["overall_status"] = "PRESERVATION_AT_RISK"

    out_json_path.write_text(json.dumps(manifest, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return manifest


# ---------------------------------------------------------------------------
# Offline Verification (Zero Network Egress)
# ---------------------------------------------------------------------------

def verify_ers_bundle(
    ledger_path: Path,
    ers_der_path: Path,
    freetsa_ca_path: Path = TSA_KEYS_DIR / "freetsa_cacert.pub.pem",
    freetsa_tsa_crt_path: Path = TSA_KEYS_DIR / "freetsa_tsa.crt",
    digicert_ca_path: Path = TSA_KEYS_DIR / "digicert_root_g4.pub.pem",
    certum_ca_path: Path = TSA_KEYS_DIR / "certum_trusted_network_ca.pub.pem",
) -> Dict[str, Any]:
    """Independently verify an RFC 4998 EvidenceRecord DER against a ledger file offline."""
    errors: List[str] = []
    checks: List[Dict[str, Any]] = []

    ledger_bytes = ledger_path.read_bytes()
    ledger = json.loads(ledger_bytes.decode("utf-8"))
    ers_der = ers_der_path.read_bytes()

    # 1. OpenSSL ASN.1 DER structural parse
    asn1_chk = _run_openssl(["asn1parse", "-inform", "DER", "-in", str(ers_der_path)])
    if asn1_chk.returncode != 0:
        errors.append(f"openssl_asn1parse_failed: {asn1_chk.stderr.decode('utf-8', 'replace').strip()}")
    checks.append({"check": "openssl_asn1parse_der", "ok": asn1_chk.returncode == 0})

    # 2. Decode RFC 4998 EvidenceRecord
    try:
        er = decode_evidence_record(ers_der)
    except Exception as exc:
        return {"valid": False, "errors": [f"der_decode_error: {exc}"], "checks": checks}

    chains = er["chains"]
    if len(chains) < 2:
        errors.append(f"expected_at_least_2_chains_got_{len(chains)}")
        return {"valid": False, "errors": errors, "checks": checks}

    # --- Verify Chain 0 (SHA-256: Initial FreeTSA + DigiCert Timestamp Renewal) ---
    c0 = chains[0]
    if len(c0["stamps"]) < 2:
        errors.append("chain0_missing_timestamp_renewal")
        return {"valid": False, "errors": errors, "checks": checks}

    ats0 = c0["stamps"][0]
    ats1 = c0["stamps"][1]
    alg0 = ats0["alg"] or er["digest_algorithms"][0]
    alg1 = ats1["alg"] or alg0
    if alg0 != "sha256" or alg1 != "sha256":
        errors.append(f"chain0_unexpected_alg:{alg0},{alg1}")

    # 2a. Verify ATS[0] matches ledger checkpoint token and verifies against archived FreeTSA CA
    cp_tok_expected = base64.b64decode(ledger["checkpoint"]["tsa_token_b64"])
    cp_match = ats0["timestamp_token_der"] == cp_tok_expected
    if not cp_match:
        errors.append("chain0_ats0_token_mismatch_with_ledger_checkpoint")
    checks.append({"check": "chain0_ats0_matches_ledger_checkpoint", "ok": cp_match})

    t0_info = inspect_tsa_token(ats0["timestamp_token_der"])
    t0_imprint = bytes.fromhex(t0_info["message_imprint_hex"])
    ok_t0, msg_t0 = verify_tsa_token_openssl(
        ats0["timestamp_token_der"], t0_imprint, freetsa_ca_path, freetsa_tsa_crt_path
    )
    if not ok_t0:
        errors.append(f"chain0_ats0_freetsa_verify_failed: {msg_t0}")
    checks.append({"check": "chain0_ats0_freetsa_openssl_verify", "ok": ok_t0, "gen_time_utc": t0_info["gen_time_utc"]})

    # 2b. Verify ATS[1] (Timestamp Renewal) binds ATS[0].timeStamp + ledger + FreeTSA CA + all record tokens
    rht1 = ats1["reduced_hashtree"]
    if not rht1:
        errors.append("chain0_ats1_missing_reduced_hashtree")
    else:
        leaf_set_1 = set(rht1[0])
        must_cover_1 = {
            "ats0_freetsa_token": digest_bytes(alg1, ats0["timestamp_token_der"]),
            "source_ledger_bytes": digest_bytes(alg1, ledger_bytes),
            "freetsa_ca_cert": digest_bytes(alg1, freetsa_ca_path.read_bytes()),
            "freetsa_tsa_cert": digest_bytes(alg1, freetsa_tsa_crt_path.read_bytes()),
        }
        for label, hval in must_cover_1.items():
            present = hval in leaf_set_1
            if not present:
                errors.append(f"chain0_ats1_missing_leaf:{label}")
            checks.append({"check": f"chain0_ats1_covers_{label}", "ok": present})

        for rec in ledger.get("records", []):
            if rec.get("tsa_token_b64"):
                r_sha = digest_bytes(alg1, base64.b64decode(rec["tsa_token_b64"]))
                if r_sha not in leaf_set_1:
                    errors.append(f"chain0_ats1_missing_record_token:seq={rec.get('seq')}")

        root1 = rfc4998_reduce_hashtree(alg1, rht1)
        t1_info = inspect_tsa_token(ats1["timestamp_token_der"])
        imp1_match = t1_info["message_imprint_hex"] == root1.hex()
        if not imp1_match:
            errors.append("chain0_ats1_imprint_mismatch")
        ok_t1, msg_t1 = verify_tsa_token_openssl(ats1["timestamp_token_der"], root1, digicert_ca_path)
        if not ok_t1:
            errors.append(f"chain0_ats1_digicert_verify_failed: {msg_t1}")
        checks.append({
            "check": "chain0_ats1_digicert_timestamp_renewal",
            "ok": ok_t1 and imp1_match,
            "gen_time_utc": t1_info["gen_time_utc"],
        })

        # Chronological monotonicity: FreeTSA initial < DigiCert renewal
        if t0_info["gen_time_utc"] and t1_info["gen_time_utc"]:
            mono01 = t0_info["gen_time_utc"] < t1_info["gen_time_utc"]
            if not mono01:
                errors.append("non_monotonic_timestamp_renewal_time")
            checks.append({"check": "chronology_freetsa_before_digicert", "ok": mono01})

    # --- Verify Chain 1 (SHA-384: Hash Tree Renewal over original data + Chain 0 DER) ---
    c1 = chains[1]
    if not c1["stamps"]:
        errors.append("chain1_empty")
    else:
        ats10 = c1["stamps"][0]
        alg10 = ats10["alg"] or "sha384"
        if alg10 != "sha384":
            errors.append(f"chain1_expected_sha384_got_{alg10}")
        rht10 = ats10["reduced_hashtree"]
        if not rht10:
            errors.append("chain1_ats0_missing_reduced_hashtree")
        else:
            leaf_set_c1 = set(rht10[0])
            must_cover_c1 = {
                "source_ledger_bytes_sha384": digest_bytes(alg10, ledger_bytes),
                "prior_chain0_der_sha384": digest_bytes(alg10, c0["raw_chain_der"]),
                "digicert_ca_cert_sha384": digest_bytes(alg10, digicert_ca_path.read_bytes()),
                "freetsa_ca_cert_sha384": digest_bytes(alg10, freetsa_ca_path.read_bytes()),
            }
            for label, hval in must_cover_c1.items():
                present = hval in leaf_set_c1
                if not present:
                    errors.append(f"chain1_ats0_missing_leaf:{label}")
                checks.append({"check": f"chain1_ats0_covers_{label}", "ok": present})

            root10 = rfc4998_reduce_hashtree(alg10, rht10)
            t10_info = inspect_tsa_token(ats10["timestamp_token_der"])
            imp10_match = t10_info["message_imprint_hex"] == root10.hex()
            if not imp10_match:
                errors.append("chain1_ats0_imprint_mismatch")
            ok_t10, msg_t10 = verify_tsa_token_openssl(ats10["timestamp_token_der"], root10, certum_ca_path)
            if not ok_t10:
                errors.append(f"chain1_ats0_certum_verify_failed: {msg_t10}")
            checks.append({
                "check": "chain1_ats0_certum_sha384_hash_tree_renewal",
                "ok": ok_t10 and imp10_match,
                "gen_time_utc": t10_info["gen_time_utc"],
            })

            if t0_info["gen_time_utc"] and t10_info["gen_time_utc"]:
                mono02 = t0_info["gen_time_utc"] < t10_info["gen_time_utc"]
                if not mono02:
                    errors.append("non_monotonic_hash_tree_renewal_time")
                checks.append({"check": "chronology_freetsa_before_certum", "ok": mono02})

    integrity_valid = len(errors) == 0
    return {
        "valid": integrity_valid,
        "schema": SCHEMA_VERSION,
        "verdict_tiers": {
            "INTEGRITY_VALID": integrity_valid,
            "TRUST_VALIDATED": (
                "PARTIAL_HISTORICAL_REVOCATION_UNVERIFIED" if integrity_valid else "FAILED"
            ),
            "POLICY_SATISFIED": (
                "NON_QUALIFIED_DRYLAB_ONLY" if integrity_valid else "FAILED"
            ),
            "EVIDENCE_INCOMPLETE": True,
            "evidence_incomplete_reasons": [
                "FREETSA_INITIAL_HISTORICAL_CRL_OCSP_NOT_ARCHIVED",
                "PUBLIC_NON_QUALIFIED_TSA_NOT_EIDAS_QTSP",
            ],
        },
        "errors": errors,
        "checks": checks,
        "chains_verified": len(chains),
        "algorithms": er["digest_algorithms"],
    }


def main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser(description="Testied RFC 4998 ERS Builder & Offline Verifier")
    sub = ap.add_subparsers(dest="cmd", required=True)

    b = sub.add_parser("build", help="Renew a historical FreeTSA ledger with live DigiCert + Certum RFC 4998 ERS")
    b.add_argument("--ledger", required=True, type=Path)
    b.add_argument("--out-ers", required=True, type=Path)
    b.add_argument("--out-json", required=True, type=Path)

    v = sub.add_parser("verify", help="Verify an RFC 4998 ERS DER offline against a ledger")
    v.add_argument("--ledger", required=True, type=Path)
    v.add_argument("--ers", required=True, type=Path)

    args = ap.parse_args(argv)
    if args.cmd == "build":
        res = build_freetsa_ers_renewal(args.ledger, args.out_ers, args.out_json)
        print(json.dumps({
            "ok": True,
            "ers_file": res["ers_der_file"],
            "chains": len(res["renewal_chains"]),
            "overall_status": res["preservation_health"]["overall_status"],
        }, indent=2, ensure_ascii=False))
        return 0
    if args.cmd == "verify":
        res = verify_ers_bundle(args.ledger, args.ers)
        print(json.dumps(res, indent=2, ensure_ascii=False))
        return 0 if res["valid"] else 1
    return 2


if __name__ == "__main__":
    sys.exit(main())
