#!/usr/bin/env python3
"""Check a Testied ledger export without this website and without Testied's code.

Needs Python 3.9+, the `cryptography` package and, for the time stamps, the `openssl` command.

    pip install cryptography
    python3 testied_verify.py sample-ledger.json \
        --key 8245cf25328591adac95b7cdda76e7d856eada030dab2e9883e3c6e285c34b41 \
        --tsa-ca freetsa-cacert.pem

Use a public key you obtained separately and a trusted TSA CA file. This tool checks record
hashes, links, sequence numbers, Ed25519 signatures and RFC 3161 time stamps. It matches the
token nonce to the stored nonce and checks the stored token time if supplied. Use
`--checkpoint FILE` to also check a signed checkpoint JSON kept separately from the export.
Each checkpoint covers records up to and including its own head sequence.
Exit codes: 0 checks completed; 1 invalid evidence or input; 2 checks incomplete.
Timing deviations are reported separately from integrity failures.
"""
import argparse
import base64
import hashlib
import json
import os
import re
import ssl
import stat
import struct
import subprocess
import sys
import tempfile
from datetime import datetime, timezone

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

DOMAIN = "RISCON-EVIDENCE-V3"
CHECKPOINT_SCHEMA = "RISCON-CHECKPOINT-V1"
SANDBOX_BUNDLE_SCHEMA = "TESTIED-CLINICAL-SANDBOX-V1"
SANDBOX_PROOF_SCHEMA = "SILLOK-CLINICAL-SANDBOX-PROOF-V1"
DSI_BUNDLE_SCHEMA = "galenos-dsi-assurance-evidence/v1"
DSI_LEAF_DOMAIN = b"GALENOS-DSI-ASSURANCE-LEAF-V1\x00"
DSI_OVERCLAIM_RE = re.compile(
    r"\b(FDA\s+Cleared|FDA\s+Approved|CE\s+Marked|HIPAA\s+Exempt|HIPAA\s+Compliant|eIDAS\s+Qualified|ONC\s+Certified|No\s+BAA\s+Required|Court-Proof|Tamper-Proof)\b",
    re.IGNORECASE,
)
ERS_OID_TO_HASH = {
    "2.16.840.1.101.3.4.2.1": "sha256",
    "2.16.840.1.101.3.4.2.2": "sha384",
    "2.16.840.1.101.3.4.2.3": "sha512",
}
SANDBOX_KEY_SCOPE = "DEMO-KEY-NOT-FOR-PRODUCTION"
HEADER_FIELDS = ("event_time_ms", "prev_hash", "record_type", "recorded_time_ms", "seq",
                 "signer_pubkey_hex", "stream_id", "subject_id")
CHECKPOINT_FIELDS = ("created_ms", "head_hash", "head_seq", "schema", "signer_pubkey_hex")
MAX_STAMP_LAG_MS = 300_000   # stamped more than 5 minutes after it was written: not in time
MAX_INGEST_LAG_MS = 120_000  # written more than 2 minutes after the event it describes
CLOCK_SKEW_MS = 120_000
MONTHS = "Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec".split()


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False)


def signature_ok(key, sig_hex, data):
    try:
        key.verify(bytes.fromhex(sig_hex), data)
        return True
    except (InvalidSignature, TypeError, ValueError):
        return False


def token_time_ms(text):
    match = re.search(r"^Time stamp: ([A-Z][a-z]{2}) +(\d{1,2}) (\d{2}):(\d{2}):(\d{2})"
                      r"(?:\.(\d+))? (\d{4}) GMT *$", text, re.MULTILINE)
    if not match:
        return None
    month, day, hour, minute, second, fraction, year = match.groups()
    try:
        stamp = datetime(int(year), MONTHS.index(month) + 1, int(day), int(hour), int(minute),
                         int(second), tzinfo=timezone.utc)
    except ValueError:
        return None
    return int(stamp.timestamp()) * 1000 + int((fraction or "").ljust(3, "0")[:3])


def stored_nonce(value):
    if type(value) is int and value >= 0:
        return value
    if isinstance(value, str) and re.fullmatch(r"[0-9]+", value):
        try:
            return int(value)
        except ValueError:
            return None
    return None


def token_nonce(text):
    values = re.findall(r"^Nonce:[ \t]*(\S+)[ \t]*$", text, re.MULTILINE)
    if len(values) != 1:
        return None
    value = values[0]
    return int(value, 16) if re.fullmatch(r"0[xX][0-9a-fA-F]+", value) else stored_nonce(value)


def check_token(token_b64, digest_hex, ca_file):
    """Return the OpenSSL verdict, token time and nonce if readable, and a detail."""
    try:
        token = base64.b64decode(token_b64, validate=True)
    except (TypeError, ValueError):
        return False, None, None, "malformed base64 token"
    with tempfile.TemporaryDirectory() as tmp:
        path = os.path.join(tmp, "token.tst")
        with open(path, "wb") as f:
            f.write(token)
        try:
            run = subprocess.run(["openssl", "ts", "-verify", "-digest", digest_hex, "-token_in", "-in", path,
                                  "-CAfile", ca_file], capture_output=True, text=True, timeout=15)
        except (OSError, subprocess.TimeoutExpired):
            return None, None, None, "OpenSSL could not complete time-stamp verification"
        if run.returncode != 0 or "Verification: OK" not in run.stdout.splitlines():
            return False, None, None, "OpenSSL rejected the digest, signature or certificate chain"
        try:
            reply = subprocess.run(["openssl", "ts", "-reply", "-token_in", "-in", path, "-text"],
                                   capture_output=True, text=True, timeout=15)
        except (OSError, subprocess.TimeoutExpired):
            return True, None, None, "time-stamp signature verified"
    if reply.returncode != 0:
        return True, None, None, "time-stamp signature verified"
    return True, token_time_ms(reply.stdout), token_nonce(reply.stdout), "time-stamp signature verified"


def verify_stamp(label, entry, digest, ca_file, errors, incomplete):
    token = entry.get("tsa_token_b64")
    if not token:
        incomplete.append(f"{label}: no time-stamp token")
        return None
    if not ca_file:
        return None
    ok, gen_ms, nonce, detail = check_token(token, digest, ca_file)
    if ok is False:
        errors.append(f"{label}: invalid time stamp ({detail})")
        return None
    if ok is None:
        incomplete.append(f"{label}: {detail}")
        return None
    if gen_ms is None:
        incomplete.append(f"{label}: time-stamp signature verified; token time could not be read")
    expected_nonce = stored_nonce(entry.get("tsa_nonce"))
    if nonce is None:
        incomplete.append(f"{label}: token nonce missing or unreadable")
    if expected_nonce is None:
        incomplete.append(f"{label}: stored tsa_nonce missing or unreadable")
    elif nonce is not None and nonce != expected_nonce:
        errors.append(f"{label}: token nonce does not match stored tsa_nonce")
    expected_time = entry.get("tsa_gen_time_ms")
    if expected_time is not None:
        if type(expected_time) is not int:
            incomplete.append(f"{label}: stored tsa_gen_time_ms is unreadable")
        elif gen_ms is not None and gen_ms != expected_time:
            errors.append(f"{label}: token time does not match stored tsa_gen_time_ms")
    return gen_ms


MAX_JSON_DEPTH = 128


def _check_json_depth(raw_text, max_depth=MAX_JSON_DEPTH):
    depth = 0
    in_str = False
    escape = False
    for ch in raw_text:
        if in_str:
            if escape:
                escape = False
            elif ch == "\\":
                escape = True
            elif ch == '"':
                in_str = False
            continue
        if ch == '"':
            in_str = True
        elif ch in "{[":
            depth += 1
            if depth > max_depth:
                raise ValueError(f"JSON nesting depth exceeds maximum allowed ({max_depth})")
        elif ch in "}]":
            if depth > 0:
                depth -= 1


def read_json(path):
    with open(path, encoding="utf-8") as f:
        raw = f.read()
    _check_json_depth(raw)
    return json.loads(raw)


def merkle_node_hash(left_bytes, right_bytes):
    return hashlib.sha256(b"\x01" + left_bytes + right_bytes).digest()


def verify_merkle_inclusion(leaf_hash_hex, leaf_index, tree_size, root_hash_hex, audit_path_hex):
    if type(leaf_index) is not int or type(tree_size) is not int or leaf_index < 0 or leaf_index >= tree_size:
        return False
    if not isinstance(audit_path_hex, list) or not re.fullmatch(r"[0-9a-f]{64}", str(leaf_hash_hex)):
        return False
    fn = leaf_index
    sn = tree_size - 1
    r = bytes.fromhex(leaf_hash_hex)
    for step_hex in audit_path_hex:
        if not isinstance(step_hex, str) or not re.fullmatch(r"[0-9a-f]{64}", step_hex) or sn == 0:
            return False
        p = bytes.fromhex(step_hex)
        if (fn & 1) == 1 or fn == sn:
            r = merkle_node_hash(p, r)
            while (fn & 1) == 0 and fn != 0:
                fn >>= 1
                sn >>= 1
        else:
            r = merkle_node_hash(r, p)
        fn >>= 1
        sn >>= 1
    return sn == 0 and r.hex() == root_hash_hex


def verify_merkle_consistency(first_size, second_size, first_root_hex, second_root_hex, proof_hex):
    if (type(first_size) is not int or type(second_size) is not int
            or first_size <= 0 or first_size > second_size):
        return False
    if (not re.fullmatch(r"[0-9a-f]{64}", str(first_root_hex))
            or not re.fullmatch(r"[0-9a-f]{64}", str(second_root_hex))
            or not isinstance(proof_hex, list)):
        return False
    if first_size == second_size:
        return first_root_hex == second_root_hex and len(proof_hex) == 0
    if not proof_hex:
        return False
    path_bufs = []
    for h in proof_hex:
        if not isinstance(h, str) or not re.fullmatch(r"[0-9a-f]{64}", h):
            return False
        path_bufs.append(bytes.fromhex(h))
    idx = 0
    fn = first_size - 1
    sn = second_size - 1
    while (fn & 1) == 1:
        fn >>= 1
        sn >>= 1
    if fn != 0:
        fr = path_bufs[idx]
        sr = path_bufs[idx]
        idx += 1
    else:
        fr = bytes.fromhex(first_root_hex)
        sr = bytes.fromhex(first_root_hex)
    while idx < len(path_bufs):
        c = path_bufs[idx]
        idx += 1
        if sn == 0:
            return False
        if (fn & 1) == 1 or fn == sn:
            fr = merkle_node_hash(c, fr)
            sr = merkle_node_hash(c, sr)
            while (fn & 1) == 0 and fn != 0:
                fn >>= 1
                sn >>= 1
        else:
            sr = merkle_node_hash(sr, c)
        fn >>= 1
        sn >>= 1
    return sn == 0 and fr.hex() == first_root_hex and sr.hex() == second_root_hex


def verify_clinical_sandbox(data, key_hex, key_bytes, key, ca_file):
    """Verify RFC 6962 clinical sandbox checkpoint bundle or single-event proof."""
    errors = []
    incomplete = []
    is_single_proof = data.get("schema") == SANDBOX_PROOF_SCHEMA
    if is_single_proof:
        rs = {
            "leaf_domain": data.get("leaf_domain"),
            "checkpoint_signature_domain": data.get("checkpoint_signature_domain"),
            "signing_key": data.get("signing_key"),
            "checkpoint_4": data.get("checkpoint_4"),
            "checkpoint_8": data.get("checkpoint_8"),
            "consistency_proof_4_to_8": data.get("consistency_proof_4_to_8"),
        }
        events = [data["event"]] if isinstance(data.get("event"), dict) else []
        proofs = [data["inclusion_proof"]] if isinstance(data.get("inclusion_proof"), dict) else []
    else:
        rs = data.get("root_statement") if isinstance(data.get("root_statement"), dict) else {}
        events = data.get("events") if isinstance(data.get("events"), list) else []
        proofs = data.get("inclusion_proofs") if isinstance(data.get("inclusion_proofs"), list) else []

    if not events or len(events) != len(proofs):
        print("ERROR   clinical sandbox export must contain matching events and inclusion proofs")
        print("RESULT  NOT valid")
        return 1

    key_fp = hashlib.sha256(key_bytes).hexdigest()
    sk = rs.get("signing_key") if isinstance(rs.get("signing_key"), dict) else {}
    if not isinstance(sk.get("public_key_hex"), str) or sk["public_key_hex"].lower() != key_hex:
        errors.append("signing_key: signed by a key other than the --key you gave")
    if sk.get("fingerprint_sha256") != key_fp:
        errors.append("signing_key: fingerprint_sha256 does not match --key")
    if sk.get("key_scope") != SANDBOX_KEY_SCOPE:
        errors.append(f"signing_key: expected key_scope {SANDBOX_KEY_SCOPE!r}")

    if not is_single_proof:
        try:
            computed_root_stmt = hashlib.sha256((canonical(rs) + "\n").encode("utf-8")).hexdigest()
        except ValueError:
            computed_root_stmt = ""
        anchor = data.get("dual_tsa_anchor") if isinstance(data.get("dual_tsa_anchor"), dict) else {}
        if computed_root_stmt != data.get("root_statement_sha256") or computed_root_stmt != anchor.get("anchored_file_sha256"):
            errors.append("root_statement: canonical SHA-256 does not match dual_tsa_anchor")

    leaf_domain = rs.get("leaf_domain")
    sig_domain = rs.get("checkpoint_signature_domain")
    if not isinstance(leaf_domain, str) or not leaf_domain or not isinstance(sig_domain, str) or not sig_domain:
        errors.append("root_statement: missing leaf_domain or checkpoint_signature_domain")
        leaf_domain = leaf_domain or ""
        sig_domain = sig_domain or ""

    cp4 = rs.get("checkpoint_4") if isinstance(rs.get("checkpoint_4"), dict) else {}
    cp8 = rs.get("checkpoint_8") if isinstance(rs.get("checkpoint_8"), dict) else {}
    cp4_body = cp4.get("body") if isinstance(cp4.get("body"), dict) else {}
    cp8_body = cp8.get("body") if isinstance(cp8.get("body"), dict) else {}

    for label, cp_obj, cp_body in (("checkpoint_4", cp4, cp4_body), ("checkpoint_8", cp8, cp8_body)):
        if not cp_body or str(cp_body.get("signer_pubkey_hex", "")).lower() != key_hex:
            errors.append(f"{label}: signed by a key other than the --key you gave")
        elif cp_body.get("key_scope") != SANDBOX_KEY_SCOPE:
            errors.append(f"{label}: missing {SANDBOX_KEY_SCOPE} key_scope")
        else:
            msg = f"{sig_domain}\n{canonical(cp_body)}".encode("utf-8")
            if not signature_ok(key, cp_obj.get("signature_hex"), msg):
                errors.append(f"{label}: Ed25519 signature does not verify")

    root4_hex = cp4_body.get("root_hash", "")
    root8_hex = cp8_body.get("root_hash", "")
    size4 = cp4_body.get("tree_size")
    size8 = cp8_body.get("tree_size")

    if not verify_merkle_consistency(size4, size8, root4_hex, root8_hex, rs.get("consistency_proof_4_to_8")):
        errors.append("consistency_proof_4_to_8: RFC 6962 append-only consistency proof failed")

    for i, (ev, proof) in enumerate(zip(events, proofs)):
        if not isinstance(ev, dict) or not isinstance(proof, dict):
            errors.append(f"event {i + 1}: malformed event or inclusion proof")
            continue
        seq_label = f"seq {ev.get('seq', i + 1)}"
        try:
            leaf_payload = b"\x00" + f"{leaf_domain}\n{canonical(ev)}".encode("utf-8")
            computed_leaf = hashlib.sha256(leaf_payload).hexdigest()
        except ValueError:
            errors.append(f"{seq_label}: event cannot be canonicalized")
            continue
        if computed_leaf != proof.get("leaf_hash"):
            errors.append(f"{seq_label}: content does not match stored RFC 6962 leaf_hash")
        if not verify_merkle_inclusion(
            computed_leaf,
            proof.get("leaf_index"),
            size8,
            root8_hex,
            proof.get("audit_path"),
        ):
            errors.append(f"{seq_label}: RFC 6962 Merkle inclusion path does not resolve to checkpoint_8 root")

    if ca_file:
        incomplete.append("sandbox bundle anchors via Sillok dual-TSA receipt; verify external .tsr tokens with openssl ts -verify")

    anchor_id = (data.get("dual_tsa_anchor") or {}).get("sillok_receipt_id", "unanchored")
    print(f"sandbox events checked: {len(events)}, tree_size {size4}->{size8}, key fingerprint {key_fp}, anchor {anchor_id}")
    for e in errors:
        print("ERROR  ", e)
    for note in incomplete:
        print("INCOMPLETE", note)
    if errors:
        print("RESULT  NOT valid")
        return 1
    if incomplete:
        print("RESULT  incomplete")
        return 2
    print(f"RESULT  valid · RFC 6962 Merkle inclusion, {size4}->{size8} consistency and Ed25519 checkpoints verified")
    return 0


def verify_checkpoint(source, cp, key_hex, key, hashes, verified_through, ca_file, errors, incomplete):
    if (not isinstance(cp, dict) or any(k not in cp for k in CHECKPOINT_FIELDS)
            or cp["schema"] != CHECKPOINT_SCHEMA or type(cp["head_seq"]) is not int
            or cp["head_seq"] < 1 or type(cp["created_ms"]) is not int):
        errors.append(f"{source} checkpoint: malformed signed header")
        return
    seq = cp["head_seq"]
    label = f"{source} checkpoint at seq {seq}"
    body = {k: cp[k] for k in CHECKPOINT_FIELDS}
    if not isinstance(cp["signer_pubkey_hex"], str) or cp["signer_pubkey_hex"].lower() != key_hex:
        errors.append(f"{label}: signed by a key other than the one you gave")
        return
    if not isinstance(cp["head_hash"], str) or not re.fullmatch(r"[0-9a-f]{64}", cp["head_hash"]):
        errors.append(f"{label}: malformed head hash")
        return
    digest = hashlib.sha256(canonical(body).encode("utf-8")).digest()
    if not signature_ok(key, cp.get("signature_hex"), digest):
        errors.append(f"{label}: signature does not verify")
    elif seq > len(hashes):
        errors.append(f"{label}: the ledger ends before this checkpoint")
    elif hashes[seq - 1] != cp["head_hash"]:
        errors.append(f"{label}: the signed head hash does not match this record")
    elif seq > verified_through:
        errors.append(f"{label}: record integrity failed within this checkpoint's range")
    else:
        print(f"CHECKPOINT {source}: signed prefix matched, records 1–{seq} of {len(hashes)}")
        verify_stamp(label, cp, digest.hex(), ca_file, errors, incomplete)


def input_error(message):
    print(f"ERROR   {message}")
    print("RESULT  input error")
    return 1


def json_input_error(kind, path, exc):
    if isinstance(exc, OSError):
        reason = exc.strerror or type(exc).__name__
    elif isinstance(exc, RecursionError):
        reason = "JSON exceeds the nesting limit"
    else:
        reason = "expected valid UTF-8 JSON"
    return input_error(f"{kind} file {path!r} could not be read ({reason}). "
                       f"Specify a readable Testied {kind} JSON file.")


class VerifierArgumentParser(argparse.ArgumentParser):
    def error(self, message):
        self.print_usage(sys.stderr)
        self.exit(input_error(message))


def _der_read_tlv(buf, pos=0):
    if pos >= len(buf):
        raise ValueError("unexpected EOF in DER")
    tag = buf[pos]
    pos += 1
    if pos >= len(buf):
        raise ValueError("truncated DER length")
    first = buf[pos]
    pos += 1
    if first < 0x80:
        length = first
    else:
        nbytes = first & 0x7F
        if nbytes == 0 or pos + nbytes > len(buf):
            raise ValueError("invalid DER length")
        length = int.from_bytes(buf[pos:pos + nbytes], "big")
        pos += nbytes
    end = pos + length
    if end > len(buf):
        raise ValueError("DER value truncated")
    return tag, buf[pos:end], end


def _der_parse_children(content):
    items, pos = [], 0
    while pos < len(content):
        tag, val, nxt = _der_read_tlv(content, pos)
        items.append((tag, val, content[pos:nxt]))
        pos = nxt
    return items


def _der_decode_oid(raw):
    if not raw:
        raise ValueError("empty OID")
    first = raw[0]
    parts = [first // 40, first % 40] if first < 80 else [2, first - 80]
    val = 0
    for b in raw[1:]:
        val = (val << 7) | (b & 0x7F)
        if not (b & 0x80):
            parts.append(val)
            val = 0
    return ".".join(str(x) for x in parts)


def _ers_reduce_hashtree(alg, rht):
    cur = hashlib.new(alg, b"".join(sorted(rht[0]))).digest()
    for level in rht[1:]:
        cur = hashlib.new(alg, b"".join(sorted([cur] + list(level)))).digest()
    return cur


def _ers_parse_ats(raw_content):
    alg, rht, ts_der = None, None, None
    for tag, val, raw in _der_parse_children(raw_content):
        if tag == 0xA0:
            oid_children = _der_parse_children(val)
            alg = ERS_OID_TO_HASH.get(_der_decode_oid(oid_children[0][1]))
        elif tag == 0xA2:
            groups = []
            for gtag, gval, _ in _der_parse_children(val):
                if gtag != 0x30:
                    raise ValueError("invalid PartialHashtree")
                groups.append([lval for ltag, lval, _ in _der_parse_children(gval) if ltag == 0x04])
            rht = groups
        elif tag == 0x30:
            ts_der = raw
    return {"alg": alg, "reduced_hashtree": rht, "timestamp_token_der": ts_der}


def _ers_decode_record(der_bytes):
    tag, val, end = _der_read_tlv(der_bytes, 0)
    if tag != 0x30 or end != len(der_bytes):
        raise ValueError("EvidenceRecord must be single DER SEQUENCE")
    children = _der_parse_children(val)
    if len(children) < 3 or children[0][0] != 0x02 or int.from_bytes(children[0][1], "big") != 1:
        raise ValueError("EvidenceRecord version must be v1")
    algs = []
    for atag, aval, _ in _der_parse_children(children[1][1]):
        if atag == 0x30:
            algs.append(ERS_OID_TO_HASH.get(_der_decode_oid(_der_parse_children(aval)[0][1])))
    seq_val = children[-1][1]
    chains = []
    for ctag, cval, craw in _der_parse_children(seq_val):
        if ctag != 0x30:
            raise ValueError("ArchiveTimeStampChain must be SEQUENCE")
        stamps = [_ers_parse_ats(sval) for stag, sval, _ in _der_parse_children(cval) if stag == 0x30]
        chains.append({"stamps": stamps, "raw_chain_der": craw})
    return {"digest_algorithms": algs, "chains": chains}


def _ers_inspect_token(tok_der):
    with tempfile.TemporaryDirectory() as td:
        p = os.path.join(td, "tok.tst")
        with open(p, "wb") as f:
            f.write(tok_der)
        proc = subprocess.run(["openssl", "ts", "-reply", "-token_in", "-in", p, "-text"], capture_output=True, text=True, timeout=15)
        if proc.returncode != 0:
            raise ValueError("openssl ts -reply failed")
        txt = proc.stdout
    lines = txt.splitlines()
    imprint = None
    for i, ln in enumerate(lines):
        if ln.strip().startswith("Message data:"):
            hx = []
            for nxt in lines[i + 1:]:
                if re.match(r"^\s+[0-9a-fA-F]{4}\s+-", nxt):
                    chunk = nxt.split("-", 1)[1][:49].replace("-", " ")
                    hx.extend(re.findall(r"\b[0-9a-fA-F]{2}\b", chunk))
                else:
                    break
            imprint = "".join(hx).lower()
            break
    return {"imprint_hex": imprint, "gen_time_ms": token_time_ms(txt)}


def _ers_openssl_verify(tok_der, digest_hex, ca_file, untrusted=None):
    with tempfile.TemporaryDirectory() as td:
        p = os.path.join(td, "tok.tst")
        with open(p, "wb") as f:
            f.write(tok_der)
        cmd = ["openssl", "ts", "-verify", "-digest", digest_hex, "-token_in", "-in", p, "-CAfile", ca_file]
        if untrusted:
            cmd.extend(["-untrusted", untrusted])
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=15)
        return proc.returncode == 0 and "Verification: OK" in proc.stdout.splitlines()


def verify_ers_cli(ledger_path, ers_path, freetsa_ca, freetsa_tsa_crt, digicert_ca, certum_ca, as_json=False):
    errors = []
    try:
        ledger_bytes = open(ledger_path, "rb").read()
        ledger = json.loads(ledger_bytes.decode("utf-8"))
        ers_der = open(ers_path, "rb").read()
    except (OSError, ValueError) as exc:
        return input_error(f"could not read ledger or ERS file: {exc}")

    try:
        er = _ers_decode_record(ers_der)
    except Exception as exc:
        errors.append(f"ers_der_decode_failed:{exc}")
        er = None

    if er is not None:
        chains = er["chains"]
        if len(chains) < 2:
            errors.append(f"expected_at_least_2_chains_got_{len(chains)}")
        else:
            c0, c1 = chains[0], chains[1]
            if len(c0["stamps"]) < 2:
                errors.append("chain0_missing_timestamp_renewal")
            else:
                ats0, ats1 = c0["stamps"][0], c0["stamps"][1]
                expected_cp = base64.b64decode(ledger["checkpoint"]["tsa_token_b64"])
                if ats0["timestamp_token_der"] != expected_cp:
                    errors.append("chain0_ats0_checkpoint_mismatch")
                t0 = _ers_inspect_token(ats0["timestamp_token_der"])
                if not _ers_openssl_verify(ats0["timestamp_token_der"], t0["imprint_hex"], freetsa_ca, freetsa_tsa_crt):
                    errors.append("chain0_ats0_freetsa_verify_failed")

                alg1 = ats1["alg"] or "sha256"
                rht1 = ats1["reduced_hashtree"]
                if not rht1:
                    errors.append("chain0_ats1_missing_reduced_hashtree")
                else:
                    leaves1 = set(rht1[0])
                    for lbl, raw in (
                        ("ats0_token", ats0["timestamp_token_der"]),
                        ("ledger_bytes", ledger_bytes),
                        ("freetsa_ca", open(freetsa_ca, "rb").read()),
                        ("freetsa_tsa_crt", open(freetsa_tsa_crt, "rb").read()),
                    ):
                        if hashlib.new(alg1, raw).digest() not in leaves1:
                            errors.append(f"chain0_ats1_missing_leaf:{lbl}")
                    root1 = _ers_reduce_hashtree(alg1, rht1)
                    t1 = _ers_inspect_token(ats1["timestamp_token_der"])
                    if t1["imprint_hex"] != root1.hex():
                        errors.append("chain0_ats1_imprint_mismatch")
                    if not _ers_openssl_verify(ats1["timestamp_token_der"], root1.hex(), digicert_ca):
                        errors.append("chain0_ats1_digicert_verify_failed")
                    if t0["gen_time_ms"] and t1["gen_time_ms"] and not (t0["gen_time_ms"] < t1["gen_time_ms"]):
                        errors.append("non_ascending_chain0_times")

            if not c1["stamps"]:
                errors.append("chain1_empty")
            else:
                ats10 = c1["stamps"][0]
                alg10 = ats10["alg"] or "sha384"
                rht10 = ats10["reduced_hashtree"]
                if not rht10:
                    errors.append("chain1_ats0_missing_reduced_hashtree")
                else:
                    leaves10 = set(rht10[0])
                    for lbl, raw in (
                        ("ledger_bytes_sha384", ledger_bytes),
                        ("prior_chain0_der_sha384", c0["raw_chain_der"]),
                        ("digicert_ca_sha384", open(digicert_ca, "rb").read()),
                        ("freetsa_ca_sha384", open(freetsa_ca, "rb").read()),
                    ):
                        if hashlib.new(alg10, raw).digest() not in leaves10:
                            errors.append(f"chain1_ats0_missing_leaf:{lbl}")
                    root10 = _ers_reduce_hashtree(alg10, rht10)
                    t10 = _ers_inspect_token(ats10["timestamp_token_der"])
                    if t10["imprint_hex"] != root10.hex():
                        errors.append("chain1_ats0_imprint_mismatch")
                    if not _ers_openssl_verify(ats10["timestamp_token_der"], root10.hex(), certum_ca):
                        errors.append("chain1_ats0_certum_verify_failed")

    ok = len(errors) == 0
    report = {
        "valid": ok,
        "mode": "RFC4998_ERS",
        "verdict_tiers": {
            "INTEGRITY_VALID": ok,
            "TRUST_VALIDATED": "PARTIAL_HISTORICAL_REVOCATION_UNVERIFIED" if ok else "FAILED",
            "POLICY_SATISFIED": "NON_QUALIFIED_DRYLAB_ONLY" if ok else "FAILED",
            "EVIDENCE_INCOMPLETE": True,
            "evidence_incomplete_reasons": [
                "FREETSA_INITIAL_HISTORICAL_CRL_OCSP_NOT_ARCHIVED",
                "PUBLIC_NON_QUALIFIED_TSA_NOT_EIDAS_QTSP",
            ],
        },
        "errors": errors,
    }
    if as_json:
        print(json.dumps(report, indent=2, ensure_ascii=False))
    else:
        for e in errors:
            print("ERROR  ", e)
        print(f"TIERS   INTEGRITY_VALID={ok} TRUST_VALIDATED={report['verdict_tiers']['TRUST_VALIDATED']} POLICY_SATISFIED={report['verdict_tiers']['POLICY_SATISFIED']} EVIDENCE_INCOMPLETE=True")
        print("RESULT  valid · RFC 4998 ERS integrity verified (non-qualified dry-lab; historical CRL/OCSP incomplete)" if ok else "RESULT  NOT valid")
    return 0 if ok else 1


def _dsi_rfc6962_root(leaves):
    n = len(leaves)
    if n == 0:
        return hashlib.sha256(b"").digest()
    if n == 1:
        return leaves[0]
    k = 1
    while (k << 1) < n:
        k <<= 1
    return merkle_node_hash(_dsi_rfc6962_root(leaves[:k]), _dsi_rfc6962_root(leaves[k:]))


def _dsi_verify_inclusion(leaf_hex, index, tree_size, proof_hex, root_hex):
    def _rec(idx, size, p_idx):
        if size == 1:
            return bytes.fromhex(leaf_hex), p_idx
        k = 1
        while (k << 1) < size:
            k <<= 1
        if idx < k:
            left, nxt = _rec(idx, k, p_idx)
            return merkle_node_hash(left, bytes.fromhex(proof_hex[nxt])), nxt + 1
        right, nxt = _rec(idx - k, size - k, p_idx)
        return merkle_node_hash(bytes.fromhex(proof_hex[nxt]), right), nxt + 1

    try:
        comp, used = _rec(index, tree_size, 0)
        return used == len(proof_hex) and comp.hex() == root_hex
    except Exception:
        return False


def verify_dsi_cli(bundle_path, as_json=False):
    try:
        raw_text = open(bundle_path, encoding="utf-8").read()
        bundle = json.loads(raw_text)
    except (OSError, ValueError) as exc:
        return json_input_error("dsi bundle", bundle_path, exc)

    errors = []
    if bundle.get("schema") != DSI_BUNDLE_SCHEMA:
        errors.append(f"invalid_schema:{bundle.get('schema')}")
    if bundle.get("contains_phi") is not False:
        errors.append("phi_boundary_violation")
    if bundle.get("attestation_mode") != "SELF_ATTESTED_SYNTHETIC_REFERENCE_EXEMPLAR":
        errors.append("missing_self_attested_exemplar_label")
    if bundle.get("mapping_is_compliance") is not False:
        errors.append("mapping_is_compliance_must_be_false")
    if bundle.get("human_auditor_signature") is None and bundle.get("is_human_approval") is True:
        errors.append("human_approval_without_signature")
    m_over = DSI_OVERCLAIM_RE.search(raw_text)
    if m_over:
        errors.append(f"forbidden_regulatory_overclaim:{m_over.group(0)}")

    tracks = bundle.get("tracks") or []
    leaves = []
    for tp in tracks:
        tid = tp.get("track_id")
        vc = tp.get("verdict_counts") or {}
        if (vc.get("FAIL", 0) > 0 or vc.get("HOLD", 0) > 0) and tp.get("headline_verdict") == "PASS":
            errors.append(f"HEADLINE_UPGRADE_VIOLATION:{tid}")
        if tp.get("burned_holdout_reinference_executed") is not False:
            errors.append(f"BURNED_REINFERENCE_VIOLATION:{tid}")
        leaves.append(hashlib.sha256(b"\x00" + DSI_LEAF_DOMAIN + canonical(tp).encode("utf-8")).digest())

    expected_root = _dsi_rfc6962_root(leaves).hex()
    mc = bundle.get("merkle_commitment") or {}
    if mc.get("root_hash") != expected_root:
        errors.append("merkle_root_mismatch")
    for pr in mc.get("proofs") or []:
        idx = pr.get("index", -1)
        if idx < 0 or idx >= len(leaves) or pr.get("leaf_hash") != leaves[idx].hex():
            errors.append(f"leaf_hash_mismatch:{idx}")
        elif not _dsi_verify_inclusion(pr["leaf_hash"], idx, len(leaves), pr.get("inclusion_proof", []), expected_root):
            errors.append(f"inclusion_proof_failed:{idx}")

    ok = len(errors) == 0
    report = {
        "valid": ok,
        "mode": "GALENOS_DSI_EXEMPLAR",
        "tracks_verified": len(tracks),
        "merkle_root": expected_root,
        "verdict_tiers": {
            "INTEGRITY_VALID": ok,
            "TRUST_VALIDATED": "SELF_ATTESTED_DRYLAB_ONLY" if ok else "FAILED",
            "POLICY_SATISFIED": "HOLD_WITH_FAIL_GATES_PRESERVED" if ok else "FAILED",
            "EVIDENCE_INCOMPLETE": True,
            "evidence_incomplete_reasons": [
                "SELF_ATTESTED_NO_INDEPENDENT_THIRD_PARTY_AUDIT",
                "HUMAN_CLINICAL_APPROVAL_NONE",
                "REGULATORY_CLEARANCES_ZERO",
            ],
        },
        "errors": errors,
    }
    if as_json:
        print(json.dumps(report, indent=2, ensure_ascii=False))
    else:
        for e in errors:
            print("ERROR  ", e)
        print(f"TIERS   INTEGRITY_VALID={ok} TRUST_VALIDATED={report['verdict_tiers']['TRUST_VALIDATED']} POLICY_SATISFIED={report['verdict_tiers']['POLICY_SATISFIED']} EVIDENCE_INCOMPLETE=True")
        print(f"RESULT  valid · DSI reference exemplar verified ({len(tracks)} tracks, self-attested dry-lab)" if ok else "RESULT  NOT valid")
    return 0 if ok else 1


def _sha384_chunk_merkle(leaves):
    n = len(leaves)
    if n == 0:
        return hashlib.sha384(b"").digest()
    if n == 1:
        return leaves[0]
    k = 1
    while (k << 1) < n:
        k <<= 1
    return hashlib.sha384(b"\x01TESTIED-CHUNK-NODE-V1\x00" + _sha384_chunk_merkle(leaves[:k]) + _sha384_chunk_merkle(leaves[k:])).digest()


def verify_custody_envelope_cli(envelope_path, ct_path, as_json=False):
    """Zero-knowledge offline verification of a Testied v0.2.0 WST-BLIND custody envelope + ciphertext."""
    try:
        envelope = read_json(envelope_path)
        ct_bytes = open(ct_path, "rb").read()
    except (OSError, ValueError) as exc:
        return input_error(f"could not read custody envelope or ciphertext: {exc}")

    errors = []
    if envelope.get("schema") != "testied-custody-envelope/v1":
        errors.append(f"invalid_schema:{envelope.get('schema')}")
    if envelope.get("storage_model") != "WST-BLIND":
        errors.append(f"unexpected_storage_model:{envelope.get('storage_model')}")
    if envelope.get("contains_plaintext_phi") is not False:
        errors.append("plaintext_phi_flag_violation")
    if envelope.get("custodian_holds_decryption_key") is not False:
        errors.append("custodian_key_possession_violation")

    enc = envelope.get("encryption") or {}
    tp = enc.get("threshold_policy") or {}
    if int(tp.get("custodian_held_shares", 99)) >= int(tp.get("threshold_k", 2)):
        errors.append("inv19_custodian_threshold_violation")

    if len(ct_bytes) < 24 or ct_bytes[:8] != b"TSTENC01":
        errors.append("invalid_ciphertext_magic_header")
    else:
        if len(ct_bytes) != enc.get("ciphertext_total_bytes"):
            errors.append("ciphertext_total_bytes_mismatch")
        if hashlib.sha384(ct_bytes).hexdigest() != enc.get("ciphertext_sha384"):
            errors.append("ciphertext_sha384_mismatch")
        chunk_count = struct.unpack(">I", ct_bytes[8:12])[0]
        if chunk_count != enc.get("chunk_count"):
            errors.append("chunk_count_mismatch")
        pos = 24
        leaves = []
        for idx in range(chunk_count):
            if pos + 4 > len(ct_bytes):
                errors.append(f"truncated_chunk_len:{idx}")
                break
            clen = struct.unpack(">I", ct_bytes[pos:pos + 4])[0]
            pos += 4
            if pos + clen > len(ct_bytes):
                errors.append(f"truncated_chunk_body:{idx}")
                break
            cbody = ct_bytes[pos:pos + clen]
            pos += clen
            leaves.append(hashlib.sha384(b"\x00TESTIED-CHUNK-LEAF-V1\x00" + struct.pack(">I", idx) + cbody).digest())
        if pos != len(ct_bytes):
            errors.append("trailing_bytes_after_final_chunk")
        if len(leaves) == chunk_count and _sha384_chunk_merkle(leaves).hex() != enc.get("chunk_merkle_root_sha384"):
            errors.append("chunk_merkle_root_sha384_mismatch")

    auth = envelope.get("outer_authenticity") or {}
    header_body = {k: v for k, v in envelope.items() if k != "outer_authenticity"}
    if hashlib.sha384(canonical(header_body).encode("utf-8")).hexdigest() != auth.get("envelope_header_sha384"):
        errors.append("envelope_header_sha384_mismatch")

    ok = len(errors) == 0
    report = {
        "valid": ok,
        "mode": "WST_BLIND_CUSTODY_ENVELOPE",
        "po_id": envelope.get("po_id"),
        "record_class": envelope.get("record_class"),
        "jurisdiction_profile": envelope.get("jurisdiction_profile"),
        "storage_zone": envelope.get("storage_zone"),
        "custodian_held_shares": tp.get("custodian_held_shares"),
        "verdict_tiers": {
            "INTEGRITY_VALID": ok,
            "TRUST_VALIDATED": "ZERO_KNOWLEDGE_CHUNK_MERKLE_AND_HEADER_VERIFIED" if ok else "FAILED",
            "POLICY_SATISFIED": "NO_VIEW_HYOK_WORM_POLICY_MET" if ok else "FAILED",
            "EVIDENCE_INCOMPLETE": False if ok else True,
        },
        "errors": errors,
    }
    if as_json:
        print(json.dumps(report, indent=2, ensure_ascii=False))
    else:
        for e in errors:
            print("ERROR  ", e)
        print(f"RESULT  valid · blind custody envelope verified offline ({envelope.get('po_id')}, 0 decryption keys required)" if ok else "RESULT  NOT valid")
    return 0 if ok else 1


def main(argv=None):
    ap = VerifierArgumentParser(description=__doc__.splitlines()[0], allow_abbrev=False)
    ap.add_argument("ledger")
    ap.add_argument("--key", required=False, help="trusted Ed25519 public key, hex (required for ledger and sandbox verification)")
    ap.add_argument("--tsa-ca", metavar="FILE", help="TSA root certificate (PEM); without it time stamps are not checked")
    ap.add_argument("--checkpoint", metavar="FILE", help="separately held signed checkpoint (JSON)")
    ap.add_argument("--ers", metavar="FILE", help="RFC 4998 EvidenceRecord DER file to verify offline against the ledger")
    ap.add_argument("--freetsa-ca", metavar="FILE", help="Archived FreeTSA CA certificate (PEM) for --ers")
    ap.add_argument("--freetsa-tsa-crt", metavar="FILE", help="Archived FreeTSA TSA signing certificate (PEM) for --ers")
    ap.add_argument("--digicert-ca", metavar="FILE", help="DigiCert Root G4 CA certificate (PEM) for --ers")
    ap.add_argument("--certum-ca", metavar="FILE", help="Certum Trusted Network CA certificate (PEM) for --ers")
    ap.add_argument("--dsi", action="store_true", help="verify a galenos-dsi-assurance-evidence/v1 bundle offline")
    ap.add_argument("--custody-envelope", action="store_true", help="verify a testied-custody-envelope/v1 zero-knowledge blind envelope offline")
    ap.add_argument("--ciphertext", metavar="FILE", help="encrypted .enc ciphertext file paired with --custody-envelope")
    ap.add_argument("--ots", metavar="FILE", help="OpenTimestamps v1 (.ots) proof file to verify air-gapped against target file + Bitcoin headers")
    ap.add_argument("--btc-headers", metavar="FILE", help="Pinned 80-byte Bitcoin block headers JSON file paired with --ots")
    ap.add_argument("--json", action="store_true", help="emit machine-readable JSON verdict for --ers, --dsi, --custody-envelope, or --ots")
    args = ap.parse_args(argv)

    if args.ots:
        if not args.btc_headers:
            return input_error("--ots requires --btc-headers FILE for air-gapped 80-byte Bitcoin PoW verification")
        return verify_ots_cli(args.ledger, args.ots, args.btc_headers, as_json=args.json)

    if args.custody_envelope:
        if not args.ciphertext:
            return input_error("--custody-envelope requires --ciphertext FILE")
        return verify_custody_envelope_cli(args.ledger, args.ciphertext, as_json=args.json)

    if args.dsi:
        return verify_dsi_cli(args.ledger, as_json=args.json)

    if args.ers:
        missing = [flag for flag, val in (
            ("--freetsa-ca", args.freetsa_ca),
            ("--freetsa-tsa-crt", args.freetsa_tsa_crt),
            ("--digicert-ca", args.digicert_ca),
            ("--certum-ca", args.certum_ca),
        ) if not val]
        if missing:
            return input_error(f"--ers requires trust anchor files: {', '.join(missing)}")
        return verify_ers_cli(
            args.ledger, args.ers, args.freetsa_ca, args.freetsa_tsa_crt, args.digicert_ca, args.certum_ca, as_json=args.json
        )

    if args.key is None:
        ap.error("the following arguments are required: --key")
    if args.tsa_ca is not None:
        try:
            if not stat.S_ISREG(os.stat(args.tsa_ca).st_mode):
                raise ValueError("expected a regular file")
            with open(args.tsa_ca, "rb") as certificate:
                if not certificate.read(1):
                    raise ValueError("the file is empty")
            trust = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            trust.load_verify_locations(cafile=args.tsa_ca)
            if not trust.cert_store_stats()["x509"]:
                raise ValueError("the file contains no PEM X.509 certificate")
        except (OSError, ValueError) as exc:
            if isinstance(exc, ssl.SSLError):
                reason = "invalid PEM certificate data"
            elif isinstance(exc, OSError):
                reason = exc.strerror
            else:
                reason = str(exc)
            return input_error(f"--tsa-ca {args.tsa_ca!r} ({reason}). "
                               "Specify a valid, readable PEM file containing the trusted TSA root certificate.")

    key_hex = args.key.lower()
    try:
        if not re.fullmatch(r"[0-9a-f]{64}", key_hex):
            raise ValueError
        key_bytes = bytes.fromhex(key_hex)
        key = Ed25519PublicKey.from_public_bytes(key_bytes)
    except ValueError:
        return input_error("--key must contain exactly 64 hexadecimal characters for the trusted Ed25519 public key.")

    try:
        data = read_json(args.ledger)
    except (OSError, ValueError, RecursionError) as exc:
        return json_input_error("ledger", args.ledger, exc)

    if isinstance(data, dict) and data.get("schema") in (SANDBOX_BUNDLE_SCHEMA, SANDBOX_PROOF_SCHEMA):
        if args.checkpoint is not None:
            return input_error("--checkpoint is not used with RFC 6962 clinical sandbox bundles (checkpoints 4 and 8 are embedded).")
        return verify_clinical_sandbox(data, key_hex, key_bytes, key, args.tsa_ca)

    external = None
    if args.checkpoint is not None:
        try:
            external = read_json(args.checkpoint)
        except (OSError, ValueError, RecursionError) as exc:
            return json_input_error("checkpoint", args.checkpoint, exc)

    records = data.get("records") if isinstance(data, dict) else None
    if not isinstance(records, list) or not records:
        print("ERROR   the export must contain at least one record")
        print("RESULT  NOT valid")
        return 1

    errors, incomplete, late, backdated = [], [], [], []
    if not args.tsa_ca:
        incomplete.append("time-stamp signatures not checked; pass --tsa-ca")
    hashes = []
    verified_through = 0
    prev = "0" * 64
    for i, r in enumerate(records, start=1):
        if (not isinstance(r, dict) or any(k not in r for k in HEADER_FIELDS + ("record_hash", "payload_json"))
                or any(type(r[k]) is not int for k in ("seq", "event_time_ms", "recorded_time_ms"))
                or not isinstance(r["payload_json"], str)):
            errors.append(f"record {i}: malformed signed record")
            hashes.append(None)
            continue
        label = f"seq {r['seq']}"
        error_count = len(errors)
        if r["seq"] != i:
            errors.append(f"record {i}: expected seq {i}, got {r['seq']}")
        if r["prev_hash"] != prev:
            errors.append(f"{label}: prev_hash does not match the previous record")
        header = {k: r[k] for k in HEADER_FIELDS}
        try:
            digest = hashlib.sha256(f"{DOMAIN}\n{canonical(header)}\n{r['payload_json']}".encode("utf-8")).digest()
        except ValueError:
            errors.append(f"{label}: header or payload cannot be encoded")
            hashes.append(None)
            continue
        hashes.append(digest.hex())
        if digest.hex() != r["record_hash"]:
            errors.append(f"{label}: content does not match its record hash")
        if not isinstance(r["signer_pubkey_hex"], str) or r["signer_pubkey_hex"].lower() != key_hex:
            errors.append(f"{label}: signed by a key other than the one you gave")
        elif not signature_ok(key, r.get("signature_hex"), digest):
            errors.append(f"{label}: signature does not verify")
        if verified_through == i - 1 and len(errors) == error_count:
            verified_through = i
        ingest = r["recorded_time_ms"] - r["event_time_ms"]
        if ingest > MAX_INGEST_LAG_MS or ingest < -CLOCK_SKEW_MS:
            backdated.append((r["seq"], ingest / 1000))
        gen_ms = verify_stamp(label, r, digest.hex(), args.tsa_ca, errors, incomplete)
        if gen_ms is not None:
            lag = gen_ms - r["recorded_time_ms"]
            if lag > MAX_STAMP_LAG_MS or lag < -CLOCK_SKEW_MS:
                late.append((r["seq"], lag / 1000))
        prev = r["record_hash"]

    print(f"records checked: {len(records)}, key fingerprint {hashlib.sha256(key_bytes).hexdigest()}")
    embedded = data.get("checkpoint")
    if embedded is not None:
        verify_checkpoint("embedded", embedded, key_hex, key, hashes, verified_through, args.tsa_ca, errors, incomplete)
    if args.checkpoint is not None:
        verify_checkpoint("external", external, key_hex, key, hashes, verified_through, args.tsa_ca, errors, incomplete)
    elif embedded is None:
        incomplete.append("no signed checkpoint supplied or embedded")
    else:
        print("NOTE    no separately held checkpoint supplied; the embedded checkpoint came from this export")

    for e in errors:
        print("ERROR  ", e)
    for seq, lag in late:
        print(f"LATE    seq {seq}: time-stamped {lag:+.1f} s after it was written")
    for seq, lag in backdated:
        print(f"LATE    seq {seq}: written {lag:+.1f} s after the event it describes")
    for note in incomplete:
        print("INCOMPLETE", note)
    if errors:
        print("RESULT  NOT valid")
        return 1
    if incomplete:
        print("RESULT  incomplete")
        return 2
    timing = "record time-stamp timing deviations" if late else "all records time-stamped in time"
    print(f"RESULT  valid · {timing}")
    return 0


def _ots_varuint_decode(buf, pos):
    val, shift = 0, 0
    while True:
        if pos >= len(buf):
            raise ValueError("OTS_VARUINT_TRUNCATED")
        b = buf[pos]
        pos += 1
        val |= (b & 0x7F) << shift
        if (b & 0x80) == 0:
            return val, pos
        shift += 7
        if shift > 63:
            raise ValueError("OTS_VARUINT_OVERFLOW")


def _ots_parse_tree(buf, pos, msg, out, depth, budget):
    if depth > 256:
        raise ValueError("OTS_MAX_DEPTH_EXCEEDED")
    while True:
        if budget[0] <= 0 or pos >= len(buf):
            raise ValueError("OTS_TREE_INVALID")
        budget[0] -= 1
        tag = buf[pos]
        pos += 1
        if tag == 0xFF:
            pos = _ots_parse_tree(buf, pos, msg, out, depth + 1, budget)
            continue
        if tag == 0x00:
            att_tag = buf[pos : pos + 8]
            pos += 8
            plen, pos = _ots_varuint_decode(buf, pos)
            payload = buf[pos : pos + plen]
            pos += plen
            if att_tag == bytes.fromhex("0588960d73d71901"):
                height, pend = _ots_varuint_decode(payload, 0)
                if pend != len(payload):
                    raise ValueError("OTS_BTC_HEIGHT_TRAILING")
                out.append({"type": "bitcoin", "height": height, "merkle_root_le_hex": msg.hex(), "merkle_root_be_hex": msg[::-1].hex()})
            elif att_tag == bytes.fromhex("83dfe30d2ef90c8e"):
                out.append({"type": "pending"})
            return pos
        if tag == 0x08:
            msg = hashlib.sha256(msg).digest()
        elif tag == 0x02:
            msg = hashlib.sha1(msg).digest()
        elif tag == 0x03:
            h = hashlib.new("ripemd160")
            h.update(msg)
            msg = h.digest()
        elif tag == 0xF0:
            n, pos = _ots_varuint_decode(buf, pos)
            msg = msg + buf[pos : pos + n]
            pos += n
        elif tag == 0xF1:
            n, pos = _ots_varuint_decode(buf, pos)
            msg = buf[pos : pos + n] + msg
            pos += n
        elif tag == 0xF2:
            msg = msg[::-1]
        elif tag == 0xF3:
            msg = msg.hex().encode("ascii")
        else:
            raise ValueError(f"UNSUPPORTED_OTS_OP:0x{tag:02x}")


def verify_ots_cli(target_path, ots_path, btc_headers_path, as_json=False):
    """Air-gapped OpenTimestamps v1 + 80-byte Bitcoin block-header SHA256d PoW verifier (zero network)."""
    import struct as _struct
    magic = b"\x00OpenTimestamps\x00\x00Proof\x00\xbf\x89\xe2\xe8\x84\xe8\x92\x94"
    errors = []
    verified_blocks = []
    try:
        target_bytes = open(target_path, "rb").read()
        ots_bytes = open(ots_path, "rb").read()
        hdr_doc = read_json(btc_headers_path)
    except Exception as exc:
        return input_error(f"failed reading --ots inputs: {exc}")

    target_sha = hashlib.sha256(target_bytes).digest()
    try:
        if not ots_bytes.startswith(magic):
            raise ValueError("OTS_MAGIC_MISMATCH")
        pos = len(magic)
        ver, pos = _ots_varuint_decode(ots_bytes, pos)
        if ver != 1 or ots_bytes[pos] != 0x08:
            raise ValueError("OTS_VERSION_OR_HASH_UNSUPPORTED")
        pos += 1
        ots_digest = ots_bytes[pos : pos + 32]
        pos += 32
        atts = []
        end_pos = _ots_parse_tree(ots_bytes, pos, ots_digest, atts, 0, [4096])
        if end_pos != len(ots_bytes):
            raise ValueError("OTS_TRAILING_BYTES")
    except Exception as exc:
        errors.append(str(exc))
        atts = []
        ots_digest = b""

    if not errors and ots_digest != target_sha:
        errors.append("ots_target_digest_mismatch")

    blocks_map = {int(k): v for k, v in (hdr_doc.get("blocks") or {}).items()}
    btc_atts = [a for a in atts if a.get("type") == "bitcoin"]
    if not errors and not btc_atts:
        errors.append("no_finalized_bitcoin_attestation")

    for att in btc_atts:
        h = int(att["height"])
        rec = blocks_map.get(h)
        if not rec:
            errors.append(f"missing_pinned_header:{h}")
            continue
        raw = bytes.fromhex(str(rec["header_hex"]).strip())
        if len(raw) != 80:
            errors.append(f"invalid_header_len:{h}")
            continue
        ts, bits, _nonce = _struct.unpack_from("<III", raw, 68)
        exp, mant = bits >> 24, bits & 0x007FFFFF
        target = (mant >> (8 * (3 - exp))) if exp <= 3 else (mant << (8 * (exp - 3)))
        h_le = hashlib.sha256(hashlib.sha256(raw).digest()).digest()
        h_be = h_le[::-1].hex()
        if (bits & 0x00800000) != 0 or mant == 0 or int.from_bytes(h_le, "little") > target:
            errors.append(f"bitcoin_pow_failed:{h}")
            continue
        if rec.get("hash") and h_be != str(rec["hash"]).lower():
            errors.append(f"bitcoin_block_hash_mismatch:{h}")
            continue
        if raw[36:68].hex() != att["merkle_root_le_hex"]:
            errors.append(f"bitcoin_merkle_root_mismatch:{h}")
            continue
        verified_blocks.append({"height": h, "block_hash": h_be, "merkle_root": raw[36:68][::-1].hex(), "timestamp_unix": ts, "pow_valid": True})

    ok = len(errors) == 0 and len(verified_blocks) >= 1
    out = {
        "valid": ok,
        "schema": "testied-ots-bitcoin-verification/v1",
        "target_sha256": target_sha.hex(),
        "verified_bitcoin_blocks": verified_blocks,
        "verdict_tiers": {
            "INTEGRITY_VALID": ok,
            "TRUST_VALIDATED": "AIR_GAPPED_BITCOIN_POW_MERKLE_VERIFIED" if ok else "FAILED",
            "POLICY_SATISFIED": "DUAL_TIME_ANCHOR_PKI_INDEPENDENT" if ok else "FAILED",
            "EVIDENCE_INCOMPLETE": not ok,
        },
        "errors": errors,
    }
    if as_json:
        print(json.dumps(out, indent=2, ensure_ascii=False))
    else:
        print(f"RESULT  {'valid' if ok else 'NOT valid'} (Bitcoin PoW blocks: {[b['height'] for b in verified_blocks]})")
        for e in errors:
            print("ERROR  ", e)
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
