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


def read_json(path):
    with open(path, encoding="utf-8") as f:
        return json.load(f)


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


def main(argv=None):
    ap = VerifierArgumentParser(description=__doc__.splitlines()[0], allow_abbrev=False)
    ap.add_argument("ledger")
    ap.add_argument("--key", required=True, help="trusted Ed25519 public key, hex")
    ap.add_argument("--tsa-ca", metavar="FILE", help="TSA root certificate (PEM); without it time stamps are not checked")
    ap.add_argument("--checkpoint", metavar="FILE", help="separately held signed checkpoint (JSON)")
    args = ap.parse_args(argv)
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


if __name__ == "__main__":
    sys.exit(main())
