"""Golden vectors for public/scripts/ledger-core.js, written by the Python sealing core itself.

Every hash, signature, token and verdict comes from evidence_seal.py: a fresh Ed25519 test key, a real
RFC 3161 TSA run locally with OpenSSL (prod_engine/tests/openssl_test_tsa.py, here with microsecond
genTime), and EvidenceChain.verify() with that TSA's CA. Each tampered variant is made the way the core's
own tests make it (SQL edits, insider recompute, re-signing), then verified by the core. The per-row flags a
vector expects are cross-checked against the core's error list before the file is written, so a vector the
core would disagree with is never produced.

Run from the site root (openssl on PATH; the core's verifier also honours RISCON_OPENSSL):
  uv run --python 3.11 --with cryptography --with asn1crypto python -I tools/make_golden_vectors.py
Writes tests/vectors/v3/canon.json and tests/vectors/v3/chain-*.json. Regenerate when the record format
(RISCON-EVIDENCE-V3) changes.
"""
import base64
import glob
import hashlib
import json
import os
import re
import shutil
import sqlite3
from pathlib import Path
import sys
import tempfile

sys.dont_write_bytecode = True  # leave the core's folders untouched
CORE = os.environ.get("TESTIED_CORE_DIR", "")
sys.path[:0] = [CORE, os.path.join(CORE, "tests")]

import evidence_seal as es  # noqa: E402
from asn1crypto import cms  # noqa: E402
from evidence_seal import (  # noqa: E402
    CLOCK_SKEW_TOLERANCE_MS, GENESIS_HASH, RECORD_DOMAIN, EvidenceChain, FileKeySigner, TimestampAuthority,
    TimestampVerifier, build_header, canonical_json, key_fingerprint, record_digest, verify_signature,
)
from openssl_test_tsa import OpenSslTestTsa  # noqa: E402

SITE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
OUT = os.path.join(SITE, "tests", "vectors", "v3")
SHA256_OID = "2.16.840.1.101.3.4.2.1"
COLS = ("seq stream_id record_type subject_id event_time_ms recorded_time_ms payload_json prev_hash record_hash "
        "signer_pubkey_hex signature_hex tsa_nonce tsa_token tsa_gen_time_ms").split()

BASE_RECORDS = [
    ("GV-WARD-3", "T1_SENSOR_EVENT", "병상-302B",
     {"zone": "BED_EDGE_LEFT", "distance_m": 0.11, "vendor_confidence": 0.96}),
    ("GV-WARD-3", "T2_STAFF_RESPONSE", "병상-302B",
     {"staff_role": "간호사 RN", "response_latency_sec": 19.4, "actions": ["침상 높이 낮춤", "화장실 동행"],
      "note": "quote\" backslash\\ newline\n tab\t"}),
    ("GV-WARD-3", "T3_RESTRAINT_DECISION", "병상-302B",
     {"restraint_applied": False, "alternatives": ["Bed lowered", "Rounding"], "nested": {"z": [1, {"y": None}], "a": -3}}),
    ("GV-WARD-3", "T4_GUARDIAN_NOTIFICATION", "병상-302B", {"channel": "메신저 😀", "delivery_confirmed": True}),
    # Header strings with escapes and a character outside the BMP go through canonical_json in the digest.
    ("GV-스트림-😀", "T5_HEADER_EDGE", "subject \"quoted\" \\ tab\t end", {"k": "header strings with escapes"}),
]


# ------------------------------------------------------------------------------------------ world


class World:
    def __init__(self, tmp):
        for d in ("keys", "ledger", "tsa"):
            os.makedirs(os.path.join(tmp, d))
        self.tmp = tmp
        self.signer = FileKeySigner.create(os.path.join(tmp, "keys", "golden.pem"), b"golden-vectors")
        self.rogue = FileKeySigner.create(os.path.join(tmp, "keys", "rogue.pem"), b"rogue")
        self.tsa = OpenSslTestTsa(os.path.join(tmp, "tsa"))
        with open(self.tsa.config, "a") as f:  # the last section is [ tsa1 ]: give genTime microseconds
            f.write("clock_precision_digits = 6\n")
        self.verifier = TimestampVerifier(self.tsa.ca_file)
        self.authority = TimestampAuthority(self.tsa, self.verifier)

    def chain(self, db):
        return EvidenceChain(db, self.signer, self.authority)

    def db(self, name):
        return os.path.join(self.tmp, "ledger", name + ".sqlite3")

    def copy(self, src, name):
        dst = self.db(name)
        with sqlite3.connect(src) as a, sqlite3.connect(dst) as b:
            a.backup(b)
        a.close()
        b.close()
        return dst


def rows_of(db):
    con = sqlite3.connect(db)
    try:
        return [dict(zip(COLS, r)) for r in con.execute(f"SELECT {', '.join(COLS)} FROM evidence_records ORDER BY seq")]
    finally:
        con.close()


def header_of(r):
    return build_header(r["seq"], r["prev_hash"], r["stream_id"], r["record_type"], r["subject_id"],
                        r["event_time_ms"], r["recorded_time_ms"], r["signer_pubkey_hex"])


def export_records(db):
    out = []
    for r in rows_of(db):
        tok = r.pop("tsa_token")
        r["tsa_token_b64"] = base64.b64encode(bytes(tok)).decode("ascii") if tok is not None else None
        out.append(r)
    return out


def edited_payload(pj):
    p = json.loads(pj)
    p["response_latency_sec"] = 4.0
    return canonical_json(p)


def rewrite_from(world, db, seq, signer, restamp, edit=True, prev=None):
    """Key holder (or a rogue key): edit record `seq`, rebuild the chain from there, re-sign, maybe re-stamp.
    Same steps as LedgerTestBase.rewrite_from in the core's tests."""
    con = sqlite3.connect(db)
    rows = [dict(zip(COLS, r)) for r in con.execute(
        f"SELECT {', '.join(COLS)} FROM evidence_records WHERE seq >= ? ORDER BY seq", (seq,))]
    prev = prev or rows[0]["prev_hash"]
    for r in rows:
        if edit and r["seq"] == seq:
            r["payload_json"] = edited_payload(r["payload_json"])
        r["prev_hash"], r["signer_pubkey_hex"] = prev, signer.public_key_hex
        digest = record_digest(header_of(r), r["payload_json"])
        con.execute("UPDATE evidence_records SET payload_json=?, prev_hash=?, record_hash=?, signer_pubkey_hex=?, "
                    "signature_hex=? WHERE seq=?",
                    (r["payload_json"], prev, digest.hex(), signer.public_key_hex, signer.sign(digest).hex(), r["seq"]))
        if restamp:
            tok = world.authority.stamp(digest)
            con.execute("UPDATE evidence_records SET tsa_nonce=?, tsa_token=?, tsa_gen_time_ms=? WHERE seq=?",
                        (tok.nonce, tok.token_der, tok.gen_time_ms, r["seq"]))
        prev = digest.hex()
    con.commit()
    con.close()


def insider_reseal(db):
    """No key: recompute every hash and prev link from genesis; signatures and tokens stay."""
    con = sqlite3.connect(db)
    prev = GENESIS_HASH
    for r in [dict(zip(COLS, r)) for r in con.execute(f"SELECT {', '.join(COLS)} FROM evidence_records ORDER BY seq")]:
        r["prev_hash"] = prev
        digest = record_digest(header_of(r), r["payload_json"]).hex()
        con.execute("UPDATE evidence_records SET prev_hash=?, record_hash=? WHERE seq=?", (prev, digest, r["seq"]))
        prev = digest
    con.commit()
    con.close()


class UpperCaseKeySigner:
    """The same key, reporting its public key in upper-case hex (the core lower-cases only for comparison)."""

    def __init__(self, signer):
        self._signer, self.key_path = signer, signer.key_path
        self.public_key_hex = signer.public_key_hex.upper()

    def sign(self, data):
        return self._signer.sign(data)


def sql(db, statement, params=()):
    con = sqlite3.connect(db)
    con.execute(statement, params)
    con.commit()
    con.close()


# ------------------------------------------------------------------------------------------ expectations


def token_facts(world, token_der):
    """What the token names, read with asn1crypto as the core reads it; genTime in ms from the core's
    TimestampVerifier (which also runs OpenSSL on the CMS signature). None when the core cannot parse it."""
    try:
        tst = cms.ContentInfo.load(token_der)["content"]["encap_content_info"]["content"].parsed
        mi = tst["message_imprint"]
        hashed = mi["hashed_message"].native
        serial = tst["serial_number"].native
        nonce = tst["nonce"].native
        facts = {
            "hash_alg_oid": mi["hash_algorithm"]["algorithm"].dotted,
            "imprint_hex": hashed.hex(),
            "gen_time_text": tst["gen_time"].contents.decode("ascii"),
            "serial_hex": serial.to_bytes((serial.bit_length() + 7) // 8 or 1, "big").hex(),
            "policy_oid": tst["policy"].dotted,
            "nonce_decimal": None if nonce is None else str(nonce),
        }
    except Exception:
        return None
    facts["gen_time_ms"] = world.verifier.verify(token_der, hashed, None)
    return facts


def within(lag, max_ms, skew_ms):
    return -skew_ms <= lag <= max_ms


def token_expectation(world, token_der, digest, nonce_col, gen_col):
    if token_der is None:
        return {"present": False, "parsed": False, "bound": None, "nonceOk": None, "genTimeMs": None,
                "columnAgrees": None}, None
    facts = token_facts(world, bytes(token_der))
    if facts is None:
        return {"present": True, "parsed": False, "bound": False, "nonceOk": None, "genTimeMs": None,
                "columnAgrees": None}, None
    return {
        "present": True,
        "parsed": True,
        "bound": facts["hash_alg_oid"] == SHA256_OID and digest is not None and facts["imprint_hex"] == digest.hex(),
        "nonceOk": None if nonce_col is None else facts["nonce_decimal"] == str(nonce_col),
        "genTimeMs": facts["gen_time_ms"],
        "columnAgrees": None if gen_col is None else gen_col == facts["gen_time_ms"],
    }, facts


def expected_rows(world, rows, pinned, limits):
    out, facts_out = [], []
    expected_prev, prev_seq = GENESIS_HASH, None
    for r in rows:
        digest = record_digest(header_of(r), r["payload_json"])
        key_ok = r["signer_pubkey_hex"].lower() == pinned.lower()
        token, facts = token_expectation(world, r["tsa_token"], digest, r["tsa_nonce"], r["tsa_gen_time_ms"])
        lag = None if token["genTimeMs"] is None else token["genTimeMs"] - r["recorded_time_ms"]
        token["stampLagMs"] = lag
        token["stampLagOk"] = None if lag is None else within(lag, limits["maxStampLagMs"], limits["clockSkewMs"])
        ingest = r["recorded_time_ms"] - r["event_time_ms"]
        row = {
            "seq": r["seq"],
            "digestHex": digest.hex(),
            "hashOk": digest.hex() == r["record_hash"],
            "linkOk": r["prev_hash"] == expected_prev,
            "seqOk": prev_seq is None or r["seq"] == prev_seq + 1,
            "keyOk": key_ok,
            "sigOk": key_ok and verify_signature(r["signer_pubkey_hex"], r["signature_hex"], digest),
            "token": token,
            "ingestLagMs": ingest,
            "ingestOk": within(ingest, limits["maxIngestLagMs"], limits["clockSkewMs"]),
        }
        t = token
        row["ok"] = (row["hashOk"] and row["linkOk"] and row["seqOk"] and row["keyOk"] and row["sigOk"] is not False
                     and t["bound"] is not False and t["nonceOk"] is not False and t["stampLagOk"] is not False
                     and row["ingestOk"])
        out.append(row)
        facts_out.append(facts)
        expected_prev, prev_seq = r["record_hash"], r["seq"]
    return out, facts_out


def expected_checkpoint(world, cp, rows, pinned):
    if cp is None:
        return None, None
    body = {k: cp[k] for k in ("schema", "head_seq", "head_hash", "created_ms", "signer_pubkey_hex")}
    digest = hashlib.sha256(canonical_json(body).encode("utf-8")).digest()  # evidence_seal.py _verify_checkpoint
    key_ok = cp["signer_pubkey_hex"].lower() == pinned.lower()
    tok = base64.b64decode(cp["tsa_token_b64"]) if cp.get("tsa_token_b64") else None
    token, facts = token_expectation(world, tok, digest, cp.get("tsa_nonce"), cp.get("tsa_gen_time_ms"))
    head = next((r for r in rows if r["seq"] == cp["head_seq"]), None)
    exp = {
        "present": True,
        "keyOk": key_ok,
        "sigOk": key_ok and verify_signature(cp["signer_pubkey_hex"], cp.get("signature_hex", ""), digest),
        "match": head is not None and head["record_hash"] == cp["head_hash"],
        "token": token,
    }
    exp["ok"] = (exp["keyOk"] and exp["sigOk"] and token["bound"] is not False and token["nonceOk"] is not False
                 and exp["match"])
    return exp, facts


def token_valid(t):
    return t["bound"] is True and t["nonceOk"] is not False


def summary_of(rows, exp_rows, exp_cp):
    late = [x["seq"] for x in exp_rows if token_valid(x["token"]) and x["token"]["stampLagOk"] is False]
    backdated = [x["seq"] for x in exp_rows if not x["ingestOk"]]
    hard_ok = all(r["seq"] == i + 1 and x["linkOk"] and x["hashOk"] and x["keyOk"] and x["sigOk"]
                  and (not x["token"]["present"] or token_valid(x["token"])) for i, (r, x) in enumerate(zip(rows, exp_rows)))
    return {
        "valid": hard_ok and (exp_cp is None or exp_cp["ok"]),
        "fullyTimeAttested": bool(exp_rows) and all(token_valid(x["token"]) and x["token"]["stampLagOk"] is True
                                                    for x in exp_rows),
        "contemporaneouslyRecorded": bool(exp_rows) and not backdated,
        "late": late,
        "backdated": backdated,
        "unstamped": [x["seq"] for x in exp_rows if not x["token"]["present"]],
    }


def check_against_core(name, report, rows, exp_rows, exp_cp, summary):
    """The expected flags must say what the core's verify() says, error by error."""
    errs = report["errors"]

    def seqs(pattern):
        return {int(m.group(1)) for e in errs for m in [re.match(pattern, e)] if m}

    def where(pred):
        return {x["seq"] for x in exp_rows if pred(x)}

    checks = [
        ("hash", seqs(r"seq (\d+): content does not match"), where(lambda x: not x["hashOk"])),
        ("link", seqs(r"seq (\d+): prev_hash does not match"), where(lambda x: not x["linkOk"])),
        ("seq", {int(m.group(1)) for e in errs for m in [re.search(r"missing \(next stored record is seq (\d+)\)", e)] if m},
         {r["seq"] for i, r in enumerate(rows) if r["seq"] != i + 1}),
        ("key", seqs(r"seq (\d+): signed by an untrusted key"), where(lambda x: not x["keyOk"])),
        ("sig", seqs(r"seq (\d+): signature does not verify"), where(lambda x: x["keyOk"] and not x["sigOk"])),
        ("token", seqs(r"seq (\d+): timestamp token invalid"),
         where(lambda x: x["token"]["present"] and not token_valid(x["token"]))),
        ("late", {x["seq"] for x in report["time_attestation"]["late_or_skewed"]}, set(summary["late"])),
        ("backdated", {x["seq"] for x in report["time_attestation"]["backdated_or_delayed_events"]}, set(summary["backdated"])),
        ("unstamped", set(report["time_attestation"]["unstamped_seqs"]), set(summary["unstamped"])),
    ]
    if exp_cp is not None:
        cp_errs = [e for e in errs if e.startswith("checkpoint")]
        has = lambda frag: any(frag in e for e in cp_errs)  # noqa: E731
        checks += [
            ("cp key", has("signed by an untrusted key"), not exp_cp["keyOk"]),
            ("cp sig", has("signature does not verify"), exp_cp["keyOk"] and not exp_cp["sigOk"]),
            ("cp token", has("timestamp token invalid"), exp_cp["token"]["present"] and not token_valid(exp_cp["token"])),
            ("cp match", has("were deleted") or has("no longer matches"), not exp_cp["match"]),
        ]
    checks += [
        ("valid", report["valid"], summary["valid"]),
        ("fully_time_attested", report["fully_time_attested"], summary["fullyTimeAttested"]),
        ("contemporaneously_recorded", report["contemporaneously_recorded"], summary["contemporaneouslyRecorded"]),
    ]
    for what, core, mine in checks:
        if core != mine:
            raise SystemExit(f"{name}: expected flags disagree with the core on {what}: core={core} mine={mine}\n{errs}")


def vector(world, name, description, db, checkpoint, pinned=None, notes=()):
    pinned = pinned or world.signer.public_key_hex
    chain = world.chain(db)
    report = chain.verify([pinned], [checkpoint] if checkpoint else [], world.verifier)
    rows = rows_of(db)
    limits = {"maxStampLagMs": chain.max_stamp_lag_ms, "maxIngestLagMs": chain.max_ingest_lag_ms,
              "clockSkewMs": CLOCK_SKEW_TOLERANCE_MS}
    exp_rows, facts = expected_rows(world, rows, pinned, limits)
    exp_cp, cp_facts = expected_checkpoint(world, checkpoint, rows, pinned)
    summary = summary_of(rows, exp_rows, exp_cp)
    check_against_core(name, report, rows, exp_rows, exp_cp, summary)
    file_keys = [r["signer_pubkey_hex"] for r in rows] + ([checkpoint["signer_pubkey_hex"]] if checkpoint else [])
    file_key_ok = all(k.lower() == pinned.lower() for k in file_keys + [world.signer.public_key_hex])
    vec = {
        "vector_format": "riscon-ledger-core-golden-v1",
        "record_domain": RECORD_DOMAIN,
        "name": name,
        "description": description,
        "notes": list(notes),
        "pinned_key_hex": pinned,
        "pinned_fingerprint": key_fingerprint(pinned),
        "limits": limits,
        "ledger": {
            "format": "riscon-evidence-v3-export",
            "record_domain": RECORD_DOMAIN,
            "trusted_public_key_hex": world.signer.public_key_hex,
            "trusted_key_fingerprint": key_fingerprint(world.signer.public_key_hex),
            "checkpoint": checkpoint,
            "records": export_records(db),
        },
        "python_verify": report,
        "expected": {
            "rows": exp_rows,
            "checkpoint": exp_cp,
            "summary": summary,
            "fileKeyMatchesPinned": file_key_ok,
            "ok": (summary["valid"] and bool(exp_rows) and all(x["ok"] for x in exp_rows)
                   and (exp_cp is None or exp_cp["ok"]) and file_key_ok),
        },
        "token_facts": {"records": facts, "checkpoint": cp_facts},
    }
    write(f"chain-{name}.json", vec)
    print(f"  {name:28s} core valid={report['valid']!s:5} errors={len(report['errors'])} "
          f"late={[x['seq'] for x in report['time_attestation']['late_or_skewed']]} "
          f"backdated={[x['seq'] for x in report['time_attestation']['backdated_or_delayed_events']]}", flush=True)
    return vec


def write(fname, obj):
    with open(os.path.join(OUT, fname), "w", encoding="utf-8") as f:
        json.dump(obj, f, ensure_ascii=False, indent=1)
        f.write("\n")


# ------------------------------------------------------------------------------------------ canon cases


def canon_vectors(header, cp_body):
    cases = [
        ("record header", header),
        ("checkpoint body", cp_body),
        ("keys sorted by code point, not UTF-16 unit",
         {"b": 1, "a": 2, "A": 3, "é": 4, "한": 5, "Ａ": 6, "😀": 7, "": 8, "": 9, "aa": 10, "a\U0001F600": 11, "a￿": 12}),
        ("nested objects and arrays", {"z": [1, {"y": None, "x": [True, False, []]}, {}], "m": {"k": {"j": [[], [0]]}}}),
        ("integers", [0, -1, 1, -42, 1794227692786, 9007199254740991, -9007199254740991]),
        ("string escapes", "quote\" backslash\\ slash/ \b\f\n\r\t nul\u0000 us\u001f del\u007f ls  ps  é 한글 😀 �"),
        ("all control characters", "".join(chr(i) for i in range(0x20))),
        ("non-integer floats as Python repr writes them",
         [19.4, 0.11, -0.5, 1e-05, 0.0001, 0.00012, 1.25e-07, 123456.789, 0.1 + 0.2, 5e-324, 2.5e-300,
          1e15 + 0.5, 4503599627370495.5, 3.141592653589793, -2.718281828459045, 1234567890123.4567]),
        ("scalars", [None, True, False, "", "0"]),
        ("non-ASCII keys and values", {"보호자": {"연락처": "010-****-0000", "통지": True}, "Ünïcödé": ["ß", "∑"], "𝔘": "𝔫𝔦"}),
    ]
    out = []
    for name, value in cases:
        text = canonical_json(value)
        out.append({"name": name, "value": value, "canonical": text,
                    "sha256": hashlib.sha256(text.encode("utf-8")).hexdigest()})
    write("canon.json", {"vector_format": "riscon-ledger-core-golden-v1", "record_domain": RECORD_DOMAIN,
                         "description": "evidence_seal.canonical_json(value) and SHA-256 of its UTF-8 bytes.",
                         "cases": out})
    print(f"  canon.json                   {len(out)} cases", flush=True)


# ------------------------------------------------------------------------------------------ main


def main():
    if not shutil.which("openssl"):
        raise SystemExit("openssl must be on PATH: the test TSA runs `openssl ts -reply`.")
    os.makedirs(OUT, exist_ok=True)
    for old in glob.glob(os.path.join(OUT, "chain-*.json")) + glob.glob(os.path.join(OUT, "canon.json")):
        os.remove(old)

    with tempfile.TemporaryDirectory() as tmp:
        w = World(tmp)
        base = w.db("base")
        chain = w.chain(base)
        for stream, rtype, subject, payload in BASE_RECORDS:
            chain.append(stream, rtype, subject, es.now_ms() - 5, payload)
        cp = chain.create_checkpoint()
        r1 = rows_of(base)[0]
        canon_vectors(header_of(r1), {k: cp[k] for k in ("schema", "head_seq", "head_hash", "created_ms", "signer_pubkey_hex")})

        valid = vector(w, "valid", "A clean five-record chain with a signed, stamped checkpoint.", base, cp)
        valid["python_valid_with_uppercase_pinned_key"] = chain.verify([w.signer.public_key_hex.upper()], [cp], w.verifier)["valid"]
        write("chain-valid.json", valid)

        vector(w, "unknown-key", "The clean chain checked against a different pinned key (a ledger signed by an "
               "unknown key).", base, cp, pinned=w.rogue.public_key_hex)

        db = w.copy(base, "payload-edit")
        sql(db, "UPDATE evidence_records SET payload_json=? WHERE seq=2", (edited_payload(rows_of(base)[1]["payload_json"]),))
        vector(w, "payload-edit", "Record 2's payload edited in the database (response_latency_sec 19.4 -> 4.0), "
               "nothing else touched.", db, cp)

        db = w.copy(base, "insider-reseal")
        sql(db, "UPDATE evidence_records SET payload_json=? WHERE seq=2", (edited_payload(rows_of(base)[1]["payload_json"]),))
        insider_reseal(db)
        vector(w, "insider-reseal", "The same edit, then every hash and prev link recomputed from genesis without "
               "the key; signatures and tokens left as they were.", db, cp,
               notes=["resealAsInsider(chain-payload-edit records) must reproduce these records exactly."])

        db = w.copy(base, "foreign-signer")
        rewrite_from(w, db, 2, w.rogue, restamp=True)
        vector(w, "foreign-signer", "Record 2 edited, records 2-5 rebuilt, re-signed with a rogue key and freshly "
               "stamped.", db, cp)

        db = w.copy(base, "checkpoint-head-mismatch")
        rewrite_from(w, db, 2, w.signer, restamp=True)
        vector(w, "checkpoint-head-mismatch", "Quick rewrite by the key holder: record 2 edited, records 2-5 "
               "re-signed with the real key and re-stamped at once. Every row passes; only the checkpoint handed out "
               "earlier exposes it.", db, cp)

        forged = dict(cp, head_hash="f" * 64)
        vector(w, "checkpoint-forged", "The checkpoint's head_hash edited after signing.", base, forged)

        r1_b64 = export_records(base)[0]["tsa_token_b64"]
        vector(w, "checkpoint-token-swap", "The checkpoint carries record 1's token (and nonce) instead of its own.",
               base, dict(cp, tsa_token_b64=r1_b64, tsa_nonce=rows_of(base)[0]["tsa_nonce"]))

        db = w.copy(base, "tail-deleted")
        sql(db, "DELETE FROM evidence_records WHERE seq=5")
        vector(w, "tail-deleted", "The last record deleted; the checkpoint names seq 5.", db, cp)

        db = w.copy(base, "token-imprint-mismatch")
        r2 = rows_of(base)[1]
        sql(db, "UPDATE evidence_records SET tsa_token=?, tsa_nonce=?, tsa_gen_time_ms=? WHERE seq=3",
            (r2["tsa_token"], r2["tsa_nonce"], r2["tsa_gen_time_ms"]))
        vector(w, "token-imprint-mismatch", "Record 3 carries record 2's token, nonce and genTime column: a genuine "
               "token for a different record.", db, cp)

        db = w.copy(base, "token-garbage")
        r4 = rows_of(base)[3]
        garbage = b"".join(hashlib.sha256(bytes([i])).digest() for i in range(10))
        sql(db, "UPDATE evidence_records SET tsa_token=? WHERE seq=2", (garbage,))
        sql(db, "UPDATE evidence_records SET tsa_token=? WHERE seq=4", (bytes(r4["tsa_token"])[: len(r4["tsa_token"]) // 2],))
        vector(w, "token-garbage", "Record 2's token replaced by 320 bytes of garbage, record 4's cut in half.", db, cp)

        db = w.copy(base, "nonce-mismatch")
        sql(db, "UPDATE evidence_records SET tsa_nonce=? WHERE seq=2", (rows_of(base)[1]["tsa_nonce"] ^ (1 << 62),))
        vector(w, "nonce-mismatch", "Record 2's nonce column changed (top bit flipped); the token is untouched.", db, cp,
               notes=["The nonce exceeds 2^53; ledger-core compares a JSON-number column at double precision, which "
                      "this change (bit 62) is far outside."])

        db = w.copy(base, "seq-gap")
        sql(db, "DELETE FROM evidence_records WHERE seq=3")
        vector(w, "seq-gap", "Record 3 deleted from the middle; the checkpoint at seq 5 still matches.", db, cp,
               notes=["The core numbers records from 1 and so also reports seq 5 ('seq 4: missing'). ledger-core's "
                      "row seqOk checks contiguity with the previous record, so only the row after the gap fails "
                      "seqOk; summary.valid uses the core's rule and agrees with the core."])

        db = w.copy(base, "seq-start-not-one")
        sql(db, "DELETE FROM evidence_records WHERE seq=1")
        rewrite_from(w, db, 2, w.signer, restamp=True, edit=False, prev=GENESIS_HASH)
        vector(w, "seq-start-not-one", "Record 1 deleted by the key holder, records 2-5 re-linked from genesis, "
               "re-signed, re-stamped and given a fresh checkpoint. Only the numbering shows it.", db,
               w.chain(db).create_checkpoint(),
               notes=["The core requires the chain to start at seq 1, so it reports every record. ledger-core's rows "
                      "accept a run that starts anywhere if it is contiguous, so every row passes; summary.valid "
                      "follows the core and is false, and so is the top-level ok."])

        db = w.db("uppercase-signer-key")
        c = EvidenceChain(db, UpperCaseKeySigner(w.signer), w.authority)
        for stream, rtype, subject, payload in BASE_RECORDS[:3]:
            c.append(stream, rtype, subject, es.now_ms() - 5, payload)
        vector(w, "uppercase-signer-key", "Sealed by a signer that writes its public key in upper-case hex; the "
               "core matches the pinned key case-insensitively.", db, c.create_checkpoint())

        db = w.copy(base, "ingest-lag")
        c = w.chain(db)
        now = es.now_ms()
        c.append("GV-WARD-3", "T6_LATE_ENTRY", "병상-302B", now - 600_000, {"why": "entered 10 minutes after the event"})
        c.append("GV-WARD-3", "T7_FUTURE_EVENT", "병상-302B", es.now_ms() + 300_000, {"why": "event time 5 minutes ahead"})
        vector(w, "ingest-lag", "Two records whose event_time_ms is far from recorded_time_ms: 10 minutes behind "
               "(retroactive entry) and 5 minutes ahead (beyond the clock-skew tolerance).", db, c.create_checkpoint())

        db = w.copy(base, "stamp-lag")
        c = w.chain(db)
        real_now = es.now_ms
        try:
            # The core takes recorded_time_ms from its own clock; shifting that clock makes the TSA's genTime
            # late (ledger clock 10 minutes behind) and then early (5 minutes ahead).
            es.now_ms = lambda: real_now() - 600_000
            c.append("GV-WARD-3", "T6_STAMPED_LATE", "병상-302B", es.now_ms() - 5, {"why": "ledger clock behind the TSA"})
            es.now_ms = lambda: real_now() + 300_000
            c.append("GV-WARD-3", "T7_CLOCK_AHEAD", "병상-302B", es.now_ms() - 5, {"why": "ledger clock ahead of the TSA"})
        finally:
            es.now_ms = real_now
        vector(w, "stamp-lag", "Two records whose TSA genTime is 10 minutes after and 5 minutes before "
               "recorded_time_ms.", db, c.create_checkpoint())

        db = w.copy(base, "unstamped")
        c = w.chain(db)
        w.tsa.fail_next = 1
        c.append("GV-WARD-3", "T6_TSA_OUTAGE", "병상-302B", es.now_ms() - 5, {"why": "TSA down when sealed"})
        vector(w, "unstamped", "One record sealed during a TSA outage, so it has no token. Reported, not an error.",
               db, c.create_checkpoint())

    print("wrote", OUT, flush=True)


if __name__ == "__main__":
    main()
