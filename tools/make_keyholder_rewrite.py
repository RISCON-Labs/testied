"""Build the "rewritten by the key holder" variant of the site's ward sample.

Someone who holds the real signing key rewrites history after the fact: the nurse's arrival is
changed from 19.4 s to 9.4 s, every later record is re-linked and re-signed with the same key,
and fresh FreeTSA tokens are obtained for the new hashes. Hashes, links and signatures all pass.
What still gives it away: the new time stamps are issued long after the records claim to have
been written (stamp lag), and the checkpoint handed out on the night names the old head.

Uses the production sealing core for every digest, signature, stamp and the final verdict.
Run: uv run --python 3.11 --with cryptography --with asn1crypto python -I tools/make_keyholder_rewrite.py
"""
import base64
import json
import os
import sqlite3
from pathlib import Path
import sys

if os.environ.get("TESTIED_CORE_DIR"): sys.path.insert(0, os.environ["TESTIED_CORE_DIR"])
from evidence_seal import (  # noqa: E402
    EvidenceChain, FileKeySigner, HttpTimestampTransport, TimestampAuthority, TimestampVerifier,
    _COLUMNS, _SCHEMA, build_header, canonical_json, key_fingerprint, now_ms, record_digest,
)

SITE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
HERE = os.path.expanduser("~/.riscon/testied")
KEY = f"{HERE}/demo-signing.pem"
DB = f"{HERE}/ledgers/keyholder-rewrite.sqlite3"
SRC = f"{SITE}/public/data/sample-ledger.json"
DEST = f"{SITE}/public/data/sample-ledger-keyholder.json"
NEW_LATENCY_SEC = 9.4

original = json.load(open(SRC, encoding="utf-8"))
signer = FileKeySigner(KEY, b"testied-public-demo")
assert signer.public_key_hex == original["trusted_public_key_hex"], "demo key changed"
tsa = TimestampAuthority(HttpTimestampTransport("https://freetsa.org/tsr", timeout_sec=20),
                         TimestampVerifier(f"{HERE}/freetsa-cacert.pem"))

records = [dict(r) for r in original["records"]]
first_event = records[0]["event_time_ms"]
prev = records[0]["record_hash"]
for r in records[1:]:
    if r["seq"] == 2:
        p = json.loads(r["payload_json"])
        p["response_latency_sec"] = NEW_LATENCY_SEC
        if "claimed_response_latency_sec" in p:
            p["claimed_response_latency_sec"] = NEW_LATENCY_SEC
        r["payload_json"] = canonical_json(p)
        r["event_time_ms"] = first_event + int(NEW_LATENCY_SEC * 1000)
    # recorded_time_ms is left as it was, so the rewrite claims to be the original record.
    header = build_header(r["seq"], prev, r["stream_id"], r["record_type"], r["subject_id"],
                          r["event_time_ms"], r["recorded_time_ms"], signer.public_key_hex)
    digest = record_digest(header, r["payload_json"])
    r.update(prev_hash=prev, record_hash=digest.hex(), signer_pubkey_hex=signer.public_key_hex,
             signature_hex=signer.sign(digest).hex())
    token = tsa.stamp(digest)
    r.update(tsa_nonce=token.nonce, tsa_token_b64=base64.b64encode(token.token_der).decode("ascii"),
             tsa_gen_time_ms=token.gen_time_ms)
    prev = r["record_hash"]
    print("rewrote", r["seq"], "stamped", token.gen_time_ms, flush=True)

# Let the core itself judge the result, with the checkpoint that left the building on the night.
if os.path.exists(DB):
    os.remove(DB)
con = sqlite3.connect(DB)
con.executescript(_SCHEMA)
for r in records:
    tok = base64.b64decode(r["tsa_token_b64"]) if r.get("tsa_token_b64") else None
    con.execute(f"INSERT INTO evidence_records ({_COLUMNS}) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (r["seq"], r["stream_id"], r["record_type"], r["subject_id"], r["event_time_ms"],
                 r["recorded_time_ms"], r["payload_json"], r["prev_hash"], r["record_hash"],
                 r["signer_pubkey_hex"], r["signature_hex"], r["tsa_nonce"], tok, r["tsa_gen_time_ms"]))
con.commit()
con.close()
chain = EvidenceChain(DB, signer, tsa)
report = chain.verify([signer.public_key_hex], [original["checkpoint"]])
print("core verdict:", report["valid"], report["errors"], flush=True)
assert not report["valid"], "the rewrite was not detected"

out = dict(original)
out.update(
    note=("Variant of the ward sample rewritten after the fact by someone holding the real signing key: "
          f"the nurse's arrival changed to {NEW_LATENCY_SEC} s, later records re-linked and re-signed, and fresh "
          "FreeTSA tokens obtained. The checkpoint is the one handed out on the night."),
    generated_ms=now_ms(),
    trusted_key_fingerprint=key_fingerprint(signer.public_key_hex),
    verification_at_export={k: report[k] for k in ("valid", "errors", "records_checked", "checkpoints_checked",
                                                   "fully_time_attested")},
    records=records,
)
open(DEST, "w", encoding="utf-8").write(json.dumps(out, ensure_ascii=False, indent=1))
print("wrote", DEST)
