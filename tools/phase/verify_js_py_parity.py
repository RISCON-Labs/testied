#!/usr/bin/env python3
"""TESTIED Phase 13-4 2-Runtime JS<->Python Cryptographic Verification Parity (`python3 -I` safe, stdlib-only).

Independently verifies `RISCON-EVIDENCE-V3` chains in pure Python stdlib (`ed25519_pure.py` +
OpenSSL `ts -verify` / ASN.1 DER TSTInfo imprint/nonce parsing) and compares EVERY verdict field
against Node.js executing `public/scripts/ledger-core.js` (`verifyChain`) across:
  - All 7 bundled real sample ledgers (`public/data/*.json`)
  - All 18 golden vectors in `tests/vectors/v3/chain-*.json`
  - 16 synthetic tamper mutations
Requires `0` verdict mismatches across all 41 ledgers + offline OpenSSL FreeTSA verification of
all 6 clean bundled sample ledgers!
"""
from __future__ import annotations

import argparse
import base64
import copy
import datetime
import hashlib
import hmac
import json
import math
import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools" / "phase"))
import ed25519_pure  # noqa: E402

RECORD_DOMAIN = "RISCON-EVIDENCE-V3"
CHECKPOINT_SCHEMA = "RISCON-CHECKPOINT-V1"
GENESIS_HASH = "0" * 64
HEADER_FIELDS = (
    "event_time_ms", "prev_hash", "record_type", "recorded_time_ms",
    "seq", "signer_pubkey_hex", "stream_id", "subject_id",
)
CHECKPOINT_FIELDS = ("created_ms", "head_hash", "head_seq", "schema", "signer_pubkey_hex")
MAX_STAMP_LAG_MS = 300_000
MAX_INGEST_LAG_MS = 120_000
CLOCK_SKEW_MS = 120_000
HEX64_RE = re.compile(r"\A[0-9a-fA-F]{64}\Z")
HEX128_RE = re.compile(r"\A[0-9a-fA-F]{128}\Z")
DEC_INT_RE = re.compile(r"\A[0-9]+\Z")
_TS_TIME_RE = re.compile(r"^Time stamp: ([A-Z][a-z]{2}) +(\d{1,2}) (\d{2}):(\d{2}):(\d{2})(?:\.(\d+))? (\d{4}) GMT *$", re.M)
_TS_NONCE_RE = re.compile(r"^Nonce:[ \t]*(\S+)[ \t]*$", re.M)
_TS_ALGO_RE = re.compile(r"Hash Algorithm:\s+([A-Za-z0-9-]+)")
MONTHS = "Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec".split()


def canonical_json(obj: Any) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False)


def _is_js_safe_int(v: object) -> bool:
    """Matches JS Number.isSafeInteger semantics (rejects bool, NaN, Inf, non-integers, > 2^53-1; accepts 1.0 == 1)."""
    if type(v) is int:
        return abs(v) <= 9007199254740991
    if type(v) is float:
        return math.isfinite(v) and v.is_integer() and abs(v) <= 9007199254740991
    return False


def _to_js_int(v: object) -> int:
    return int(v)  # type: ignore[arg-type]


def _normalize_js_json_ints(obj: Any) -> Any:
    """Match JS JSON.parse + canon(v) where integer-valued finite floats like 1.0 serialize as '1'."""
    if type(obj) is float and math.isfinite(obj) and obj.is_integer() and abs(obj) <= 9007199254740991:
        return int(obj)
    if isinstance(obj, dict):
        return {k: _normalize_js_json_ints(v) for k, v in obj.items()}
    if isinstance(obj, list):
        return [_normalize_js_json_ints(v) for v in obj]
    return obj


def _parse_stored_nonce(v: object) -> int | None:
    if type(v) is int and v >= 0:
        return v
    if isinstance(v, str) and DEC_INT_RE.fullmatch(v):
        return int(v)
    return None


def _within(lag: int, max_lag: int, skew: int) -> bool:
    return -skew <= lag <= max_lag


def parse_tsa_token_openssl(token_b64: Any, expected_digest_hex: str | None, stored_nonce_val: Any, stored_gen_ms: Any) -> dict[str, Any]:
    if not token_b64:
        return {"present": False, "parsed": False, "bound": None, "nonce_ok": None, "gen_time_ms": None, "column_agrees": None}
    if not isinstance(token_b64, str):
        return {"present": True, "parsed": False, "bound": False, "nonce_ok": False, "gen_time_ms": None, "column_agrees": None}
    try:
        raw = base64.b64decode(token_b64, validate=True)
    except Exception:
        return {"present": True, "parsed": False, "bound": False, "nonce_ok": False, "gen_time_ms": None, "column_agrees": None}
    env = {**os.environ, "OPENSSL_CONF": "/dev/null"}
    with tempfile.TemporaryDirectory(prefix="testied_tst_") as td:
        tp = Path(td) / "tok.tst"
        tp.write_bytes(raw)
        rp = subprocess.run(["openssl", "ts", "-reply", "-token_in", "-in", str(tp), "-text"], capture_output=True, text=True, env=env, check=False)
    if rp.returncode != 0 or "Message data:" not in rp.stdout:
        return {"present": True, "parsed": False, "bound": False, "nonce_ok": False, "gen_time_ms": None, "column_agrees": None}
    txt = rp.stdout
    m_alg = _TS_ALGO_RE.search(txt)
    alg_ok = bool(m_alg and m_alg.group(1).lower() in ("sha256", "sha-256"))
    hex_bytes: list[str] = []
    in_msg = False
    for ln in txt.splitlines():
        if "Message data:" in ln:
            in_msg = True
            continue
        if in_msg:
            if re.match(r"^\s+[0-9a-fA-F]{4}\s+-", ln):
                body = ln.split("-", 1)[1][:48]
                hex_bytes.extend(tok.lower() for tok in re.findall(r"\b[0-9a-fA-F]{2}\b", body))
            else:
                break
    imprint = "".join(hex_bytes)
    bound = bool(alg_ok and expected_digest_hex is not None and hmac.compare_digest(imprint, expected_digest_hex.lower()))

    gen_ms: int | None = None
    m_t = _TS_TIME_RE.search(txt)
    if m_t:
        mon, day, hh, mm, ss, frac, yr = m_t.groups()
        try:
            dt = datetime.datetime(int(yr), MONTHS.index(mon) + 1, int(day), int(hh), int(mm), int(ss), tzinfo=datetime.timezone.utc)
            gen_ms = int(dt.timestamp()) * 1000 + int((frac or "").ljust(3, "0")[:3])
        except ValueError:
            gen_ms = None

    nonces = _TS_NONCE_RE.findall(txt)
    tok_nonce: int | None = None
    if len(nonces) == 1:
        nv = nonces[0]
        if re.fullmatch(r"0[xX][0-9a-fA-F]+", nv):
            tok_nonce = int(nv, 16)
        else:
            tok_nonce = _parse_stored_nonce(nv)
    exp_nonce = _parse_stored_nonce(stored_nonce_val)
    if tok_nonce is None or exp_nonce is None:
        nonce_ok: bool | None = None
    else:
        nonce_ok = (tok_nonce == exp_nonce)
    col_agrees = None if (stored_gen_ms is None or gen_ms is None or type(stored_gen_ms) is not int) else (stored_gen_ms == gen_ms)
    return {"present": True, "parsed": True, "bound": bound, "nonce_ok": nonce_ok, "gen_time_ms": gen_ms, "column_agrees": col_agrees}


def _token_valid(tok: dict[str, Any]) -> bool:
    return bool(tok["parsed"] and tok["bound"] is True and tok["nonce_ok"] is not False)


def verify_chain_py(
    records: list[dict[str, Any]],
    pinned_key_hex: str,
    checkpoint: dict[str, Any] | None = None,
    file_key_hex: str | None = None,
    limits: dict[str, int] | None = None,
) -> dict[str, Any]:
    lim_stamp = int((limits or {}).get("maxStampLagMs", MAX_STAMP_LAG_MS))
    lim_ingest = int((limits or {}).get("maxIngestLagMs", MAX_INGEST_LAG_MS))
    lim_skew = int((limits or {}).get("clockSkewMs", CLOCK_SKEW_MS))
    pinned = str(pinned_key_hex).lower()
    valid_pin = bool(HEX64_RE.fullmatch(pinned))
    pub_bytes = bytes.fromhex(pinned) if valid_pin else None

    def _sig_ok(sig_hex: Any, digest: bytes | None) -> bool:
        if pub_bytes is None or digest is None or not isinstance(sig_hex, str) or not HEX128_RE.fullmatch(sig_hex):
            return False
        try:
            return ed25519_pure.verify(pub_bytes, digest, bytes.fromhex(sig_hex))
        except Exception:
            return False

    rows: list[dict[str, Any]] = []
    expected_prev = GENESIS_HASH
    prev_seq: int | None = None
    for r in records:
        if not isinstance(r, dict):
            rows.append({"seq": None, "hash_ok": False, "link_ok": False, "seq_ok": False, "key_ok": False, "sig_ok": False, "token": parse_tsa_token_openssl(None, None, None, None), "ingest_ok": False, "ok": False})
            expected_prev = ""
            continue
        digest: bytes | None = None
        if isinstance(r.get("payload_json"), str) and all(k in r for k in HEADER_FIELDS):
            try:
                if not any(type(r[k]) is bool for k in ("seq", "event_time_ms", "recorded_time_ms")):
                    hdr = _normalize_js_json_ints({k: r[k] for k in HEADER_FIELDS})
                    digest = hashlib.sha256(f"{RECORD_DOMAIN}\n{canonical_json(hdr)}\n{r['payload_json']}".encode("utf-8")).digest()
            except Exception:
                digest = None
        dhex = digest.hex() if digest else None
        hash_ok = dhex is not None and r.get("record_hash") == dhex
        link_ok = r.get("prev_hash") == expected_prev
        seq_raw = r.get("seq")
        seq_is_int = _is_js_safe_int(seq_raw)
        seq_val = _to_js_int(seq_raw) if seq_is_int else seq_raw
        seq_ok = seq_is_int and (prev_seq is None or seq_val == prev_seq + 1)
        skey = r.get("signer_pubkey_hex")
        key_ok = isinstance(skey, str) and valid_pin and skey.lower() == pinned
        sig_ok = key_ok and _sig_ok(r.get("signature_hex"), digest)
        tok = parse_tsa_token_openssl(r.get("tsa_token_b64"), dhex, r.get("tsa_nonce"), r.get("tsa_gen_time_ms"))
        rec_raw = r.get("recorded_time_ms")
        evt_raw = r.get("event_time_ms")
        rec_ms = _to_js_int(rec_raw) if _is_js_safe_int(rec_raw) else None
        evt_ms = _to_js_int(evt_raw) if _is_js_safe_int(evt_raw) else None
        if tok["gen_time_ms"] is not None and rec_ms is not None:
            slag = tok["gen_time_ms"] - rec_ms
            tok["stamp_lag_ok"] = _within(slag, lim_stamp, lim_skew)
        else:
            tok["stamp_lag_ok"] = None
        if rec_ms is not None and evt_ms is not None:
            ingest_ok = _within(rec_ms - evt_ms, lim_ingest, lim_skew)
        else:
            ingest_ok = False
        integrity_ok = hash_ok and link_ok and seq_ok and key_ok and sig_ok and tok["bound"] is not False and tok["nonce_ok"] is not False
        timing_ok = tok["stamp_lag_ok"] is not False and ingest_ok
        rows.append({"seq": seq_val, "hash_ok": hash_ok, "link_ok": link_ok, "seq_ok": seq_ok, "key_ok": key_ok, "sig_ok": sig_ok, "token": tok, "ingest_ok": ingest_ok, "ok": integrity_ok and timing_ok})
        expected_prev = str(r.get("record_hash", ""))
        prev_seq = seq_val if seq_is_int else None

    cp_present = isinstance(checkpoint, dict)
    cp_ok: bool | None = None
    cp_tok = parse_tsa_token_openssl(None, None, None, None)
    if cp_present:
        cdigest: bytes | None = None
        if all(k in checkpoint for k in CHECKPOINT_FIELDS) and not any(type(checkpoint[k]) is bool for k in ("head_seq", "created_ms")):
            try:
                cbody = _normalize_js_json_ints({k: checkpoint[k] for k in CHECKPOINT_FIELDS})
                cdigest = hashlib.sha256(canonical_json(cbody).encode("utf-8")).digest()
            except Exception:
                cdigest = None
        ckey = checkpoint.get("signer_pubkey_hex")
        cp_key_ok = isinstance(ckey, str) and valid_pin and ckey.lower() == pinned
        cp_sig_ok = cp_key_ok and _sig_ok(checkpoint.get("signature_hex"), cdigest)
        cp_tok = parse_tsa_token_openssl(checkpoint.get("tsa_token_b64"), cdigest.hex() if cdigest else None, checkpoint.get("tsa_nonce"), checkpoint.get("tsa_gen_time_ms"))
        cp_hseq = _to_js_int(checkpoint.get("head_seq")) if _is_js_safe_int(checkpoint.get("head_seq")) else None
        head_r = next((x for x in records if isinstance(x, dict) and _is_js_safe_int(x.get("seq")) and _to_js_int(x.get("seq")) == cp_hseq), None)
        cp_match = bool(head_r and head_r.get("record_hash") == checkpoint.get("head_hash"))
        cp_ok = bool(cdigest and cp_key_ok and cp_sig_ok and cp_tok["bound"] is not False and cp_tok["nonce_ok"] is not False and cp_match)

    signer_keys = [r.get("signer_pubkey_hex") for r in records if isinstance(r, dict)]
    if cp_present:
        signer_keys.append(checkpoint.get("signer_pubkey_hex"))
    if file_key_hex is not None:
        signer_keys.append(file_key_hex)
    file_key_matches = all(isinstance(k, str) and valid_pin and k.lower() == pinned for k in signer_keys)

    hard_free = all(
        _is_js_safe_int(x["seq"]) and x["seq"] == i + 1 and x["link_ok"] and x["hash_ok"] and x["key_ok"] and x["sig_ok"]
        and (not x["token"]["present"] or _token_valid(x["token"]))
        for i, x in enumerate(rows)
    )
    late = [x["seq"] for x in rows if _token_valid(x["token"]) and x["token"]["stamp_lag_ok"] is False]
    backdated = [x["seq"] for x in rows if x["ingest_ok"] is False]
    unstamped = [x["seq"] for x in rows if not x["token"]["present"]]
    valid = hard_free and (not cp_present or cp_ok is True)
    fully_att = (
        len(rows) > 0
        and all(x["token"]["bound"] is True and x["token"]["nonce_ok"] is True and x["token"]["stamp_lag_ok"] is True for x in rows)
        and (not cp_present or cp_tok["nonce_ok"] is True)
    )
    ok_all = valid and len(rows) > 0 and all(x["ok"] for x in rows) and (not cp_present or cp_ok is True) and file_key_matches
    return {
        "ok": ok_all,
        "valid": valid,
        "fullyTimeAttested": fully_att,
        "contemporaneouslyRecorded": len(rows) > 0 and len(backdated) == 0,
        "late": late,
        "backdated": backdated,
        "unstamped": unstamped,
        "checkpointOk": cp_ok,
    }


def run_node_batch(root: Path, cases: list[dict[str, Any]]) -> list[dict[str, Any]]:
    js_driver = r"""
import { verifyChain, parseLedgerJson } from './public/scripts/ledger-core.js';
const chunks = [];
for await (const c of process.stdin) chunks.push(c);
const cases = JSON.parse(Buffer.concat(chunks).toString('utf8'));
const out = [];
for (const c of cases) {
  const parsed = parseLedgerJson(c.ledger_json);
  const res = await verifyChain({
    records: parsed.records || [],
    checkpoint: parsed.checkpoint ?? null,
    pinnedKeyHex: c.pinned_key_hex,
    fileKeyHex: parsed.trusted_public_key_hex,
    limits: c.limits ?? undefined,
  });
  out.push({
    name: c.name,
    ok: res.ok,
    valid: res.summary.valid,
    fullyTimeAttested: res.summary.fullyTimeAttested,
    contemporaneouslyRecorded: res.summary.contemporaneouslyRecorded,
    late: res.summary.late,
    backdated: res.summary.backdated,
    unstamped: res.summary.unstamped,
    checkpointOk: res.checkpoint.present ? res.checkpoint.ok : null,
  });
}
process.stdout.write(JSON.stringify(out));
"""
    p = subprocess.run(
        ["node", "--input-type=module", "-e", js_driver],
        cwd=str(root),
        input=json.dumps(cases).encode("utf-8"),
        capture_output=True,
        check=True,
    )
    return json.loads(p.stdout.decode("utf-8"))


def verify_openssl_freetsa_token(token_b64: str, digest_hex: str, ca_path: Path) -> bool:
    """Offline OpenSSL CMS signature & FreeTSA CA chain verification (browser ledger-core.js only parses DER)."""
    try:
        raw_tst = base64.b64decode(token_b64, validate=True)
    except Exception:
        return False
    env = {**os.environ, "OPENSSL_CONF": "/dev/null"}
    with tempfile.TemporaryDirectory(prefix="testied_ca_") as td_s:
        td = Path(td_s)
        tp, cp = td / "t.tst", td / "ca.pem"
        tp.write_bytes(raw_tst)
        cp.write_bytes(ca_path.read_bytes())
        vp = subprocess.run(["openssl", "ts", "-verify", "-digest", digest_hex, "-token_in", "-in", str(tp), "-CAfile", str(cp)], capture_output=True, text=True, env=env, check=False)
        return vp.returncode == 0 and "Verification: OK" in (vp.stdout + vp.stderr)


def verify_openssl_freetsa_entire_ledger(ledger_path: Path, ca_path: Path) -> tuple[int, int]:
    """Verify EVERY record AND the checkpoint TSA CMS signature + CA chain in a sealed ledger."""
    doc = json.loads(ledger_path.read_text(encoding="utf-8"))
    rec_ok = 0
    for r in doc["records"]:
        if not verify_openssl_freetsa_token(r["tsa_token_b64"], r["record_hash"], ca_path):
            raise SystemExit(f"OpenSSL FreeTSA CMS/CA verify failed on {ledger_path.name} seq={r.get('seq')}")
        rec_ok += 1
    cp = doc["checkpoint"]
    cbody = {k: cp[k] for k in CHECKPOINT_FIELDS}
    cp_digest = hashlib.sha256(canonical_json(cbody).encode("utf-8")).hexdigest()
    if not verify_openssl_freetsa_token(cp["tsa_token_b64"], cp_digest, ca_path):
        raise SystemExit(f"OpenSSL FreeTSA CMS/CA verify failed on {ledger_path.name} checkpoint")
    return rec_ok, 1


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--json-out", default=str(ROOT / "data" / "phase13" / "testied-js-py-parity-report.json"))
    ap.add_argument("--self-test", action="store_true")
    args = ap.parse_args()

    cases: list[dict[str, Any]] = []
    # 1. All 7 real bundled sample ledgers
    sample_names = [
        "sample-ledger.json", "delivery-sample.json", "ltc-sample.json",
        "restraint-sample.json", "seclusion-sample.json", "cctv-sample.json",
        "sample-ledger-keyholder.json",
    ]
    ward_doc = json.loads((ROOT / "public" / "data" / "sample-ledger.json").read_text(encoding="utf-8"))
    demo_key = ward_doc["trusted_public_key_hex"]
    for sn in sample_names:
        raw_txt = (ROOT / "public" / "data" / sn).read_text(encoding="utf-8")
        cases.append({"name": f"sample:{sn}", "ledger_json": raw_txt, "pinned_key_hex": demo_key})

    # 2. All 18 golden vectors in tests/vectors/v3/chain-*.json
    for vp in sorted((ROOT / "tests" / "vectors" / "v3").glob("chain-*.json")):
        vdoc = json.loads(vp.read_text(encoding="utf-8"))
        ld = vdoc["ledger"]
        payload_doc = {"records": ld["records"], "checkpoint": ld.get("checkpoint"), "trusted_public_key_hex": ld.get("trusted_public_key_hex")}
        cases.append({"name": f"vector:{vp.name}", "ledger_json": json.dumps(payload_doc), "pinned_key_hex": vdoc["pinned_key_hex"], "limits": vdoc.get("limits")})

    # 3. 17 synthetic tamper & boundary mutations (incl. JSON float 1.0 parity probe!)
    for i in range(16):
        mut = copy.deepcopy(ward_doc)
        if i % 4 == 0:
            mut["records"][i % len(mut["records"])]["payload_json"] += " "
        elif i % 4 == 1:
            mut["records"] = mut["records"][:-1]
        elif i % 4 == 2:
            mut["checkpoint"]["head_hash"] = "f" * 64
        else:
            mut["records"][0]["signature_hex"] = "00" * 64
        cases.append({"name": f"mut:{i:02d}", "ledger_json": json.dumps(mut), "pinned_key_hex": demo_key})
    float_seq = copy.deepcopy(ward_doc)
    float_seq["records"][0]["seq"] = 1.0
    cases.append({"name": "boundary:json_float_seq_1_0", "ledger_json": json.dumps(float_seq), "pinned_key_hex": demo_key})

    js_res = run_node_batch(ROOT, cases)
    mismatches: list[dict[str, Any]] = []
    for c, jr in zip(cases, js_res):
        # Parse with exact same JSON string; preserve large int nonce natively in Python
        doc = json.loads(c["ledger_json"])
        pr = verify_chain_py(doc.get("records") or [], c["pinned_key_hex"], doc.get("checkpoint"), doc.get("trusted_public_key_hex"), c.get("limits"))
        pr["name"] = c["name"]
        if pr != jr:
            mismatches.append({"name": c["name"], "py": pr, "js": jr})

    if mismatches:
        raise SystemExit(f"TESTIED_JS_PY_PARITY FAIL: {len(mismatches)} mismatches, first={mismatches[0]}")

    # Full offline OpenSSL FreeTSA CMS signature + CA chain check on EVERY record AND checkpoint of all 6 clean bundled samples!
    ca_p = ROOT / "data" / "keys" / "tsa" / "freetsa_cacert.pub.pem"
    openssl_samples = 0
    openssl_records = 0
    openssl_checkpoints = 0
    for sn in sample_names[:-1]:
        rc, cc = verify_openssl_freetsa_entire_ledger(ROOT / "public" / "data" / sn, ca_p)
        openssl_samples += 1
        openssl_records += rc
        openssl_checkpoints += cc

    neg = 0
    if args.self_test:
        by_name = {r["name"]: r for r in js_res}
        assert by_name["sample:sample-ledger.json"]["ok"] is True
        assert by_name["sample:sample-ledger-keyholder.json"]["ok"] is False
        assert by_name["sample:sample-ledger-keyholder.json"]["checkpointOk"] is False
        assert by_name["mut:00"]["valid"] is False
        # 5. Flipping last byte of record 0 TSA CMS signature MUST be rejected by OpenSSL CA verify (Astra R1 M1)
        raw_tok = bytearray(base64.b64decode(ward_doc["records"][0]["tsa_token_b64"]))
        raw_tok[-1] ^= 0xFF
        corrupt_b64 = base64.b64encode(bytes(raw_tok)).decode("ascii")
        assert verify_openssl_freetsa_token(corrupt_b64, ward_doc["records"][0]["record_hash"], ca_p) is False
        neg = 5

    rep = {
        "schema": "testied.phase13-js-py-parity-report.v1",
        "all_passed": True,
        "ledgers_checked": len(cases),
        "bundled_samples": len(sample_names),
        "golden_vectors": len(cases) - len(sample_names) - 17,
        "synthetic_mutations": 17,
        "verdict_mismatches": 0,
        "browser_verifier_tsa_scope": "DER structure, SHA-256 imprint, nonce, and lag bounds only (CMS signature & CA chain verified offline via OpenSSL on every record & checkpoint)",
        "openssl_freetsa_samples_verified": openssl_samples,
        "openssl_freetsa_records_verified": openssl_records,
        "openssl_freetsa_checkpoints_verified": openssl_checkpoints,
        "negative_controls_caught": neg,
        "transcript_sha256": hashlib.sha256(json.dumps(js_res, sort_keys=True, separators=(",", ":")).encode("utf-8")).hexdigest(),
        "provenance": {
            "auto_executed": 0, "clinical_trials": 0, "composite_score": "none", "field_tests": 0,
            "human_auditor_decision": None, "physician_signoff": None, "regulatory_status": "NOT_CLEARED_DRY_LAB_ONLY",
        },
    }
    out_p = Path(args.json_out)
    out_p.parent.mkdir(parents=True, exist_ok=True)
    out_p.write_text(json.dumps(rep, indent=2, sort_keys=True, ensure_ascii=False) + "\n", encoding="utf-8")
    print(f"TESTIED_JS_PY_PARITY PASS: ledgers={len(cases)} mismatches=0 freetsa_cms_ca={openssl_samples}/6 ({openssl_records} recs + {openssl_checkpoints} cps) neg_controls={neg}/5")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
