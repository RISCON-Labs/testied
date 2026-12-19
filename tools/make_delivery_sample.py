"""Seal a synthetic delivery-room case in real time (about 34 minutes) with the production
obstetric module, the public demo key and FreeTSA tokens, then export it for the site.

Timeline (minutes from start): CTG every minute 0-10; monitoring pause 10-16 (sealed as a gap);
CTG 16-20 with decelerations; emergency caesarean decided at 20; consent at 21; anaesthesia-depth
EEG output every minute 24-32; delivery at 33. All clinical data are synthetic."""
import base64, json, math, os, random, sqlite3, sys, time
if os.environ.get("TESTIED_CORE_DIR"): sys.path.insert(0, os.environ["TESTIED_CORE_DIR"])
from evidence_seal import (EvidenceChain, FileKeySigner, HttpTimestampTransport, TimestampAuthority,
                           TimestampVerifier, key_fingerprint, now_ms)
from obstetric_evidence_service import ObstetricEvidenceService

HERE = os.path.expanduser("~/.riscon/testied")
KEY, DB = f"{HERE}/demo-signing.pem", f"{HERE}/ledgers/delivery-sample.sqlite3"
OUT = str(Path(__file__).resolve().parent.parent / "public" / "data" / "delivery-sample.json")
if os.path.exists(DB):
    os.remove(DB)
signer = FileKeySigner(KEY, b"testied-public-demo") if os.path.exists(KEY) else None
if signer is None:
    raise SystemExit("demo key missing")
tsa = TimestampAuthority(HttpTimestampTransport("https://freetsa.org/tsr", timeout_sec=20),
                         TimestampVerifier(f"{HERE}/freetsa-cacert.pem"))
chain = EvidenceChain(DB, signer, tsa)
ob = ObstetricEvidenceService(chain, gap_threshold_sec=120)
CASE, LDR, OR = "OB-SAMPLE-0001", "LDR-2 (synthetic)", "OR-1 (synthetic)"
rng = random.Random(20261109)
HZ, N = 4.0, 240

def ctg(minute, decel):
    fhr, uc = [], []
    for i in range(N):
        t = minute * 60 + i / HZ
        contraction = max(0.0, math.sin(2 * math.pi * (t % 180) / 180)) ** 3
        base = 142 + 4 * math.sin(t / 37) + rng.gauss(0, 2.2)
        if decel:
            lag = max(0.0, math.sin(2 * math.pi * ((t - 30) % 180) / 180)) ** 2
            base -= 38 * lag + (6 if minute >= 19 else 0)
        fhr.append(int(round(base)) if rng.random() > 0.01 else None)
        uc.append(int(round(8 + 62 * contraction + rng.gauss(0, 1.5))))
    return fhr, uc

start = now_ms()
def at(minute):
    target = start + int(minute * 60_000)
    while now_ms() < target:
        time.sleep(min(1.0, (target - now_ms()) / 1000))
    return now_ms()

for m in range(0, 10):
    end = at(m + 1)
    f, u = ctg(m, False)
    ob.record_ctg_segment(CASE, LDR, "Sample fetal monitor (synthetic)", "SYN-CTG-0002", end - 60_000, end, HZ, f, u)
    print("ctg", m, flush=True)
for m in range(16, 20):
    end = at(m + 1)
    f, u = ctg(m, True)
    ob.record_ctg_segment(CASE, LDR, "Sample fetal monitor (synthetic)", "SYN-CTG-0002", end - 60_000, end, HZ, f, u)
    print("ctg", m, flush=True)
ob.record_clinical_decision(CASE, LDR, at(20.2), "EMERGENCY_CAESAREAN", "OB-ATTENDING-SYN-1",
                            "Recurrent decelerations with reduced variability (as entered by the clinician)")
print("decision", flush=True)
ob.record_consent(CASE, LDR, at(21.3), explained_by="OB-ATTENDING-SYN-1",
                  explained_items=["indication", "anaesthesia", "risks to mother and baby", "alternatives"],
                  signer_name="Patient (synthetic)", signer_relation="PATIENT", signed_time_ms=now_ms(),
                  consent_document_sha256="5f1a3c0e9b7d2a4f6c8e0b1d3f5a7c9e1b3d5f7a9c1e3b5d7f9a1c3e5b7d9f1a")
print("consent", flush=True)
for i, m in enumerate(range(24, 33)):
    ob.record_external_device_output(CASE, OR, "ANESTHESIA_DEPTH_EEG", "Sample anaesthesia EEG monitor (synthetic)",
                                     "SYN-EEG-0007", "Declared by vendor as a cleared anaesthesia-depth monitor (synthetic example)",
                                     at(m), {"index": [62, 51, 46, 44, 47, 45, 43, 46, 48][i], "signal_quality": 90 + i % 5,
                                             "suppression_ratio": 0})
    print("eeg", m, flush=True)
ob.record_delivery(CASE, OR, at(33), "CAESAREAN", "RN-SYN-3")
print("delivery", flush=True)
checkpoint = chain.create_checkpoint()
report = chain.verify([signer.public_key_hex], [checkpoint])
print("verify:", report["valid"], report["errors"][:3], "attested:", report["fully_time_attested"], flush=True)
cols = ("seq stream_id record_type subject_id event_time_ms recorded_time_ms payload_json prev_hash record_hash "
        "signer_pubkey_hex signature_hex tsa_nonce tsa_token tsa_gen_time_ms").split()
con = sqlite3.connect(DB)
rows = [dict(zip(cols, r)) for r in con.execute(f"SELECT {', '.join(cols)} FROM evidence_records ORDER BY seq")]
con.close()
for r in rows:
    tok = r.pop("tsa_token")
    r["tsa_token_b64"] = base64.b64encode(bytes(tok)).decode("ascii") if tok is not None else None
json.dump({
    "format": "riscon-evidence-v3-export", "record_domain": "RISCON-EVIDENCE-V3", "synthetic_case": True,
    "note": "Synthetic delivery-room case sealed in real time with the production obstetric module, the public demo key and FreeTSA tokens.",
    "generated_ms": now_ms(), "trusted_public_key_hex": signer.public_key_hex,
    "trusted_key_fingerprint": key_fingerprint(signer.public_key_hex),
    "tsa": {"name": "FreeTSA", "url": "https://freetsa.org/tsr", "ca_url": "https://freetsa.org/files/cacert.pem"},
    "verification_at_export": {k: report[k] for k in ("valid", "errors", "records_checked", "checkpoints_checked", "fully_time_attested")},
    "checkpoint": checkpoint, "records": rows,
}, open(OUT, "w", encoding="utf-8"), ensure_ascii=False, separators=(",", ":"))
print("wrote", OUT, len(rows), "records", flush=True)
