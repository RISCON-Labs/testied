"""Build the site's sample ledger with the real sealing code, a demo key and FreeTSA tokens.
The incident is synthetic; the cryptography is real. Records are written as events happen."""
import base64, json, os, sqlite3, sys, time
if os.environ.get("TESTIED_CORE_DIR"): sys.path.insert(0, os.environ["TESTIED_CORE_DIR"])
from evidence_seal import (EvidenceChain, FileKeySigner, HttpTimestampTransport, TimestampAuthority,
                           TimestampVerifier, key_fingerprint, now_ms)
from care_evidence_ledger_service import CareEvidenceLedgerService
HERE = os.path.expanduser("~/.riscon/testied")
KEY, DB = f"{HERE}/demo-signing.pem", f"{HERE}/ledgers/sample.sqlite3"
if os.path.exists(DB):
    os.remove(DB)
# Reuse the published demo key so the key printed on the site stays valid.
signer = (FileKeySigner(KEY, b"testied-public-demo") if os.path.exists(KEY)
          else FileKeySigner.create(KEY, b"testied-public-demo"))
ca = f"{HERE}/freetsa-cacert.pem"
tsa = TimestampAuthority(HttpTimestampTransport("https://freetsa.org/tsr", timeout_sec=20), TimestampVerifier(ca))
chain = EvidenceChain(DB, signer, tsa)
svc = CareEvidenceLedgerService(chain)
inc, bed = "INC-SAMPLE-0001", "WARD-3 BED-302B"
t0 = now_ms()
print(svc.record_sensor_event(inc, bed, "Sample bed-exit radar (synthetic)", "SYN-RADAR-0001", "BED_EXIT_DETECTED", t0,
                              {"zone": "BED_EDGE_LEFT", "distance_m": 0.11, "vendor_confidence": 0.96})["time_attestation"], flush=True)
time.sleep(19.4)
print(svc.record_staff_response(inc, bed, "RN-SAMPLE-07", "Registered nurse", t0 + 19_400, "NFC_BADGE:SYN-04A9",
                                ["Supported patient at bedside", "Lowered bed to lowest height", "Escorted to restroom"],
                                "No fall, no injury")["time_attestation"], flush=True)
time.sleep(25)
print(svc.record_restraint_decision(inc, bed, now_ms(), False,
                                    ["Bed lowered", "Night rounding every 30 minutes", "Restroom assistance offered"],
                                    note="Restraint not used; alternatives effective.")["time_attestation"], flush=True)
time.sleep(15)
print(svc.record_guardian_notification(inc, bed, now_ms(), "Messaging app (synthetic)", "010-****-0000",
                                       "Bed exit at night detected; nurse at bedside in 19.4 s; no fall; no restraint used.",
                                       "SYN-RECEIPT-0001")["time_attestation"], flush=True)
checkpoint = chain.create_checkpoint()
report = chain.verify([signer.public_key_hex], [checkpoint])
print("verify:", report["valid"], report["errors"], "attested:", report["fully_time_attested"], flush=True)
cols = ("seq stream_id record_type subject_id event_time_ms recorded_time_ms payload_json prev_hash record_hash "
        "signer_pubkey_hex signature_hex tsa_nonce tsa_token tsa_gen_time_ms").split()
con = sqlite3.connect(DB)
rows = [dict(zip(cols, r)) for r in con.execute(f"SELECT {', '.join(cols)} FROM evidence_records ORDER BY seq")]
con.close()
for r in rows:
    tok = r.pop("tsa_token")
    r["tsa_token_b64"] = base64.b64encode(bytes(tok)).decode("ascii") if tok is not None else None
out = {
    "format": "riscon-evidence-v3-export",
    "record_domain": "RISCON-EVIDENCE-V3",
    "synthetic_incident": True,
    "note": "Synthetic incident sealed with the production sealing code, a public demo key and FreeTSA RFC 3161 tokens.",
    "generated_ms": now_ms(),
    "trusted_public_key_hex": signer.public_key_hex,
    "trusted_key_fingerprint": key_fingerprint(signer.public_key_hex),
    "tsa": {"name": "FreeTSA", "url": "https://freetsa.org/tsr", "ca_url": "https://freetsa.org/files/cacert.pem"},
    "verification_at_export": {k: report[k] for k in ("valid", "errors", "records_checked", "checkpoints_checked", "fully_time_attested")},
    "checkpoint": checkpoint,
    "records": rows,
}
dest = str(Path(__file__).resolve().parent.parent / "public" / "data" / "sample-ledger.json")
open(dest, "w", encoding="utf-8").write(json.dumps(out, ensure_ascii=False, indent=1))
print("wrote", dest, len(rows), "records", flush=True)
