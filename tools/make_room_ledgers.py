"""Seal the sample ledgers for the multi-bed ward and the observation room with the real sealing
code, the public demo key and FreeTSA tokens. The incidents are synthetic; the cryptography is
real. Records are written as events happen, so the run takes as long as the incident does
(about 3 minutes for "ltc", about 33 minutes for "restraint").

Usage: python3 tools/make_room_ledgers.py ltc|restraint
"""
import base64
import hashlib
import json
import os
import sqlite3
from pathlib import Path
import sys
import time

if os.environ.get("TESTIED_CORE_DIR"): sys.path.insert(0, os.environ["TESTIED_CORE_DIR"])
from evidence_seal import (EvidenceChain, FileKeySigner, HttpTimestampTransport, TimestampAuthority,  # noqa: E402
                           TimestampVerifier, key_fingerprint, now_ms)
from care_evidence_ledger_service import CareEvidenceLedgerService, RestraintOrder  # noqa: E402

which = sys.argv[1]
assert which in ("ltc", "restraint")
HERE = os.path.expanduser("~/.riscon/testied")
KEY, DB = f"{HERE}/demo-signing.pem", f"{HERE}/ledgers/{which}.sqlite3"
os.makedirs(os.path.dirname(DB), exist_ok=True)
if os.path.exists(DB):
    os.remove(DB)
signer = FileKeySigner(KEY, b"testied-public-demo")  # the published demo key; never create a new one here
tsa = TimestampAuthority(HttpTimestampTransport("https://freetsa.org/tsr", timeout_sec=20),
                         TimestampVerifier(f"{HERE}/freetsa-cacert.pem"))
chain = EvidenceChain(DB, signer, tsa)
svc = CareEvidenceLedgerService(chain)


def show(r):
    print(r.get("seq"), r.get("time_attestation"), flush=True)


if which == "ltc":
    inc, bed = "INC-SAMPLE-0002", "LTC-2 ROOM-405 BED-C"
    show(svc.record_shift_handover(inc, bed, now_ms(), "NIGHT", "CG-SYN-11", "CG-SYN-12", "RN-SYN-21", "1:4",
                                   assigned_bed_ids=["LTC-2 ROOM-405 BED-A", "LTC-2 ROOM-405 BED-B",
                                                     "LTC-2 ROOM-405 BED-C", "LTC-2 ROOM-405 BED-D"],
                                   note="Night shift handover; the incoming caregiver takes beds A to D of Room 405 (synthetic)."))
    time.sleep(20)
    t1 = now_ms()
    show(svc.record_sensor_event(inc, bed, "Sample bed-exit sensor pad (synthetic)", "SYN-PAD-0405C", "BED_EXIT_DETECTED", t1,
                                 {"zone": "FLOOR_PAD_RIGHT", "vendor_confidence": 0.93}))
    time.sleep(38)
    show(svc.record_staff_response(inc, bed, "CG-SYN-12", "Caregiver", t1 + 38_000, "NFC_BADGE:SYN-1C2",
                                   ["Found the patient seated on the floor beside the bed",
                                    "Did not lift the patient; pressed the nurse call", "Stayed with the patient"],
                                   "Seated on the floor beside the bed; nurse called"))
    time.sleep(64)
    show(svc.record_staff_response(inc, bed, "RN-SYN-21", "Registered nurse", t1 + 102_000, "NFC_BADGE:SYN-2R1",
                                   ["Checked for injury before moving the patient",
                                    "Helped the patient back to bed with the caregiver",
                                    "Lowered the bed and re-armed the bed-exit pad"],
                                   "No visible injury; physician informed for review"))
    time.sleep(20)
    show(svc.record_guardian_notification(inc, bed, now_ms(), "Messaging app (synthetic)", "010-****-0002",
                                          "Bed exit at night; found seated on the floor; caregiver in 38 s, nurse in 1 min 42 s; "
                                          "no visible injury; physician informed.", "SYN-RECEIPT-0002"))
else:
    inc, bed = "INC-SAMPLE-0003", "OBS-1 BED-1"
    consent_text = b"Synthetic restraint consent form for INC-SAMPLE-0003 (not a real document)."
    t0 = now_ms()
    order = RestraintOrder(
        physician_name="MD-SYN-5", order_id="ORD-SYN-0003",
        reason="Pulled out the feeding tube twice; alternatives did not prevent it",
        method="Soft padded wrist restraint", body_site="Both wrists", restraint_type="Wrist restraint",
        explaining_clinician_name="MD-SYN-5", consent_signer_name="Guardian (synthetic)", consent_signer_relation="Daughter",
        guardian_consent_reason="Patient could not understand the explanation at the time",
        consent_signed_time_ms=t0 - 60_000, consent_document_sha256=hashlib.sha256(consent_text).hexdigest(),
        quick_release_possible=True)
    show(svc.record_restraint_decision(inc, bed, t0, True,
                                       ["Mittens", "Caregiver at the bedside", "Tube secured with a holder"], order=order))
    time.sleep(15 * 60)
    show(svc.record_restraint_observation(inc, bed, now_ms(), "RN-SYN-31",
                                          {"circulation": "Hands warm; capillary refill under 2 seconds",
                                           "skin": "No redness under the straps", "position": "Repositioned; comfortable"},
                                          True))
    time.sleep(15 * 60)
    show(svc.record_restraint_observation(inc, bed, now_ms(), "RN-SYN-31",
                                          {"circulation": "Hands warm; capillary refill under 2 seconds",
                                           "skin": "No redness under the straps", "position": "Resting"},
                                          False, reassessment_note="Physician stopped tube feeding; restraint no longer needed."))
    time.sleep(60)
    show(svc.record_restraint_release(inc, bed, now_ms(), "RN-SYN-31", "REASON_RESOLVED"))
    time.sleep(90)
    show(svc.record_guardian_notification(inc, bed, now_ms(), "Messaging app (synthetic)", "010-****-0003",
                                          "Wrist restraint used for 31 minutes under order ORD-SYN-0003; observed every 15 minutes; "
                                          "released when no longer needed.", "SYN-RECEIPT-0003"))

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
dest = str(Path(__file__).resolve().parent.parent / "public" / "data" / f"{which}-sample.json")
open(dest, "w", encoding="utf-8").write(json.dumps(out, ensure_ascii=False, indent=1))
print("wrote", dest, len(rows), "records", flush=True)
