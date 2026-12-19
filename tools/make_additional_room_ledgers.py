"""Seal one synthetic psychiatric seclusion or operating-room CCTV demonstration.

    uv run --python 3.11 --with cryptography --with asn1crypto \
        python -B tools/make_additional_room_ledgers.py seclusion
    uv run --python 3.11 --with cryptography --with asn1crypto \
        python -B tools/make_additional_room_ledgers.py cctv

Seclusion runs for about four minutes. CCTV replays the synthetic MP4's running
time and requires ffprobe. FreeTSA receives RFC 3161 hash imprints. The site's
export is replaced only after the records and checkpoint verify.
"""
import argparse
import base64
import hashlib
import json
import subprocess
import os
import sys
import tempfile
import time
from decimal import Decimal
from pathlib import Path

if os.environ.get("TESTIED_CORE_DIR"): sys.path.insert(0, os.environ["TESTIED_CORE_DIR"])
from care_evidence_ledger_service import CareEvidenceLedgerService
from evidence_seal import (
    EvidenceChain,
    FileKeySigner,
    HttpTimestampTransport,
    TimestampAuthority,
    TimestampVerifier,
    key_fingerprint,
    now_ms,
)

SITE = Path(__file__).resolve().parents[1]
DEMO = Path.home() / ".riscon" / "testied"
TSA_URL = "https://freetsa.org/tsr"
TSA_CA_URL = "https://freetsa.org/files/cacert.pem"
CLIP = SITE / "public" / "media" / "or-cctv-sample.mp4"


def record(service, incident, room, kind, event_ms, payload):
    entry = service._seal(
        incident, kind, room, event_ms, {
            **payload,
            "synthetic": True,
            "timeline_source": "synthetic_replay",
        },
    )
    print(entry["seq"], kind, entry["time_attestation"], flush=True)
    if entry["time_attestation"] != "stamped":
        raise RuntimeError(f"FreeTSA did not stamp record {entry['seq']}")


def wait_until(deadline):
    time.sleep(max(0, deadline - time.monotonic()))


def make_seclusion(service):
    incident, room = "INC-SYN-SEC-01", "SEC-1"
    start_clock = time.monotonic()
    order = {
        "order_id": "ORDER-SYN-SEC-01",
        "reason": "Immediate safety concern documented in the synthetic chart after de-escalation was attempted.",
        "content": "Temporary seclusion in room SEC-1 under a psychiatrist's order.",
        "diagnosis": "Acute stress reaction (synthetic chart entry)",
        "symptoms": "Marked distress documented in the synthetic chart",
        "ordered_by": "PSY-SYN-01",
        "ordered_by_role": "Psychiatrist",
    }
    record(service, incident, room, "SECLUSION_ORDER", now_ms(), order)

    wait_until(start_clock + 25)
    started_at = now_ms()
    start = {
        "started_at_ms": started_at,
        "order_id": order["order_id"],
        "performed_by": "RN-SYN-21",
    }
    record(service, incident, room, "SECLUSION_START", started_at, start)

    wait_until(start_clock + 85)
    record(service, incident, room, "SECLUSION_OBSERVATION", now_ms(), {
        "observed_by": "RN-SYN-21",
        "observation": "Staff contact and reassessment documented in the synthetic chart.",
    })

    wait_until(start_clock + 210)
    ended_at = now_ms()
    end = {
        "started_at_ms": started_at,
        "ended_at_ms": ended_at,
        "duration_ms": ended_at - started_at,
        "ended_by": "RN-SYN-21",
        "outcome": "Seclusion ended after reassessment in the synthetic case.",
    }
    # Article 51 chart items are spread over the order, start and end records.
    # Missing items stay visible in the signed closing payload.
    chart = {**order, **start, **end}
    required = (
        "reason", "content", "diagnosis", "symptoms", "started_at_ms",
        "ended_at_ms", "ordered_by", "performed_by",
    )
    end["compliance_gaps"] = [field for field in required if not chart.get(field)]
    record(service, incident, room, "SECLUSION_END", ended_at, end)

    wait_until(start_clock + 235)
    record(service, incident, room, "GUARDIAN_NOTIFICATION", now_ms(), {
        "notified_by": "RN-SYN-21",
        "recipient_id": "GUARDIAN-SYN-SEC-01",
        "notification": "Notification recorded after the simulated case closed.",
    })


def clip_fields():
    contents = CLIP.read_bytes()
    probe = subprocess.run(
        [
            "ffprobe", "-v", "error",
            "-show_entries", "format=format_name,duration:stream=codec_type",
            "-of", "json", str(CLIP),
        ],
        check=True,
        capture_output=True,
        text=True,
        timeout=20,
    )
    metadata = json.loads(probe.stdout)
    duration_ms = round(Decimal(metadata["format"]["duration"]) * 1000)
    if ("mp4" not in metadata["format"]["format_name"].split(",")
            or [s["codec_type"] for s in metadata["streams"]] != ["video"]
            or duration_ms <= 0):
        raise ValueError("The synthetic clip must be a nonempty MP4 with one video stream and no audio.")
    if contents != CLIP.read_bytes():
        raise RuntimeError("The sample clip changed during the media check.")
    return {
        "file_name": CLIP.name,
        "file_sha256": hashlib.sha256(contents).hexdigest(),
        "file_bytes": len(contents),
        "duration_ms": duration_ms,
    }


def make_cctv(service):
    incident, room = "INC-SYN-CCTV-01", "OR-1"
    clip = clip_fields()
    camera = {"camera_id": "OR-1-CAM-SYN-01"}
    replay_clock = time.monotonic()
    started_at = now_ms()
    ended_at = started_at + clip["duration_ms"]
    record(service, incident, room, "CCTV_CAPTURE_START", started_at, {
        **camera,
        "capture_started_at_ms": started_at,
    })
    wait_until(replay_clock + clip["duration_ms"] / 1000)
    record(service, incident, room, "CCTV_CAPTURE_END", ended_at, {
        **camera,
        "capture_ended_at_ms": ended_at,
    })
    if clip != clip_fields():
        raise RuntimeError("The sample clip changed during the synthetic replay.")
    record(service, incident, room, "CCTV_FILE_SEALED", now_ms(), {**camera, **clip})

    retained_at = now_ms()
    record(service, incident, room, "CCTV_RETENTION_START", retained_at, {
        **camera,
        "retention_started_at_ms": retained_at,
        "file_sha256": clip["file_sha256"],
    })


def write_verified_export(kind, chain, signer):
    checkpoint = chain.create_checkpoint()
    if not checkpoint.get("tsa_token_b64"):
        raise RuntimeError(f"FreeTSA did not stamp the checkpoint: {checkpoint.get('tsa_error')}")
    report = chain.verify([signer.public_key_hex], [checkpoint])
    if not all(report[field] for field in (
        "valid", "fully_time_attested", "contemporaneously_recorded",
    )):
        raise RuntimeError(f"Verification failed: {report}")
    rows = chain._rows()
    for row in rows:
        row["tsa_token_b64"] = base64.b64encode(row.pop("tsa_token")).decode("ascii")
    note = (
        "Fictional case replayed in real time and sealed with the production code, "
        "the public demo key and FreeTSA RFC 3161 tokens."
    )
    if kind == "cctv":
        note += " CCTV event times describe the replay of a synthetic clip."
    out = {
        "format": "riscon-evidence-v3-export",
        "record_domain": "RISCON-EVIDENCE-V3",
        "synthetic_incident": True,
        "note": note,
        "generated_ms": now_ms(),
        "trusted_public_key_hex": signer.public_key_hex,
        "trusted_key_fingerprint": key_fingerprint(signer.public_key_hex),
        "tsa": {"name": "FreeTSA", "url": TSA_URL, "ca_url": TSA_CA_URL},
        "verification_at_export": {
            field: report[field]
            for field in ("valid", "errors", "records_checked", "checkpoints_checked",
                          "fully_time_attested", "contemporaneously_recorded")
        },
        "checkpoint": checkpoint,
        "records": rows,
    }
    dest = SITE / "public" / "data" / f"{kind}-sample.json"
    with tempfile.TemporaryDirectory(prefix="testied-export-", dir=dest.parent) as tmp:
        staged = Path(tmp) / dest.name
        staged.write_text(json.dumps(out, ensure_ascii=False, indent=1) + "\n", encoding="utf-8")
        staged.replace(dest)
    print(f"Verified and wrote {dest} ({len(rows)} records, 1 time-stamped checkpoint).", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("kind", choices=("seclusion", "cctv"))
    args = parser.parse_args()
    signer = FileKeySigner(str(DEMO / "demo-signing.pem"), b"testied-public-demo")
    tsa = TimestampAuthority(
        HttpTimestampTransport(TSA_URL, timeout_sec=20),
        TimestampVerifier(str(DEMO / "freetsa-cacert.pem")),
    )
    with tempfile.TemporaryDirectory(prefix="testied-seal-") as tmp:
        chain = EvidenceChain(str(Path(tmp) / "ledger.sqlite3"), signer, tsa)
        service = CareEvidenceLedgerService(chain)
        if args.kind == "seclusion":
            make_seclusion(service)
        else:
            make_cctv(service)
        write_verified_export(args.kind, chain, signer)


if __name__ == "__main__":
    main()
