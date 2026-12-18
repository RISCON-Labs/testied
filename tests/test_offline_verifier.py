"""Regression checks for the standalone verifier's completed and incomplete verdicts."""
import errno
import hashlib
import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from copy import deepcopy
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import patch

from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.x509.oid import NameOID

from public.verify import testied_verify as verifier

PUBLIC = Path(__file__).resolve().parents[1] / "public" / "data"
DEMO_KEY = "8245cf25328591adac95b7cdda76e7d856eada030dab2e9883e3c6e285c34b41"
NOW = 1794227754109
NONCE = 3841246755621736825


class OfflineVerifierTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        signer = Ed25519PrivateKey.generate()
        subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Testied verifier test CA")])
        start = datetime(2026, 11, 9, tzinfo=timezone.utc)
        end = start + timedelta(days=365)
        certificate = (x509.CertificateBuilder()
                       .subject_name(subject)
                       .issuer_name(subject)
                       .public_key(signer.public_key())
                       .serial_number(1)
                       .not_valid_before(start)
                       .not_valid_after(end)
                       .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
                       .sign(signer, None))
        cls.ca_pem = certificate.public_bytes(serialization.Encoding.PEM)
        cls.ca_der = certificate.public_bytes(serialization.Encoding.DER)
        cls.crl_pem = (x509.CertificateRevocationListBuilder()
                       .issuer_name(subject)
                       .last_update(start)
                       .next_update(end)
                       .sign(signer, None)
                       .public_bytes(serialization.Encoding.PEM))

    def setUp(self):
        self.ward = json.loads((PUBLIC / "sample-ledger.json").read_text(encoding="utf-8"))

    def run_check(self, export, *, key=DEMO_KEY, ca=False, checkpoint=None):
        with tempfile.TemporaryDirectory() as tmp, redirect_stdout(io.StringIO()) as output:
            ledger_path = Path(tmp) / "ledger.json"
            ledger_path.write_text(json.dumps(export), encoding="utf-8")
            args = [str(ledger_path), "--key", key]
            if ca is True:
                ca = Path(tmp) / "test-ca.pem"
                ca.write_bytes(self.ca_pem)
            if ca is not False:
                args.extend(["--tsa-ca", str(ca)])
            if checkpoint is not None:
                checkpoint_path = Path(tmp) / "checkpoint.json"
                checkpoint_path.write_text(json.dumps(checkpoint), encoding="utf-8")
                args.extend(["--checkpoint", str(checkpoint_path)])
            result = verifier.main(args)
            return result, output.getvalue()

    def matching_tokens(self, **override):
        entries = [*self.ward["records"], self.ward["checkpoint"]]
        by_token = {}
        for entry in entries:
            facts = entry | override
            by_token[entry["tsa_token_b64"]] = (True, facts["tsa_gen_time_ms"], facts["tsa_nonce"], "verified")
        return patch.object(verifier, "check_token", side_effect=lambda token, *_: by_token[token])

    def test_command_line_argument_errors_use_input_error_exit_code(self):
        ledger = str(PUBLIC / "sample-ledger.json")
        cli = [sys.executable, "-B", verifier.__file__]
        with_key = [ledger, "--key", DEMO_KEY]
        cases = {
            "missing ledger": ["--key", DEMO_KEY],
            "missing key": [ledger],
            "missing key value": [ledger, "--key"],
            "missing checkpoint value": with_key + ["--checkpoint"],
            "misspelled option": with_key + ["--checkpoinx", "checkpoint.json"],
            "truncated option": with_key + ["--checkpoin", "checkpoint.json"],
        }
        for case, args in cases.items():
            with self.subTest(case=case):
                result = subprocess.run(cli + args, capture_output=True, text=True, timeout=10)
                self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
                self.assertTrue(result.stdout.startswith("ERROR   "), result.stdout)
                self.assertEqual(result.stdout.splitlines()[-1], "RESULT  input error")
                self.assertIn("--key", result.stderr)

    def test_command_line_help_succeeds(self):
        result = subprocess.run([sys.executable, "-B", verifier.__file__, "--help"],
                                capture_output=True, text=True, timeout=10)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("--checkpoint", result.stdout)
        self.assertNotIn("RESULT", result.stdout)
        self.assertEqual(result.stderr, "")

    def test_bad_public_key_format_is_an_input_error(self):
        with patch.object(verifier, "read_json") as read_json:
            for key in ("", DEMO_KEY[:-1], "z" * 64):
                with self.subTest(length=len(key)):
                    status, output = self.run_check(self.ward, key=key)
                    self.assertEqual(status, 1)
                    self.assertIn("ERROR   --key must contain exactly 64 hexadecimal characters", output)
                    self.assertEqual(output.splitlines()[-1], "RESULT  input error")
            read_json.assert_not_called()

    def test_unreadable_ledger_file_is_an_input_error(self):
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp)
            bad_json = directory / "bad JSON.json"
            bad_json.write_text('{"records":', encoding="utf-8")
            bad_encoding = directory / "bad UTF-8.json"
            bad_encoding.write_bytes(b"\xff")
            for ledger in (directory / "missing ledger.json", directory, bad_json, bad_encoding):
                with self.subTest(ledger=ledger), redirect_stdout(io.StringIO()) as output:
                    status = verifier.main([str(ledger), "--key", DEMO_KEY])
                    self.assertEqual(status, 1)
                    self.assertIn(f"ledger file {str(ledger)!r} could not be read", output.getvalue())
                    self.assertIn("Specify a readable Testied ledger JSON file.", output.getvalue())
                    self.assertEqual(output.getvalue().splitlines()[-1], "RESULT  input error")

    def test_ledger_permission_denied_is_an_input_error(self):
        denied = PermissionError(errno.EACCES, os.strerror(errno.EACCES))
        with patch.object(verifier, "open", side_effect=denied, create=True):
            status, output = self.run_check(self.ward)
        self.assertEqual(status, 1)
        self.assertIn(os.strerror(errno.EACCES), output)
        self.assertEqual(output.splitlines()[-1], "RESULT  input error")

    def test_well_formed_nonmatching_key_is_a_verification_failure(self):
        key = Ed25519PrivateKey.generate().public_key()
        key_hex = key.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw).hex()
        status, output = self.run_check(self.ward, key=key_hex)
        self.assertEqual(status, 1)
        self.assertIn("signed by a key other than the one you gave", output)
        self.assertEqual(output.splitlines()[-1], "RESULT  NOT valid")

    def test_empty_export_is_invalid(self):
        status, output = self.run_check({"records": []})
        self.assertEqual(status, 1)
        self.assertIn("at least one record", output)
        self.assertIn("RESULT  NOT valid", output)

    def test_missing_checkpoint_is_incomplete_even_when_stamps_verify(self):
        export = {"records": self.ward["records"]}
        with self.matching_tokens():
            status, output = self.run_check(export, ca=True)
        self.assertEqual(status, 2)
        self.assertIn("no signed checkpoint supplied or embedded", output)
        self.assertNotIn("RESULT  valid", output)

    def test_missing_ca_has_its_own_incomplete_reason(self):
        status, output = self.run_check(self.ward)
        self.assertEqual(status, 2)
        self.assertIn("time-stamp signatures not checked; pass --tsa-ca", output)
        self.assertNotIn("all records time-stamped in time", output)

    def test_bad_ca_path_reports_an_input_error_before_verification(self):
        with tempfile.TemporaryDirectory() as tmp, patch.object(verifier, "check_token") as check_token:
            directory = Path(tmp)
            empty = directory / "empty.pem"
            empty.touch()
            cases = ((directory / "missing certificate.pem", os.strerror(errno.ENOENT)),
                     (directory, "expected a regular file"),
                     (empty, "the file is empty"))
            for ca, reason in cases:
                with self.subTest(ca=ca):
                    status, output = self.run_check(self.ward, ca=ca)
                    self.assertEqual(status, 1)
                    self.assertIn(f"--tsa-ca {str(ca)!r} ({reason})", output)
                    self.assertIn("Specify a valid, readable PEM file containing the trusted TSA root certificate.", output)
                    self.assertIn("RESULT  input error", output)
                    self.assertNotIn("records checked:", output)
            check_token.assert_not_called()

    def test_unreadable_ca_path_reports_a_permissions_error(self):
        denied = PermissionError(errno.EACCES, os.strerror(errno.EACCES))
        with patch.object(verifier, "open", side_effect=denied, create=True):
            status, output = self.run_check(self.ward, ca=PUBLIC / "sample-ledger.json")
        self.assertEqual(status, 1)
        self.assertIn(os.strerror(errno.EACCES), output)
        self.assertIn("RESULT  input error", output)

    def test_bad_ca_format_is_rejected_before_reading_the_ledger(self):
        header = b"-----BEGIN CERTIFICATE-----\n"
        footer = b"-----END CERTIFICATE-----\n"
        truncated = self.ca_pem.removesuffix(footer)
        cases = {
            "whitespace": b" \r\n\t",
            "html": b"<html>Download failed</html>",
            "DER": self.ca_der,
            "CRL only": self.crl_pem,
            "bad base64": header + b"invalid!\n" + footer,
            "not an X.509 structure": header + b"SGVsbG8=\n" + footer,
            "truncated certificate": truncated,
            "malformed certificate in bundle": self.ca_pem + truncated,
        }
        with tempfile.TemporaryDirectory() as tmp, patch.object(verifier, "read_json") as read_json:
            ca = Path(tmp) / "supplied CA.pem"
            for name, content in cases.items():
                with self.subTest(name=name):
                    ca.write_bytes(content)
                    status, output = self.run_check(self.ward, ca=ca)
                    self.assertEqual(status, 1)
                    self.assertEqual(output.count("ERROR   --tsa-ca"), 1)
                    self.assertIn(f"--tsa-ca {str(ca)!r}", output)
                    self.assertIn("Specify a valid, readable PEM file containing the trusted TSA root certificate.", output)
                    self.assertEqual(output.splitlines()[-1], "RESULT  input error")
                    self.assertNotIn("records checked:", output)
            read_json.assert_not_called()

    def test_valid_pem_bundle_with_crlf_passes_the_input_check(self):
        with tempfile.TemporaryDirectory() as tmp, self.matching_tokens():
            ca = Path(tmp) / "bundle.pem"
            ca.write_bytes(self.ca_pem + self.ca_pem.replace(b"\n", b"\r\n"))
            status, output = self.run_check(self.ward, ca=ca)
        self.assertEqual(status, 0)
        self.assertIn("RESULT  valid", output)

    def test_verified_token_without_readable_time_is_incomplete(self):
        def run_openssl(args, **kwargs):
            stdout = "Verification: OK\n" if args[2] == "-verify" else "Status: Granted\n"
            return subprocess.CompletedProcess(args, 0, stdout, "")

        with patch.object(verifier.subprocess, "run", side_effect=run_openssl):
            status, output = self.run_check(self.ward, ca=True)
        self.assertEqual(status, 2)
        self.assertIn("time-stamp signature verified; token time could not be read", output)
        self.assertNotIn("all records time-stamped in time", output)

    def test_openssl_nonce_parses_exactly_above_javascript_integer_limit(self):
        for displayed in ("0x354ED9928B749179", str(NONCE)):
            with self.subTest(displayed=displayed):
                verify = subprocess.CompletedProcess([], 0, "Verification: OK\n", "")
                reply = subprocess.CompletedProcess([], 0, f"Time stamp: Nov 9 12:34:53 2026 GMT\nNonce: {displayed}\n", "")
                with patch.object(verifier.subprocess, "run", side_effect=[verify, reply]):
                    ok, gen_ms, nonce, _ = verifier.check_token("AA==", "0" * 64, "test-ca.pem")
                self.assertTrue(ok)
                self.assertEqual(gen_ms, 1794227693000)
                self.assertEqual(nonce, NONCE)

    def test_record_and_checkpoint_reject_disagreeing_nonce_or_time_columns(self):
        for is_checkpoint in (False, True):
            for field, detail in (("tsa_nonce", "token nonce does not match stored tsa_nonce"),
                                  ("tsa_gen_time_ms", "token time does not match stored tsa_gen_time_ms")):
                with self.subTest(checkpoint=is_checkpoint, field=field):
                    export = deepcopy(self.ward)
                    entry = export["checkpoint"] if is_checkpoint else export["records"][0]
                    entry[field] += 1
                    with self.matching_tokens():
                        status, output = self.run_check(export, ca=True)
                    label = "embedded checkpoint at seq 4" if is_checkpoint else "seq 1"
                    self.assertEqual(status, 1)
                    self.assertIn(f"{label}: {detail}", output)

    def test_missing_or_unreadable_nonce_is_incomplete(self):
        export = deepcopy(self.ward)
        del export["records"][0]["tsa_nonce"]
        export["checkpoint"]["tsa_nonce"] = "unreadable"
        with self.matching_tokens(tsa_nonce=None):
            status, output = self.run_check(export, ca=True)
        self.assertEqual(status, 2)
        self.assertIn("seq 1: stored tsa_nonce missing or unreadable", output)
        self.assertIn("embedded checkpoint at seq 4: stored tsa_nonce missing or unreadable", output)
        self.assertIn("seq 2: token nonce missing or unreadable", output)

    def test_external_checkpoint_read_errors_stop_before_verification(self):
        ledger = str(PUBLIC / "sample-ledger.json")
        with tempfile.TemporaryDirectory() as tmp, patch.object(verifier, "signature_ok") as signature_ok:
            directory = Path(tmp)
            malformed = directory / "broken checkpoint.json"
            malformed.write_text('{"head_seq":', encoding="utf-8")
            bad_encoding = directory / "bad encoding.json"
            bad_encoding.write_bytes(b"\xff")
            deep = directory / "deep checkpoint.json"
            depth = sys.getrecursionlimit() + 10
            deep.write_text("[" * depth + "0" + "]" * depth, encoding="utf-8")
            for path in ("", str(directory / "missing checkpoint.json"), str(directory),
                         str(malformed), str(bad_encoding), str(deep)):
                with self.subTest(path=path), redirect_stdout(io.StringIO()) as output:
                    status = verifier.main([ledger, "--key", DEMO_KEY, "--checkpoint", path])
                    self.assertEqual(status, 1)
                    self.assertIn(f"checkpoint file {path!r} could not be read", output.getvalue())
                    self.assertIn("Specify a readable Testied checkpoint JSON file.", output.getvalue())
                    self.assertNotIn("records checked:", output.getvalue())
                    self.assertEqual(output.getvalue().splitlines()[-1], "RESULT  input error")
            signature_ok.assert_not_called()

    def test_external_checkpoint_permission_denied_is_an_input_error(self):
        denied = PermissionError(errno.EACCES, os.strerror(errno.EACCES))
        with patch.object(verifier, "read_json", side_effect=[self.ward, denied]):
            status, output = self.run_check(self.ward, checkpoint=self.ward["checkpoint"])
        self.assertEqual(status, 1)
        self.assertIn(os.strerror(errno.EACCES), output)
        self.assertNotIn("records checked:", output)
        self.assertEqual(output.splitlines()[-1], "RESULT  input error")

    def test_json_null_checkpoint_is_a_verification_failure(self):
        with tempfile.TemporaryDirectory() as tmp, redirect_stdout(io.StringIO()) as output:
            path = Path(tmp) / "checkpoint.json"
            path.write_text("null", encoding="utf-8")
            status = verifier.main([str(PUBLIC / "sample-ledger.json"), "--key", DEMO_KEY,
                                    "--checkpoint", str(path)])
        self.assertEqual(status, 1)
        self.assertIn("external checkpoint: malformed signed header", output.getvalue())
        self.assertEqual(output.getvalue().splitlines()[-1], "RESULT  NOT valid")

    def test_external_checkpoint_can_cover_a_valid_prefix(self):
        signer = Ed25519PrivateKey.generate()
        key = signer.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw).hex()
        prev = "0" * 64
        records = []
        for seq in (1, 2):
            header = dict(event_time_ms=NOW, prev_hash=prev, record_type="SYNTHETIC_TEST", recorded_time_ms=NOW,
                          seq=seq, signer_pubkey_hex=key, stream_id="sample", subject_id="sample")
            digest = hashlib.sha256(f"{verifier.DOMAIN}\n{verifier.canonical(header)}\n{{}}".encode("utf-8")).digest()
            prev = digest.hex()
            records.append(dict(header, payload_json="{}", record_hash=prev, signature_hex=signer.sign(digest).hex(),
                                tsa_token_b64="AA==", tsa_nonce=str(NONCE)))
        body = dict(created_ms=NOW, head_hash=records[0]["record_hash"], head_seq=1,
                    schema=verifier.CHECKPOINT_SCHEMA, signer_pubkey_hex=key)
        digest = hashlib.sha256(verifier.canonical(body).encode("utf-8")).digest()
        checkpoint = dict(body, signature_hex=signer.sign(digest).hex(), tsa_token_b64="AA==", tsa_nonce=NONCE)
        with patch.object(verifier, "check_token", return_value=(True, NOW, NONCE, "verified")):
            status, output = self.run_check({"records": records}, key=key, ca=True, checkpoint=checkpoint)
        self.assertEqual(status, 0)
        self.assertIn("CHECKPOINT external: signed prefix matched, records 1–1 of 2", output)

    def test_external_checkpoint_from_another_ledger_fails(self):
        cctv = json.loads((PUBLIC / "cctv-sample.json").read_text(encoding="utf-8"))
        status, output = self.run_check(self.ward, checkpoint=cctv["checkpoint"])
        self.assertEqual(status, 1)
        self.assertIn("external checkpoint at seq 4: the signed head hash does not match", output)

    def test_clinical_sandbox_bundle_verifies_rfc6962_and_ed25519(self):
        sandbox = json.loads((PUBLIC / "clinical-sandbox-checkpoint.json").read_text(encoding="utf-8"))
        sandbox_key = sandbox["root_statement"]["signing_key"]["public_key_hex"]
        status, output = self.run_check(sandbox, key=sandbox_key)
        self.assertEqual(status, 0, output)
        self.assertIn("sandbox events checked: 8, tree_size 4->8", output)
        self.assertIn("S-20261218-5671", output)
        self.assertIn("RESULT  valid · RFC 6962 Merkle inclusion, 4->8 consistency and Ed25519 checkpoints verified", output)

    def test_clinical_sandbox_detects_single_field_ecg_tamper(self):
        sandbox = json.loads((PUBLIC / "clinical-sandbox-checkpoint.json").read_text(encoding="utf-8"))
        sandbox_key = sandbox["root_statement"]["signing_key"]["public_key_hex"]
        tampered = deepcopy(sandbox)
        tampered["events"][4]["verdict"] = "PASS"
        status, output = self.run_check(tampered, key=sandbox_key)
        self.assertEqual(status, 1, output)
        self.assertIn("seq 5: content does not match stored RFC 6962 leaf_hash", output)
        self.assertIn("seq 5: RFC 6962 Merkle inclusion path does not resolve to checkpoint_8 root", output)
        self.assertEqual(output.splitlines()[-1], "RESULT  NOT valid")

    def test_clinical_sandbox_detects_split_view_rollback_and_wrong_key(self):
        sandbox = json.loads((PUBLIC / "clinical-sandbox-checkpoint.json").read_text(encoding="utf-8"))
        sandbox_key = sandbox["root_statement"]["signing_key"]["public_key_hex"]
        # Wrong key must fail even when internal signatures match embedded key
        status_wrong, out_wrong = self.run_check(sandbox, key=DEMO_KEY)
        self.assertEqual(status_wrong, 1, out_wrong)
        self.assertIn("signed by a key other than the --key you gave", out_wrong)

        # Split-view rollback on checkpoint_4 must fail consistency + Ed25519 + root statement hash
        rolled = deepcopy(sandbox)
        rolled["root_statement"]["checkpoint_4"]["body"]["root_hash"] = "f" * 64
        status_roll, out_roll = self.run_check(rolled, key=sandbox_key)
        self.assertEqual(status_roll, 1, out_roll)
        self.assertIn("checkpoint_4: Ed25519 signature does not verify", out_roll)
        self.assertIn("consistency_proof_4_to_8: RFC 6962 append-only consistency proof failed", out_roll)
        self.assertEqual(out_roll.splitlines()[-1], "RESULT  NOT valid")

