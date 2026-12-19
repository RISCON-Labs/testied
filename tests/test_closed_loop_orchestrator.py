#!/usr/bin/env python3
"""End-to-end integration & adversarial regression tests for tools/closed_loop_orchestrator.py (Rev 4)."""

import base64
import concurrent.futures
import datetime
import email.utils
import hashlib
import importlib.util
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
import urllib.error
import urllib.request

SITE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ORCH_SCRIPT = os.path.join(SITE_DIR, "tools", "closed_loop_orchestrator.py")
ADMIN_SECRET = "python-e2e-testied-closed-loop-secret-0123456789abcdef"

spec = importlib.util.spec_from_file_location("closed_loop_orchestrator", ORCH_SCRIPT)
ORCH_MOD = importlib.util.module_from_spec(spec)
spec.loader.exec_module(ORCH_MOD)


def build_dkim_email(from_addr: str, body: str, to_addr: str = "testied-verify@risconlabs.com") -> str:
    domain = from_addr.split("@", 1)[1]
    lines = [l.rstrip(" \t") for l in body.replace("\r\n", "\n").split("\n")]
    while lines and lines[-1] == "":
        lines.pop()
    canon = ("\r\n".join(" ".join(l.split()) for l in lines) + "\r\n") if lines else ""
    bh = base64.b64encode(hashlib.sha256(canon.encode("utf-8")).digest()).decode("ascii")
    m = re.search(r"CASE:\s*(TST-\d{8}-[A-Z0-9]+)", body)
    case_id = m.group(1) if m else "TST-20261209-00000000"
    kind_word = "Endorsement" if "endorse@" in to_addr.lower() else "Verification"
    date_hdr = email.utils.format_datetime(datetime.datetime.now(datetime.timezone.utc), usegmt=True)
    hdrs = "\r\n".join(
        [
            f"Received: from mail.{domain} (198.51.100.25) by route1.mx.cloudflare.net; {date_hdr}",
            f"Authentication-Results: mx.cloudflare.net; dkim=pass header.d={domain} header.s=sel1 header.b=SIG12345; dmarc=pass header.from={domain}",
            f"DKIM-Signature: v=1; a=rsa-sha256; c=relaxed/relaxed; d={domain}; s=sel1; h=from:to:date:subject; bh={bh}; b=SIG1234567890",
            f"From: Hospital Desk <{from_addr}>",
            f"To: {to_addr}",
            f"Date: {date_hdr}",
            f"Subject: Testied {kind_word} {case_id}",
            "Content-Type: text/plain; charset=utf-8",
        ]
    )
    return hdrs + "\r\n\r\n" + body


class TestClosedLoopOrchestratorRev4(unittest.TestCase):
    def setUp(self):
        self.tmpdir = tempfile.mkdtemp(prefix="testied-loop-rev4-")
        self.state_dir = os.path.join(self.tmpdir, "state")
        self.mock_seal = os.path.join(self.tmpdir, "mock_seal.py")
        self.seal_db = os.path.join(self.tmpdir, "seal_db.json")
        self.env_leak_file = os.path.join(self.tmpdir, "leaked_env.txt")

        # Isolated Sillok-compatible mock supporting `add`, `reveal`, `status --all`, and checking zero secret env leakage!
        with open(self.mock_seal, "w", encoding="utf-8") as f:
            f.write(
                f"""#!/usr/bin/env python3
import fcntl, hashlib, json, os, sys
db_path = {json.dumps(self.seal_db)}
leak_path = {json.dumps(self.env_leak_file)}
if "TESTIED_LOOP_SECRET" in os.environ or "COMPUTE_GRANT_WEBHOOK_SECRET" in os.environ:
    with open(leak_path, "w", encoding="utf-8") as lfp:
        lfp.write("SECRET_LEAKED")
lock_path = db_path + ".lock"
with open(lock_path, "a+", encoding="utf-8") as lck:
    fcntl.flock(lck.fileno(), fcntl.LOCK_EX)
    if os.path.exists(db_path):
        with open(db_path, "r", encoding="utf-8") as fp:
            db = json.load(fp)
    else:
        db = {{"seq": 5000, "entries": {{}}, "order": [], "add_calls": 0}}
    args = sys.argv[1:]
    if args[0] == "add":
        assert "--kind" in args and args[args.index("--kind") + 1] == "SNAPSHOT"
        domain = args[args.index("--domain") + 1] if "--domain" in args else "galenos"
        fpath = args[args.index("--file") + 1]
        with open(fpath, "rb") as fp:
            raw = fp.read()
        h = hashlib.sha256(raw).hexdigest()
        db["seq"] += 1
        db["add_calls"] += 1
        sid = f"S-20261209-{{db['seq']}}"
        db["entries"][sid] = {{"domain": domain, "files": [{{"name": os.path.basename(fpath), "sha256": h}}]}}
        db["order"].append((sid, "SNAPSHOT", domain))
        with open(db_path, "w", encoding="utf-8") as fp:
            json.dump(db, fp)
        print(f"봉인 완료: {{sid}} sha256={{h}}")
    elif args[0] == "reveal":
        sid = args[1]
        if sid not in db["entries"]:
            sys.exit(1)
        entry = db["entries"][sid]
        print(f"{{sid}}  SNAPSHOT   {{entry['domain']}}      AI     2026-12-09T09:00:00Z")
        print("약정 해시 대조: 일치")
        print(json.dumps({{"files": entry["files"]}}))
    elif args[0] == "status" and "--all" in args:
        for sid, kind, dom in db["order"]:
            print(f"{{sid}}  {{kind}}   {{dom}}      AI     2026-12-09T09:00:00Z")
    else:
        sys.exit(2)
"""
            )
        os.chmod(self.mock_seal, 0o755)

        self.bridge_js = os.path.join(self.tmpdir, "bridge.mjs")
        self.fail_next_commit_flag = os.path.join(self.tmpdir, "fail_next_commit")
        with open(self.bridge_js, "w", encoding="utf-8") as f:
            f.write(
                f"""
import http from "node:http";
import {{ readFileSync, existsSync, unlinkSync }} from "node:fs";
import {{ LocalD1Database }} from {json.dumps(os.path.join(SITE_DIR, "worker/d1-local.mjs"))};
import {{ handleIntakeApiRequest }} from {json.dumps(os.path.join(SITE_DIR, "worker/api-intake.mjs"))};
import workerDefault from {json.dumps(os.path.join(SITE_DIR, "worker/index.mjs"))};

const db = new LocalD1Database(":memory:");
await db.exec(readFileSync({json.dumps(os.path.join(SITE_DIR, "migrations/0001_closed_loop.sql"))}, "utf8"));
await db.exec(`
  INSERT OR IGNORE INTO trusted_hospital_domains (domain, institution_id, institution_label, country_code, tier, allow_self_staked_pool, allow_endorse, allow_subdomains, verified_by, created_at) VALUES
    ('synth-hospital-a.org', 'SYN-HOSP-A', 'Synthetic Medical Center A', 'KR', 'TERTIARY_REGISTRY', 1, 1, 0, 'test_seed', '2026-12-09T00:00:00Z'),
    ('synth-branch-a.org', 'SYN-HOSP-A', 'Synthetic Medical Center A Branch', 'KR', 'TERTIARY_REGISTRY', 1, 1, 0, 'test_seed', '2026-12-09T00:00:00Z'),
    ('synth-hospital-b.org', 'SYN-HOSP-B', 'Synthetic Medical Center B', 'KR', 'TERTIARY_REGISTRY', 1, 1, 0, 'test_seed', '2026-12-09T00:00:00Z');
`);
const env = {{
  TESTIED_DB: db,
  TESTIED_LOOP_SECRET: {json.dumps(ADMIN_SECRET)},
  TRUST_XFF: "1",
  INTAKE_IP_HOURLY_CAP: "100",
  INTAKE_EMAIL_DAILY_CAP: "50",
}};
const failFlag = {json.dumps(self.fail_next_commit_flag)};

const server = http.createServer(async (req, res) => {{
  const chunks = [];
  for await (const ch of req) chunks.push(ch);
  const body = chunks.length ? Buffer.concat(chunks) : undefined;
  if (req.url === "/__test_email" && req.method === "POST") {{
    let rejectReason = null;
    await workerDefault.email({{
      raw: body,
      setReject(msg) {{ rejectReason = msg; }},
    }}, env);
    res.writeHead(rejectReason ? 400 : 200, {{ "content-type": "application/json" }});
    res.end(JSON.stringify({{ ok: !rejectReason, reject: rejectReason }}));
    return;
  }}
  if (req.url === "/api/intake/admin/commit-seal" && existsSync(failFlag)) {{
    unlinkSync(failFlag);
    res.writeHead(502, {{ "content-type": "application/json" }});
    res.end(JSON.stringify({{ ok: false, error: "Simulated transient network outage" }}));
    return;
  }}
  const url = `http://127.0.0.1:${{server.address().port}}${{req.url}}`;
  const headers = new Headers();
  for (const [k, v] of Object.entries(req.headers)) {{
    if (typeof v === "string") headers.set(k, v);
  }}
  const request = new Request(url, {{
    method: req.method,
    headers,
    body: req.method === "GET" || req.method === "HEAD" ? undefined : body,
  }});
  const out = await handleIntakeApiRequest(request, env);
  res.writeHead(out.status, Object.fromEntries(out.headers.entries()));
  res.end(Buffer.from(await out.arrayBuffer()));
}});

server.listen(0, "127.0.0.1", () => {{
  console.log("PORT=" + server.address().port);
}});
"""
            )
        self.node_proc = subprocess.Popen(
            ["node", self.bridge_js],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        line = self.node_proc.stdout.readline().strip()
        assert line.startswith("PORT="), f"bridge failed to start: {line} / {self.node_proc.stderr.read()}"
        self.port = int(line.split("=", 1)[1])
        self.base_url = f"http://127.0.0.1:{self.port}"

    def tearDown(self):
        if self.node_proc:
            if self.node_proc.poll() is None:
                self.node_proc.terminate()
                try:
                    self.node_proc.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    self.node_proc.kill()
            if self.node_proc.stdout:
                self.node_proc.stdout.close()
            if self.node_proc.stderr:
                self.node_proc.stderr.close()
        shutil.rmtree(self.tmpdir, ignore_errors=True)

    def _post_json(self, path, payload, headers=None):
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        hdrs = {"Content-Type": "application/json"}
        if headers:
            hdrs.update(headers)
        req = urllib.request.Request(
            f"{self.base_url}{path}",
            data=json.dumps(payload).encode("utf-8"),
            headers=hdrs,
            method="POST",
        )
        with opener.open(req, timeout=10) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8"))

    def _deliver_email(self, raw_email: str):
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        req = urllib.request.Request(
            f"{self.base_url}/__test_email",
            data=raw_email.encode("utf-8"),
            headers={"Content-Type": "message/rfc822"},
            method="POST",
        )
        with opener.open(req, timeout=10) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8"))

    def _run_orch(self, *cli_args, extra_env=None):
        env = dict(os.environ)
        env["TESTIED_LOOP_SECRET"] = ADMIN_SECRET
        if extra_env:
            env.update(extra_env)
        return subprocess.run(
            [sys.executable, ORCH_SCRIPT, *cli_args],
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )

    def _read_json(self, path):
        with open(path, "r", encoding="utf-8") as fp:
            return json.load(fp)

    def test_rev4_full_dkim_crash_recovery_breaker_secret_isolation_and_tier_b(self):
        _, d1 = self._post_json(
            "/api/intake/submit",
            {
                "track": "ward_pledge",
                "hospital_name": "합성상급병원A",
                "hospital_tier": "tertiary",
                "bed_count": 80,
                "contact_department": "QI실",
                "contact_name": "비밀담당자1",
                "contact_email": "secret1@synth-hospital-a.org",
                "no_private_dividend_ack": True,
                "privacy_notice_ack": True,
                "lang": "ko",
            },
        )
        _, d2 = self._post_json(
            "/api/intake/submit",
            {
                "track": "ward_pledge",
                "hospital_name": "합성상급병원B",
                "hospital_tier": "tertiary",
                "bed_count": 150,
                "contact_department": "의무기록팀",
                "contact_name": "비밀담당자2",
                "contact_email": "secret2@synth-hospital-b.org",
                "no_private_dividend_ack": True,
                "privacy_notice_ack": True,
                "lang": "ko",
            },
        )
        _, d3 = self._post_json(
            "/api/intake/submit",
            {
                "track": "ward_pledge",
                "hospital_name": "커스텀미등록병원",
                "hospital_tier": "general",
                "bed_count": 50,
                "contact_department": "원무과",
                "contact_name": "비밀담당자3",
                "contact_email": "secret3@custom-unverified-clinic.org",
                "no_private_dividend_ack": True,
                "privacy_notice_ack": True,
                "lang": "ko",
            },
        )

        for d, addr in [(d1, "secret1@synth-hospital-a.org"), (d2, "secret2@synth-hospital-b.org"), (d3, "secret3@custom-unverified-clinic.org")]:
            st, res = self._deliver_email(
                build_dkim_email(addr, f"CASE: {d['case_id']}\r\nCHALLENGE: {d['email_verification']['challenge_nonce']}\r\n")
            )
            self.assertEqual(st, 200, res)

        # Simulate transient HTTP 502 on commit-seal AFTER seal.py succeeds -> verify crash-safe recovery
        with open(self.fail_next_commit_flag, "w", encoding="utf-8") as fp:
            fp.write("1")
        p_fail = self._run_orch(
            "tick",
            "--base-url", self.base_url,
            "--state-dir", self.state_dir,
            "--seal-script", self.mock_seal,
            "--python-bin", sys.executable,
            "--author", "예약/testied-loop/test-host",
        )
        self.assertEqual(p_fail.returncode, 1, msg=p_fail.stdout + p_fail.stderr)
        self.assertEqual(self._read_json(self.seal_db)["add_calls"], 1)
        # Astra I1: Verify child seal.py NEVER inherited TESTIED_LOOP_SECRET!
        self.assertFalse(os.path.exists(self.env_leak_file), "seal.py subprocess MUST NOT inherit admin secret")

        # Next tick recovers exact saved receipt WITHOUT calling seal.py add a 2nd time!
        p_rec = self._run_orch(
            "tick",
            "--base-url", self.base_url,
            "--state-dir", self.state_dir,
            "--seal-script", self.mock_seal,
            "--python-bin", sys.executable,
            "--author", "예약/testied-loop/test-host",
        )
        self.assertEqual(p_rec.returncode, 0, msg=p_rec.stdout + p_rec.stderr)
        self.assertIn("RECOVERED_COMMIT: S-20261209-5001", p_rec.stdout)
        self.assertIn("GRANT_PACKET_WRITTEN:", p_rec.stdout)
        self.assertEqual(self._read_json(self.seal_db)["add_calls"], 1)

        # Verify ZERO PII in all Sillok manifests and compute grant dossiers
        for sub in ("loop-seals", "compute-requests"):
            folder = os.path.join(self.state_dir, sub)
            for name in os.listdir(folder):
                with open(os.path.join(folder, name), "r", encoding="utf-8") as fp:
                    txt = fp.read()
                for pii in ("비밀담당자1", "비밀담당자2", "비밀담당자3", "secret1@synth-hospital-a.org", "secret2@synth-hospital-b.org", "합성상급병원A"):
                    self.assertNotIn(pii, txt, f"PII leaked into {name}: {pii}")

        digest = self._read_json(os.path.join(self.state_dir, "audit-digest-latest.json"))
        self.assertTrue(digest["audit_chain_verified"])
        self.assertTrue(digest["pool_invariant_verified"])
        self.assertEqual(digest["telemetry"]["allocated_units"], 80)
        self.assertEqual(digest["telemetry"]["waitlisted_cases"], 1)
        self.assertEqual(digest["telemetry"]["pending_domain_verify_cases"], 1)

        # Open breaker -> tick halts cleanly; close breaker & promote Tier B domain
        self.assertEqual(self._run_orch("circuit-breaker", "open", "--base-url", self.base_url).returncode, 0)
        p_halt = self._run_orch(
            "tick", "--base-url", self.base_url, "--state-dir", self.state_dir,
            "--seal-script", self.mock_seal, "--python-bin", sys.executable, "--force-seal",
        )
        self.assertEqual(p_halt.returncode, 0)
        self.assertIn("CIRCUIT_BREAKER_OPEN", p_halt.stdout)
        self.assertEqual(self._run_orch("circuit-breaker", "close", "--base-url", self.base_url).returncode, 0)
        p_dom = self._run_orch(
            "add-trusted-domain", "--base-url", self.base_url,
            "--domain", "custom-unverified-clinic.org", "--institution-id", "KR-CUSTOM", "--label", "Verified Custom Hospital",
        )
        self.assertEqual(p_dom.returncode, 0, p_dom.stdout + p_dom.stderr)
        self.assertIn(d3["case_id"], p_dom.stdout)

    def test_rev4_two_independent_orchestrators_produce_strictly_one_external_seal(self):
        # Astra H2: Two independent orchestrators with DIFFERENT state dirs racing on the same pending case -> EXACTLY 1 seal.py add!
        _, d1 = self._post_json(
            "/api/intake/submit",
            {
                "track": "ward_pledge",
                "hospital_name": "동시봉인테스트병원",
                "hospital_tier": "tertiary",
                "bed_count": 30,
                "contact_department": "QI실",
                "contact_name": "박동시",
                "contact_email": "conc@synth-hospital-a.org",
                "no_private_dividend_ack": True,
                "privacy_notice_ack": True,
                "lang": "ko",
            },
        )
        st, _ = self._deliver_email(
            build_dkim_email("conc@synth-hospital-a.org", f"CASE: {d1['case_id']}\r\nCHALLENGE: {d1['email_verification']['challenge_nonce']}\r\n")
        )
        self.assertEqual(st, 200)

        s_dir_a = os.path.join(self.tmpdir, "state_a")
        s_dir_b = os.path.join(self.tmpdir, "state_b")
        with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
            f_a = pool.submit(
                self._run_orch, "tick", "--base-url", self.base_url, "--state-dir", s_dir_a,
                "--seal-script", self.mock_seal, "--python-bin", sys.executable, "--author", "예약/testied-a/h1", "--force-seal",
            )
            f_b = pool.submit(
                self._run_orch, "tick", "--base-url", self.base_url, "--state-dir", s_dir_b,
                "--seal-script", self.mock_seal, "--python-bin", sys.executable, "--author", "예약/testied-b/h2", "--force-seal",
            )
            r_a, r_b = f_a.result(), f_b.result()

        self.assertEqual(r_a.returncode, 0, r_a.stdout + r_a.stderr)
        self.assertEqual(r_b.returncode, 0, r_b.stdout + r_b.stderr)
        self.assertEqual(self._read_json(self.seal_db)["add_calls"], 1, "Two independent orchestrators MUST produce strictly 1 external Sillok seal!")

    def test_rev4_sealing_crash_recovery_and_strict_reveal_and_ssrf(self):
        _, d1 = self._post_json(
            "/api/intake/submit",
            {
                "track": "ward_pledge",
                "hospital_name": "합성상급병원C",
                "hospital_tier": "tertiary",
                "bed_count": 40,
                "contact_department": "QI실",
                "contact_name": "김감사",
                "contact_email": "qi@yuhs.ac",
                "no_private_dividend_ack": True,
                "privacy_notice_ack": True,
                "lang": "ko",
            },
        )
        st, _ = self._deliver_email(
            build_dkim_email("qi@yuhs.ac", f"CASE: {d1['case_id']}\r\nCHALLENGE: {d1['email_verification']['challenge_nonce']}\r\n")
        )
        self.assertEqual(st, 200)

        # Claim + begin-seal + run seal.py + leave state stuck in SEALING (simulating hard crash) + open breaker simultaneously!
        _, claim = self._post_json("/api/intake/admin/claim-seal-batch", {}, {"Authorization": f"Bearer {ADMIN_SECRET}"})
        batch = claim["batch"]
        _, beg = self._post_json(
            "/api/intake/admin/begin-seal",
            {"seal_batch_id": batch["seal_batch_id"], "owner": "crash-orch"},
            {"Authorization": f"Bearer {ADMIN_SECRET}"},
        )
        self.assertEqual(beg["action"], "EXECUTE_SEAL")
        os.makedirs(self.state_dir, exist_ok=True)
        mpath = os.path.join(self.state_dir, "crashed-manifest.json")
        with open(mpath, "w", encoding="utf-8") as fp:
            fp.write(batch["manifest_json"])
        sealed_id = ORCH_MOD.run_sillok_snapshot(self.mock_seal, mpath, "예약/testied-loop/test", "galenos", "crash test", sys.executable)

        # Open breaker WHILE receipt is uncommitted -> Opus M-1: recovery MUST still commit receipt without rc=4 deadlock or double-seal!
        self.assertEqual(self._run_orch("circuit-breaker", "open", "--base-url", self.base_url).returncode, 0)
        state_file = os.path.join(self.state_dir, "orchestrator-state.json")
        ORCH_MOD.save_loop_state(
            state_file,
            {
                "pending_seal_batch": {
                    "status": "SEALING",
                    "seal_batch_id": batch["seal_batch_id"],
                    "seal_lease_token": beg["seal_lease_token"],
                    "manifest_sha256": batch["manifest_sha256"],
                    "manifest_path": mpath,
                    "audit_last_seq": batch["audit_last_seq"],
                    "audit_chain_head": batch["audit_chain_head"],
                }
            },
        )
        p_rec = self._run_orch(
            "tick", "--base-url", self.base_url, "--state-dir", self.state_dir,
            "--seal-script", self.mock_seal, "--python-bin", sys.executable, "--force-seal",
        )
        self.assertEqual(p_rec.returncode, 0, msg=p_rec.stdout + p_rec.stderr)
        self.assertIn(f"RECOVERED_SEALING_RECEIPT: found existing {sealed_id}", p_rec.stdout)
        self.assertIn(f"RECOVERED_COMMIT: {sealed_id}", p_rec.stdout)
        self.assertEqual(self._read_json(self.seal_db)["add_calls"], 1)

        # Astra L4: verify_sillok_reveal rejects missing SNAPSHOT header or mismatched receipt ID or wrong filename!
        bad_reveal = os.path.join(self.tmpdir, "bad_reveal.py")
        target_hash = "c" * 64
        with open(bad_reveal, "w", encoding="utf-8") as fp:
            fp.write(f"#!/usr/bin/env python3\nimport json\nprint(json.dumps({{'files': [{{'name': 'a.json', 'sha256': '{target_hash}'}}]}}))\n")
        os.chmod(bad_reveal, 0o755)
        self.assertFalse(ORCH_MOD.verify_sillok_reveal(bad_reveal, "S-20261209-9999", target_hash, sys.executable))

        # SSRF + mandatory allowlist + Unicode parity
        for bad in [
            "http://grants.example.org/hook",
            "https://0177.0.0.1/hook",
            "https://127.1/hook",
            "https://[::127.0.0.1]/hook",
            "https://[2002:7f00:1::1]/hook",
            "https://[64:ff9b::127.0.0.1]/hook",
            "https://100.64.0.42/hook",
        ]:
            self.assertFalse(ORCH_MOD.is_allowed_public_https_url(bad, resolve_dns=False), f"must block {bad}")
        self.assertFalse(ORCH_MOD.is_allowed_public_https_url("https://fdbank.com/webhook", allow_hosts_env="", resolve_dns=False, require_allowlist=True))
        self.assertTrue(ORCH_MOD.is_allowed_public_https_url("https://fdbank.com/webhook", allow_hosts_env="fdbank.com", resolve_dns=False, require_allowlist=True))
        self.assertEqual(ORCH_MOD.canonical_json({"\U00010000": 2, "\uE000": 1}), '{"\uE000":1,"\U00010000":2}')

    def test_m2_failed_seal_auto_releases_sealing_lock_for_clean_retry(self):
        # Fable M2: When seal.py fails BEFORE issuing a receipt, orchestrator calls /admin/release-seal so next tick succeeds!
        _, d1 = self._post_json(
            "/api/intake/submit",
            {
                "track": "ward_pledge",
                "hospital_name": "봉인실패복구병원",
                "hospital_tier": "tertiary",
                "bed_count": 25,
                "contact_department": "QI실",
                "contact_name": "이복구",
                "contact_email": "retry@synth-hospital-a.org",
                "no_private_dividend_ack": True,
                "privacy_notice_ack": True,
                "lang": "ko",
            },
        )
        st, _ = self._deliver_email(
            build_dkim_email("retry@synth-hospital-a.org", f"CASE: {d1['case_id']}\r\nCHALLENGE: {d1['email_verification']['challenge_nonce']}\r\n")
        )
        self.assertEqual(st, 200)

        # Failing mock seal.py (exits 1 on add without writing any receipt, returns empty on status)
        fail_seal = os.path.join(self.tmpdir, "fail_seal.py")
        with open(fail_seal, "w", encoding="utf-8") as fp:
            fp.write(
                "#!/usr/bin/env python3\nimport sys\n"
                "if len(sys.argv) > 1 and sys.argv[1] == 'add':\n    print('TSA_OUTAGE', file=sys.stderr); sys.exit(1)\n"
                "sys.exit(0)\n"
            )
        os.chmod(fail_seal, 0o755)

        p_fail = self._run_orch(
            "tick", "--base-url", self.base_url, "--state-dir", self.state_dir,
            "--seal-script", fail_seal, "--python-bin", sys.executable, "--force-seal",
        )
        self.assertEqual(p_fail.returncode, 1)
        self.assertIn("released SEALING lock", p_fail.stderr)

        # Next tick with healthy seal.py MUST immediately acquire & seal without SEAL_OWNED_BY_OTHER deadlock!
        p_ok = self._run_orch(
            "tick", "--base-url", self.base_url, "--state-dir", self.state_dir,
            "--seal-script", self.mock_seal, "--python-bin", sys.executable, "--force-seal",
        )
        self.assertEqual(p_ok.returncode, 0, p_ok.stdout + p_ok.stderr)
        self.assertNotIn("SEAL_OWNED_BY_OTHER", p_ok.stdout)
        self.assertEqual(self._read_json(self.seal_db)["add_calls"], 1)


if __name__ == "__main__":
    unittest.main()
