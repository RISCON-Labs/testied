#!/usr/bin/env python3
"""Autonomous Closed-Loop Orchestrator (Rev 4) for Testied Cost-Only Compute Sponsorship.

Rev 4 Security Hardening:
  1. Exclusive single-owner external sealing (`fcntl.flock` + server `POST /api/intake/admin/begin-seal`
     `CLAIMED -> SEALING` atomic 1-owner transition + pre-seal `find_existing_sillok_receipt_by_sha256`),
     guaranteeing N concurrent orchestrators invoke `seal.py add` AT MOST ONCE!
  2. Strict `verify_sillok_reveal` requiring header receipt ID + `SNAPSHOT` kind + exact JSON
     `files[].sha256` (+ optional expected filename), with restricted minimal subprocess environment
     (`_sillok_subprocess_env()` — NEVER passes `TESTIED_LOOP_SECRET` to `seal.py`!).
  3. Non-orphaning receipt commit: pre-seal audit gate checks `audit_chain_verified && pool_invariant_verified
     && !circuit_breaker_open`; once `seal.py add` issues a receipt, `commit-seal` records it permanently
     even if the breaker opened mid-seal (zero orphan receipts, zero `rc=4` lockups, zero double-seals!).
  4. Token-authenticated grant dispatch failure release (`POST /api/intake/admin/release-grant-dispatch`):
     pre-delivery/3xx/4xx releases cleanly to `QUEUED` (or `FAILED_RETRY_EXHAUSTED` after 5 tries);
     5xx/timeout/network errors mark `DISPATCH_UNCERTAIN` immediately; `resolve-grant` CLI lets the
     founder confirm or requeue uncertain batches; response reads bounded to `4096` bytes!
  5. Bounded O(1) incremental + rotating historical backfill audit verification on automatic ticks,
     and immediately trips the shared server circuit breaker (`AUDIT_ANOMALY_CHAIN_BROKEN` /
     `AUDIT_ANOMALY_POOL_DRIFT`) whenever corruption is detected!

Strictly PII-free: personal names, emails, and free-text notes NEVER cross into Sillok
or institutional compute-grant packets.
"""

from __future__ import annotations

import argparse
import contextlib
import datetime
import fcntl
import hashlib
import hmac
import http.client
import ipaddress
import json
import os
import re
import socket
import ssl
import subprocess
import sys
import urllib.error
import urllib.parse
import urllib.request

SILLOK_ID_RE = re.compile(r"\b(S-\d{8}-\d{4,})\b")
HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
CANONICAL_IPV4_RE = re.compile(r"^(?:0|[1-9]\d{0,2})(?:\.(?:0|[1-9]\d{0,2})){3}$")
NUMERIC_HOST_LABEL_RE = re.compile(r"^(?:0x[0-9a-f]+|\d+)$", re.IGNORECASE)
KST = datetime.timezone(datetime.timedelta(hours=9))

CGNAT_NET = ipaddress.ip_network("100.64.0.0/10")
NAT64_WELL_KNOWN_NET = ipaddress.ip_network("64:ff9b::/96")
NAT64_LOCAL_NET = ipaddress.ip_network("64:ff9b:1::/48")
IPV4_COMPAT_NET = ipaddress.ip_network("::/96")
SIX_TO_FOUR_NET = ipaddress.ip_network("2002::/16")
TEREDO_NET = ipaddress.ip_network("2001::/32")

ALLOWED_SUBPROCESS_ENV_KEYS = (
    "PATH",
    "HOME",
    "USER",
    "LOGNAME",
    "LANG",
    "LC_ALL",
    "LC_CTYPE",
    "TMPDIR",
    "RISCON_SEAL_HOME",
    "PYTHONDONTWRITEBYTECODE",
)
MAX_WEBHOOK_RESPONSE_BYTES = 4096


def _sillok_subprocess_env() -> dict[str, str]:
    """Minimal allowlisted environment for child `seal.py` invocations (NEVER leaks admin/webhook secrets!)."""
    return {k: os.environ[k] for k in ALLOWED_SUBPROCESS_ENV_KEYS if k in os.environ}


@contextlib.contextmanager
def _exclusive_state_lock(state_dir: str):
    """Non-blocking exclusive file lock preventing two local orchestrators from racing in the same state_dir."""
    os.makedirs(state_dir, exist_ok=True)
    lock_path = os.path.join(state_dir, "orchestrator.lock")
    fp = open(lock_path, "a+", encoding="utf-8")
    try:
        fcntl.flock(fp.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        fp.close()
        yield False
        return
    try:
        yield True
    finally:
        try:
            fcntl.flock(fp.fileno(), fcntl.LOCK_UN)
        finally:
            fp.close()


class NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Fail-closed redirect blocker (prevents 302-to-internal SSRF)."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise urllib.error.HTTPError(
            req.full_url,
            code,
            f"Redirect blocked by SSRF policy ({code})",
            headers,
            fp,
        )


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    """HTTPSConnection connecting directly to a pre-validated IP while preserving TLS SNI/hostname verification."""

    def __init__(self, host, port=None, pinned_ip=None, **kwargs):
        super().__init__(host, port=port, **kwargs)
        self._pinned_ip = pinned_ip

    def connect(self):
        target_host = self._pinned_ip or self.host
        self.sock = socket.create_connection(
            (target_host, self.port),
            self.timeout,
            self.source_address,
        )
        if self._tunnel_host:
            self._tunnel()
        self.sock = self._context.wrap_socket(
            self.sock,
            server_hostname=self._tunnel_host or self.host,
        )


class _PinnedHTTPSHandler(urllib.request.HTTPSHandler):
    """urllib HTTPSHandler binding outbound TCP sockets to the pre-verified IP (eliminates DNS-rebinding TOCTOU)."""

    def __init__(self, pinned_ip: str, context=None):
        super().__init__(context=context or ssl.create_default_context())
        self._pinned_ip = pinned_ip

    def https_open(self, req):
        pinned_ip = self._pinned_ip

        def _factory(host, **kwargs):
            return _PinnedHTTPSConnection(host, pinned_ip=pinned_ip, **kwargs)

        return self.do_open(_factory, req, context=self._context)


def canonical_json(obj) -> str:
    """Byte-for-byte identical to worker/closed-loop.mjs canonicalJson() (true Unicode codepoint key order)."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def sha256_hex(data) -> str:
    if isinstance(data, str):
        data = data.encode("utf-8")
    return hashlib.sha256(data).hexdigest()


def _is_global_public_ip(ip_obj) -> bool:
    if isinstance(ip_obj, ipaddress.IPv6Address):
        if (
            ip_obj.ipv4_mapped is not None
            or ip_obj.sixtofour is not None
            or ip_obj.teredo is not None
            or ip_obj in IPV4_COMPAT_NET
            or ip_obj in NAT64_WELL_KNOWN_NET
            or ip_obj in NAT64_LOCAL_NET
            or ip_obj in SIX_TO_FOUR_NET
            or ip_obj in TEREDO_NET
        ):
            return False
        if (
            ip_obj.is_private
            or ip_obj.is_loopback
            or ip_obj.is_link_local
            or ip_obj.is_multicast
            or ip_obj.is_reserved
            or ip_obj.is_unspecified
        ):
            return False
        return bool(ip_obj.is_global)
    if isinstance(ip_obj, ipaddress.IPv4Address):
        if ip_obj in CGNAT_NET:
            return False
        if (
            ip_obj.is_private
            or ip_obj.is_loopback
            or ip_obj.is_link_local
            or ip_obj.is_multicast
            or ip_obj.is_reserved
            or ip_obj.is_unspecified
        ):
            return False
        return bool(ip_obj.is_global)
    return False


def _extract_raw_host(url: str) -> str:
    u = urllib.parse.urlparse(url)
    netloc = u.netloc or ""
    if "@" in netloc:
        netloc = netloc.rsplit("@", 1)[1]
    if netloc.startswith("["):
        end = netloc.find("]")
        return netloc[1:end].lower() if end != -1 else ""
    return netloc.split(":", 1)[0].lower()


def resolve_allowed_public_https_url(
    url: str,
    allow_hosts_env: str = "",
    resolve_dns: bool = True,
    require_allowlist: bool = False,
) -> tuple[bool, list[str], str]:
    """Validate public HTTPS URL against SSRF & return pre-verified pinned IP list."""
    try:
        u = urllib.parse.urlparse(url)
        port = u.port or 443
    except Exception:
        return False, [], "INVALID_URL"

    if u.scheme != "https" or not u.hostname or u.username or u.password:
        return False, [], "SCHEME_OR_AUTH_REJECTED"

    raw_host = _extract_raw_host(url).rstrip(".")
    host = u.hostname.lower().rstrip(".")
    if not raw_host or raw_host != host:
        return False, [], "HOST_MISMATCH"
    if (
        not host
        or host in ("localhost", "127.0.0.1", "::1")
        or host.endswith((".localhost", ".local", ".internal", ".home.arpa"))
    ):
        return False, [], "LOCAL_HOST_REJECTED"

    if ":" not in host:
        labels = host.split(".")
        if all(NUMERIC_HOST_LABEL_RE.match(lbl) for lbl in labels):
            if not CANONICAL_IPV4_RE.match(host):
                return False, [], "NON_CANONICAL_NUMERIC_HOST"

    allow_raw = (allow_hosts_env or "").strip()
    if require_allowlist and not allow_raw:
        return False, [], "ALLOWLIST_REQUIRED"
    if allow_raw:
        allowed = {h.strip().lower().rstrip(".") for h in allow_raw.split(",") if h.strip()}
        if host not in allowed:
            return False, [], "HOST_NOT_IN_ALLOWLIST"

    try:
        ip = ipaddress.ip_address(host)
        if not _is_global_public_ip(ip):
            return False, [], "NON_PUBLIC_IP"
        return True, [str(ip)], ""
    except ValueError:
        if resolve_dns:
            try:
                infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
                if not infos:
                    return False, [], "DNS_EMPTY"
                pinned: list[str] = []
                for info in infos:
                    resolved = ipaddress.ip_address(info[4][0])
                    if not _is_global_public_ip(resolved):
                        return False, [], "DNS_RESOLVED_NON_PUBLIC_IP"
                    s = str(resolved)
                    if s not in pinned:
                        pinned.append(s)
                return True, pinned, ""
            except OSError:
                return False, [], "DNS_RESOLUTION_FAILED"
    return True, [], ""


def is_allowed_public_https_url(
    url: str,
    allow_hosts_env: str = "",
    resolve_dns: bool = True,
    require_allowlist: bool = False,
) -> bool:
    ok, _, _ = resolve_allowed_public_https_url(
        url,
        allow_hosts_env=allow_hosts_env,
        resolve_dns=resolve_dns,
        require_allowlist=require_allowlist,
    )
    return ok


def http_json(method: str, url: str, token: str, payload=None, timeout: int = 20) -> tuple[int, dict]:
    headers = {
        "Authorization": f"Bearer {token}",
        "Accept": "application/json",
        "User-Agent": "testied-closed-loop-orchestrator/4.0",
    }
    body = None
    if payload is not None:
        body = canonical_json(payload).encode("utf-8")
        headers["Content-Type"] = "application/json; charset=utf-8"
    req = urllib.request.Request(url, data=body, headers=headers, method=method)
    parsed = urllib.parse.urlparse(url)
    handlers = [NoRedirectHandler()]
    if parsed.hostname in ("127.0.0.1", "localhost", "::1"):
        handlers.append(urllib.request.ProxyHandler({}))
    opener = urllib.request.build_opener(*handlers)
    try:
        with opener.open(req, timeout=timeout) as resp:
            raw = resp.read(2 * 1024 * 1024).decode("utf-8")
            return resp.status, json.loads(raw)
    except urllib.error.HTTPError as e:
        raw = e.read(65536).decode("utf-8", errors="replace") if e.fp else ""
        try:
            return e.code, json.loads(raw)
        except Exception:
            return e.code, {"ok": False, "error": raw or str(e)}


def run_sillok_snapshot(
    seal_script: str,
    manifest_path: str,
    author: str,
    domain: str,
    summary: str,
    python_bin: str = "/usr/bin/python3",
) -> str:
    cmd = [
        python_bin,
        "-I",
        os.path.expanduser(seal_script),
        "add",
        "--kind",
        "SNAPSHOT",
        "--domain",
        domain,
        "--file",
        manifest_path,
        "--author",
        author,
        "--text",
        summary,
    ]
    proc = subprocess.run(cmd, env=_sillok_subprocess_env(), capture_output=True, text=True, check=False)
    combined = (proc.stdout or "") + "\n" + (proc.stderr or "")
    if proc.returncode != 0:
        raise RuntimeError(f"Sillok seal failed (rc={proc.returncode}): {combined.strip()}")
    m = SILLOK_ID_RE.search(combined)
    if not m:
        raise RuntimeError(f"Sillok seal returned rc=0 but no S-YYYYMMDD-NNNN receipt found: {combined.strip()}")
    return m.group(1)


def verify_sillok_reveal(
    seal_script: str,
    receipt_id: str,
    expected_manifest_sha256: str,
    python_bin: str = "/usr/bin/python3",
    expected_filename: str = "",
) -> bool:
    """Strict structured `seal.py reveal <S-ID>` verification (Astra L4 + M06):
    Requires receipt_id AND `SNAPSHOT` kind in header, zero mismatch text, valid JSON `files[]` with exact sha256
    (and exact filename when provided).
    """
    if not SILLOK_ID_RE.fullmatch(receipt_id or ""):
        return False
    expected_lower = (expected_manifest_sha256 or "").lower()
    if not HEX64_RE.fullmatch(expected_lower):
        return False

    cmd = [
        python_bin,
        "-I",
        os.path.expanduser(seal_script),
        "reveal",
        receipt_id,
    ]
    proc = subprocess.run(cmd, env=_sillok_subprocess_env(), capture_output=True, text=True, check=False)
    if proc.returncode != 0:
        return False
    out = proc.stdout or ""
    brace_idx = out.find("{")
    if brace_idx == -1:
        return False

    header = out[:brace_idx]
    if "불일치" in header:
        return False
    header_lines = [ln.strip() for ln in header.splitlines() if ln.strip()]
    if not header_lines:
        return False
    first_tokens = header_lines[0].split()
    if len(first_tokens) < 2 or first_tokens[0] != receipt_id or first_tokens[1] != "SNAPSHOT":
        return False

    try:
        doc = json.loads(out[brace_idx:])
    except Exception:
        return False
    if not isinstance(doc, dict):
        return False
    files = doc.get("files")
    if not isinstance(files, list) or len(files) == 0:
        return False
    for fobj in files:
        if isinstance(fobj, dict):
            val = fobj.get("sha256")
            if isinstance(val, str) and val.lower() == expected_lower:
                if expected_filename and str(fobj.get("name", "")) != expected_filename:
                    continue
                return True
    return False


def find_existing_sillok_receipt_by_sha256(
    seal_script: str,
    expected_manifest_sha256: str,
    domain: str = "galenos",
    python_bin: str = "/usr/bin/python3",
    max_scan: int = 30,
) -> str | None:
    """Search recent Sillok SNAPSHOT entries via `seal.py status --all` + strict `reveal`."""
    expected_lower = (expected_manifest_sha256 or "").lower()
    if not HEX64_RE.fullmatch(expected_lower):
        return None
    cmd = [
        python_bin,
        "-I",
        os.path.expanduser(seal_script),
        "status",
        "--all",
    ]
    proc = subprocess.run(cmd, env=_sillok_subprocess_env(), capture_output=True, text=True, check=False)
    if proc.returncode != 0:
        return None

    candidates: list[str] = []
    for raw_line in (proc.stdout or "").splitlines():
        parts = raw_line.strip().split()
        if len(parts) >= 3 and SILLOK_ID_RE.fullmatch(parts[0]) and parts[1] == "SNAPSHOT":
            if not domain or parts[2] == domain:
                candidates.append(parts[0])

    for sid in reversed(candidates[-max_scan:]):
        if verify_sillok_reveal(seal_script, sid, expected_lower, python_bin):
            return sid
    return None


def post_signed_grant_webhook(
    webhook_url: str,
    webhook_secret: str,
    batch_id: str,
    packet_sha256: str,
    packet_raw: str,
    allow_hosts_env: str = "",
    timeout: int = 20,
    resolve_dns: bool = True,
    require_allowlist: bool = True,
) -> tuple[int, str]:
    if len(webhook_secret or "") < 32:
        raise RuntimeError("SIGNATURE_KEY_REQUIRED: COMPUTE_GRANT_WEBHOOK_SECRET (>= 32 chars) is mandatory")
    ok, pinned_ips, reason = resolve_allowed_public_https_url(
        webhook_url,
        allow_hosts_env=allow_hosts_env,
        resolve_dns=resolve_dns,
        require_allowlist=require_allowlist,
    )
    if not ok:
        raise RuntimeError(f"SSRF_REJECTED: COMPUTE_GRANT_WEBHOOK_URL rejected ({reason})")

    sig = hmac.new(
        webhook_secret.encode("utf-8"),
        packet_raw.encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()
    headers = {
        "Content-Type": "application/json; charset=utf-8",
        "Idempotency-Key": batch_id,
        "X-Testied-Packet-Sha256": packet_sha256,
        "X-Testied-Signature": sig,
        "User-Agent": "testied-closed-loop-orchestrator/4.0",
    }
    req = urllib.request.Request(
        webhook_url,
        data=packet_raw.encode("utf-8"),
        headers=headers,
        method="POST",
    )
    handlers: list = [NoRedirectHandler()]
    if pinned_ips:
        handlers.append(_PinnedHTTPSHandler(pinned_ips[0]))
    opener = urllib.request.build_opener(*handlers)
    with opener.open(req, timeout=timeout) as resp:
        # Rev 4 (Astra L7): strictly bounded byte read (<= 4096 bytes) before truncation
        receipt = resp.read(MAX_WEBHOOK_RESPONSE_BYTES).decode("utf-8", errors="replace")[:280] or f"HTTP {resp.status}"
        return resp.status, receipt


def render_grant_dossier_markdown(batch: dict, packet: dict) -> str:
    deficit = packet.get("pool_deficit", {})
    gov = packet.get("governance", {})
    proofs = packet.get("sealed_demand_proofs", [])
    lines = [
        f"# Testied Institutional Compute Grant Request — `{batch['batch_id']}`",
        "",
        f"- **Target Institution:** `{batch['target_institution']}`",
        f"- **Generated At (UTC):** `{packet.get('generated_at', batch.get('created_at', ''))}`",
        f"- **Canonical Packet SHA-256:** `{batch['packet_sha256']}`",
        f"- **Governance:** Cost-only compute sponsorship (`zero_private_dividend={gov.get('zero_private_dividend')}`, `zero_commercial_billing={gov.get('zero_commercial_billing')}`)",
        f"- **Contracting Entity:** {gov.get('contracting_entity', 'RISCON Co., Ltd. (578-88-03643)')}",
        f"- **Audit Chain Head:** `{gov.get('audit_chain_head', '')}` (seq `{gov.get('audit_last_seq', 0)}`)",
        "",
        "## Verified Pool Deficit & Demand Summary (PII-Free)",
        "",
        f"- Self-staked pool total / allocated / available: `{deficit.get('staked_units', 0)}` / `{deficit.get('allocated_units', 0)}` / `{deficit.get('available_units', 0)}` units",
        f"- Waitlisted Sillok-sealed hospitals in this batch: **{deficit.get('waitlisted_cases', len(proofs))}** (including **{deficit.get('endorsed_small_hospitals', 0)}** small hospitals backed by DKIM/DMARC-verified tertiary-hospital recommendations)",
        f"- Requested additional compute capacity: **{deficit.get('requested_units', 0)} bed-equivalent units**",
        f"- Reference monthly actual-cost estimate: **KRW {deficit.get('estimated_monthly_total_krw', 0):,}** (AI orchestration KRW {deficit.get('estimated_monthly_ai_orch_krw', 0):,} + compute KRW {deficit.get('estimated_monthly_compute_krw', 0):,})",
        f"- Sillok cryptographic receipts: {', '.join(f'`{r}`' for r in packet.get('sillok_receipt_ids', []))}",
        "",
        "## Cryptographically Sealed Hospital Demand Proofs (Zero PII)",
        "",
        "| Case ID | Track | Tier | Country | Beds | Delivery Rooms | Units | Case Sillok Receipt | Endorsement Receipt | Commitment SHA-256 (prefix) |",
        "|---|---|---|---:|---:|---:|---:|---|---|---|",
    ]
    for p in proofs:
        lines.append(
            f"| `{p['case_id']}` | `{p['track']}` | `{p['hospital_tier']}` | `{p['country_code']}` | "
            f"{p['bed_count']} | {p['delivery_room_count']} | {p['requested_units']} | "
            f"`{p['sillok_receipt_id']}` | `{p.get('endorsement_sillok_receipt_id') or '-'}` | "
            f"`{p['commitment_sha256'][:16]}…` |"
        )
    lines.append("")
    lines.append("> Independent verification: Every `commitment_sha256` and `endorsement_sha256` is sealed in RISCON Sillok (`RFC 3161` DigiCert/FreeTSA anchored) without personal data.")
    return "\n".join(lines) + "\n"


def render_audit_digest_markdown(summary: dict) -> str:
    t = summary["telemetry"]
    chain = summary["audit_chain"]
    inv = summary.get("pool_invariant", {"ok": True})
    pending_domains = summary.get("pending_domain_verify", [])
    lines = [
        "# Testied Closed-Loop Founder Audit Digest (1-Human Audit View · Rev 4)",
        "",
        f"- **Audit Hash Chain Integrity:** `{'PASS' if summary['audit_chain_verified'] else 'BROKEN'}` ({chain['count']} events, head `{chain['head_hash'][:16]}…`, reason `{chain.get('reason') or 'ok'}`)",
        f"- **Pool & Grant Invariant:** `{'PASS' if summary.get('pool_invariant_verified', True) else 'DRIFT'}` (pool={inv.get('pool_allocated_units', t['allocated_units'])}, cases={inv.get('sum_cases_allocated', t['allocated_units'])}, ledger={inv.get('sum_ledger_active', t['allocated_units'])}, grant_mismatches={inv.get('grant_credit_mismatches', 0)}, safety_floor_intact={inv.get('safety_floor_intact', True)})",
        f"- **Circuit Breaker:** `{'OPEN (HOLD)' if t['circuit_breaker_open'] else 'CLOSED (AUTO)'}`",
        f"- **Self-Staked Pool:** `{t['allocated_units']} / {t['staked_units']}` allocated (`{t.get('self_available_units', t['available_units'])}` self-available, safety floor `{t.get('safety_floor_units', 100)}`u, single-case auto cap `{t.get('max_single_auto_units', 100)}`u)",
        f"- **Cases:** total `{t['total_cases']}` · Sillok-sealed `{t['sealed_cases']}` · allocated `{t['allocated_cases']}` · waitlisted `{t['waitlisted_cases']}` (`{t['waitlisted_units']}` units) · Tier-B pending domain review `{t.get('pending_domain_verify_cases', 0)}`",
        f"- **Small Hospital Referrals / Verified Endorsements:** `{t['small_hospital_cases']}` requests · `{t['endorsements_collected']}` DKIM-verified endorsements",
        f"- **Compute Institution Grant Batches:** `{t['grant_batches_queued']}` queued · `{t['grant_batches_dispatched']}` dispatched/credited",
        "",
    ]
    if pending_domains:
        lines.extend([
            "## Tier B Unregistered Domains Awaiting 1-Human Audit Promotion",
            "",
            "| Case ID | Track | Authorizing Domain | Units | Country | Created (UTC) |",
            "|---|---|---|---:|---:|---|",
        ])
        for pd in pending_domains:
            lines.append(
                f"| `{pd['case_id']}` | `{pd['track']}` | `{pd['authorizing_domain']}` | {pd['requested_units']} | `{pd['country_code']}` | `{pd['created_at']}` |"
            )
        lines.append("")

    lines.extend([
        "## Recent Chained Audit Events",
        "",
        "| Seq | Event | Case / Batch | Actor | Timestamp (UTC) | Hash (prefix) |",
        "|---:|---|---|---|---|---|",
    ])
    for ev in summary.get("recent_events", [])[:20]:
        lines.append(
            f"| {ev['seq']} | `{ev['event_type']}` | `{ev['case_id'] or '-'}` | `{ev['actor']}` | `{ev['created_at']}` | `{ev['event_hash'][:16]}…` |"
        )
    return "\n".join(lines) + "\n"


def load_loop_state(state_file: str) -> dict:
    if os.path.exists(state_file):
        with open(state_file, "r", encoding="utf-8") as f:
            return json.load(f)
    return {}


def save_loop_state(state_file: str, state: dict) -> None:
    os.makedirs(os.path.dirname(state_file), exist_ok=True)
    tmp = state_file + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(state, f, indent=2, ensure_ascii=False)
    os.replace(tmp, state_file)


def _write_audit_digest(state_dir: str, summary: dict) -> None:
    with open(os.path.join(state_dir, "audit-digest-latest.json"), "w", encoding="utf-8") as f:
        json.dump(summary, f, indent=2, ensure_ascii=False)
    with open(os.path.join(state_dir, "audit-digest-latest.md"), "w", encoding="utf-8") as f:
        f.write(render_audit_digest_markdown(summary))


def _fetch_audit_summary(
    base: str,
    token: str,
    loop_state: dict,
    incremental: bool = False,
    backfill: bool = False,
) -> tuple[int, dict]:
    params: dict[str, str] = {}
    anchor = loop_state.get("last_anchored_audit")
    if isinstance(anchor, dict) and anchor.get("last_seq") and anchor.get("head_hash"):
        params["anchor_seq"] = str(anchor["last_seq"])
        params["anchor_hash"] = str(anchor["head_hash"])
    if incremental:
        params["incremental"] = "1"
    if backfill:
        params["backfill"] = "1"
    qs = ("?" + urllib.parse.urlencode(params)) if params else ""
    return http_json("GET", f"{base}/api/intake/admin/audit-summary{qs}", token)


def _trip_shared_breaker_best_effort(base: str, token: str, reason_code: str) -> None:
    """Open shared server circuit breaker whenever local audit detects chain corruption or pool drift (Astra M6)."""
    try:
        http_json(
            "POST",
            f"{base}/api/intake/admin/circuit-breaker",
            token,
            {"open": True, "reason_code": reason_code},
        )
    except Exception:
        pass


def _advance_local_audit_anchor(loop_state: dict, audit_summary: dict) -> None:
    chain = audit_summary.get("audit_chain") or {}
    if not chain.get("ok"):
        return
    best_seq = int(chain.get("last_seq") or 0)
    best_hash = str(chain.get("head_hash") or "")
    sillok_anchor = chain.get("latest_sillok_anchor") or {}
    post_seq = int(sillok_anchor.get("post_commit_audit_seq") or 0)
    post_hash = str(sillok_anchor.get("post_commit_audit_hash") or "")
    if post_seq > best_seq and HEX64_RE.fullmatch(post_hash):
        best_seq = post_seq
        best_hash = post_hash

    prior = loop_state.get("last_anchored_audit") or {}
    prior_seq = int(prior.get("last_seq") or 0)
    if best_seq >= prior_seq and best_seq > 0 and HEX64_RE.fullmatch(best_hash):
        loop_state["last_anchored_audit"] = {"last_seq": best_seq, "head_hash": best_hash}


def _commit_verified_receipt(
    base: str,
    token: str,
    seal_script: str,
    python_bin: str,
    seal_batch_id: str,
    receipt_id: str,
    manifest_sha256: str,
    audit_last_seq: int,
    audit_chain_head: str,
    loop_state: dict,
    state_file: str,
    seal_lease_token: str = "",
    expected_filename: str = "",
) -> tuple[int, dict | None]:
    if not verify_sillok_reveal(
        seal_script,
        receipt_id,
        manifest_sha256,
        python_bin,
        expected_filename=expected_filename,
    ):
        print(
            f"ERROR: Sillok reveal verification failed for receipt {receipt_id} (manifest={manifest_sha256})",
            file=sys.stderr,
        )
        return 1, None

    payload = {
        "seal_batch_id": seal_batch_id,
        "sillok_receipt_id": receipt_id,
        "manifest_sha256": manifest_sha256,
    }
    if seal_lease_token:
        payload["seal_lease_token"] = seal_lease_token

    c_status, commit_res = http_json("POST", f"{base}/api/intake/admin/commit-seal", token, payload)
    if c_status != 200 or not commit_res.get("ok"):
        print(f"ERROR: commit-seal failed ({c_status}): {commit_res}", file=sys.stderr)
        return 1, commit_res

    loop_state["last_sillok_receipt"] = receipt_id
    loop_state["last_manifest_sha256"] = manifest_sha256
    if audit_last_seq and audit_chain_head:
        prior_seq = int((loop_state.get("last_anchored_audit") or {}).get("last_seq") or 0)
        if int(audit_last_seq) >= prior_seq:
            loop_state["last_anchored_audit"] = {
                "last_seq": int(audit_last_seq),
                "head_hash": audit_chain_head,
            }
    if commit_res.get("batch_status", "SEALED") == "SEALED":
        loop_state.pop("pending_seal_batch", None)
    save_loop_state(state_file, loop_state)
    return 0, commit_res


def _run_tick_locked(args, token: str, base: str, state_dir: str) -> int:
    seals_dir = os.path.join(state_dir, "loop-seals")
    grants_dir = os.path.join(state_dir, "compute-requests")
    state_file = os.path.join(state_dir, "orchestrator-state.json")
    os.makedirs(seals_dir, exist_ok=True)
    os.makedirs(grants_dir, exist_ok=True)

    loop_state = load_loop_state(state_file)
    now_kst = datetime.datetime.now(KST)
    today_kst = now_kst.strftime("%Y-%m-%d")

    # 1. Pre-flight Audit Gate (bounded incremental + rotating historical backfill)
    a0_status, summary0 = _fetch_audit_summary(base, token, loop_state, incremental=True, backfill=True)
    if a0_status != 200 or not summary0.get("ok"):
        print(f"ERROR: initial audit-summary failed ({a0_status}): {summary0}", file=sys.stderr)
        return 1
    _write_audit_digest(state_dir, summary0)

    if not summary0.get("audit_chain_verified"):
        _trip_shared_breaker_best_effort(base, token, "AUDIT_ANOMALY_CHAIN_BROKEN")
        print(f"CRITICAL: Audit hash chain integrity FAILED: {summary0.get('audit_chain')}", file=sys.stderr)
        return 3
    if not summary0.get("pool_invariant_verified", True):
        _trip_shared_breaker_best_effort(base, token, "AUDIT_ANOMALY_POOL_DRIFT")
        print(f"CRITICAL: Pool/grant invariant DRIFT detected: {summary0.get('pool_invariant')}", file=sys.stderr)
        return 3

    # 2. Crash-safe recovery of interrupted `SEALING` or `SEALED_UNCOMMITTED` batches
    #    (Runs BEFORE breaker halt check for already-issued receipts so an existing Sillok receipt is NEVER orphaned!)
    pending_recovery = loop_state.get("pending_seal_batch")
    handled_recovery = False
    if isinstance(pending_recovery, dict) and pending_recovery.get("status") == "SEALING":
        rec_hash = pending_recovery["manifest_sha256"]
        rec_batch_id = pending_recovery["seal_batch_id"]
        if not args.dry_run:
            found_receipt = find_existing_sillok_receipt_by_sha256(
                seal_script=args.seal_script,
                expected_manifest_sha256=rec_hash,
                domain=args.domain,
                python_bin=args.python_bin,
            )
            if found_receipt:
                pending_recovery["status"] = "SEALED_UNCOMMITTED"
                pending_recovery["sillok_receipt_id"] = found_receipt
                save_loop_state(state_file, loop_state)
                print(f"RECOVERED_SEALING_RECEIPT: found existing {found_receipt} for batch {rec_batch_id}")
            elif not getattr(args, "recover_sealing", False):
                print(
                    f"CRITICAL: AMBIGUOUS_SEALING_STATE_HALT for batch {rec_batch_id} "
                    f"(manifest={rec_hash[:16]}…). No matching Sillok SNAPSHOT found in recent log; "
                    "refusing automatic double-seal. Re-run with --recover-sealing after audit check.",
                    file=sys.stderr,
                )
                return 4
            else:
                rel_s, rel_res = http_json(
                    "POST",
                    f"{base}/api/intake/admin/release-seal",
                    token,
                    {
                        "seal_batch_id": rec_batch_id,
                        "seal_lease_token": str(pending_recovery.get("seal_lease_token") or ""),
                        "force": True,
                    },
                )
                if rel_s not in (200, 409):
                    print(f"ERROR: release-seal failed ({rel_s}): {rel_res}", file=sys.stderr)
                    return 4
                loop_state.pop("pending_seal_batch", None)
                save_loop_state(state_file, loop_state)
                pending_recovery = None

    if isinstance(pending_recovery, dict) and pending_recovery.get("status") == "SEALED_UNCOMMITTED":
        handled_recovery = True
        rec_receipt = pending_recovery["sillok_receipt_id"]
        rec_hash = pending_recovery["manifest_sha256"]
        rec_batch_id = pending_recovery["seal_batch_id"]
        rec_filename = os.path.basename(pending_recovery.get("manifest_path", "")) if pending_recovery.get("manifest_path") else ""
        if not args.dry_run:
            rc, commit_res = _commit_verified_receipt(
                base=base,
                token=token,
                seal_script=args.seal_script,
                python_bin=args.python_bin,
                seal_batch_id=rec_batch_id,
                receipt_id=rec_receipt,
                manifest_sha256=rec_hash,
                audit_last_seq=int(pending_recovery.get("audit_last_seq") or 0),
                audit_chain_head=str(pending_recovery.get("audit_chain_head") or ""),
                loop_state=loop_state,
                state_file=state_file,
                seal_lease_token=str(pending_recovery.get("seal_lease_token") or ""),
                expected_filename=rec_filename,
            )
            if rc != 0:
                return rc
            print(f"RECOVERED_COMMIT: {rec_receipt} (batch {rec_batch_id}, status={(commit_res or {}).get('batch_status')})")

    if summary0["telemetry"].get("circuit_breaker_open"):
        print("CIRCUIT_BREAKER_OPEN: halting new Sillok sealing and grant dispatch (founder audit hold).")
        return 0

    if not handled_recovery:
        # 3. Claim immutable single-active Sillok seal batch + acquire exclusive `begin-seal` ownership!
        cl_status, claim_res = http_json("POST", f"{base}/api/intake/admin/claim-seal-batch", token, {})
        if cl_status == 423:
            print("CIRCUIT_BREAKER_OPEN: claim-seal-batch rejected by server.")
            return 0
        if cl_status != 200 or not claim_res.get("ok"):
            print(f"ERROR: claim-seal-batch failed ({cl_status}): {claim_res}", file=sys.stderr)
            return 1

        batch = claim_res.get("batch")
        if batch:
            manifest_raw = batch["manifest_json"]
            local_hash = sha256_hex(manifest_raw)
            if local_hash != batch["manifest_sha256"]:
                print(
                    f"ERROR: Claimed manifest SHA-256 mismatch (server={batch['manifest_sha256']}, local={local_hash})",
                    file=sys.stderr,
                )
                return 1
            parsed_manifest = json.loads(manifest_raw)
            if (
                parsed_manifest.get("schema") != "riscon.testied.sillok-manifest.v2"
                or parsed_manifest.get("seal_batch_id") != batch["seal_batch_id"]
            ):
                print("ERROR: Unexpected Sillok manifest schema or seal_batch_id", file=sys.stderr)
                return 1
            if canonical_json(parsed_manifest) != manifest_raw:
                print("ERROR: Canonical JSON parity mismatch between Worker and Python", file=sys.stderr)
                return 1

            if batch.get("status") == "COMMITTING" and batch.get("sillok_receipt_id"):
                if not args.dry_run:
                    rc, commit_result = _commit_verified_receipt(
                        base=base,
                        token=token,
                        seal_script=args.seal_script,
                        python_bin=args.python_bin,
                        seal_batch_id=batch["seal_batch_id"],
                        receipt_id=batch["sillok_receipt_id"],
                        manifest_sha256=local_hash,
                        audit_last_seq=int(batch["audit_last_seq"]),
                        audit_chain_head=batch["audit_chain_head"],
                        loop_state=loop_state,
                        state_file=state_file,
                    )
                    if rc != 0:
                        return rc
                    print(
                        f"RESUMED_COMMIT: {batch['sillok_receipt_id']} (batch={batch['seal_batch_id']}, "
                        f"status={(commit_result or {}).get('batch_status')})"
                    )
            elif batch.get("status") == "SEALING":
                # Another orchestrator already acquired exclusive SEALING ownership — check if receipt exists else wait!
                existing_sid = find_existing_sillok_receipt_by_sha256(
                    seal_script=args.seal_script,
                    expected_manifest_sha256=local_hash,
                    domain=args.domain,
                    python_bin=args.python_bin,
                )
                if existing_sid and not args.dry_run:
                    rc, commit_result = _commit_verified_receipt(
                        base=base,
                        token=token,
                        seal_script=args.seal_script,
                        python_bin=args.python_bin,
                        seal_batch_id=batch["seal_batch_id"],
                        receipt_id=existing_sid,
                        manifest_sha256=local_hash,
                        audit_last_seq=int(batch["audit_last_seq"]),
                        audit_chain_head=batch["audit_chain_head"],
                        loop_state=loop_state,
                        state_file=state_file,
                    )
                    if rc != 0:
                        return rc
                    print(f"RECOVERED_SEALING_COMMIT: {existing_sid} (batch={batch['seal_batch_id']})")
                else:
                    print(f"SEAL_OWNED_BY_OTHER: batch {batch['seal_batch_id']} is already SEALING by {batch.get('seal_owner')}; skipping duplicate seal.")
            else:
                is_scheduled_author = args.author.startswith("예약/")
                if is_scheduled_author and loop_state.get("last_scheduled_seal_kst_date") == today_kst and not args.force_seal:
                    print(
                        f"INFO: Scheduled Sillok SNAPSHOT already executed today ({today_kst} KST); "
                        f"deferring batch {batch['seal_batch_id']} ({batch['item_count']} item(s)) per Directive 10."
                    )
                else:
                    ts = datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
                    manifest_filename = f"sillok-manifest-{ts}-{local_hash[:12]}.json"
                    manifest_path = os.path.join(seals_dir, manifest_filename)
                    with open(manifest_path, "w", encoding="utf-8") as f:
                        f.write(manifest_raw)

                    summary_text = (
                        f"Testied 실비 컴퓨팅 후원약정·추천서 폐루프 PII-free 매니페스트 봉인 "
                        f"(batch={batch['seal_batch_id']}, {batch['item_count']}건, manifest_sha256={local_hash[:16]}, "
                        f"audit_seq={batch['audit_last_seq']})"
                    )
                    if args.dry_run:
                        print(f"DRY-RUN: would seal {manifest_path} (batch={batch['seal_batch_id']}, sha256={local_hash})")
                    else:
                        # Re-check full health (chain + invariant + breaker) right before exclusive begin-seal! (Astra M2)
                        pre_s, pre_sum = _fetch_audit_summary(base, token, loop_state, incremental=True)
                        if (
                            pre_s != 200
                            or not pre_sum.get("ok")
                            or not pre_sum.get("audit_chain_verified")
                            or not pre_sum.get("pool_invariant_verified", True)
                            or pre_sum["telemetry"].get("circuit_breaker_open")
                        ):
                            print("PRE_SEAL_GATE_HALT: aborted before exclusive begin-seal.")
                            return 0

                        # Acquire exclusive server-side `CLAIMED -> SEALING` lock (Astra H2!)
                        bs_status, bs_res = http_json(
                            "POST",
                            f"{base}/api/intake/admin/begin-seal",
                            token,
                            {"seal_batch_id": batch["seal_batch_id"], "owner": args.author[:64]},
                        )
                        if bs_status == 423:
                            print(f"CIRCUIT_BREAKER_OPEN: begin-seal rejected ({bs_res.get('code')}).")
                            return 0
                        if bs_status != 200 or not bs_res.get("ok"):
                            print(f"ERROR: begin-seal failed ({bs_status}): {bs_res}", file=sys.stderr)
                            return 1
                        if bs_res.get("action") != "EXECUTE_SEAL":
                            print(f"SEAL_OWNED_BY_OTHER: {batch['seal_batch_id']} ({bs_res.get('status')}); skipping duplicate seal.")
                        else:
                            seal_lease_token = bs_res.get("seal_lease_token", "")
                            # Persist SEALING state BEFORE calling seal.py
                            loop_state["pending_seal_batch"] = {
                                "status": "SEALING",
                                "seal_batch_id": batch["seal_batch_id"],
                                "seal_lease_token": seal_lease_token,
                                "manifest_sha256": local_hash,
                                "manifest_path": manifest_path,
                                "audit_last_seq": batch["audit_last_seq"],
                                "audit_chain_head": batch["audit_chain_head"],
                            }
                            save_loop_state(state_file, loop_state)

                            # Last-instant Sillok deduplication check before `seal.py add`
                            existing_sid = find_existing_sillok_receipt_by_sha256(
                                seal_script=args.seal_script,
                                expected_manifest_sha256=local_hash,
                                domain=args.domain,
                                python_bin=args.python_bin,
                            )
                            if existing_sid:
                                sealed_receipt = existing_sid
                                expected_fname = ""
                            else:
                                try:
                                    sealed_receipt = run_sillok_snapshot(
                                        seal_script=args.seal_script,
                                        manifest_path=manifest_path,
                                        author=args.author,
                                        domain=args.domain,
                                        summary=summary_text,
                                        python_bin=args.python_bin,
                                    )
                                except Exception as seal_err:
                                    # Fable M2: If seal.py failed BEFORE creating a receipt, release server SEALING lock cleanly!
                                    post_err_sid = find_existing_sillok_receipt_by_sha256(
                                        seal_script=args.seal_script,
                                        expected_manifest_sha256=local_hash,
                                        domain=args.domain,
                                        python_bin=args.python_bin,
                                    )
                                    if post_err_sid:
                                        sealed_receipt = post_err_sid
                                        expected_fname = ""
                                    else:
                                        http_json(
                                            "POST",
                                            f"{base}/api/intake/admin/release-seal",
                                            token,
                                            {
                                                "seal_batch_id": batch["seal_batch_id"],
                                                "seal_lease_token": seal_lease_token,
                                                "force": False,
                                            },
                                        )
                                        loop_state.pop("pending_seal_batch", None)
                                        save_loop_state(state_file, loop_state)
                                        print(f"ERROR: seal.py failed before receipt; released SEALING lock: {seal_err}", file=sys.stderr)
                                        return 1
                                else:
                                    expected_fname = manifest_filename

                            loop_state["pending_seal_batch"]["status"] = "SEALED_UNCOMMITTED"
                            loop_state["pending_seal_batch"]["sillok_receipt_id"] = sealed_receipt
                            if is_scheduled_author:
                                loop_state["last_scheduled_seal_kst_date"] = today_kst
                            save_loop_state(state_file, loop_state)

                            rc, commit_result = _commit_verified_receipt(
                                base=base,
                                token=token,
                                seal_script=args.seal_script,
                                python_bin=args.python_bin,
                                seal_batch_id=batch["seal_batch_id"],
                                receipt_id=sealed_receipt,
                                manifest_sha256=local_hash,
                                audit_last_seq=int(batch["audit_last_seq"]),
                                audit_chain_head=batch["audit_chain_head"],
                                loop_state=loop_state,
                                state_file=state_file,
                                seal_lease_token=seal_lease_token,
                                expected_filename=expected_fname,
                            )
                            if rc != 0:
                                return rc
                            print(
                                f"SEALED: {sealed_receipt} (batch={batch['seal_batch_id']}, {batch['item_count']} case(s), "
                                f"status={(commit_result or {}).get('batch_status')}) -> "
                                f"{json.dumps((commit_result or {}).get('outcomes', []), ensure_ascii=False)}"
                            )

    # 4. Inspect queued compute-institution grant batches (with token-authenticated failure release!)
    status2, pending2 = http_json("GET", f"{base}/api/intake/admin/pending", token)
    if status2 != 200 or not pending2.get("ok"):
        print(f"ERROR: secondary pending check failed ({status2}): {pending2}", file=sys.stderr)
        return 1

    webhook_url = os.environ.get("COMPUTE_GRANT_WEBHOOK_URL", "").strip()
    webhook_secret = os.environ.get("COMPUTE_GRANT_WEBHOOK_SECRET", "").strip()
    allow_hosts_env = os.environ.get("GRANT_WEBHOOK_ALLOW_HOSTS", "").strip()
    require_allowlist = not getattr(args, "allow_unlisted_host", False)
    dispatch_errors = 0

    if not pending2.get("circuit_breaker_open"):
        for batch in pending2.get("queued_grant_batches", []):
            packet_raw = batch["packet_json"]
            if sha256_hex(packet_raw) != batch["packet_sha256"]:
                print(f"ERROR: Grant batch {batch['batch_id']} packet SHA-256 mismatch!", file=sys.stderr)
                return 1
            packet_obj = json.loads(packet_raw)
            json_path = os.path.join(grants_dir, f"{batch['batch_id']}.json")
            md_path = os.path.join(grants_dir, f"{batch['batch_id']}.md")
            with open(json_path, "w", encoding="utf-8") as f:
                f.write(packet_raw)
            with open(md_path, "w", encoding="utf-8") as f:
                f.write(render_grant_dossier_markdown(batch, packet_obj))
            print(f"GRANT_PACKET_WRITTEN: {batch['batch_id']} -> {md_path}")

            if batch.get("dispatch_status") == "DISPATCH_UNCERTAIN":
                print(
                    f"GRANT_DISPATCH_UNCERTAIN_HOLD: {batch['batch_id']} "
                    "(awaiting founder `resolve-grant` confirmation or requeue)."
                )
                continue

            if args.allow_dispatch and webhook_url and not args.dry_run:
                lease_token = ""
                try:
                    if len(webhook_secret) < 32:
                        raise RuntimeError("SIGNATURE_KEY_REQUIRED: COMPUTE_GRANT_WEBHOOK_SECRET (>= 32 chars) required")
                    ok_url, _, url_reason = resolve_allowed_public_https_url(
                        webhook_url,
                        allow_hosts_env=allow_hosts_env,
                        require_allowlist=require_allowlist,
                    )
                    if not ok_url:
                        raise RuntimeError(f"SSRF_REJECTED: COMPUTE_GRANT_WEBHOOK_URL rejected ({url_reason})")

                    l_status, lease_res = http_json(
                        "POST",
                        f"{base}/api/intake/admin/claim-grant-dispatch",
                        token,
                        {"batch_id": batch["batch_id"], "owner": args.author[:40]},
                    )
                    if l_status in (409, 423):
                        print(f"GRANT_LEASE_SKIPPED: {batch['batch_id']} ({l_status}: {lease_res.get('code')})")
                        continue
                    if l_status != 200 or not lease_res.get("ok"):
                        raise RuntimeError(f"claim-grant-dispatch failed ({l_status}): {lease_res}")

                    lease_token = lease_res.get("dispatch_lease_token", "")
                    # Persist active lease token before outbound POST (Opus M-3!)
                    loop_state["pending_grant_dispatch"] = {
                        "batch_id": batch["batch_id"],
                        "dispatch_lease_token": lease_token,
                    }
                    save_loop_state(state_file, loop_state)

                    try:
                        http_code, receipt_text = post_signed_grant_webhook(
                            webhook_url=webhook_url,
                            webhook_secret=webhook_secret,
                            batch_id=batch["batch_id"],
                            packet_sha256=batch["packet_sha256"],
                            packet_raw=packet_raw,
                            allow_hosts_env=allow_hosts_env,
                            require_allowlist=require_allowlist,
                        )
                    except urllib.error.HTTPError as he:
                        # 3xx redirects & clear client rejections (400/401/403/404/422) release cleanly to QUEUED;
                        # 5xx server errors mark DISPATCH_UNCERTAIN to avoid blind duplicate POST!
                        is_uncertain = not ((300 <= he.code < 400) or he.code in (400, 401, 403, 404, 422))
                        http_json(
                            "POST",
                            f"{base}/api/intake/admin/release-grant-dispatch",
                            token,
                            {
                                "batch_id": batch["batch_id"],
                                "dispatch_lease_token": lease_token,
                                "uncertain": is_uncertain,
                                "reason": f"HTTP_{he.code}",
                            },
                        )
                        loop_state.pop("pending_grant_dispatch", None)
                        save_loop_state(state_file, loop_state)
                        raise
                    except Exception as post_exc:
                        http_json(
                            "POST",
                            f"{base}/api/intake/admin/release-grant-dispatch",
                            token,
                            {
                                "batch_id": batch["batch_id"],
                                "dispatch_lease_token": lease_token,
                                "uncertain": True,
                                "reason": str(post_exc)[:200],
                            },
                        )
                        loop_state.pop("pending_grant_dispatch", None)
                        save_loop_state(state_file, loop_state)
                        raise

                    if 200 <= http_code < 300:
                        d_status, d_res = http_json(
                            "POST",
                            f"{base}/api/intake/admin/grant-dispatched",
                            token,
                            {
                                "batch_id": batch["batch_id"],
                                "dispatch_lease_token": lease_token,
                                "channel": "webhook",
                                "receipt": receipt_text,
                            },
                        )
                        loop_state.pop("pending_grant_dispatch", None)
                        save_loop_state(state_file, loop_state)
                        if d_status != 200:
                            raise RuntimeError(f"grant-dispatched commit failed ({d_status}): {d_res}")
                        print(f"GRANT_DISPATCHED: {batch['batch_id']} ({receipt_text})")
                except Exception as exc:
                    dispatch_errors += 1
                    print(f"ERROR: grant dispatch failed for {batch['batch_id']}: {exc}", file=sys.stderr)

    # 5. Final bounded incremental audit refresh + shared breaker trigger on anomaly (Opus L-7 + Astra M6!)
    a_status, audit_summary = _fetch_audit_summary(base, token, loop_state, incremental=True, backfill=True)
    if a_status != 200 or not audit_summary.get("ok"):
        print(f"ERROR: final audit-summary failed ({a_status}): {audit_summary}", file=sys.stderr)
        return 1

    _write_audit_digest(state_dir, audit_summary)

    if not audit_summary.get("audit_chain_verified"):
        _trip_shared_breaker_best_effort(base, token, "AUDIT_ANOMALY_CHAIN_BROKEN")
        print(f"CRITICAL: Audit hash chain integrity FAILED: {audit_summary.get('audit_chain')}", file=sys.stderr)
        return 3
    if not audit_summary.get("pool_invariant_verified", True):
        _trip_shared_breaker_best_effort(base, token, "AUDIT_ANOMALY_POOL_DRIFT")
        print(f"CRITICAL: Pool/grant invariant DRIFT detected: {audit_summary.get('pool_invariant')}", file=sys.stderr)
        return 3

    _advance_local_audit_anchor(loop_state, audit_summary)
    save_loop_state(state_file, loop_state)

    print(
        f"AUDIT_OK: chain_events={audit_summary['audit_chain']['count']} "
        f"pool={audit_summary['telemetry']['allocated_units']}/{audit_summary['telemetry']['staked_units']} "
        f"waitlist={audit_summary['telemetry']['waitlisted_cases']} "
        f"pending_domain_verify={audit_summary['telemetry'].get('pending_domain_verify_cases', 0)}"
    )
    return 1 if dispatch_errors > 0 else 0


def cmd_tick(args) -> int:
    token = os.environ.get("TESTIED_LOOP_SECRET", "")
    if len(token) < 32:
        print("ERROR: TESTIED_LOOP_SECRET env var (>= 32 chars) is required.", file=sys.stderr)
        return 2

    base = args.base_url.rstrip("/")
    state_dir = os.path.abspath(args.state_dir)
    with _exclusive_state_lock(state_dir) as acquired:
        if not acquired:
            print("TICK_LOCK_HELD: another local orchestrator instance is active; exiting cleanly.")
            return 0
        return _run_tick_locked(args, token, base, state_dir)


def cmd_audit_report(args) -> int:
    token = os.environ.get("TESTIED_LOOP_SECRET", "")
    if len(token) < 32:
        print("ERROR: TESTIED_LOOP_SECRET env var (>= 32 chars) is required.", file=sys.stderr)
        return 2
    status, summary = http_json("GET", f"{args.base_url.rstrip('/')}/api/intake/admin/audit-summary", token)
    if status != 200 or not summary.get("ok"):
        print(f"ERROR: audit-summary failed ({status}): {summary}", file=sys.stderr)
        return 1
    print(render_audit_digest_markdown(summary))
    return 0 if (summary.get("audit_chain_verified") and summary.get("pool_invariant_verified", True)) else 3


def cmd_topup(args) -> int:
    token = os.environ.get("TESTIED_LOOP_SECRET", "")
    if len(token) < 32:
        print("ERROR: TESTIED_LOOP_SECRET env var (>= 32 chars) is required.", file=sys.stderr)
        return 2
    status, res = http_json(
        "POST",
        f"{args.base_url.rstrip('/')}/api/intake/admin/topup-pool",
        token,
        {
            "add_units": args.units,
            "source_code": args.source_code,
            "grant_batch_id": args.grant_batch_id or None,
            "tranche_ref": args.tranche_ref or "",
            "actor": "compute_grant" if args.grant_batch_id else "founder_audit",
        },
    )
    print(json.dumps(res, indent=2, ensure_ascii=False))
    return 0 if status == 200 and res.get("ok") else 1


def cmd_resolve_grant(args) -> int:
    token = os.environ.get("TESTIED_LOOP_SECRET", "")
    if len(token) < 32:
        print("ERROR: TESTIED_LOOP_SECRET env var (>= 32 chars) is required.", file=sys.stderr)
        return 2
    status, res = http_json(
        "POST",
        f"{args.base_url.rstrip('/')}/api/intake/admin/resolve-grant-dispatch",
        token,
        {
            "batch_id": args.batch_id,
            "action": args.action,
            "receipt": args.receipt or "",
        },
    )
    print(json.dumps(res, indent=2, ensure_ascii=False))
    return 0 if status == 200 and res.get("ok") else 1


def cmd_circuit_breaker(args) -> int:
    token = os.environ.get("TESTIED_LOOP_SECRET", "")
    if len(token) < 32:
        print("ERROR: TESTIED_LOOP_SECRET env var (>= 32 chars) is required.", file=sys.stderr)
        return 2
    status, res = http_json(
        "POST",
        f"{args.base_url.rstrip('/')}/api/intake/admin/circuit-breaker",
        token,
        {
            "open": args.action == "open",
            "reason_code": args.reason_code or ("FOUNDER_MANUAL_HOLD" if args.action == "open" else "FOUNDER_MANUAL_RESUME"),
        },
    )
    print(json.dumps(res, indent=2, ensure_ascii=False))
    return 0 if status == 200 and res.get("ok") else 1


def cmd_add_trusted_domain(args) -> int:
    token = os.environ.get("TESTIED_LOOP_SECRET", "")
    if len(token) < 32:
        print("ERROR: TESTIED_LOOP_SECRET env var (>= 32 chars) is required.", file=sys.stderr)
        return 2
    status, res = http_json(
        "POST",
        f"{args.base_url.rstrip('/')}/api/intake/admin/trusted-domains",
        token,
        {
            "domain": args.domain,
            "institution_id": args.institution_id or "",
            "institution_label": args.label,
            "country_code": args.country,
            "tier": args.tier,
            "allow_self_staked_pool": not args.endorse_only,
            "allow_endorse": True,
            "allow_subdomains": bool(args.allow_subdomains),
        },
    )
    print(json.dumps(res, indent=2, ensure_ascii=False))
    return 0 if status == 200 and res.get("ok") else 1


def main(argv=None) -> int:
    host = socket.gethostname().split(".")[0] or "mac"
    ap = argparse.ArgumentParser(description="Testied Closed-Loop Sponsorship & Sillok Orchestrator (Rev 4)")
    sub = ap.add_subparsers(dest="cmd", required=True)

    p_tick = sub.add_parser("tick", help="Run one autonomous Sillok seal + grant dossier + audit cycle")
    p_tick.add_argument("--base-url", default="https://testied.risconlabs.com")
    p_tick.add_argument("--state-dir", default=os.environ.get("TESTIED_STATE_DIR", ".state/closed-loop"))
    p_tick.add_argument("--seal-script", default=os.environ.get("TESTIED_SEAL_SCRIPT", ""))
    p_tick.add_argument("--python-bin", default="/usr/bin/python3")
    p_tick.add_argument("--domain", default="galenos")
    p_tick.add_argument("--author", default=f"예약/testied-loop/{host}")
    p_tick.add_argument("--allow-dispatch", action="store_true", help="Dispatch queued grants if COMPUTE_GRANT_WEBHOOK_URL, GRANT_WEBHOOK_ALLOW_HOSTS, and >=32-char SECRET are set")
    p_tick.add_argument("--allow-unlisted-host", action="store_true", help="Allow dispatch without GRANT_WEBHOOK_ALLOW_HOSTS (tests only)")
    p_tick.add_argument("--recover-sealing", action="store_true", help="Explicitly clear an ambiguous SEALING state after founder verifies no Sillok seal occurred")
    p_tick.add_argument("--force-seal", action="store_true", help="Bypass local daily scheduled guard (for non-scheduled authors/tests)")
    p_tick.add_argument("--dry-run", action="store_true")
    p_tick.set_defaults(fn=cmd_tick)

    p_audit = sub.add_parser("audit-report", help="Print full 1-human founder audit digest")
    p_audit.add_argument("--base-url", default="https://testied.risconlabs.com")
    p_audit.set_defaults(fn=cmd_audit_report)

    p_top = sub.add_parser("topup", help="Replenish self-staked pool or credit an approved grant batch (supports multi-tranche partial credits)")
    p_top.add_argument("--base-url", default="https://testied.risconlabs.com")
    p_top.add_argument("--units", type=int, required=True)
    p_top.add_argument(
        "--source-code",
        choices=["FOUNDER_TOPUP", "COMPUTE_GRANT_CREDITED", "POOL_ADJUSTMENT"],
        default="FOUNDER_TOPUP",
    )
    p_top.add_argument("--grant-batch-id", default="")
    p_top.add_argument("--tranche-ref", default="", help="Idempotency receipt reference for multi-tranche partial grants")
    p_top.set_defaults(fn=cmd_topup)

    p_rg = sub.add_parser("resolve-grant", help="Founder audit resolution of DISPATCH_UNCERTAIN / FAILED_RETRY_EXHAUSTED grant batch")
    p_rg.add_argument("action", choices=["confirm_dispatched", "requeue"])
    p_rg.add_argument("--base-url", default="https://testied.risconlabs.com")
    p_rg.add_argument("--batch-id", required=True)
    p_rg.add_argument("--receipt", default="")
    p_rg.set_defaults(fn=cmd_resolve_grant)

    p_cb = sub.add_parser("circuit-breaker", help="Founder audit emergency stop / resume")
    p_cb.add_argument("action", choices=["open", "close"])
    p_cb.add_argument("--base-url", default="https://testied.risconlabs.com")
    p_cb.add_argument("--reason-code", default="")
    p_cb.set_defaults(fn=cmd_circuit_breaker)

    p_dom = sub.add_parser("add-trusted-domain", help="Promote a verified hospital domain into Tier A registry")
    p_dom.add_argument("--base-url", default="https://testied.risconlabs.com")
    p_dom.add_argument("--domain", required=True)
    p_dom.add_argument("--institution-id", default="", help="Shared institution ID for multi-domain hospital systems")
    p_dom.add_argument("--label", required=True)
    p_dom.add_argument("--country", default="KR")
    p_dom.add_argument("--tier", choices=["TERTIARY_REGISTRY", "PUBLIC_HOSPITAL_REGISTRY"], default="TERTIARY_REGISTRY")
    p_dom.add_argument("--endorse-only", action="store_true")
    p_dom.add_argument("--allow-subdomains", action="store_true", help="Explicitly trust subdomains under this domain (default: exact match only)")
    p_dom.set_defaults(fn=cmd_add_trusted_domain)

    args = ap.parse_args(argv)
    return args.fn(args)


if __name__ == "__main__":
    raise SystemExit(main())
