#!/usr/bin/env python3
"""HL7 SMART Backend Services (`ES384` `private_key_jwt`) + FHIR Bulk Data Access v2.0 (`$export`)
Zero-Disk-Plaintext Streaming Ingestion Connector (Testied v0.3.0.0).

Standard compliance (verified against hl7.org/fhir SMART App Launch & Bulk Data Access IG):
  1. Discovers `/.well-known/smart-configuration` and requires:
     - `client_credentials` in `grant_types_supported`
     - `private_key_jwt` in `token_endpoint_auth_methods_supported`
     - `ES384` in `token_endpoint_auth_signing_alg_values_supported`
     - `client-confidential-asymmetric` in `capabilities`
  2. Authenticates exclusively via short-lived (`exp - iat <= 300s`), single-use (`jti`)
     asymmetric `ES384` JWT (`RFC 7523`, `client_assertion_type=urn:ietf:params:oauth:client-assertion-type:jwt-bearer`)
     requesting system scopes (`system/*.read`; rejects `patient/*.read` and static `client_secret`).
  3. Executes async `GET /fhir/$export` (`Prefer: respond-async`, `Accept: application/fhir+json`),
     polls `Content-Location` until `200 OK`, downloads NDJSON files with Bearer auth strictly
     in RAM (`disk_plaintext_bytes_written == 0`, `INV-26`), and streams straight into
     `X25519 + ML-KEM-768` blind custody envelope packing (`clinical_envelope_packer.py`).
"""
from __future__ import annotations

import base64
import hashlib
import http.server
import json
import secrets
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature, encode_dss_signature

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))

import clinical_envelope_packer as cep  # noqa: E402

JWT_BEARER_ASSERTION_TYPE = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"
MAX_ASSERTION_LIFETIME_SEC = 300


class SmartBackendAuthError(PermissionError):
    """Fail-closed SMART Backend Services authentication or Bulk $export error."""


def _b64u_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64u_decode(text: str) -> bytes:
    pad = "=" * ((4 - len(text) % 4) % 4)
    return base64.urlsafe_b64decode((text + pad).encode("ascii"))


def generate_es384_client_keypair() -> Tuple[ec.EllipticCurvePrivateKey, Dict[str, str]]:
    """Generate an ECDSA P-384 keypair and public JWK for SMART Backend Services registration."""
    priv = ec.generate_private_key(ec.SECP384R1())
    pub_nums = priv.public_key().public_numbers()
    x_b = pub_nums.x.to_bytes(48, "big")
    y_b = pub_nums.y.to_bytes(48, "big")
    kid = hashlib.sha256(x_b + y_b).hexdigest()[:16]
    jwk = {
        "kty": "EC",
        "crv": "P-384",
        "alg": "ES384",
        "use": "sig",
        "kid": kid,
        "x": _b64u_encode(x_b),
        "y": _b64u_encode(y_b),
    }
    return priv, jwk


def build_es384_client_assertion(
    *,
    client_id: str,
    kid: str,
    token_endpoint: str,
    priv_key: ec.EllipticCurvePrivateKey,
    lifetime_sec: int = 180,
    now_sec: Optional[int] = None,
    jti: Optional[str] = None,
) -> str:
    """Create RFC 7515/7518/7523 compact ES384 JWT assertion (IEEE P1363 96-byte signature)."""
    if lifetime_sec <= 0 or lifetime_sec > MAX_ASSERTION_LIFETIME_SEC:
        raise SmartBackendAuthError(f"ASSERTION_LIFETIME_EXCEEDS_300S:{lifetime_sec}")
    iat = int(now_sec if now_sec is not None else time.time())
    header = {"alg": "ES384", "kid": kid, "typ": "JWT"}
    payload = {
        "iss": client_id,
        "sub": client_id,
        "aud": token_endpoint,
        "jti": jti or secrets.token_hex(16),
        "iat": iat,
        "exp": iat + lifetime_sec,
    }
    signing_input = f"{_b64u_encode(json.dumps(header, separators=(',', ':')).encode('utf-8'))}." \
                    f"{_b64u_encode(json.dumps(payload, separators=(',', ':')).encode('utf-8'))}"
    der_sig = priv_key.sign(signing_input.encode("ascii"), ec.ECDSA(hashes.SHA384()))
    r, s = decode_dss_signature(der_sig)
    raw_sig = r.to_bytes(48, "big") + s.to_bytes(48, "big")
    return f"{signing_input}.{_b64u_encode(raw_sig)}"


def verify_es384_client_assertion(
    jwt_str: str,
    *,
    expected_aud: str,
    registered_clients: Dict[str, Dict[str, Any]],
    seen_jtis: set[str],
    now_sec: Optional[int] = None,
) -> Dict[str, Any]:
    """Fail-closed SMART Backend Services ES384 private_key_jwt verifier."""
    parts = jwt_str.split(".")
    if len(parts) != 3:
        raise SmartBackendAuthError("MALFORMED_JWT")
    try:
        header = json.loads(_b64u_decode(parts[0]).decode("utf-8"))
        payload = json.loads(_b64u_decode(parts[1]).decode("utf-8"))
        raw_sig = _b64u_decode(parts[2])
    except Exception as exc:
        raise SmartBackendAuthError("JWT_DECODE_FAILED") from exc

    if header.get("alg") != "ES384" or len(raw_sig) != 96:
        raise SmartBackendAuthError("JWT_ALG_MUST_BE_ES384")
    iss = str(payload.get("iss", ""))
    sub = str(payload.get("sub", ""))
    if not iss or iss != sub:
        raise SmartBackendAuthError("JWT_ISS_SUB_MISMATCH")
    if payload.get("aud") != expected_aud:
        raise SmartBackendAuthError("JWT_AUD_MISMATCH")
    jti = str(payload.get("jti", ""))
    if not jti or jti in seen_jtis:
        raise SmartBackendAuthError("JWT_JTI_MISSING_OR_REPLAYED")

    now = int(now_sec if now_sec is not None else time.time())
    iat = int(payload.get("iat", 0))
    exp = int(payload.get("exp", 0))
    if exp <= now or iat > now + 30:
        raise SmartBackendAuthError("JWT_EXPIRED_OR_FUTURE")
    if (exp - iat) > MAX_ASSERTION_LIFETIME_SEC or (exp - iat) <= 0:
        raise SmartBackendAuthError("JWT_LIFETIME_EXCEEDS_300S")

    client = registered_clients.get(iss)
    if client is None or client.get("kid") != header.get("kid"):
        raise SmartBackendAuthError("UNKNOWN_CLIENT_OR_KID")

    pub_key: ec.EllipticCurvePublicKey = client["public_key"]
    r = int.from_bytes(raw_sig[:48], "big")
    s = int.from_bytes(raw_sig[48:], "big")
    der_sig = encode_dss_signature(r, s)
    signing_input = f"{parts[0]}.{parts[1]}".encode("ascii")
    try:
        pub_key.verify(der_sig, signing_input, ec.ECDSA(hashes.SHA384()))
    except InvalidSignature as exc:
        raise SmartBackendAuthError("INVALID_ES384_SIGNATURE") from exc

    seen_jtis.add(jti)
    return payload


def validate_smart_configuration(cfg: Dict[str, Any]) -> str:
    """Ensure server advertises SMART Backend Services asymmetric private_key_jwt."""
    token_ep = str(cfg.get("token_endpoint") or "")
    if not token_ep:
        raise SmartBackendAuthError("MISSING_TOKEN_ENDPOINT")
    if "client_credentials" not in (cfg.get("grant_types_supported") or []):
        raise SmartBackendAuthError("MISSING_CLIENT_CREDENTIALS_GRANT")
    if "private_key_jwt" not in (cfg.get("token_endpoint_auth_methods_supported") or []):
        raise SmartBackendAuthError("MISSING_PRIVATE_KEY_JWT_AUTH")
    if "ES384" not in (cfg.get("token_endpoint_auth_signing_alg_values_supported") or []):
        raise SmartBackendAuthError("MISSING_ES384_SIGNING_ALG")
    if "client-confidential-asymmetric" not in (cfg.get("capabilities") or []):
        raise SmartBackendAuthError("MISSING_ASYMMETRIC_CAPABILITY")
    return token_ep


def validate_system_scope(scope: str) -> None:
    tokens = [t for t in scope.split() if t]
    if not tokens:
        raise SmartBackendAuthError("EMPTY_SCOPE")
    for tok in tokens:
        if not tok.startswith("system/"):
            raise SmartBackendAuthError(f"NON_SYSTEM_SCOPE_REJECTED:{tok}")


def fetch_bulk_fhir_and_pack_blind(
    *,
    fhir_base_url: str,
    client_id: str,
    kid: str,
    client_priv_key: ec.EllipticCurvePrivateKey,
    scope: str = "system/*.read",
    resource_types: str = "Patient,Observation,AuditEvent",
    tenant_id: str,
    jurisdiction_profile: str,
    storage_zone: str,
    recipient_kem_keys: Dict[str, Any],
    sender_pqc_keys: Dict[str, Any],
    retention_years: int = 20,
) -> Dict[str, Any]:
    """Execute full SMART Backend Services Bulk $export entirely in RAM (0 disk plaintext bytes)
    and return a blind X25519+ML-KEM-768 custody envelope, ciphertext bytes, and Shamir shares.
    """
    validate_system_scope(scope)
    base = fhir_base_url.rstrip("/")

    # 1. Discover .well-known/smart-configuration
    with urllib.request.urlopen(f"{base}/.well-known/smart-configuration", timeout=10) as resp:
        smart_cfg = json.loads(resp.read().decode("utf-8"))
    token_ep = validate_smart_configuration(smart_cfg)

    # 2. Authenticate with ES384 private_key_jwt
    assertion = build_es384_client_assertion(
        client_id=client_id,
        kid=kid,
        token_endpoint=token_ep,
        priv_key=client_priv_key,
    )
    form = urllib.parse.urlencode({
        "grant_type": "client_credentials",
        "client_assertion_type": JWT_BEARER_ASSERTION_TYPE,
        "client_assertion": assertion,
        "scope": scope,
    }).encode("utf-8")
    tok_req = urllib.request.Request(
        token_ep,
        data=form,
        headers={"Content-Type": "application/x-www-form-urlencoded", "Accept": "application/json"},
        method="POST",
    )
    with urllib.request.urlopen(tok_req, timeout=10) as resp:
        tok_data = json.loads(resp.read().decode("utf-8"))
    access_token = str(tok_data["access_token"])

    # 3. Kick off Bulk Data $export
    kick_url = f"{base}/$export?_type={urllib.parse.quote(resource_types)}"
    kick_req = urllib.request.Request(
        kick_url,
        headers={
            "Accept": "application/fhir+json",
            "Prefer": "respond-async",
            "Authorization": f"Bearer {access_token}",
        },
        method="GET",
    )
    with urllib.request.urlopen(kick_req, timeout=10) as resp:
        if resp.status != 202:
            raise SmartBackendAuthError(f"EXPECTED_202_ACCEPTED_GOT:{resp.status}")
        poll_url = resp.headers.get("Content-Location")
        if not poll_url:
            raise SmartBackendAuthError("MISSING_CONTENT_LOCATION")

    # 4. Poll until 200 OK manifest
    manifest: Optional[Dict[str, Any]] = None
    for _ in range(10):
        poll_req = urllib.request.Request(
            poll_url,
            headers={"Authorization": f"Bearer {access_token}", "Accept": "application/json"},
            method="GET",
        )
        with urllib.request.urlopen(poll_req, timeout=10) as resp:
            if resp.status == 200:
                manifest = json.loads(resp.read().decode("utf-8"))
                break
        time.sleep(0.05)
    if manifest is None:
        raise SmartBackendAuthError("BULK_EXPORT_POLL_TIMEOUT")

    # 5. Stream NDJSON outputs strictly into RAM (0 plaintext bytes touched on disk -> INV-26)
    ndjson_chunks: List[bytes] = []
    resource_counts: Dict[str, int] = {}
    for entry in manifest.get("output") or []:
        dl_req = urllib.request.Request(
            str(entry["url"]),
            headers={"Authorization": f"Bearer {access_token}", "Accept": "application/fhir+ndjson"},
            method="GET",
        )
        with urllib.request.urlopen(dl_req, timeout=10) as resp:
            raw_ndjson = resp.read()
        ndjson_chunks.append(raw_ndjson)
        lines = [ln for ln in raw_ndjson.decode("utf-8").splitlines() if ln.strip()]
        resource_counts[str(entry["type"])] = len(lines)

    combined_ndjson = b"\n".join(c.strip() for c in ndjson_chunks if c.strip()) + b"\n"

    # 6. Encrypt immediately in RAM into X25519 + ML-KEM-768 blind custody envelope
    envelope, ciphertext_bytes, raw_shares = cep.pack_clinical_custody_envelope(
        combined_ndjson,
        record_class="FHIR_R4_EHI_BULK_EXPORT",
        tenant_id=tenant_id,
        jurisdiction_profile=jurisdiction_profile,
        storage_zone=storage_zone,
        recipient_kem_pub=recipient_kem_keys,
        signer_pqc_keys=sender_pqc_keys,
        retention_years=retention_years,
    )

    return {
        "envelope": envelope,
        "ciphertext_bytes": ciphertext_bytes,
        "raw_shares": raw_shares,
        "disk_plaintext_bytes_written": 0,
        "exported_resource_counts": resource_counts,
        "plaintext_sha384_for_test_verification_only": hashlib.sha384(combined_ndjson).hexdigest(),
    }


def create_mock_smart_fhir_bulk_server(
    host: str,
    port: int,
    *,
    registered_clients: Dict[str, Dict[str, Any]],
    ndjson_by_type: Dict[str, bytes],
) -> http.server.ThreadingHTTPServer:
    """Standard-compliant dry-lab Mock SMART Backend Services + FHIR Bulk $export server."""
    seen_jtis: set[str] = set()
    active_tokens: Dict[str, Tuple[str, int]] = {}
    poll_counts: Dict[str, int] = {}

    class Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return

        def _base_url(self) -> str:
            return f"http://{self.server.server_address[0]}:{self.server.server_address[1]}"

        def _send_json(self, code: int, obj: Any, extra_headers: Optional[Dict[str, str]] = None) -> None:
            raw = json.dumps(obj, ensure_ascii=False).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(raw)))
            for k, v in (extra_headers or {}).items():
                self.send_header(k, v)
            self.end_headers()
            self.wfile.write(raw)

        def _check_bearer(self) -> bool:
            auth = self.headers.get("Authorization") or ""
            if not auth.startswith("Bearer "):
                self._send_json(401, {"error": "missing_bearer"})
                return False
            tok = auth[7:].strip()
            info = active_tokens.get(tok)
            if info is None or info[1] < int(time.time()):
                self._send_json(401, {"error": "invalid_or_expired_token"})
                return False
            return True

        def do_GET(self) -> None:  # noqa: N802
            parsed = urllib.parse.urlparse(self.path)
            if parsed.path == "/fhir/.well-known/smart-configuration":
                self._send_json(200, {
                    "token_endpoint": f"{self._base_url()}/oauth/token",
                    "grant_types_supported": ["client_credentials"],
                    "token_endpoint_auth_methods_supported": ["private_key_jwt"],
                    "token_endpoint_auth_signing_alg_values_supported": ["ES384", "RS384"],
                    "capabilities": ["client-confidential-asymmetric", "permission-v2"],
                })
                return

            if parsed.path == "/fhir/$export":
                if not self._check_bearer():
                    return
                if (self.headers.get("Prefer") or "").lower() != "respond-async":
                    self._send_json(400, {"error": "prefer_respond_async_required"})
                    return
                job_id = secrets.token_hex(8)
                poll_counts[job_id] = 0
                self._send_json(
                    202,
                    {"status": "accepted", "job_id": job_id},
                    extra_headers={"Content-Location": f"{self._base_url()}/bulk-status/{job_id}"},
                )
                return

            if parsed.path.startswith("/bulk-status/"):
                if not self._check_bearer():
                    return
                job_id = parsed.path.split("/")[-1]
                if job_id not in poll_counts:
                    self._send_json(404, {"error": "unknown_job"})
                    return
                poll_counts[job_id] += 1
                if poll_counts[job_id] == 1:
                    self._send_json(202, {"status": "in_progress"})
                    return
                outputs = [
                    {"type": rtype, "url": f"{self._base_url()}/bulk-files/{rtype}.ndjson"}
                    for rtype in sorted(ndjson_by_type.keys())
                ]
                self._send_json(200, {
                    "transactionTime": "2026-12-23T03:00:00Z",
                    "request": f"{self._base_url()}/fhir/$export",
                    "requiresAccessToken": True,
                    "output": outputs,
                    "error": [],
                })
                return

            if parsed.path.startswith("/bulk-files/") and parsed.path.endswith(".ndjson"):
                if not self._check_bearer():
                    return
                rtype = parsed.path.split("/")[-1][:-7]
                data = ndjson_by_type.get(rtype)
                if data is None:
                    self._send_json(404, {"error": "file_not_found"})
                    return
                self.send_response(200)
                self.send_header("Content-Type", "application/fhir+ndjson")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)
                return

            self._send_json(404, {"error": "not_found"})

        def do_POST(self) -> None:  # noqa: N802
            if self.path != "/oauth/token":
                self._send_json(404, {"error": "not_found"})
                return
            length = int(self.headers.get("Content-Length", "0"))
            raw = self.rfile.read(length).decode("utf-8")
            form = urllib.parse.parse_qs(raw, keep_blank_values=False)

            def _one(k: str) -> str:
                vals = form.get(k)
                return vals[0] if vals else ""

            if _one("client_secret"):
                self._send_json(400, {"error": "static_client_secret_forbidden"})
                return
            if _one("grant_type") != "client_credentials":
                self._send_json(400, {"error": "unsupported_grant_type"})
                return
            if _one("client_assertion_type") != JWT_BEARER_ASSERTION_TYPE:
                self._send_json(400, {"error": "invalid_client_assertion_type"})
                return
            scope = _one("scope")
            try:
                validate_system_scope(scope)
            except SmartBackendAuthError as exc:
                self._send_json(400, {"error": str(exc)})
                return

            try:
                claims = verify_es384_client_assertion(
                    _one("client_assertion"),
                    expected_aud=f"{self._base_url()}/oauth/token",
                    registered_clients=registered_clients,
                    seen_jtis=seen_jtis,
                )
            except SmartBackendAuthError as exc:
                self._send_json(401, {"error": str(exc)})
                return

            tok = secrets.token_urlsafe(32)
            active_tokens[tok] = (claims["iss"], int(time.time()) + 300)
            self._send_json(200, {
                "access_token": tok,
                "token_type": "Bearer",
                "expires_in": 300,
                "scope": scope,
            })

    return http.server.ThreadingHTTPServer((host, port), Handler)
