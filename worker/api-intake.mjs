/**
 * HTTP Router for /api/intake/* — Testied Cost-Only Compute Sponsorship Closed-Loop API (Rev 2).
 *
 * Rev 2 Security Upgrades:
 *   - Streaming 16 KiB body cap (aborts chunked uploads immediately before full memory buffering).
 *   - Trusts ONLY `cf-connecting-ip` unless `env.TRUST_XFF === "1"` (local test harness).
 *   - `GET /api/intake/status` enforces header-only `X-Testied-Status-Token` (explicitly rejects `?token=`).
 *   - `POST /api/intake/withdraw` self-service PIPA raw-PII erasure + atomic pool release.
 *   - `GET /api/intake/pool` sets `Cache-Control: public, max-age=30` to protect D1 read budget.
 *   - Immutable seal-batch claim (`claim-seal-batch`), atomic grant-dispatch lease (`claim-grant-dispatch`),
 *     and founder 1-human audit Tier-A domain promotion (`trusted-domains`).
 */

import {
  HttpError,
  timingSafeEqualStr,
  getPublicPoolTelemetry,
  submitIntake,
  submitEndorsementDraft,
  lookupCaseStatus,
  withdrawCase,
  listPendingForOrchestrator,
  claimSealBatch,
  beginSealExecution,
  releaseSealExecution,
  commitSillokSeal,
  claimGrantDispatch,
  releaseOrMarkGrantDispatchUncertain,
  resolveUncertainGrantDispatch,
  markGrantBatchDispatched,
  topUpStakedPool,
  setAuditCircuitBreaker,
  addTrustedHospitalDomain,
  getFounderAuditSummary,
  runScheduledClosedLoopTick,
  getSillokGateHead,
  getClinicalSandboxHead,
  getClinicalSandboxProof,
} from "./closed-loop.mjs";

const MAX_BODY_BYTES = 16384;

const API_HEADERS = Object.freeze({
  "content-type": "application/json; charset=utf-8",
  "cache-control": "no-store",
  "x-content-type-options": "nosniff",
  "referrer-policy": "no-referrer",
  "x-frame-options": "DENY",
});

function jsonResponse(data, status = 200, extraHeaders = null) {
  const headers = extraHeaders ? { ...API_HEADERS, ...extraHeaders } : API_HEADERS;
  return new Response(JSON.stringify(data), { status, headers });
}

function getClientIp(request, env) {
  const cfIp = request.headers.get("cf-connecting-ip");
  if (cfIp) return cfIp.trim();
  if (String(env?.TRUST_XFF || "") === "1") {
    const xff = request.headers.get("x-forwarded-for");
    if (xff) return xff.split(",")[0].trim();
  }
  return "unknown";
}

function assertSameOriginIfPresent(request, url) {
  const origin = request.headers.get("origin");
  if (!origin) return;
  let parsed;
  try {
    parsed = new URL(origin);
  } catch {
    throw new HttpError(403, "Invalid Origin header", "FORBIDDEN_ORIGIN");
  }
  const allowedHost = parsed.origin === url.origin;
  const isLocalDev =
    (url.hostname === "localhost" || url.hostname === "127.0.0.1") &&
    (parsed.hostname === "localhost" || parsed.hostname === "127.0.0.1");
  if (!allowedHost && !isLocalDev) {
    throw new HttpError(403, "Cross-origin POST not permitted", "FORBIDDEN_ORIGIN");
  }
}

/**
 * Stream-read request body with hard 16 KiB cap (prevents chunked memory-exhaustion DoS).
 */
async function readJsonBody(request) {
  const ctype = (request.headers.get("content-type") || "").toLowerCase();
  if (!ctype.includes("application/json")) {
    throw new HttpError(415, "Content-Type must be application/json", "UNSUPPORTED_MEDIA_TYPE");
  }
  const lenHeader = request.headers.get("content-length");
  if (lenHeader && Number.parseInt(lenHeader, 10) > MAX_BODY_BYTES) {
    throw new HttpError(413, `Request body exceeds ${MAX_BODY_BYTES} bytes`, "PAYLOAD_TOO_LARGE");
  }

  let bytes;
  if (request.body && typeof request.body.getReader === "function") {
    const reader = request.body.getReader();
    const chunks = [];
    let total = 0;
    try {
      while (true) {
        const { done, value } = await reader.read();
        if (done) break;
        const u8 = value instanceof Uint8Array ? value : new Uint8Array(value);
        total += u8.byteLength;
        if (total > MAX_BODY_BYTES) {
          await reader.cancel("PAYLOAD_TOO_LARGE");
          throw new HttpError(413, `Request body exceeds ${MAX_BODY_BYTES} bytes`, "PAYLOAD_TOO_LARGE");
        }
        chunks.push(u8);
      }
    } finally {
      reader.releaseLock();
    }
    bytes = new Uint8Array(total);
    let offset = 0;
    for (const c of chunks) {
      bytes.set(c, offset);
      offset += c.byteLength;
    }
  } else {
    const buf = await request.arrayBuffer();
    if (buf.byteLength > MAX_BODY_BYTES) {
      throw new HttpError(413, `Request body exceeds ${MAX_BODY_BYTES} bytes`, "PAYLOAD_TOO_LARGE");
    }
    bytes = new Uint8Array(buf);
  }

  let text;
  try {
    text = new TextDecoder("utf-8", { fatal: true }).decode(bytes);
  } catch {
    throw new HttpError(400, "Invalid UTF-8 body", "INVALID_UTF8");
  }
  try {
    return JSON.parse(text);
  } catch {
    throw new HttpError(400, "Malformed JSON body", "INVALID_JSON");
  }
}

function assertAdminAuth(request, env) {
  const secret = typeof env?.TESTIED_LOOP_SECRET === "string" ? env.TESTIED_LOOP_SECRET : "";
  if (secret.length < 32) {
    throw new HttpError(503, "Admin loop secret not configured (min 32 chars required)", "ADMIN_UNCONFIGURED");
  }
  const auth = request.headers.get("authorization") || "";
  const m = /^Bearer\s+(.+)$/i.exec(auth.trim());
  if (!m || !timingSafeEqualStr(m[1], secret)) {
    throw new HttpError(401, "Unauthorized", "UNAUTHORIZED");
  }
}

export async function handleIntakeApiRequest(request, env, fetchImpl = fetch) {
  const url = new URL(request.url);
  const path = url.pathname.replace(/\/+$/, "");
  const isSillokRoute =
    path === "/api/sillok/gate-head" ||
    path === "/api/sillok/sandbox-head" ||
    path === "/api/sillok/sandbox-proof";
  if (!path.startsWith("/api/intake") && !isSillokRoute) return null;

  const nowIso = typeof env?.__NOW_ISO === "string" ? env.__NOW_ISO : new Date().toISOString();

  try {
    if (path === "/api/sillok/sandbox-head" && request.method === "GET") {
      return jsonResponse(getClinicalSandboxHead({ origin: url.origin, nowIso }), 200, {
        "cache-control": "public, max-age=60",
      });
    }

    if (path === "/api/sillok/sandbox-proof" && request.method === "GET") {
      const proof = getClinicalSandboxProof({
        seqParam: url.searchParams.get("seq") || "",
        leafHashParam: url.searchParams.get("leaf_hash") || "",
        origin: url.origin,
      });
      return jsonResponse(proof, 200, {
        "cache-control": "public, max-age=60",
      });
    }
  } catch (err) {
    if (err instanceof HttpError) {
      return jsonResponse({ ok: false, error: err.message, code: err.code }, err.status);
    }
    return jsonResponse({ ok: false, error: "Internal processing error", code: "INTERNAL_ERROR" }, 500);
  }

  const db = env?.TESTIED_DB;
  if (!db) {
    return jsonResponse(
      { ok: false, error: "TESTIED_DB binding is not provisioned yet", code: "DB_UNAVAILABLE" },
      503
    );
  }

  try {
    if (path === "/api/sillok/gate-head" && request.method === "GET") {
      const eventHash = (url.searchParams.get("event_hash") || "").trim();
      const gateHead = await getSillokGateHead(db, {
        origin: url.origin,
        eventHash,
        nowIso,
      });
      return jsonResponse(gateHead, 200, {
        "cache-control": eventHash ? "no-store" : "public, max-age=15",
      });
    }

    if (path === "/api/intake/pool" && request.method === "GET") {
      const telemetry = await getPublicPoolTelemetry(db);
      return jsonResponse({ ok: true, pool: telemetry }, 200, {
        "cache-control": "public, max-age=30",
      });
    }

    if (path === "/api/intake/submit" && request.method === "POST") {
      assertSameOriginIfPresent(request, url);
      const body = await readJsonBody(request);
      const res = await submitIntake({ db, env, body, clientIp: getClientIp(request, env), nowIso });
      return jsonResponse(res, 201);
    }

    if (path === "/api/intake/endorse" && request.method === "POST") {
      assertSameOriginIfPresent(request, url);
      const body = await readJsonBody(request);
      const res = await submitEndorsementDraft({ db, env, body, clientIp: getClientIp(request, env), nowIso });
      return jsonResponse(res, 202);
    }

    if (path === "/api/intake/status" && request.method === "GET") {
      if (url.searchParams.has("token")) {
        throw new HttpError(
          400,
          "Status token must be passed via X-Testied-Status-Token header, never in URL query parameters",
          "QUERY_TOKEN_FORBIDDEN"
        );
      }
      const caseId = url.searchParams.get("case_id") || "";
      const token = request.headers.get("x-testied-status-token") || "";
      const res = await lookupCaseStatus({
        db,
        env,
        caseId,
        statusToken: token,
        clientIp: getClientIp(request, env),
        nowIso,
      });
      return jsonResponse(res, 200);
    }

    if (path === "/api/intake/withdraw" && request.method === "POST") {
      assertSameOriginIfPresent(request, url);
      const body = await readJsonBody(request);
      const token = request.headers.get("x-testied-status-token") || "";
      const res = await withdrawCase({
        db,
        env,
        caseId: body?.case_id || "",
        statusToken: token,
        clientIp: getClientIp(request, env),
        nowIso,
      });
      return jsonResponse(res, 200);
    }

    if (path.startsWith("/api/intake/admin/")) {
      assertAdminAuth(request, env);

      if (path === "/api/intake/admin/pending" && request.method === "GET") {
        const res = await listPendingForOrchestrator(db, { nowIso });
        return jsonResponse({ ok: true, ...res }, 200);
      }

      if (path === "/api/intake/admin/claim-seal-batch" && request.method === "POST") {
        const res = await claimSealBatch(db, { nowIso });
        return jsonResponse(res, 200);
      }

      if (path === "/api/intake/admin/begin-seal" && request.method === "POST") {
        const body = await readJsonBody(request);
        const res = await beginSealExecution(db, {
          sealBatchId: body?.seal_batch_id,
          owner: body?.owner || "sillok_bridge",
          nowIso,
        });
        return jsonResponse(res, 200);
      }

      if (path === "/api/intake/admin/release-seal" && request.method === "POST") {
        const body = await readJsonBody(request);
        const res = await releaseSealExecution(db, {
          sealBatchId: body?.seal_batch_id,
          sealLeaseToken: body?.seal_lease_token || "",
          force: Boolean(body?.force),
          actor: body?.force ? "founder_audit" : "sillok_bridge",
          nowIso,
        });
        return jsonResponse(res, 200);
      }

      if (path === "/api/intake/admin/commit-seal" && request.method === "POST") {
        const body = await readJsonBody(request);
        const res = await commitSillokSeal(db, { env, body, actor: "sillok_bridge", nowIso });
        return jsonResponse(res, 200);
      }

      if (path === "/api/intake/admin/claim-grant-dispatch" && request.method === "POST") {
        const body = await readJsonBody(request);
        const res = await claimGrantDispatch(db, {
          batchId: body?.batch_id,
          owner: body?.owner || "sillok_bridge",
          nowIso,
        });
        return jsonResponse(res, 200);
      }

      if (path === "/api/intake/admin/release-grant-dispatch" && request.method === "POST") {
        const body = await readJsonBody(request);
        const res = await releaseOrMarkGrantDispatchUncertain(db, {
          batchId: body?.batch_id,
          leaseToken: body?.dispatch_lease_token || "",
          uncertain: Boolean(body?.uncertain),
          reason: body?.reason || "",
          nowIso,
        });
        return jsonResponse(res, 200);
      }

      if (path === "/api/intake/admin/resolve-grant-dispatch" && request.method === "POST") {
        const body = await readJsonBody(request);
        const res = await resolveUncertainGrantDispatch(db, {
          batchId: body?.batch_id,
          action: body?.action,
          receipt: body?.receipt || "",
          actor: "founder_audit",
          nowIso,
        });
        return jsonResponse(res, 200);
      }

      if (path === "/api/intake/admin/grant-dispatched" && request.method === "POST") {
        const body = await readJsonBody(request);
        const res = await markGrantBatchDispatched(db, {
          batchId: body?.batch_id,
          leaseToken: body?.dispatch_lease_token || "",
          channel: body?.channel,
          receipt: body?.receipt,
          actor: "sillok_bridge",
          nowIso,
        });
        return jsonResponse(res, 200);
      }

      if (path === "/api/intake/admin/topup-pool" && request.method === "POST") {
        const body = await readJsonBody(request);
        const res = await topUpStakedPool(db, {
          env,
          addUnits: body?.add_units,
          sourceCode: body?.source_code,
          grantBatchId: body?.grant_batch_id,
          trancheRef: body?.tranche_ref || "",
          actor: body?.actor === "compute_grant" ? "compute_grant" : "founder_audit",
          nowIso,
        });
        return jsonResponse(res, 200);
      }

      if (path === "/api/intake/admin/circuit-breaker" && request.method === "POST") {
        const body = await readJsonBody(request);
        const res = await setAuditCircuitBreaker(db, {
          open: Boolean(body?.open),
          reasonCode: body?.reason_code || body?.reason,
          actor: "founder_audit",
          nowIso,
        });
        return jsonResponse(res, 200);
      }

      if (path === "/api/intake/admin/trusted-domains" && request.method === "POST") {
        const body = await readJsonBody(request);
        const res = await addTrustedHospitalDomain(db, {
          domain: body?.domain,
          institutionId: body?.institution_id || "",
          institutionLabel: body?.institution_label,
          countryCode: body?.country_code || "KR",
          tier: body?.tier || "TERTIARY_REGISTRY",
          allowPool: body?.allow_self_staked_pool !== false,
          allowEndorse: body?.allow_endorse !== false,
          allowSubdomains: body?.allow_subdomains === true,
          actor: "founder_audit",
          nowIso,
        });
        return jsonResponse(res, 200);
      }

      if (path === "/api/intake/admin/audit-summary" && request.method === "GET") {
        const anchorSeq = url.searchParams.get("anchor_seq");
        const anchorHash = url.searchParams.get("anchor_hash");
        const incremental = url.searchParams.get("incremental") === "1";
        const backfill = url.searchParams.get("backfill") === "1";
        const expectedAnchor =
          anchorSeq && anchorHash
            ? { last_seq: Number.parseInt(anchorSeq, 10), head_hash: anchorHash }
            : null;
        const res = await getFounderAuditSummary(db, expectedAnchor, { incremental, verifyBackfillSlice: backfill });
        return jsonResponse(res, 200);
      }

      if (path === "/api/intake/admin/reconcile" && request.method === "POST") {
        const res = await runScheduledClosedLoopTick(db, env, fetchImpl, nowIso);
        return jsonResponse(res, 200);
      }

      return jsonResponse({ ok: false, error: "Not found", code: "NOT_FOUND" }, 404);
    }

    return jsonResponse({ ok: false, error: "Method or endpoint not found", code: "NOT_FOUND" }, 404);
  } catch (err) {
    if (err instanceof HttpError) {
      return jsonResponse({ ok: false, error: err.message, code: err.code }, err.status);
    }
    return jsonResponse({ ok: false, error: "Internal processing error", code: "INTERNAL_ERROR" }, 500);
  }
}
