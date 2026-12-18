/**
 * Testied Cost-Only Compute Sponsorship & Endorsement Closed-Loop Desk UI (Rev 2).
 *
 * Rev 2 Security Upgrades:
 *   - Sends mandatory PIPA `privacy_notice_ack` on intake submission.
 *   - NEVER receives or auto-fills an `endorsement_token` on small-hospital submission;
 *     instead displays 72h single-use DKIM/DMARC institutional email verification instructions.
 *   - Parses `#endorse=<caseId>&challenge=<nonce>` ONLY from URL hash fragment and immediately
 *     scrubs it via `history.replaceState` (zero query-string token leakage).
 *   - `GET /api/intake/status` and `POST /api/intake/withdraw` authenticate strictly via
 *     `X-Testied-Status-Token` header.
 *   - Adds self-service PIPA withdrawal & raw-PII erasure control in the Status tab.
 */

const STRINGS_EL = document.getElementById("intake-strings");
const S = STRINGS_EL ? JSON.parse(STRINGS_EL.textContent) : {};

const DEFAULT_AI_KRW = 3200;
const DEFAULT_COMPUTE_KRW = 2800;
const DEFAULT_DELIVERY_FACTOR = 10;

let poolState = {
  loaded: false,
  available_units: null,
  staked_units: null,
  allocated_units: null,
  waitlisted_cases: null,
  sealed_cases: null,
  grant_batches_queued: null,
  grant_batches_dispatched: null,
  safety_floor_units: 100,
  max_single_auto_units: 100,
  unit_ai_orch_krw: DEFAULT_AI_KRW,
  unit_compute_krw: DEFAULT_COMPUTE_KRW,
  delivery_room_unit_factor: DEFAULT_DELIVERY_FACTOR,
};

function fmt(template, vars = {}) {
  return String(template || "").replace(/\{([a-zA-Z0-9_]+)\}/g, (_, k) =>
    Object.hasOwn(vars, k) ? String(vars[k]) : `{${k}}`
  );
}

function fmtNum(n) {
  const locale = document.documentElement.lang === "ko" ? "ko-KR" : "en-US";
  return Number(n || 0).toLocaleString(locale);
}

function el(tag, className, text) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text !== undefined && text !== null) node.textContent = String(text);
  return node;
}

function clear(node) {
  while (node && node.firstChild) node.removeChild(node.firstChild);
}

async function sha256BufferHex(buf) {
  const digest = await crypto.subtle.digest("SHA-256", buf);
  return [...new Uint8Array(digest)].map((b) => b.toString(16).padStart(2, "0")).join("");
}

function setActiveTab(tabName, opts = {}) {
  const tabs = document.querySelectorAll("[data-intake-tab]");
  const panels = document.querySelectorAll("[data-intake-panel]");
  tabs.forEach((btn) => {
    const active = btn.dataset.intakeTab === tabName;
    btn.setAttribute("aria-selected", active ? "true" : "false");
    btn.classList.toggle("is-active", active);
  });
  panels.forEach((panel) => {
    const active = panel.dataset.intakePanel === tabName;
    panel.hidden = !active;
  });
  if (opts.track) {
    const trackSelect = document.getElementById("pledge-track");
    if (trackSelect && ["ward_pledge", "delivery_pledge", "tertiary_sponsor"].includes(opts.track)) {
      trackSelect.value = opts.track;
      updatePledgeCalc();
    }
  }
  if (opts.focus) {
    const targetPanel = document.querySelector(`[data-intake-panel="${tabName}"]`);
    const firstInput = targetPanel?.querySelector("input:not([type='hidden']), select, textarea");
    if (firstInput) firstInput.focus({ preventScroll: true });
  }
}

function renderPoolTelemetry(pool, offlineReason = "") {
  const bar = document.getElementById("intake-pool-bar");
  const note = document.getElementById("intake-pool-note");
  if (!bar) return;

  const setVal = (id, value) => {
    const n = document.getElementById(id);
    if (n) n.textContent = value;
  };

  if (!pool) {
    setVal("pool-val-available", "—");
    setVal("pool-val-allocated", "—");
    setVal("pool-val-waitlist", "—");
    setVal("pool-val-sealed", "—");
    setVal("pool-val-grants", "—");
    if (note) note.textContent = offlineReason || S.poolOffline || "";
    return;
  }

  const spendableSelf = Math.max(
    0,
    Number(pool.self_available_units ?? pool.available_units ?? 0) - Number(pool.safety_floor_units ?? 0)
  );
  setVal("pool-val-available", `${fmtNum(spendableSelf)} / ${fmtNum(pool.staked_units)}`);
  setVal("pool-val-allocated", fmtNum(pool.allocated_units));
  setVal("pool-val-waitlist", `${fmtNum(pool.waitlisted_cases)} (${fmtNum(pool.waitlisted_units)}u)`);
  setVal("pool-val-sealed", fmtNum(pool.sealed_cases));
  setVal(
    "pool-val-grants",
    `${fmtNum(pool.grant_batches_queued)} / ${fmtNum(pool.grant_batches_dispatched)}`
  );
  if (note) {
    if (pool.circuit_breaker_open) {
      note.textContent = S.poolBreakerOpen || "";
      note.dataset.state = "warn";
    } else {
      note.textContent = fmt(S.poolLiveNote, {
        head: String(pool.audit_chain_head || "").slice(0, 12),
        events: fmtNum(pool.audit_event_count),
      });
      note.dataset.state = "ok";
    }
  }
}

async function refreshPoolTelemetry() {
  try {
    const res = await fetch("/api/intake/pool", { headers: { Accept: "application/json" } });
    if (!res.ok) {
      renderPoolTelemetry(null, S.poolOffline);
      return;
    }
    const data = await res.json();
    if (data?.ok && data.pool) {
      poolState = { ...poolState, ...data.pool, loaded: true };
      renderPoolTelemetry(poolState);
      updatePledgeCalc();
      updateSmallCalc();
    } else {
      renderPoolTelemetry(null, S.poolOffline);
    }
  } catch {
    renderPoolTelemetry(null, S.poolOffline);
  }
}

function updatePledgeCalc() {
  const out = document.getElementById("pledge-calc-out");
  if (!out) return;
  const track = document.getElementById("pledge-track")?.value || "ward_pledge";
  const beds = Math.max(0, Number.parseInt(document.getElementById("pledge-beds")?.value || "0", 10) || 0);
  const rooms = Math.max(0, Number.parseInt(document.getElementById("pledge-rooms")?.value || "0", 10) || 0);
  const factor = poolState.delivery_room_unit_factor || DEFAULT_DELIVERY_FACTOR;
  const units = beds + rooms * factor;
  const aiKrw = units * (poolState.unit_ai_orch_krw || DEFAULT_AI_KRW);
  const compKrw = units * (poolState.unit_compute_krw || DEFAULT_COMPUTE_KRW);
  const totalKrw = aiKrw + compKrw;

  let poolHint = S.calcPoolUnknown || "";
  if (poolState.loaded && units > 0) {
    const selfAvail = Number(poolState.self_available_units ?? poolState.available_units ?? 0);
    const spendable = Math.max(0, selfAvail - Number(poolState.safety_floor_units || 0));
    const singleCap = Number(poolState.max_single_auto_units || 100);
    poolHint =
      units <= singleCap && spendable >= units
        ? fmt(S.calcPoolFits, { avail: fmtNum(spendable) })
        : fmt(S.calcPoolWaitlist, { avail: fmtNum(spendable) });
  }
  out.textContent = fmt(S.calcSummary, {
    units: fmtNum(units),
    ai: fmtNum(aiKrw),
    compute: fmtNum(compKrw),
    total: fmtNum(totalKrw),
    hint: poolHint,
    track,
  });
}

function updateSmallCalc() {
  const out = document.getElementById("small-calc-out");
  if (!out) return;
  const beds = Math.max(0, Number.parseInt(document.getElementById("small-beds")?.value || "0", 10) || 0);
  const rooms = Math.max(0, Number.parseInt(document.getElementById("small-rooms")?.value || "0", 10) || 0);
  const factor = poolState.delivery_room_unit_factor || DEFAULT_DELIVERY_FACTOR;
  const units = beds + rooms * factor;
  out.textContent = fmt(S.smallCalcSummary, { units: fmtNum(units) });
}

function copyButton(textToCopy, label) {
  const btn = el("button", "btn btn-secondary btn-small", label);
  btn.type = "button";
  btn.addEventListener("click", async () => {
    try {
      await navigator.clipboard.writeText(textToCopy);
      btn.textContent = S.copied || "Copied";
      setTimeout(() => {
        btn.textContent = label;
      }, 2000);
    } catch {
      btn.textContent = label;
    }
  });
  return btn;
}

function downloadJsonFile(fileName, obj) {
  const blob = new Blob([JSON.stringify(obj, null, 2)], { type: "application/json" });
  const a = document.createElement("a");
  a.href = URL.createObjectURL(blob);
  a.download = fileName;
  a.click();
  setTimeout(() => URL.revokeObjectURL(a.href), 1000);
}

/**
 * Builds a strictly PII-free SILLOK-GATE-BUNDLE-V1 dual-custody proof envelope
 * for local PQC vault sealing in Sillok Wallet (`testied_medical` gate).
 * Never includes status tokens, challenge nonces, hospital free-text, or contact PII.
 */
function buildSillokGateBundle(sourceData) {
  if (!sourceData || !sourceData.case_id || !sourceData.commitment_sha256) return null;
  let auditEventHash = "";
  let auditEventSeq = null;

  if (Array.isArray(sourceData.audit_events) && sourceData.audit_events.length > 0) {
    const latest = sourceData.audit_events[sourceData.audit_events.length - 1];
    if (typeof latest === "string") {
      auditEventHash = latest;
      if (Number.isInteger(sourceData.audit_event_seq) && sourceData.audit_event_seq >= 1) {
        auditEventSeq = sourceData.audit_event_seq;
      }
    } else if (latest && typeof latest === "object" && typeof latest.event_hash === "string") {
      auditEventHash = latest.event_hash;
      if (Number.isInteger(latest.seq) && latest.seq >= 1) {
        auditEventSeq = latest.seq;
      }
    }
  }
  if (!/^[0-9a-f]{64}$/.test(auditEventHash)) return null;

  const bundle = {
    schema: "SILLOK-GATE-BUNDLE-V1",
    gate_id: "testied_medical",
    case_id: sourceData.case_id,
    track: sourceData.track,
    status: sourceData.status,
    requested_units: Number(sourceData.requested_units || 0),
    commitment_sha256: sourceData.commitment_sha256,
    audit_event_hash: auditEventHash,
    submitted_at: sourceData.created_at || new Date().toISOString(),
  };
  if (auditEventSeq !== null) {
    bundle.audit_event_seq = auditEventSeq;
  }
  if (sourceData.ai_reply?.sha256 && /^[0-9a-f]{64}$/.test(sourceData.ai_reply.sha256)) {
    bundle.ai_reply_sha256 = sourceData.ai_reply.sha256;
  }
  if (sourceData.endorsement?.letter_file_sha256 && /^[0-9a-f]{64}$/.test(sourceData.endorsement.letter_file_sha256)) {
    bundle.letter_file_sha256 = sourceData.endorsement.letter_file_sha256;
  }
  if (sourceData.endorsement?.endorsement_sha256 && /^[0-9a-f]{64}$/.test(sourceData.endorsement.endorsement_sha256)) {
    bundle.endorsement_sha256 = sourceData.endorsement.endorsement_sha256;
  }
  if (sourceData.sillok_receipt_id) {
    bundle.sillok_receipt_id = sourceData.sillok_receipt_id;
  }
  return bundle;
}

function createSillokSealAction(sourceData, statusNoteEl) {
  const bundle = buildSillokGateBundle(sourceData);
  if (!bundle) return null;

  const hasWallet = Boolean(
    window.sillok && window.sillok.isSillok === true && typeof window.sillok.request === "function"
  );
  const label = hasWallet
    ? (S.sealSillokWalletBtn || "Save copy in Sillok Wallet")
    : (S.sealSillokOfflineBtn || "Save PII-free Sillok copy JSON");
  const btn = el("button", "btn btn-primary btn-small", label);
  btn.type = "button";
  btn.dataset.sillokAction = hasWallet ? "wallet" : "offline";

  btn.addEventListener("click", async () => {
    const provider = window.sillok;
    if (!provider || provider.isSillok !== true || typeof provider.request !== "function") {
      downloadJsonFile(`${bundle.case_id}.sillok-gate-bundle.json`, bundle);
      if (statusNoteEl) {
        statusNoteEl.hidden = false;
        statusNoteEl.dataset.state = "ok";
        statusNoteEl.textContent =
          S.sealSillokSavedOffline ||
          "Saved PII-free SILLOK-GATE-BUNDLE-V1 JSON. Install or update Sillok Wallet (wallet.vericullx.com) for in-browser PQC vault sealing.";
      }
      return;
    }

    btn.disabled = true;
    if (statusNoteEl) {
      statusNoteEl.hidden = false;
      statusNoteEl.dataset.state = "pending";
      statusNoteEl.textContent =
        S.sealSillokPending || "Requesting approval in Sillok Wallet and verifying server gate head…";
    }

    try {
      const sealed = await provider.request({
        method: "sillok_sealGateBundle",
        params: [bundle],
      });
      if (statusNoteEl) {
        statusNoteEl.hidden = false;
        statusNoteEl.dataset.state = "ok";
        const attShort = String(sealed?.attestationSha256 || "").slice(0, 16);
        const sillokSuffix = sealed?.serverSillokId ? ` · Sillok ${sealed.serverSillokId}` : "";
        statusNoteEl.textContent =
          fmt(
            S.sealSillokDone ||
              "Sealed in Sillok PQC vault ({id}) · Server seq #{seq} verified · Attestation {att}…",
            {
              id: sealed?.recordId || "sealed",
              seq: sealed?.serverAuditSeq ?? "—",
              att: attShort || "—",
            }
          ) + sillokSuffix;
      }
    } catch (err) {
      const code = Number(err?.code);
      if (code === 4001) {
        if (statusNoteEl) {
          statusNoteEl.hidden = false;
          statusNoteEl.dataset.state = "warn";
          statusNoteEl.textContent =
            S.sealSillokCancelled || "Sealing request was cancelled in Sillok Wallet.";
        }
      } else if (code === 4200 || code === -32601) {
        // Older Sillok extension without Gate v1 RPC: save canonical PII-free bundle cleanly
        downloadJsonFile(`${bundle.case_id}.sillok-gate-bundle.json`, bundle);
        if (statusNoteEl) {
          statusNoteEl.hidden = false;
          statusNoteEl.dataset.state = "warn";
          statusNoteEl.textContent =
            S.sealSillokSavedOffline ||
            "Saved PII-free SILLOK-GATE-BUNDLE-V1 JSON. Install or update Sillok Wallet (wallet.vericullx.com) for in-browser PQC vault sealing.";
        }
      } else if (statusNoteEl) {
        statusNoteEl.hidden = false;
        statusNoteEl.dataset.state = "fail";
        statusNoteEl.textContent = fmt(
          S.sealSillokFailed || "Could not seal copy in Sillok Wallet: {reason}",
          { reason: err?.message || "Unknown error" }
        );
      }
    } finally {
      btn.disabled = false;
    }
  });

  return btn;
}

function renderResultBox(container, { state, title, rows = [], aiText = "", actions = [], walletNote = null }) {
  clear(container);
  container.hidden = false;
  container.dataset.state = state;

  const head = el("div", "intake-result-head");
  head.appendChild(el("span", "intake-result-title", title));
  container.appendChild(head);

  if (rows.length > 0) {
    const dl = el("dl", "intake-kv");
    for (const [k, v] of rows) {
      dl.appendChild(el("dt", "", k));
      const dd = el("dd", "wrap-anywhere", v);
      dl.appendChild(dd);
    }
    container.appendChild(dl);
  }

  if (aiText) {
    const aiWrap = el("div", "intake-ai-box");
    aiWrap.appendChild(el("p", "intake-ai-label", S.aiReplyHeading || "Automated AI reply"));
    const pre = el("p", "intake-ai-text", aiText);
    aiWrap.appendChild(pre);
    container.appendChild(aiWrap);
  }

  if (actions.length > 0) {
    const bar = el("div", "intake-result-actions");
    actions.forEach((a) => bar.appendChild(a));
    container.appendChild(bar);
  }

  if (walletNote) {
    container.appendChild(walletNote);
  }
  container.focus({ preventScroll: false });
}

async function postJson(endpoint, payload, extraHeaders = {}) {
  const res = await fetch(endpoint, {
    method: "POST",
    headers: { "Content-Type": "application/json", Accept: "application/json", ...extraHeaders },
    body: JSON.stringify(payload),
  });
  let data = null;
  try {
    data = await res.json();
  } catch {
    data = { ok: false, error: `HTTP ${res.status}` };
  }
  return { status: res.status, data };
}

function attachPledgeForm() {
  const form = document.getElementById("intake-pledge-form");
  const result = document.getElementById("pledge-result");
  if (!form || !result) return;

  ["pledge-track", "pledge-beds", "pledge-rooms"].forEach((id) => {
    document.getElementById(id)?.addEventListener("input", updatePledgeCalc);
    document.getElementById(id)?.addEventListener("change", updatePledgeCalc);
  });
  updatePledgeCalc();

  form.addEventListener("submit", async (e) => {
    e.preventDefault();
    const submitBtn = form.querySelector('button[type="submit"]');
    if (submitBtn) submitBtn.disabled = true;

    const payload = {
      track: document.getElementById("pledge-track").value,
      hospital_name: document.getElementById("pledge-hospital").value,
      hospital_tier: document.getElementById("pledge-tier").value,
      country_code: document.getElementById("pledge-country").value || "KR",
      bed_count: Number.parseInt(document.getElementById("pledge-beds").value || "0", 10) || 0,
      delivery_room_count: Number.parseInt(document.getElementById("pledge-rooms").value || "0", 10) || 0,
      contact_department: document.getElementById("pledge-dept").value,
      contact_name: document.getElementById("pledge-contact").value,
      contact_email: document.getElementById("pledge-email").value,
      notes: document.getElementById("pledge-notes").value,
      no_private_dividend_ack: document.getElementById("pledge-ack").checked,
      privacy_notice_ack: document.getElementById("pledge-privacy-ack").checked,
      website_url: document.getElementById("pledge-hp")?.value || "",
      lang: document.documentElement.lang || "en",
    };

    try {
      const { status, data } = await postJson("/api/intake/submit", payload);
      if (status >= 200 && status < 300 && data?.ok) {
        const inspectBtn = el("button", "btn btn-secondary btn-small", S.openStatusBtn || "Open status tracker");
        inspectBtn.type = "button";
        inspectBtn.addEventListener("click", () => {
          document.getElementById("status-case-id").value = data.case_id;
          document.getElementById("status-token").value = data.status_token;
          setActiveTab("status", { focus: false });
          document.getElementById("intake-status-form")?.requestSubmit();
        });

        const ev = data.email_verification;
        const emailBody = ev?.body_template || "";
        const emailSubject = ev?.required_subject || "";
        const rows = [
          [S.fieldCaseId || "Case ID", data.case_id],
          [S.fieldStatusToken || "Status token (save once)", data.status_token],
          [S.fieldDomainTier || "Domain trust tier", data.domain_trust_tier],
          [S.fieldUnits || "Compute units", fmtNum(data.requested_units)],
          [S.fieldCommitment || "Sillok commitment SHA-256", data.commitment_sha256],
          [S.fieldAiMode || "AI responder", `${data.ai_reply.mode} (${data.ai_reply.model})`],
        ];
        if (ev) {
          rows.push([
            S.fieldEmailVerifyTarget || "DKIM/DMARC verify mailbox",
            `${ev.target_address}${emailSubject ? ` · Subject: ${emailSubject}` : ""} (expires ${ev.expires_at})`,
          ]);
          rows.push([S.fieldEmailVerifyBody || "Required email body", emailBody]);
        }

        const walletNote = el("p", "intake-wallet-note", "");
        walletNote.hidden = true;
        const sillokBtn = createSillokSealAction(data, walletNote);
        const actions = [copyButton(data.status_token, S.copyTokenBtn || "Copy status token")];
        if (sillokBtn) {
          actions.push(sillokBtn);
        }
        if (emailBody) {
          actions.push(copyButton(emailBody, S.copyVerifyTemplateBtn || "Copy verification email body"));
        }
        actions.push(inspectBtn);

        renderResultBox(result, {
          state: "ok",
          title: fmt(S.pledgeSubmittedTitle, { id: data.case_id }),
          rows,
          aiText: data.ai_reply.text,
          actions,
          walletNote,
        });
        refreshPoolTelemetry();
      } else {
        renderResultBox(result, {
          state: "fail",
          title: S.submitFailedTitle || "Submission could not be completed",
          rows: [[S.fieldError || "Detail", data?.error || `HTTP ${status}`]],
        });
      }
    } catch {
      renderResultBox(result, {
        state: "fail",
        title: S.submitFailedTitle || "Submission could not be completed",
        rows: [[S.fieldError || "Detail", S.networkError || "Network error"]],
      });
    } finally {
      if (submitBtn) submitBtn.disabled = false;
    }
  });
}

function attachSmallHospitalForm() {
  const form = document.getElementById("intake-small-form");
  const result = document.getElementById("small-result");
  if (!form || !result) return;

  ["small-beds", "small-rooms"].forEach((id) => {
    document.getElementById(id)?.addEventListener("input", updateSmallCalc);
  });
  updateSmallCalc();

  form.addEventListener("submit", async (e) => {
    e.preventDefault();
    const submitBtn = form.querySelector('button[type="submit"]');
    if (submitBtn) submitBtn.disabled = true;

    const payload = {
      track: "small_hospital_referral",
      hospital_name: document.getElementById("small-hospital").value,
      hospital_tier: document.getElementById("small-tier").value,
      country_code: document.getElementById("small-country").value || "KR",
      bed_count: Number.parseInt(document.getElementById("small-beds").value || "0", 10) || 0,
      delivery_room_count: Number.parseInt(document.getElementById("small-rooms").value || "0", 10) || 0,
      target_tertiary_hospital: document.getElementById("small-tertiary").value,
      contact_department: document.getElementById("small-dept").value,
      contact_name: document.getElementById("small-contact").value,
      contact_email: document.getElementById("small-email").value,
      notes: document.getElementById("small-notes").value,
      no_private_dividend_ack: document.getElementById("small-ack").checked,
      privacy_notice_ack: document.getElementById("small-privacy-ack").checked,
      website_url: document.getElementById("small-hp")?.value || "",
      lang: document.documentElement.lang || "en",
    };

    try {
      const { status, data } = await postJson("/api/intake/submit", payload);
      if (status >= 200 && status < 300 && data?.ok) {
        const endV = data.endorsement_verification;
        const fragmentShareUrl = endV
          ? `${window.location.origin}${window.location.pathname}#endorse=${encodeURIComponent(data.case_id)}&challenge=${encodeURIComponent(endV.challenge_nonce)}`
          : "";
        const emailBody = endV?.body_template || "";
        const endSubject = endV?.required_subject || "";

        // Rev 3: NEVER auto-fill or open self-endorsement form for requester!
        const rows = [
          [S.fieldCaseId || "Case ID", data.case_id],
          [S.fieldStatusToken || "Status token (save once)", data.status_token],
          [S.fieldCommitment || "Sillok commitment SHA-256", data.commitment_sha256],
        ];
        if (endV) {
          rows.push([
            S.fieldEndorseVerifyTarget || "Tertiary DKIM/DMARC mailbox",
            `${endV.target_address}${endSubject ? ` · Subject: ${endSubject}` : ""} (72h TTL · expires ${endV.expires_at})`,
          ]);
          rows.push([S.fieldEndorseChallenge || "Tertiary email body template", emailBody]);
          rows.push([S.fieldEndorseLink || "Tertiary pre-hash link (fragment only)", fragmentShareUrl]);
        }

        const walletNote = el("p", "intake-wallet-note", "");
        walletNote.hidden = true;
        const sillokBtn = createSillokSealAction(data, walletNote);
        const actions = [copyButton(data.status_token, S.copyTokenBtn || "Copy status token")];
        if (sillokBtn) {
          actions.push(sillokBtn);
        }
        if (emailBody) {
          actions.push(copyButton(emailBody, S.copyVerifyTemplateBtn || "Copy tertiary email template"));
        }
        if (fragmentShareUrl) {
          actions.push(copyButton(fragmentShareUrl, S.copyEndorseLinkBtn || "Copy tertiary link"));
        }

        renderResultBox(result, {
          state: "ok",
          title: fmt(S.smallSubmittedTitle, { id: data.case_id }),
          rows,
          aiText: data.ai_reply.text,
          actions,
          walletNote,
        });
        refreshPoolTelemetry();
      } else {
        renderResultBox(result, {
          state: "fail",
          title: S.submitFailedTitle || "Submission could not be completed",
          rows: [[S.fieldError || "Detail", data?.error || `HTTP ${status}`]],
        });
      }
    } catch {
      renderResultBox(result, {
        state: "fail",
        title: S.submitFailedTitle || "Submission could not be completed",
        rows: [[S.fieldError || "Detail", S.networkError || "Network error"]],
      });
    } finally {
      if (submitBtn) submitBtn.disabled = false;
    }
  });
}

function attachEndorsementForm() {
  const form = document.getElementById("intake-endorse-form");
  const result = document.getElementById("endorse-result");
  const fileInput = document.getElementById("endorse-letter-file");
  const hashInput = document.getElementById("endorse-letter-sha256");
  const fileNote = document.getElementById("endorse-file-status");
  if (!form || !result) return;

  if (fileInput && hashInput) {
    fileInput.addEventListener("change", async () => {
      const f = fileInput.files?.[0];
      if (!f) {
        hashInput.value = "";
        if (fileNote) fileNote.textContent = "";
        return;
      }
      try {
        const buf = await f.arrayBuffer();
        const hex = await sha256BufferHex(buf);
        hashInput.value = hex;
        if (fileNote) {
          fileNote.textContent = fmt(S.fileHashedNote, { name: f.name, sha: hex.slice(0, 16) });
        }
      } catch {
        hashInput.value = "";
        if (fileNote) fileNote.textContent = S.fileHashFailed || "Could not hash file";
      }
    });
  }

  form.addEventListener("submit", async (e) => {
    e.preventDefault();
    const submitBtn = form.querySelector('button[type="submit"]');
    if (submitBtn) submitBtn.disabled = true;

    const coPledge = document.getElementById("endorse-cosponsor").checked;
    const coUnits = coPledge
      ? Number.parseInt(document.getElementById("endorse-cosponsor-units").value || "0", 10) || 0
      : 0;

    const payload = {
      case_id: document.getElementById("endorse-case-id").value,
      challenge_nonce: document.getElementById("endorse-challenge").value,
      tertiary_hospital_name: document.getElementById("endorse-hospital").value,
      endorser_department: document.getElementById("endorse-dept").value,
      endorser_role: document.getElementById("endorse-role").value,
      endorser_name: document.getElementById("endorse-name").value,
      endorser_email: document.getElementById("endorse-email").value,
      recommendation_text: document.getElementById("endorse-text").value,
      letter_file_sha256: hashInput?.value || "",
      co_sponsor_pledge: coPledge,
      co_sponsor_units: coUnits,
      website_url: document.getElementById("endorse-hp")?.value || "",
    };

    try {
      const { status, data } = await postJson("/api/intake/endorse", payload);
      if (status >= 200 && status < 300 && data?.ok) {
        const ec = data.email_confirmation_required;
        const bodyTemplate = ec?.body_template || "";
        const ecSubject = ec?.required_subject || "";
        const rows = [
          [S.fieldDraftId || "Draft ID (pending DKIM email)", data.draft_id],
          [S.fieldCaseId || "Case ID", data.case_id],
          [S.fieldDomainTier || "Expected domain tier", data.expected_domain_trust_tier],
          ...(data.letter_file_sha256 ? [[S.fieldLetterHash || "Letter PDF SHA-256", data.letter_file_sha256]] : []),
        ];
        if (ec) {
          rows.push([
            S.fieldEndorseVerifyTarget || "Send DKIM/DMARC email to",
            `${ec.target_address}${ecSubject ? ` · Subject: ${ecSubject}` : ""} (from ${ec.required_sender_masked})`,
          ]);
          rows.push([S.fieldEmailVerifyBody || "Required signed email body", bodyTemplate]);
        }

        renderResultBox(result, {
          state: "warn",
          title: fmt(S.endorseDraftTitle, { id: data.draft_id }),
          rows,
          actions: bodyTemplate
            ? [copyButton(bodyTemplate, S.copyVerifyTemplateBtn || "Copy signed email body")]
            : [],
        });
        refreshPoolTelemetry();
      } else {
        renderResultBox(result, {
          state: "fail",
          title: S.submitFailedTitle || "Submission could not be completed",
          rows: [[S.fieldError || "Detail", data?.error || `HTTP ${status}`]],
        });
      }
    } catch {
      renderResultBox(result, {
        state: "fail",
        title: S.submitFailedTitle || "Submission could not be completed",
        rows: [[S.fieldError || "Detail", S.networkError || "Network error"]],
      });
    } finally {
      if (submitBtn) submitBtn.disabled = false;
    }
  });
}

function attachStatusForm() {
  const form = document.getElementById("intake-status-form");
  const result = document.getElementById("status-result");
  if (!form || !result) return;

  form.addEventListener("submit", async (e) => {
    e.preventDefault();
    const caseId = document.getElementById("status-case-id").value.trim();
    const token = document.getElementById("status-token").value.trim();
    const submitBtn = form.querySelector('button[type="submit"]');
    if (submitBtn) submitBtn.disabled = true;

    try {
      const url = `/api/intake/status?case_id=${encodeURIComponent(caseId)}`;
      const res = await fetch(url, {
        headers: {
          Accept: "application/json",
          "X-Testied-Status-Token": token,
        },
      });
      const data = await res.json();
      if (res.ok && data?.ok) {
        const dlBtn = el("button", "btn btn-secondary btn-small", S.downloadBundleBtn || "Download audit JSON");
        dlBtn.type = "button";
        dlBtn.addEventListener("click", () => {
          const blob = new Blob([JSON.stringify(data, null, 2)], { type: "application/json" });
          const a = document.createElement("a");
          a.href = URL.createObjectURL(blob);
          a.download = `${data.case_id}-audit-bundle.json`;
          a.click();
          setTimeout(() => URL.revokeObjectURL(a.href), 1000);
        });

        const walletNote = el("p", "intake-wallet-note", "");
        walletNote.hidden = true;
        const sillokBtn = createSillokSealAction(data, walletNote);
        const actions = [];
        if (sillokBtn) {
          actions.push(sillokBtn);
        }
        actions.push(dlBtn);

        // Self-service PIPA withdrawal & PII erasure (two-click confirm inside DOM)
        if (data.status !== "WITHDRAWN") {
          const withdrawBtn = el("button", "btn btn-secondary btn-small", S.withdrawBtn || "Withdraw & erase PII");
          withdrawBtn.type = "button";
          let armed = false;
          withdrawBtn.addEventListener("click", async () => {
            if (!armed) {
              armed = true;
              withdrawBtn.textContent = S.withdrawConfirmBtn || "Confirm withdrawal & PII erasure";
              return;
            }
            withdrawBtn.disabled = true;
            const wRes = await postJson(
              "/api/intake/withdraw",
              { case_id: data.case_id },
              { "X-Testied-Status-Token": token }
            );
            if (wRes.status === 200 && wRes.data?.ok) {
              refreshPoolTelemetry();
              form.requestSubmit();
            } else {
              withdrawBtn.disabled = false;
              armed = false;
              withdrawBtn.textContent = S.withdrawBtn || "Withdraw & erase PII";
            }
          });
          actions.push(withdrawBtn);
        }

        const rows = [
          [S.fieldCaseId || "Case ID", data.case_id],
          [S.fieldCurrentStatus || "Closed-loop status", data.status],
          [S.fieldDomainTier || "Domain trust tier", data.domain_trust_tier],
          [S.fieldUnits || "Compute units", `${fmtNum(data.requested_units)} (allocated: ${fmtNum(data.allocated_units)})`],
          [S.fieldSillokReceipt || "Sillok receipt", data.sillok_receipt_id || (S.pendingSeal || "Pending Sillok batch seal")],
          [S.fieldCommitment || "Commitment SHA-256", data.commitment_sha256],
        ];
        if (data.waitlist_position !== null) {
          rows.push([S.fieldWaitlistPos || "Waitlist position", `#${data.waitlist_position}`]);
        }
        if (data.endorsement) {
          rows.push([
            S.fieldEndorseSummary || "Tertiary endorsement",
            `${data.endorsement.endorsement_id} · ${data.endorsement.tertiary_hospital_name} (${data.endorsement.sillok_receipt_id || (S.pendingSeal || "Pending seal")})`,
          ]);
        }
        if (data.compute_grant_batch) {
          rows.push([
            S.fieldGrantBatch || "Compute grant request",
            `${data.compute_grant_batch.batch_id} · ${data.compute_grant_batch.target_institution} (${data.compute_grant_batch.dispatch_status})`,
          ]);
        }

        renderResultBox(result, {
          state: data.status === "POOL_ALLOCATED" ? "ok" : "warn",
          title: `${data.case_id} · ${data.status}`,
          rows,
          aiText: data.ai_reply?.text || "",
          actions,
          walletNote,
        });
      } else {
        renderResultBox(result, {
          state: "fail",
          title: S.statusNotFoundTitle || "Status lookup failed",
          rows: [[S.fieldError || "Detail", data?.error || `HTTP ${res.status}`]],
        });
      }
    } catch {
      renderResultBox(result, {
        state: "fail",
        title: S.statusNotFoundTitle || "Status lookup failed",
        rows: [[S.fieldError || "Detail", S.networkError || "Network error"]],
      });
    } finally {
      if (submitBtn) submitBtn.disabled = false;
    }
  });
}

function initIntakeDesk() {
  document.querySelectorAll("[data-intake-tab]").forEach((btn) => {
    btn.addEventListener("click", () => setActiveTab(btn.dataset.intakeTab, { focus: false }));
  });

  document.querySelectorAll("[data-intake-track]").forEach((link) => {
    link.addEventListener("click", () => {
      const track = link.dataset.intakeTrack;
      if (track === "small_hospital_referral") {
        setActiveTab("small", { focus: true });
      } else if (track === "endorse") {
        setActiveTab("endorse", { focus: true });
      } else {
        setActiveTab("pledge", { track, focus: true });
      }
    });
  });

  const coCheck = document.getElementById("endorse-cosponsor");
  const coWrap = document.getElementById("endorse-cosponsor-units-wrap");
  if (coCheck && coWrap) {
    const syncCo = () => {
      coWrap.hidden = !coCheck.checked;
    };
    coCheck.addEventListener("change", syncCo);
    syncCo();
  }

  attachPledgeForm();
  attachSmallHospitalForm();
  attachEndorsementForm();
  attachStatusForm();

  // Rev 2: parse tertiary pre-hash link ONLY from URL fragment (#endorse=CASE&challenge=NONCE)
  // on both initial load and hashchange, then immediately scrub it via history.replaceState.
  const applyEndorseFragment = () => {
    const hash = String(window.location.hash || "").replace(/^#/, "");
    if (!hash.includes("endorse=") || !hash.includes("challenge=")) return;
    const hp = new URLSearchParams(hash);
    const endorseCase = hp.get("endorse");
    const endorseChallenge = hp.get("challenge");
    if (endorseCase && endorseChallenge) {
      const cidInput = document.getElementById("endorse-case-id");
      const chInput = document.getElementById("endorse-challenge");
      if (cidInput) cidInput.value = endorseCase;
      if (chInput) chInput.value = endorseChallenge;
      setActiveTab("endorse", { focus: false });
      try {
        window.history.replaceState(null, "", `${window.location.pathname}#intake`);
      } catch {
        // ignore in restricted environments
      }
    }
  };
  applyEndorseFragment();
  window.addEventListener("hashchange", applyEndorseFragment);

  refreshPoolTelemetry();
}

if (document.getElementById("intake")) {
  initIntakeDesk();
}
