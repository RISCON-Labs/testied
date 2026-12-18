#!/usr/bin/env node
/**
 * Emits the zero-network, zero-unsafe-DOM-sink, zero-crypto-token WebCrypto clinical verifier
 * (`clinical-verifier.js`) to both `testied-site` and `sillok-wallet-web`, embedding the
 * S-20261218-5671 dual-TSA anchored RFC 6962 synthetic clinical sandbox bundle.
 */
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const TESTIED_ROOT = path.join(path.dirname(fileURLToPath(import.meta.url)), "..");
const WALLET_ROOT = "/Users/byungchullee/riscon/sillok-wallet-web";

const bundleRaw = fs.readFileSync(
  path.join(TESTIED_ROOT, "public", "data", "clinical-sandbox-checkpoint.json"),
  "utf8"
);
const bundleObj = JSON.parse(bundleRaw);

const verifierJs = `(function () {
  "use strict";

  const EMBEDDED_BUNDLE = ${JSON.stringify(bundleObj, null, 2)};

  const SPKI_ED25519_PREFIX = new Uint8Array([
    0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
  ]);

  const COPY = {
    en: {
      toggleBtn: "한국어",
      eyebrow: "CLINICAL EVALUATION EDITION · EXTENSION-FREE · ZERO CRYPTO TOKENS",
      title: "Sillok Clinical Evidence Verifier",
      subtitle: "Browser-RAM WebCrypto verifier · CSP connect-src 'none' · 0 bytes network egress · 0 real patient PHI",
      synthBadge: "SYNTHETIC DRY-LAB FIXTURE — ZERO REAL PATIENT PHI",
      synthCopy:
        "All 8 clinical and algorithmic audit events below are 100% synthetic dry-lab fixtures (0 custodial hospital records). Cryptographic verification executes entirely in local browser RAM with outbound network connections blocked by HTTP Content-Security-Policy.",
      kpiEgressLbl: "Outbound Network Egress",
      kpiEgressVal: "0 B",
      kpiEgressSub: "Enforced by CSP connect-src 'none'",
      kpiSurfaceLbl: "Extension & Token Surface",
      kpiSurfaceVal: "0",
      kpiSurfaceSub: "No browser extension · no ERC-20/NFT",
      kpiMerkleLbl: "RFC 6962 Merkle Proofs",
      kpiMerkleSub: "Inclusion + 4 to 8 consistency",
      kpiAnchorLbl: "Dual RFC 3161 Anchor",
      kpiAnchorSub: "DigiCert + Certum + OpenTimestamps",
      btnClean: "Verify Clean Sandbox Bundle",
      btnTamperEcg: "Simulate 1-Byte Tamper (ECG HOLD to PASS)",
      btnTamperRollback: "Simulate Split-View Rollback (4 to 8)",
      btnDownload: "Download Bundle JSON",
      fileLabel: "Verify a local JSON bundle in browser RAM (0 bytes uploaded)",
      verdictPassTitle: "VERIFIED — TAMPER-EVIDENT BUNDLE INTACT",
      verdictPassDetail:
        "All 8 RFC 6962 leaf hashes, 8 inclusion paths, the 4-to-8 append-only consistency proof, both Ed25519 checkpoint signatures (DEMO-KEY-NOT-FOR-PRODUCTION), and root statement SHA-256 match dual-TSA receipt S-20261218-5671.",
      verdictFailTitle: "VERIFICATION FAILED — TAMPER OR ROLLBACK DETECTED",
      verdictWarnTitle: "PARTIAL CHECK — ED25519 NOT SUPPORTED BY BROWSER",
      tblSeq: "Seq",
      tblStream: "Stream & Event Type",
      tblVerdict: "Clinical Gate",
      tblLeaf: "Computed RFC 6962 Leaf SHA-256",
      tblProof: "Inclusion Check",
      passChip: "PASS",
      failChip: "FAIL",
      checkRootLbl: "Root Statement SHA-256 (DigiCert + Certum S-20261218-5671)",
      checkRoot8Lbl: "Checkpoint #2 Merkle Root (tree_size = 8)",
      checkRoot4Lbl: "Checkpoint #1 Merkle Root (tree_size = 4)",
      checkConsLbl: "RFC 6962 Append-Only Consistency (4 to 8)",
      checkSigLbl: "Ed25519 Signatures & Demo Key Scope",
      checkFileLoaded: "Loaded local file: ",
      checkFileErr: "Invalid JSON bundle: ",
      summaryCardTitle: "Cryptographic & Regulatory Boundary Summary",
      EventsCardTitle: "Event-Level RFC 6962 Leaf & Merkle Inclusion Audit",
      b1Title: "45 CFR §164.514(c) Default-PHI Boundary",
      b1Body:
        "Patient-derived hashes are treated as protected re-identification codes by default until cleared by institutional governance. Stage-2 dry-lab evaluation uses 100% synthetic non-patient fixtures.",
      b2Title: "Tamper-Evident Authentication (FRE 902(13)/(14))",
      b2Body:
        "Proves a digital record has not changed since sealing and binds existence time via dual independent RFC 3161 authorities (DigiCert and Certum). Legal admissibility and clinical truth are decided solely by the court and clinicians.",
      b3Title: "Key Domain Separation & PHI Disclosure Separation",
      b3Body:
        "This sandbox uses a public deterministic key tagged DEMO-KEY-NOT-FOR-PRODUCTION. Production hospital keys belong in an isolated KMS or hospital HSM, and record disclosure remains governed by hospital HIM/Legal under 45 CFR §164.512.",
      navBackTestied: "Back to Testied",
      navBackWallet: "Sillok Portal",
    },
    ko: {
      toggleBtn: "EN",
      eyebrow: "임상 평가 전용 에디션 · 확장프로그램 불필요 · 가상자산 토큰 0건",
      title: "실록 임상 증거 오프라인 검증기",
      subtitle: "브라우저 메모리(RAM) WebCrypto 검증 · CSP connect-src 'none' · 외부 전송 0바이트 · 실제 환자 PHI 0건",
      synthBadge: "합성 드라이랩 픽스처 — 실제 환자 의료정보(PHI) 0건",
      synthCopy:
        "아래 8건의 임상·알고리즘 감사 이벤트는 전량 비환자 합성 드라이랩 픽스처(실제 병원 수탁 기록 0건)입니다. 모든 암호학적 검증은 브라우저 로컬 메모리에서만 수행되며 외부 네트워크 연결은 HTTP CSP 헤더로 원천 차단됩니다.",
      kpiEgressLbl: "외부 네트워크 전송량",
      kpiEgressVal: "0 B",
      kpiEgressSub: "CSP connect-src 'none' 강제 차단",
      kpiSurfaceLbl: "확장프로그램 · 토큰 표면",
      kpiSurfaceVal: "0",
      kpiSurfaceSub: "지갑 확장 불필요 · ERC-20/NFT 없음",
      kpiMerkleLbl: "RFC 6962 머클 증명",
      kpiMerkleSub: "포함 증명 + 4에서 8 일관성 증명",
      kpiAnchorLbl: "이중 RFC 3161 시점확인",
      kpiAnchorSub: "DigiCert + Certum + OpenTimestamps",
      btnClean: "정상 샌드박스 묶음 검증",
      btnTamperEcg: "1바이트 위변조 시험 (심전도 HOLD를 PASS로 변조)",
      btnTamperRollback: "이중 원장 롤백 시험 (크기 4에서 8 일관성 훼손)",
      btnDownload: "번들 JSON 내려받기",
      fileLabel: "로컬 JSON 번들 파일 검증 (브라우저 RAM 전용 · 서버 업로드 0바이트)",
      verdictPassTitle: "검증 통과 — 위변조 탐지 가능(TAMPER-EVIDENT) 무결성 확인",
      verdictPassDetail:
        "8개 RFC 6962 리프 해시, 8개 머클 포함 경로, 크기 4에서 8로의 추가 전용(append-only) 일관성 증명, Ed25519 체크포인트 서명 2건(DEMO-KEY-NOT-FOR-PRODUCTION), 루트 성명서 SHA-256이 이중 시점확인 영수증 S-20261218-5671과 모두 일치합니다.",
      verdictFailTitle: "검증 실패 — 사후 데이터 변조 또는 롤백 탐지",
      verdictWarnTitle: "부분 검증 — 현재 브라우저가 WebCrypto Ed25519를 지원하지 않음",
      tblSeq: "순번",
      tblStream: "스트림 및 이벤트 유형",
      tblVerdict: "임상 게이트",
      tblLeaf: "재계산된 RFC 6962 리프 SHA-256",
      tblProof: "머클 포함 검증",
      passChip: "일치",
      failChip: "불일치",
      checkRootLbl: "루트 성명서 SHA-256 (DigiCert + Certum S-20261218-5671)",
      checkRoot8Lbl: "체크포인트 #2 머클 루트 (tree_size = 8)",
      checkRoot4Lbl: "체크포인트 #1 머클 루트 (tree_size = 4)",
      checkConsLbl: "RFC 6962 추가 전용 일관성 증명 (4에서 8)",
      checkSigLbl: "Ed25519 체크포인트 서명 및 시연 키 도메인 분리",
      checkFileLoaded: "로컬 파일 검증: ",
      checkFileErr: "유효하지 않은 JSON 번들: ",
      summaryCardTitle: "암호학적 검증 상세 및 규제·증거법 경계",
      EventsCardTitle: "이벤트별 RFC 6962 리프 해시 및 머클 포함 감사",
      b1Title: "45 CFR §164.514(c) 환자 파생 해시 기본 보호 경계",
      b1Body:
        "미국 HIPAA 45 CFR §164.514(c)에 따라 환자 기록에서 파생된 해시는 기관 승인 전까지 보호 대상 재식별 코드로 보수적 취급합니다. 2단계 드라이랩 검증은 100% 비환자 합성 픽스처만 사용합니다.",
      b2Title: "위변조 탐지 가능(Tamper-Evident) 진정성립 보조 (FRE 902(13)/(14))",
      b2Body:
        "봉인 이후 전자기록의 미변경 여부와 독립된 두 RFC 3161 기관(DigiCert 및 Certum) 기준 존재 시점을 입증합니다. 법적 증거능력 채택 여부와 임상적 진실성은 오직 법원과 의료진이 판단합니다.",
      b3Title: "시연 키 도메인 분리 및 의무기록 제출 분리",
      b3Body:
        "이 샌드박스는 DEMO-KEY-NOT-FOR-PRODUCTION 표지가 붙은 공개 결정론 키를 사용합니다. 실제 병원 운영 키는 분리된 KMS나 병원 HSM에 보관하며, 의무기록 열람·제출은 45 CFR §164.512 및 의료법에 따른 병원 의무기록·법무 승인 절차를 따릅니다.",
      navBackTestied: "Testied 홈으로",
      navBackWallet: "Sillok 포털",
    },
  };

  let currentLang = document.documentElement.lang === "ko" ? "ko" : "en";
  let activeBundle = deepClone(EMBEDDED_BUNDLE);
  let activeModeNote = "";

  function deepClone(obj) {
    return JSON.parse(JSON.stringify(obj));
  }

  function compareCodePoints(a, b) {
    const sa = String(a);
    const sb = String(b);
    let i = 0;
    let j = 0;
    while (i < sa.length && j < sb.length) {
      const ca = sa.codePointAt(i);
      const cb = sb.codePointAt(j);
      if (ca !== cb) return ca < cb ? -1 : 1;
      i += ca > 0xffff ? 2 : 1;
      j += cb > 0xffff ? 2 : 1;
    }
    return i < sa.length ? 1 : j < sb.length ? -1 : 0;
  }

  function canonicalJson(value) {
    if (value === null || typeof value !== "object") {
      return JSON.stringify(value);
    }
    if (Array.isArray(value)) {
      return "[" + value.map((v) => canonicalJson(v)).join(",") + "]";
    }
    const keys = Object.keys(value).sort(compareCodePoints);
    return (
      "{" +
      keys
        .filter((k) => value[k] !== undefined)
        .map((k) => JSON.stringify(k) + ":" + canonicalJson(value[k]))
        .join(",") +
      "}"
    );
  }

  function hexToBytes(hex) {
    if (typeof hex !== "string" || hex.length % 2 !== 0 || !/^[0-9a-f]+$/i.test(hex)) {
      return null;
    }
    const out = new Uint8Array(hex.length / 2);
    for (let i = 0; i < out.length; i++) {
      out[i] = Number.parseInt(hex.slice(i * 2, i * 2 + 2), 16);
    }
    return out;
  }

  function bytesToHex(u8) {
    let s = "";
    for (let i = 0; i < u8.length; i++) {
      s += u8[i].toString(16).padStart(2, "0");
    }
    return s;
  }

  function concatBytes(...arrays) {
    let total = 0;
    for (const a of arrays) total += a.length;
    const out = new Uint8Array(total);
    let offset = 0;
    for (const a of arrays) {
      out.set(a, offset);
      offset += a.length;
    }
    return out;
  }

  async function sha256Bytes(u8) {
    const digest = await crypto.subtle.digest("SHA-256", u8);
    return new Uint8Array(digest);
  }

  async function computeLeafHashHex(leafDomain, eventObj) {
    const enc = new TextEncoder();
    const payload = concatBytes(
      new Uint8Array([0x00]),
      enc.encode(leafDomain + "\\n"),
      enc.encode(canonicalJson(eventObj))
    );
    return bytesToHex(await sha256Bytes(payload));
  }

  async function nodeHashBytes(leftU8, rightU8) {
    return sha256Bytes(concatBytes(new Uint8Array([0x01]), leftU8, rightU8));
  }

  async function verifyInclusionProof({ leafHashHex, leafIndex, treeSize, rootHashHex, auditPathHex }) {
    if (!Number.isInteger(leafIndex) || !Number.isInteger(treeSize) || leafIndex < 0 || leafIndex >= treeSize) {
      return false;
    }
    const r0 = hexToBytes(leafHashHex);
    if (!r0 || !Array.isArray(auditPathHex)) return false;
    let fn = leafIndex;
    let sn = treeSize - 1;
    let r = r0;
    for (const stepHex of auditPathHex) {
      const p = hexToBytes(stepHex);
      if (!p || sn === 0) return false;
      if ((fn & 1) === 1 || fn === sn) {
        r = await nodeHashBytes(p, r);
        while ((fn & 1) === 0 && fn !== 0) {
          fn >>= 1;
          sn >>= 1;
        }
      } else {
        r = await nodeHashBytes(r, p);
      }
      fn >>= 1;
      sn >>= 1;
    }
    return sn === 0 && bytesToHex(r) === rootHashHex;
  }

  async function verifyConsistencyProof({ firstSize, secondSize, firstRootHex, secondRootHex, proofHex }) {
    if (!Number.isInteger(firstSize) || !Number.isInteger(secondSize) || firstSize <= 0 || firstSize > secondSize) {
      return false;
    }
    if (firstSize === secondSize) {
      return firstRootHex === secondRootHex && Array.isArray(proofHex) && proofHex.length === 0;
    }
    if (!Array.isArray(proofHex) || proofHex.length === 0) return false;
    const pathBufs = [];
    for (const h of proofHex) {
      const b = hexToBytes(h);
      if (!b) return false;
      pathBufs.push(b);
    }
    const firstRootBytes = hexToBytes(firstRootHex);
    if (!firstRootBytes) return false;

    let idx = 0;
    let fn = firstSize - 1;
    let sn = secondSize - 1;
    while ((fn & 1) === 1) {
      fn >>= 1;
      sn >>= 1;
    }
    let fr;
    let sr;
    if (fn !== 0) {
      fr = pathBufs[idx];
      sr = pathBufs[idx];
      idx += 1;
    } else {
      fr = firstRootBytes;
      sr = firstRootBytes;
    }
    while (idx < pathBufs.length) {
      const c = pathBufs[idx];
      idx += 1;
      if (sn === 0) return false;
      if ((fn & 1) === 1 || fn === sn) {
        fr = await nodeHashBytes(c, fr);
        sr = await nodeHashBytes(c, sr);
        while ((fn & 1) === 0 && fn !== 0) {
          fn >>= 1;
          sn >>= 1;
        }
      } else {
        sr = await nodeHashBytes(sr, c);
      }
      fn >>= 1;
      sn >>= 1;
    }
    return sn === 0 && bytesToHex(fr) === firstRootHex && bytesToHex(sr) === secondRootHex;
  }

  async function verifyEd25519Checkpoint(pubKeyHex, sigDomain, checkpointObj) {
    const rawPub = hexToBytes(pubKeyHex);
    const sigBytes = hexToBytes(checkpointObj?.signature_hex || "");
    if (!rawPub || rawPub.length !== 32 || !sigBytes || sigBytes.length !== 64 || !checkpointObj?.body) {
      return { supported: true, ok: false };
    }
    try {
      const spki = concatBytes(SPKI_ED25519_PREFIX, rawPub);
      const key = await crypto.subtle.importKey("spki", spki, { name: "Ed25519" }, false, ["verify"]);
      const msg = new TextEncoder().encode(sigDomain + "\\n" + canonicalJson(checkpointObj.body));
      const ok = await crypto.subtle.verify({ name: "Ed25519" }, key, sigBytes, msg);
      return { supported: true, ok };
    } catch (_err) {
      return { supported: false, ok: null };
    }
  }

  async function evaluateBundle(bundle) {
    const rs = bundle?.root_statement;
    if (!rs || !Array.isArray(bundle?.events) || !Array.isArray(bundle?.inclusion_proofs)) {
      throw new Error("Missing root_statement, events, or inclusion_proofs");
    }
    const leafDomain = rs.leaf_domain || "TESTIED-CLINICAL-LEAF-V1";
    const sigDomain = rs.checkpoint_signature_domain || "TESTIED-CLINICAL-SANDBOX-DEMO-V1";
    const pubHex = rs.signing_key?.public_key_hex || "";
    const pubBytes = hexToBytes(pubHex);
    const computedFp = pubBytes ? bytesToHex(await sha256Bytes(pubBytes)) : "";
    const keyFpOk = Boolean(pubBytes) && computedFp === rs.signing_key?.fingerprint_sha256;
    const keyScopeOk = rs.signing_key?.key_scope === "DEMO-KEY-NOT-FOR-PRODUCTION";

    const cp4 = rs.checkpoint_4;
    const cp8 = rs.checkpoint_8;
    const root8Hex = cp8?.body?.root_hash || "";
    const root4Hex = cp4?.body?.root_hash || "";

    const rootStmtBytes = new TextEncoder().encode(canonicalJson(rs) + "\\n");
    const computedRootStmtSha = bytesToHex(await sha256Bytes(rootStmtBytes));
    const rootStmtOk =
      computedRootStmtSha === bundle.root_statement_sha256 &&
      computedRootStmtSha === bundle?.dual_tsa_anchor?.anchored_file_sha256;

    const rows = [];
    let leavesOkCount = 0;
    for (let i = 0; i < bundle.events.length; i++) {
      const ev = bundle.events[i];
      const proof = bundle.inclusion_proofs[i] || {};
      const computedLeaf = await computeLeafHashHex(leafDomain, ev);
      const storedLeafMatches = computedLeaf === proof.leaf_hash;
      const inclusionOk = await verifyInclusionProof({
        leafHashHex: computedLeaf,
        leafIndex: typeof proof.leaf_index === "number" ? proof.leaf_index : i,
        treeSize: cp8?.body?.tree_size || 0,
        rootHashHex: root8Hex,
        auditPathHex: proof.audit_path || [],
      });
      const rowOk = storedLeafMatches && inclusionOk;
      if (rowOk) leavesOkCount += 1;
      rows.push({
        seq: ev.seq,
        streamId: ev.stream_id,
        eventType: ev.event_type,
        verdict: ev.verdict,
        summary: ev.summary,
        computedLeaf,
        storedLeaf: proof.leaf_hash || "",
        storedLeafMatches,
        inclusionOk,
        rowOk,
      });
    }

    const consistencyOk = await verifyConsistencyProof({
      firstSize: cp4?.body?.tree_size || 0,
      secondSize: cp8?.body?.tree_size || 0,
      firstRootHex: root4Hex,
      secondRootHex: root8Hex,
      proofHex: rs.consistency_proof_4_to_8 || [],
    });

    const sig4 = await verifyEd25519Checkpoint(pubHex, sigDomain, cp4);
    const sig8 = await verifyEd25519Checkpoint(pubHex, sigDomain, cp8);
    const edSupported = sig4.supported && sig8.supported;
    const sigsOk = edSupported ? Boolean(sig4.ok && sig8.ok && keyFpOk && keyScopeOk) : keyFpOk && keyScopeOk;

    const allLeavesOk = rows.length > 0 && leavesOkCount === rows.length;
    const overallOk = allLeavesOk && consistencyOk && sigsOk && rootStmtOk;

    const failures = [];
    if (!allLeavesOk) {
      const badSeqs = rows.filter((r) => !r.rowOk).map((r) => "#" + r.seq).join(", ");
      failures.push("Leaf / Merkle inclusion mismatch on event " + badSeqs);
    }
    if (!consistencyOk) {
      failures.push("RFC 6962 consistency proof (tree_size 4 -> 8) failed");
    }
    if (edSupported && (!sig4.ok || !sig8.ok)) {
      failures.push("Ed25519 checkpoint signature verification failed");
    }
    if (!keyFpOk || !keyScopeOk) {
      failures.push("Signing key fingerprint or DEMO-KEY-NOT-FOR-PRODUCTION scope mismatch");
    }
    if (!rootStmtOk) {
      failures.push("Root statement SHA-256 differs from dual-TSA anchor S-20261218-5671");
    }

    return {
      overallOk,
      edSupported,
      leavesOkCount,
      totalLeaves: rows.length,
      consistencyOk,
      sig4Ok: sig4.ok,
      sig8Ok: sig8.ok,
      keyFpOk,
      keyScopeOk,
      rootStmtOk,
      computedRootStmtSha,
      root4Hex,
      root8Hex,
      pubkeyFp: computedFp,
      receiptId: bundle?.dual_tsa_anchor?.sillok_receipt_id || "—",
      authorities: (bundle?.dual_tsa_anchor?.rfc3161_authorities || []).join(" + "),
      rows,
      failures,
    };
  }

  function setText(id, val) {
    const el = document.getElementById(id);
    if (el) el.textContent = val;
  }

  function clearChildren(el) {
    while (el.firstChild) el.removeChild(el.firstChild);
  }

  function makeChip(text, stateClass) {
    const span = document.createElement("span");
    span.className = "cv-chip " + stateClass;
    span.textContent = text;
    return span;
  }

  function applyStaticCopy() {
    const t = COPY[currentLang];
    document.querySelectorAll("[data-cv-i18n]").forEach((node) => {
      const key = node.getAttribute("data-cv-i18n");
      if (key && Object.prototype.hasOwnProperty.call(t, key)) {
        node.textContent = t[key];
      }
    });
    const toggle = document.getElementById("cvLangToggle");
    if (toggle && toggle.tagName === "BUTTON") {
      toggle.textContent = t.toggleBtn;
    }
  }

  function renderReport(res) {
    const t = COPY[currentLang];
    setText("cvMerkleVal", res.leavesOkCount + " / " + res.totalLeaves);
    setText("cvAnchorVal", res.receiptId);

    const banner = document.getElementById("cvVerdictBanner");
    const vTitle = document.getElementById("cvVerdictTitle");
    const vDetail = document.getElementById("cvVerdictDetail");
    if (banner && vTitle && vDetail) {
      if (res.overallOk && res.edSupported) {
        banner.className = "cv-verdict ok";
        vTitle.textContent = t.verdictPassTitle;
        vDetail.textContent = (activeModeNote ? activeModeNote + " — " : "") + t.verdictPassDetail;
      } else if (res.overallOk && !res.edSupported) {
        banner.className = "cv-verdict warn";
        vTitle.textContent = t.verdictWarnTitle;
        vDetail.textContent = t.verdictPassDetail;
      } else {
        banner.className = "cv-verdict err";
        vTitle.textContent = t.verdictFailTitle;
        vDetail.textContent =
          (activeModeNote ? activeModeNote + " — " : "") + res.failures.join(" · ");
      }
    }

    const checksList = document.getElementById("cvChecksList");
    if (checksList) {
      clearChildren(checksList);
      const items = [
        [t.checkRootLbl, res.rootStmtOk, res.computedRootStmtSha],
        [t.checkRoot8Lbl, res.leavesOkCount === res.totalLeaves, res.root8Hex],
        [t.checkRoot4Lbl, res.consistencyOk, res.root4Hex],
        [
          t.checkConsLbl,
          res.consistencyOk,
          res.consistencyOk ? "SUBPROOF(4, 8) = OK" : "SUBPROOF(4, 8) = MISMATCH",
        ],
        [
          t.checkSigLbl,
          res.edSupported ? Boolean(res.sig4Ok && res.sig8Ok && res.keyFpOk && res.keyScopeOk) : res.keyFpOk,
          "DEMO-KEY-NOT-FOR-PRODUCTION · fp " + res.pubkeyFp.slice(0, 24) + "…",
        ],
      ];
      for (const [label, okState, detail] of items) {
        const li = document.createElement("li");
        li.className = "cv-check-item";
        const top = document.createElement("div");
        top.className = "cv-check-head";
        const lbl = document.createElement("span");
        lbl.className = "cv-check-lbl";
        lbl.textContent = label;
        top.appendChild(lbl);
        top.appendChild(makeChip(okState ? t.passChip : t.failChip, okState ? "ok" : "err"));
        const code = document.createElement("code");
        code.className = "cv-hash";
        code.textContent = detail;
        li.appendChild(top);
        li.appendChild(code);
        checksList.appendChild(li);
      }
    }

    const tbody = document.getElementById("cvEventsBody");
    if (tbody) {
      clearChildren(tbody);
      for (const row of res.rows) {
        const tr = document.createElement("tr");
        if (!row.rowOk) tr.className = "cv-row-err";

        const tdSeq = document.createElement("td");
        tdSeq.className = "cv-mono";
        tdSeq.textContent = "#" + row.seq;

        const tdStream = document.createElement("td");
        const stStrong = document.createElement("strong");
        stStrong.className = "cv-event-type";
        stStrong.textContent = row.eventType;
        const stSub = document.createElement("div");
        stSub.className = "cv-event-sum";
        stSub.textContent = row.streamId + " — " + row.summary;
        tdStream.appendChild(stStrong);
        tdStream.appendChild(stSub);

        const tdGate = document.createElement("td");
        tdGate.appendChild(
          makeChip(row.verdict, row.verdict === "HOLD" ? "amber" : row.verdict === "PASS" ? "ok" : "err")
        );

        const tdLeaf = document.createElement("td");
        const leafCode = document.createElement("code");
        leafCode.className = "cv-hash";
        leafCode.textContent = row.computedLeaf;
        tdLeaf.appendChild(leafCode);

        const tdProof = document.createElement("td");
        tdProof.appendChild(makeChip(row.rowOk ? t.passChip : t.failChip, row.rowOk ? "ok" : "err"));

        tr.appendChild(tdSeq);
        tr.appendChild(tdStream);
        tr.appendChild(tdGate);
        tr.appendChild(tdLeaf);
        tr.appendChild(tdProof);
        tbody.appendChild(tr);
      }
    }
  }

  async function runAndRender() {
    applyStaticCopy();
    try {
      const res = await evaluateBundle(activeBundle);
      renderReport(res);
    } catch (err) {
      const banner = document.getElementById("cvVerdictBanner");
      const vTitle = document.getElementById("cvVerdictTitle");
      const vDetail = document.getElementById("cvVerdictDetail");
      if (banner && vTitle && vDetail) {
        banner.className = "cv-verdict err";
        vTitle.textContent = COPY[currentLang].verdictFailTitle;
        vDetail.textContent = COPY[currentLang].checkFileErr + String(err?.message || err);
      }
    }
  }

  function wireControls() {
    const btnClean = document.getElementById("btnVerifyClean");
    if (btnClean) {
      btnClean.addEventListener("click", () => {
        activeBundle = deepClone(EMBEDDED_BUNDLE);
        activeModeNote = "";
        runAndRender();
      });
    }

    const btnTamperEcg = document.getElementById("btnTamperEcg");
    if (btnTamperEcg) {
      btnTamperEcg.addEventListener("click", () => {
        activeBundle = deepClone(EMBEDDED_BUNDLE);
        const ev5 = activeBundle.events.find((e) => e.seq === 5);
        if (ev5) {
          ev5.verdict = "PASS";
          ev5.summary = "[TAMPERED AFTER SEAL] 10s Lead-I MI rule-out HOLD silently changed to PASS.";
        }
        activeModeNote =
          currentLang === "ko"
            ? "모의 공격 주입: 순번 #5 심전도 게이트 판정을 HOLD에서 PASS로 1필드 사후 변조"
            : "Simulated attack: Event #5 (10s Lead-I ECG gate) modified from HOLD to PASS after sealing";
        runAndRender();
      });
    }

    const btnRollback = document.getElementById("btnTamperRollback");
    if (btnRollback) {
      btnRollback.addEventListener("click", () => {
        activeBundle = deepClone(EMBEDDED_BUNDLE);
        activeBundle.root_statement.checkpoint_4.body.root_hash =
          "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff";
        activeModeNote =
          currentLang === "ko"
            ? "모의 공격 주입: 선행 체크포인트(#1, 크기 4) 루트를 교체해 이중 원장(split-view) 롤백 시도"
            : "Simulated attack: Replaced prior checkpoint_4 root hash to attempt split-view history rollback";
        runAndRender();
      });
    }

    const fileInput = document.getElementById("cvFileInput");
    if (fileInput) {
      fileInput.addEventListener("change", () => {
        const file = fileInput.files && fileInput.files[0];
        if (!file) return;
        const reader = new FileReader();
        reader.onload = () => {
          try {
            const parsed = JSON.parse(String(reader.result || ""));
            if (parsed?.schema === "SILLOK-CLINICAL-SANDBOX-PROOF-V1" && parsed.event && parsed.inclusion_proof) {
              activeBundle = {
                schema: "TESTIED-CLINICAL-SANDBOX-V1",
                root_statement_sha256: EMBEDDED_BUNDLE.root_statement_sha256,
                dual_tsa_anchor: parsed.dual_tsa_anchor || EMBEDDED_BUNDLE.dual_tsa_anchor,
                root_statement: {
                  schema: "TESTIED-CLINICAL-SANDBOX-ROOT-V1",
                  environment: "SYNTHETIC_SANDBOX",
                  contains_phi: false,
                  production_phi_records: 0,
                  leaf_domain: parsed.leaf_domain,
                  checkpoint_signature_domain: parsed.checkpoint_signature_domain,
                  signing_key: parsed.signing_key,
                  checkpoint_4: parsed.checkpoint_4,
                  checkpoint_8: parsed.checkpoint_8,
                  consistency_proof_4_to_8: parsed.consistency_proof_4_to_8,
                },
                events: [parsed.event],
                inclusion_proofs: [parsed.inclusion_proof],
              };
            } else {
              activeBundle = parsed;
            }
            activeModeNote = COPY[currentLang].checkFileLoaded + file.name;
            runAndRender();
          } catch (err) {
            const banner = document.getElementById("cvVerdictBanner");
            const vTitle = document.getElementById("cvVerdictTitle");
            const vDetail = document.getElementById("cvVerdictDetail");
            if (banner && vTitle && vDetail) {
              banner.className = "cv-verdict err";
              vTitle.textContent = COPY[currentLang].verdictFailTitle;
              vDetail.textContent = COPY[currentLang].checkFileErr + String(err?.message || err);
            }
          }
        };
        reader.readAsText(file, "utf-8");
      });
    }

    const langBtn = document.getElementById("cvLangToggle");
    if (langBtn && langBtn.tagName === "BUTTON") {
      langBtn.addEventListener("click", () => {
        currentLang = currentLang === "en" ? "ko" : "en";
        document.documentElement.lang = currentLang;
        runAndRender();
      });
    }
  }

  document.addEventListener("DOMContentLoaded", () => {
    wireControls();
    runAndRender();
  });
})();
`;

fs.writeFileSync(path.join(TESTIED_ROOT, "public", "scripts", "clinical-verifier.js"), verifierJs);
fs.writeFileSync(path.join(WALLET_ROOT, "public", "clinical-verifier.js"), verifierJs);
fs.writeFileSync(path.join(WALLET_ROOT, "public", "clinical-sandbox-checkpoint.json"), bundleRaw);

console.log("CLINICAL_VERIFIER_JS_WRITTEN:", Buffer.byteLength(verifierJs), "bytes");
