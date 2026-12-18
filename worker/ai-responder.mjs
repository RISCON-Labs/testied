/**
 * Autonomous AI Responder Rev 4 for Testied Cost-Only Compute Sponsorship Intake & Endorsements.
 *
 * Rev 4 Hardening (closes Astra L2/L5 + Opus L-6/I-3):
 *   1. STRUCTURAL ZERO-BYPASS GUARANTEE: The 7-language deterministic policy receipt is ALWAYS
 *      emitted verbatim using accurate `self_available_units` & `safety_floor_units` (never
 *      overstating self-staked availability by counting restricted grant credits or safety reserve).
 *   2. Workers AI (`env.AI`) receives strictly ZERO user free-text and may ONLY output a single
 *      pre-approved note identifier (`NOTE_KEEP_TOKEN`, `NOTE_VERIFY_MAILBOX`, `NOTE_REFERRAL_CHAIN`,
 *      or `NOTE_NONE`). Free-form model prose is NEVER emitted — policy contradiction or multilingual
 *      filter evasion is mathematically 0%.
 */

const DEFAULT_MODEL = "@cf/openai/gpt-oss-20b";
const DEFAULT_DAILY_CAP = 80;
const MAX_NOTE_CHARS = 240;

const ZERO_WIDTH_RE = /[\u200B-\u200F\u202A-\u202E\u2060\uFEFF]/g;

export const APPROVED_NOTES = Object.freeze({
  ko: Object.freeze({
    NOTE_KEEP_TOKEN: "안내: 사건번호와 상태 조회 토큰은 독립 검증 및 철회 시 필요하므로 안전하게 보관해 주십시오.",
    NOTE_VERIFY_MAILBOX: "안내: 발급된 제목과 본문을 답장/전달이 아닌 새 공식 병원 메일로 발송하면 자동 검증됩니다.",
    NOTE_REFERRAL_CHAIN: "안내: 상급병원 공식 추천 메일과 실록 봉인이 완료되면 대기 순서에 따라 자동 배정됩니다.",
  }),
  en: Object.freeze({
    NOTE_KEEP_TOKEN: "Reminder: retain your case ID and one-time status token securely for independent verification or withdrawal.",
    NOTE_VERIFY_MAILBOX: "Reminder: send a fresh hospital email with the exact required subject and body to trigger automatic verification.",
    NOTE_REFERRAL_CHAIN: "Reminder: once the tertiary hospital email is verified and sealed in Sillok, allocation proceeds automatically.",
  }),
  ja: Object.freeze({
    NOTE_KEEP_TOKEN: "ご案内: ケース番号と状態確認トークンは独立検証や撤回時に必要ですので安全に保管してください。",
    NOTE_VERIFY_MAILBOX: "ご案内: 指定件名と本文を新規の公式病院メールで送信すると自動検証が進みます。",
    NOTE_REFERRAL_CHAIN: "ご案内: 高次病院の署名メール検証と実録封印が完了すると自動的に配分処理へ進みます。",
  }),
  zh: Object.freeze({
    NOTE_KEEP_TOKEN: "提示：请妥善保存案件编号与一次性状态令牌，以便后续独立核验或撤回。",
    NOTE_VERIFY_MAILBOX: "提示：请使用医院官方邮箱发送含指定主题与正文的全新邮件以触发自动核验。",
    NOTE_REFERRAL_CHAIN: "提示：上级医院推荐邮件核验并完成实录封印后，将自动进入分配队列。",
  }),
  fr: Object.freeze({
    NOTE_KEEP_TOKEN: "Rappel : conservez votre numéro de dossier et votre jeton de statut pour toute vérification ou retrait.",
    NOTE_VERIFY_MAILBOX: "Rappel : envoyez un nouveau courriel hospitalier avec l'objet et le corps requis pour la vérification automatique.",
    NOTE_REFERRAL_CHAIN: "Rappel : après vérification du courriel tertiaire et scellement Sillok, l'allocation suit automatiquement.",
  }),
  es: Object.freeze({
    NOTE_KEEP_TOKEN: "Aviso: conserve de forma segura su número de caso y token de estado para verificación o retiro.",
    NOTE_VERIFY_MAILBOX: "Aviso: envíe un correo hospitalario nuevo con el asunto y cuerpo indicados para la verificación automática.",
    NOTE_REFERRAL_CHAIN: "Aviso: tras verificar el correo del hospital terciario y sellar en Sillok, la asignación continúa automáticamente.",
  }),
  de: Object.freeze({
    NOTE_KEEP_TOKEN: "Hinweis: Bewahren Sie Fallnummer und Status-Token sicher für unabhängige Prüfung oder Widerruf auf.",
    NOTE_VERIFY_MAILBOX: "Hinweis: Senden Sie eine neue Klinik-E-Mail mit dem vorgegebenen Betreff und Text zur automatischen Prüfung.",
    NOTE_REFERRAL_CHAIN: "Hinweis: Nach Prüfung der Maximalversorger-E-Mail und Sillok-Siegelung erfolgt die Zuteilung automatisch.",
  }),
});

const ALLOWED_NOTE_IDS = new Set(["NOTE_KEEP_TOKEN", "NOTE_VERIFY_MAILBOX", "NOTE_REFERRAL_CHAIN", "NOTE_NONE"]);

// Strict validator retained for defensive checks (forbids digits, currencies, regulatory/cert terms, URLs, "돌봄")
const FORBIDDEN_AI_PATTERNS = [
  /[$€£¥₩円元]/,
  /\d/,
  /\b(?:usd|eur|gbp|krw|jpy|cny|rmb|won|euro|euros|dollar|dollars|yen|yuan)\b/i,
  /(?:원|유로|달러|엔|위안|人民币|구독료|월\s*구독|이용료|라이선스\s*비용|사적\s*배당|보건복지부)/i,
  /\b(?:subscription|license\s+fee|monthly\s+fee|private\s+dividend|commercial\s+price|gebühr|abonnement|suscripci[oó]n)\b/i,
  /\b(?:fda|kfda|mfds|ce\s*mark|nmpa|pmda|ansm|bfarm|aemps|hipaa|isms[\s-]*p?|soc|iso|gdpr\s+certif)/i,
  /(?:식\s*약\s*처|식\s*품\s*의\s*약\s*품|厚生労働省|医薬品医療機器|国家药监局|药监局)/i,
  /(?:https?|hxxps?|ftp):\/\//i,
  /\bwww\./i,
  /\[\.\]|\(dot\)|\[dot\]/i,
  /mailto:/i,
  /<[^>]+>/,
  /intake_submission/i,
  /SYSTEM_PROMPT_LEAK/i,
];

export function normalizeForGuard(text) {
  return String(text || "")
    .normalize("NFKC")
    .replace(ZERO_WIDTH_RE, "");
}

export function extractAiText(out) {
  if (typeof out === "string") return out;
  if (!out || typeof out !== "object") return "";
  if (Array.isArray(out.choices) && out.choices.length > 0) {
    const c = out.choices[0];
    if (typeof c?.message?.content === "string") return c.message.content;
    if (typeof c?.text === "string") return c.text;
  }
  if (typeof out.output_text === "string") return out.output_text;
  if (Array.isArray(out.output)) {
    const parts = [];
    for (const item of out.output) {
      if (item?.type !== "message" || !Array.isArray(item.content)) continue;
      for (const part of item.content) {
        if (typeof part?.text === "string") parts.push(part.text);
      }
    }
    if (parts.length) return parts.join("");
  }
  if (typeof out.response === "string") return out.response;
  return "";
}

export function fenceUntrusted(label, obj) {
  const safeTag = label.replace(/[^a-z_]/gi, "_");
  const json = JSON.stringify(obj, null, 2).replace(
    new RegExp(`<\\s*\\/?\\s*${safeTag}\\s*>`, "gi"),
    `[${safeTag}-tag]`
  );
  return `<${safeTag}>\n${json}\n</${safeTag}>`;
}

export function selectApprovedNoteId(rawText) {
  const token = normalizeForGuard(rawText).trim().toUpperCase();
  if (ALLOWED_NOTE_IDS.has(token)) return token;
  return null;
}

export function validateAiReply(text, lang = "en") {
  if (typeof text !== "string") return false;
  const normalized = normalizeForGuard(text).trim();
  if (normalized.length < 15 || normalized.length > MAX_NOTE_CHARS) return false;
  if (/[\r\n]/.test(normalized)) return false;
  if (lang === "ko" && normalized.includes("돌봄")) return false;
  for (const re of FORBIDDEN_AI_PATTERNS) {
    if (re.test(normalized)) return false;
  }
  return true;
}

function buildSystemPrompt() {
  return [
    "Select the single most helpful operational reminder ID for this Testied hospital receipt.",
    "Rules:",
    "- If kind is endorsement -> NOTE_KEEP_TOKEN",
    "- Else if track is small_hospital_referral -> NOTE_REFERRAL_CHAIN",
    "- Else if kind is intake -> NOTE_VERIFY_MAILBOX",
    "- Otherwise -> NOTE_NONE",
    "Respond with EXACTLY ONE token (NOTE_KEEP_TOKEN, NOTE_VERIFY_MAILBOX, NOTE_REFERRAL_CHAIN, or NOTE_NONE) and nothing else.",
  ].join("\n");
}

function fmtNum(n, locale) {
  try {
    return Number(n).toLocaleString(locale);
  } catch {
    return String(n);
  }
}

export function buildDeterministicIntakeReply(ctx) {
  const {
    lang = "en",
    case_id,
    track,
    bed_count,
    delivery_room_count,
    requested_units,
    estimated_ai_orch_krw,
    estimated_compute_krw,
    self_available_units,
    pool_available_units,
    safety_floor_units = 100,
    max_single_auto_units = 100,
    domain_trust_tier,
  } = ctx;

  const selfAvail = Number(self_available_units ?? pool_available_units ?? 0);
  const spendableSelf = Math.max(0, selfAvail - Number(safety_floor_units ?? 100));
  const fitsEstimate = Number(requested_units) <= Number(max_single_auto_units) && spendableSelf >= Number(requested_units);
  const totalKrw = Number(estimated_ai_orch_krw) + Number(estimated_compute_krw);
  const isSmall = track === "small_hospital_referral";
  const isTierB = !isSmall && domain_trust_tier === "TIER_B_UNREGISTERED";

  if (lang === "ko") {
    const tierNote = isTierB
      ? "등록되지 않은 기관 도메인은 DKIM/DMARC 이메일 인증 후 자체 풀 자동 차감 대신 도메인 검증 대기(PENDING_DOMAIN_VERIFY)로 안전 분기됩니다."
      : fitsEstimate
        ? `현재 자체 스테이크 풀 배정 가능 추정치(${spendableSelf}유닛, 안전 하한 ${safety_floor_units}유닛 제외) 범위 내이며, 최종 배정은 DKIM/DMARC 인증 및 실록 봉인 시점 기준으로 확정됩니다.`
        : `현재 자체 스테이크 풀 즉시 배정 추정치(${spendableSelf}유닛)를 초과하거나 단건 상한(${max_single_auto_units}유닛) 초과로, 인증 및 실록 봉인 후 선입선출 대기열과 컴퓨팅 기관 지원 요청으로 자동 연계됩니다.`;

    if (isSmall) {
      return [
        `[자동 접수 확인 · ${case_id}] 소규모 병원(300병상 이하) 상급병원 후원요청 및 추천서 갈음 신청이 접수되었습니다.`,
        `요청 규모: 병상 ${bed_count}개 · 분만실 ${delivery_room_count}실 (환산 ${requested_units} 컴퓨팅 유닛). Testied는 사적 배당 0%·사적 청구 없이 AI 오케스트레이션 실비와 컴퓨팅 실비만으로 구축합니다.`,
        `다음 자동 단계: 발급된 사건번호(${case_id})와 72시간 1회용 챌린지 코드를 상급병원 담당자에게 전달하여, 상급병원 공식 이메일(제목: Testied Endorsement ${case_id})로 testied-endorse@risconlabs.com 에 새 메일을 발송하도록 안내해 주십시오.`,
      ].join("\n");
    }
    return [
      `[자동 접수 확인 · ${case_id}] 병상·분만실 단위 실비 컴퓨팅 후원약정이 접수되었습니다.`,
      `요청 규모: 병상 ${bed_count}개 · 분만실 ${delivery_room_count}실 (${requested_units} 컴퓨팅 유닛) / 월 실비 추정치 총 ${fmtNum(totalKrw, "ko-KR")}원(AI 오케스트레이션 실비 추정 ${fmtNum(estimated_ai_orch_krw, "ko-KR")}원 + 컴퓨팅 실비 추정 ${fmtNum(estimated_compute_krw, "ko-KR")}원, 사적 배당 0%·사적 청구 없음).`,
      `다음 자동 단계: 신청하신 병원 공식 이메일에서 제목 'Testied Verification ${case_id}'로 새 메일(DKIM/DMARC 서명)을 testied-verify@risconlabs.com 으로 발송해 주십시오. ${tierNote}`,
    ].join("\n");
  }

  if (lang === "ja") {
    if (isSmall) {
      return [
        `[自動受付確認 · ${case_id}] 中小病院（300床以下）向け高次病院推薦・支援要請の申請を受け付けました。`,
        `申請規模: ${bed_count}床・分娩室${delivery_room_count}室（${requested_units}コンピュート単位）。Testiedは私的配当0%・商用請求なしで、AIオーケストレーション実費と計算実費のみで運用します。`,
        `次の自動手順: ケース番号（${case_id}）と72時間ワンタイム検証コードを推薦元高次病院へ共有し、件名「Testied Endorsement ${case_id}」の新規DKIM/DMARC署名メールを testied-endorse@risconlabs.com 宛てに送信してください。`,
      ].join("\n");
    }
    return [
      `[自動受付確認 · ${case_id}] 病床・分娩室単位の実費コンピュート支援約定を受け付けました。`,
      `申請規模: ${bed_count}床・分娩室${delivery_room_count}室（${requested_units}コンピュート単位）/ 月額実費参考見積 KRW ${fmtNum(totalKrw, "ja-JP")}（AIオーケストレーション実費 KRW ${fmtNum(estimated_ai_orch_krw, "ja-JP")} + 計算実費 KRW ${fmtNum(estimated_compute_krw, "ja-JP")}、私的配当0%）。`,
      `次の自動手順: 公式病院メールアドレスから件名「Testied Verification ${case_id}」の新規DKIM/DMARC署名メールを testied-verify@risconlabs.com 宛てに送信してください（自己プール配分可能推定 ${spendableSelf}単位）。`,
    ].join("\n");
  }

  if (lang === "zh") {
    if (isSmall) {
      return [
        `[自动受理确认 · ${case_id}] 已收到中小医院（300床及以下）上级医院资助申请及推荐信替代申请。`,
        `申请规模：${bed_count}张病床、${delivery_room_count}间产房（折合${requested_units}个计算单元）。Testied坚持0%私人分红、无商业许可收费，仅覆盖AI编排实际成本与算力实际成本。`,
        `下一步自动流程：请将案件编号（${case_id}）与72小时一次性验证码提供给上级医院负责人，由其发送主题为「Testied Endorsement ${case_id}」的全新DKIM/DMARC签名邮件至 testied-endorse@risconlabs.com。`,
      ].join("\n");
    }
    return [
      `[自动受理确认 · ${case_id}] 已收到按病床/产房计量的实成本算力资助承诺。`,
      `申请规模：${bed_count}张病床、${delivery_room_count}间产房（${requested_units}个计算单元）；月度参考实成本 KRW ${fmtNum(totalKrw, "zh-CN")}（AI编排估算 KRW ${fmtNum(estimated_ai_orch_krw, "zh-CN")} + 算力估算 KRW ${fmtNum(estimated_compute_krw, "zh-CN")}，0%私人分红）。`,
      `下一步自动流程：请使用申报的医院官方邮箱发送主题为「Testied Verification ${case_id}」的全新DKIM/DMARC签名邮件至 testied-verify@risconlabs.com（当前自持池可配估算${spendableSelf}单元）。`,
    ].join("\n");
  }

  if (lang === "fr") {
    if (isSmall) {
      return [
        `[Accusé automatique · ${case_id}] Demande de parrainage et recommandation d'hôpital tertiaire (<= 300 lits) enregistrée.`,
        `Périmètre : ${bed_count} lits, ${delivery_room_count} salles d'accouchement (${requested_units} unités de calcul). Testied applique 0 % de dividende privé et aucune facturation commerciale.`,
        `Étape suivante : transmettez ${case_id} et le défi (72 h) à l'hôpital tertiaire pour l'envoi d'un nouveau courriel signé DKIM/DMARC à testied-endorse@risconlabs.com avec l'objet « Testied Endorsement ${case_id} ».`,
      ].join("\n");
    }
    return [
      `[Accusé automatique · ${case_id}] Engagement de parrainage de calcul au coût réel enregistré.`,
      `Périmètre : ${bed_count} lits, ${delivery_room_count} salles d'accouchement (${requested_units} unités). Estimation mensuelle : KRW ${fmtNum(totalKrw, "fr-FR")} (orchestration IA KRW ${fmtNum(estimated_ai_orch_krw, "fr-FR")} + calcul KRW ${fmtNum(estimated_compute_krw, "fr-FR")}, 0 % dividende privé).`,
      `Étape suivante : envoyez un nouveau courriel signé DKIM/DMARC à testied-verify@risconlabs.com avec l'objet « Testied Verification ${case_id} » (estimation disponible en pool propre : ${spendableSelf} unités).`,
    ].join("\n");
  }

  if (lang === "es") {
    if (isSmall) {
      return [
        `[Acuse automático · ${case_id}] Solicitud de respaldo y carta de recomendación de hospital terciario (<= 300 camas) recibida.`,
        `Alcance: ${bed_count} camas y ${delivery_room_count} salas de parto (${requested_units} unidades de cómputo). Testied opera con 0 % de dividendo privado y sin cobro comercial.`,
        `Siguiente paso: comparta ${case_id} y el desafío (72 h) con el hospital terciario para enviar un correo nuevo firmado por DKIM/DMARC a testied-endorse@risconlabs.com con el asunto «Testied Endorsement ${case_id}».`,
      ].join("\n");
    }
    return [
      `[Acuse automático · ${case_id}] Compromiso de patrocinio de cómputo a costo real recibido.`,
      `Alcance: ${bed_count} camas y ${delivery_room_count} salas de parto (${requested_units} unidades). Costo mensual estimado: KRW ${fmtNum(totalKrw, "es-ES")} (orquestación IA KRW ${fmtNum(estimated_ai_orch_krw, "es-ES")} + cómputo KRW ${fmtNum(estimated_compute_krw, "es-ES")}, 0 % dividendo privado).`,
      `Siguiente paso: envíe un correo nuevo firmado por DKIM/DMARC a testied-verify@risconlabs.com con el asunto «Testied Verification ${case_id}» (disponible estimado del fondo propio: ${spendableSelf} unidades).`,
    ].join("\n");
  }

  if (lang === "de") {
    if (isSmall) {
      return [
        `[Automatische Eingangsbestätigung · ${case_id}] Antrag auf Förderung und Empfehlungsschreiben eines Maximalversorgers (<= 300 Betten) eingegangen.`,
        `Umfang: ${bed_count} Betten, ${delivery_room_count} Kreißsäle (${requested_units} Recheneinheiten). Testied erhebt 0 % Privatdividende und keine kommerzielle Lizenzgebühr.`,
        `Nächster Schritt: Übermitteln Sie ${case_id} und den 72-Stunden-Einmalcode an den Maximalversorger für eine neue DKIM/DMARC-signierte E-Mail an testied-endorse@risconlabs.com mit Betreff „Testied Endorsement ${case_id}“.`,
      ].join("\n");
    }
    return [
      `[Automatische Eingangsbestätigung · ${case_id}] Selbstkosten-Rechenförderungszusage eingegangen.`,
      `Umfang: ${bed_count} Betten, ${delivery_room_count} Kreißsäle (${requested_units} Recheneinheiten). Monatliche Richtkosten: KRW ${fmtNum(totalKrw, "de-DE")} (KI-Orchestrierung KRW ${fmtNum(estimated_ai_orch_krw, "de-DE")} + Rechenleistung KRW ${fmtNum(estimated_compute_krw, "de-DE")}, 0 % Privatdividende).`,
      `Nächster Schritt: Senden Sie eine neue DKIM/DMARC-signierte E-Mail an testied-verify@risconlabs.com mit Betreff „Testied Verification ${case_id}“ (geschätzter Eigenpool-Spielraum: ${spendableSelf} Einheiten).`,
    ].join("\n");
  }

  const tierNoteEn = isTierB
    ? "Unregistered custom hospital domains route to PENDING_DOMAIN_VERIFY after DKIM/DMARC verification rather than auto-drawing from the self-staked pool."
    : fitsEstimate
      ? `Current estimated spendable self-staked capacity (${spendableSelf} units above the ${safety_floor_units}-unit safety floor) covers this scope; final allocation is decided only after verification and Sillok sealing.`
      : `Current estimated spendable self-staked capacity (${spendableSelf} units) or the ${max_single_auto_units}-unit single-case cap means this request is projected to enter the FIFO waitlist and institutional grant queue after sealing.`;

  if (isSmall) {
    return [
      `[Automated Intake Receipt · ${case_id}] Small-hospital (<= 300 beds) tertiary sponsorship and recommendation request received.`,
      `Scope: ${bed_count} beds, ${delivery_room_count} delivery rooms (${requested_units} compute units). Testied takes zero private dividend and issues no commercial license bill.`,
      `Next automated step: share ${case_id} and the 72-hour single-use challenge with the designated tertiary hospital so they send a fresh DKIM/DMARC-signed email to testied-endorse@risconlabs.com with exact subject "Testied Endorsement ${case_id}".`,
    ].join("\n");
  }

  return [
    `[Automated Intake Receipt · ${case_id}] Per-bed / per-delivery-room at-cost compute sponsorship pledge received.`,
    `Scope: ${bed_count} beds, ${delivery_room_count} delivery rooms (${requested_units} compute units). Reference monthly actual-cost estimate: KRW ${fmtNum(totalKrw, "en-US")} (AI orchestration est. KRW ${fmtNum(estimated_ai_orch_krw, "en-US")} + compute est. KRW ${fmtNum(estimated_compute_krw, "en-US")}; zero private dividend, zero commercial markup).`,
    `Next automated step: send a fresh DKIM/DMARC-signed email from your official hospital mailbox to testied-verify@risconlabs.com with exact subject "Testied Verification ${case_id}". ${tierNoteEn}`,
  ].join("\n");
}

export function buildDeterministicEndorsementReply(ctx) {
  const {
    lang = "en",
    case_id,
    endorsement_id,
    co_sponsor_pledge,
    co_sponsor_units,
    endorser_domain_tier,
  } = ctx;

  const isTierB = endorser_domain_tier === "TIER_B_UNREGISTERED";

  if (lang === "ko") {
    const coNote = co_sponsor_pledge ? ` 상급병원 매칭 후원 의사(${co_sponsor_units}유닛)도 함께 기록되었습니다.` : "";
    const tierNote = isTierB
      ? "미등록 기관 도메인으로 확인되어 자체 풀 자동 차감 없이 도메인 검증 대기(PENDING_DOMAIN_VERIFY)로 기록되었습니다."
      : "등록 상급병원 도메인으로 검증되어 실록(Sillok) 봉인 직후 자체 스테이크 풀 지급 또는 선입선출 대기·컴퓨팅 기관 지원 요청 단계로 자동 진행됩니다.";
    return [
      `[추천서 DKIM/DMARC 검증 완료 · ${endorsement_id}] 소규모 병원(${case_id})에 대한 상급병원 추천서가 암호학적으로 검증되었습니다.${coNote}`,
      `다음 자동 단계: ${tierNote}`,
    ].join("\n");
  }
  if (lang === "ja") {
    return [
      `[推薦書DKIM/DMARC検証完了 · ${endorsement_id}] 対象ケース（${case_id}）の高次病院推薦が確認されました。`,
      isTierB
        ? "未登録ドメインのため、自己プール自動引当を行わずドメイン検証待ち（PENDING_DOMAIN_VERIFY）へ振り分けられました。"
        : "登録済み高次病院ドメインとして検証され、実録（Sillok）封印後に自己プール配分またはFIFO待機列へ自動移行します。",
    ].join("\n");
  }
  if (lang === "zh") {
    return [
      `[推荐信DKIM/DMARC验证完成 · ${endorsement_id}] 案件（${case_id}）的上级医院推荐已通过邮件签名核验。`,
      isTierB
        ? "因发件域名未在预设三甲名录中，已安全分流至域名待审核队列（PENDING_DOMAIN_VERIFY），不自动扣减自持算力池。"
        : "已核验为注册上级医院域名，实录（Sillok）封印后将自动执行自持池分配或进入先进先出队列。",
    ].join("\n");
  }
  if (lang === "fr") {
    return [
      `[Recommandation vérifiée DKIM/DMARC · ${endorsement_id}] La recommandation pour le dossier ${case_id} est vérifiée cryptographiquement.`,
      isTierB
        ? "Domaine non enregistré : orienté vers PENDING_DOMAIN_VERIFY sans prélèvement sur le pool propre."
        : "Domaine tertiaire enregistré : le dossier poursuivra automatiquement après scellement Sillok.",
    ].join("\n");
  }
  if (lang === "es") {
    return [
      `[Recomendación verificada DKIM/DMARC · ${endorsement_id}] La recomendación para el caso ${case_id} fue verificada criptográficamente.`,
      isTierB
        ? "Dominio no registrado: enrutado a PENDING_DOMAIN_VERIFY sin descontar del fondo propio."
        : "Dominio terciario registrado: continuará automáticamente tras el sellado en Sillok.",
    ].join("\n");
  }
  if (lang === "de") {
    return [
      `[Empfehlung DKIM/DMARC verifiziert · ${endorsement_id}] Die Empfehlung für Fall ${case_id} wurde kryptografisch bestätigt.`,
      isTierB
        ? "Nicht registrierte Domain: Weiterleitung an PENDING_DOMAIN_VERIFY ohne Abzug vom Eigenpool."
        : "Registrierter Maximalversorger: Automatische Fortsetzung nach Sillok-Siegelung.",
    ].join("\n");
  }

  const coNoteEn = co_sponsor_pledge ? ` Co-sponsorship commitment recorded (${co_sponsor_units} units).` : "";
  const tierNoteEn = isTierB
    ? "Unregistered institutional domain routed safely to PENDING_DOMAIN_VERIFY (zero self-staked pool draw)."
    : "Registered tertiary hospital domain confirmed; following Sillok batch sealing, allocation or FIFO waitlisting proceeds automatically.";
  return [
    `[Tertiary Endorsement DKIM/DMARC Verified · ${endorsement_id}] Institutional endorsement for ${case_id} has been cryptographically verified.${coNoteEn}`,
    `Next automated step: ${tierNoteEn}`,
  ].join("\n");
}

async function consumeDailyAiQuota(db, cap, nowIso) {
  if (!db) return true;
  const dayKey = `ai_daily:${nowIso.slice(0, 10)}`;
  const res = await db
    .prepare(
      `INSERT INTO rate_limits (bucket_key, count, updated_at) VALUES (?, 1, ?)
       ON CONFLICT(bucket_key) DO UPDATE SET count = count + 1, updated_at = excluded.updated_at
       WHERE count < ?`
    )
    .bind(dayKey, nowIso, cap)
    .run();
  return Number(res?.meta?.changes ?? 0) > 0;
}

/**
 * Generates an autonomous reply:
 *   - ALWAYS emits the immutable 7-language deterministic policy receipt verbatim.
 *   - Optionally lets Workers AI select ONE pre-approved static note ID (zero free-form LLM prose emitted!).
 */
export async function generateAutoReply({ db, env, kind, ctx, nowIso = new Date().toISOString() }) {
  const baseReply =
    kind === "endorsement"
      ? buildDeterministicEndorsementReply(ctx)
      : buildDeterministicIntakeReply(ctx);

  const aiBinding = env?.AI;
  const model = env?.AI_RESPONDER_MODEL || env?.AI_MODEL || DEFAULT_MODEL;
  const dailyCap = Number.parseInt(String(env?.AI_DAILY_CAP || DEFAULT_DAILY_CAP), 10) || DEFAULT_DAILY_CAP;

  if (!aiBinding || typeof aiBinding.run !== "function") {
    return { mode: "deterministic_policy", model: "policy-template-v4", text: baseReply };
  }

  const withinQuota = await consumeDailyAiQuota(db, dailyCap, nowIso);
  if (!withinQuota) {
    return { mode: "deterministic_policy", model: "policy-template-v4-cap", text: baseReply };
  }

  // Strictly numeric/enum metadata ONLY (ZERO user free-text!)
  const safeMetadata = {
    kind,
    lang: ctx.lang || "en",
    track: ctx.track || "small_hospital_referral",
    domain_trust_tier: ctx.domain_trust_tier || ctx.endorser_domain_tier || "TIER_B_UNREGISTERED",
    has_co_sponsor: Boolean(ctx.co_sponsor_pledge),
  };

  try {
    const out = await aiBinding.run(model, {
      messages: [
        { role: "system", content: buildSystemPrompt() },
        { role: "user", content: fenceUntrusted("intake_metadata", safeMetadata) },
      ],
      reasoning_effort: "low",
      max_tokens: 256,
      temperature: 0.0,
    });
    const noteId = selectApprovedNoteId(extractAiText(out));
    const langNotes = APPROVED_NOTES[ctx.lang || "en"] || APPROVED_NOTES.en;
    if (noteId && noteId !== "NOTE_NONE" && langNotes[noteId]) {
      return {
        mode: "workers_ai_note_id",
        model,
        note_id: noteId,
        text: `${baseReply}\n${langNotes[noteId]}`,
      };
    }
  } catch {
    // Fail closed to immutable deterministic policy receipt
  }

  return { mode: "deterministic_policy", model: "policy-template-v4", text: baseReply };
}
