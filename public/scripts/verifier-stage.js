// Draws the RFC 6962 tree of the bundle that clinical-verifier.js has just checked. It reads the
// leaf hashes and checkpoint roots that script printed, computes every node above them again with
// WebCrypto, and cuts each joint from the result. It makes no network request.
(() => {
  "use strict";
  const $ = (id) => document.getElementById(id);
  const [tbody, banner, checks, rowsBox, drawBox, note, inspect, stale, fileInput] =
    ["cvEventsBody", "cvVerdictBanner", "cvChecksList", "cvStageRows", "cvStageDraw", "cvStageNote", "cvStageInspect", "cvStale", "cvFileInput"].map($);
  if (!tbody || !banner || !checks || !rowsBox || !drawBox) return;

  const TEETH = 12;
  const MAX_LEAVES = 16;
  const NS = "http://www.w3.org/2000/svg";
  const HEX = /^[0-9a-f]{64}$/i;
  const ko = document.documentElement.lang === "ko";
  const T = ko ? {
    events: {
      WARD_BED_EXIT_RADAR: "침상 이탈 감지",
      WARD_NURSE_BEDSIDE_ARRIVAL: "간호사 도착",
      OB_CTG_MONITORING_GAP_SEALED: "태아심박 공백",
      OB_CAESAREAN_DECISION_DDI_ANCHOR: "제왕절개 결정",
      GALENOS_B03_ECG_SCOPE_GATE: "심전도 게이트",
      CLINICIAN_12LEAD_ESCALATION_ACK: "12유도 확인",
      GALENOS_M2_DUR_MISSING_EGFR_GATE: "eGFR 게이트",
      MERKLE_BATCH_WINDOW_CLOSE: "묶음 마감",
    },
    fit: "일치", off: "불일치", absent: "자료 없음", root: "루트", checkpoint: "체크포인트", declared: "선언값", size: (n) => `크기 ${n}`,
    rowLabel: (seq, name, gate, state) => `${seq}번 ${name}, ${gate}, ${state}`,
    noteOk: (n, caps) => caps === 2 ? `기록 ${n}건이 루트까지 맞물리고, 두 체크포인트도 같은 해시를 가리킵니다.` : `기록 ${n}건이 선언된 루트까지 맞물립니다.`,
    noteLeaf: (seqs, k, all) => `${seqs}번 기록에서 루트까지 이음매 ${k}곳이 벌어졌습니다.${all ? "" : " 나머지 기록은 제자리에 맞물려 있습니다."}`,
    noteCp4: (m) => `기록과 최종 루트는 맞물립니다. 크기 ${m} 체크포인트만 1–${m}번 노드와 맞지 않습니다.`,
    noteRoot: "계산한 루트가 선언된 루트와 다릅니다. 이 묶음에는 봉인된 중간 해시가 없어 어느 층에서 갈라졌는지는 표시하지 못합니다.",
    noteRows: (seqs) => `이음매는 맞물리지만 ${seqs}번 기록이 다른 검사를 통과하지 못했습니다. 왼쪽 판정의 사유를 확인하세요.`,
    noteOther: "이음매는 모두 맞물리지만 다른 검사가 실패했습니다. 아래 항목별 결과를 확인하세요.",
    noteBig: (n) => `기록이 ${n}건이라 그림은 생략합니다. 아래 표에서 결과를 볼 수 있습니다.`,
    noteNone: "이 묶음에서는 트리를 그릴 자료를 찾지 못했습니다. 아래 표에서 결과를 볼 수 있습니다.",
    leafNow: "지금 계산한 리프", leafSealed: "봉인된 리프", sibling: (r) => `옆 노드 ${r}`, node: (r) => `계산한 노드 ${r}`,
    rootNow: "계산한 루트", rootSealed: "선언된 루트", cp4Now: (m) => `계산한 노드 1–${m}`, cp4Said: (m) => `크기 ${m} 체크포인트의 루트`, inspectTitle: (seq, name) => `${seq}번 ${name}의 경로`,
    copy: "명령 복사", copied: "복사했습니다", copyFail: "직접 선택해 복사하세요",
  } : {
    events: {
      WARD_BED_EXIT_RADAR: "Bed exit",
      WARD_NURSE_BEDSIDE_ARRIVAL: "Nurse arrival",
      OB_CTG_MONITORING_GAP_SEALED: "CTG gap",
      OB_CAESAREAN_DECISION_DDI_ANCHOR: "Caesarean",
      GALENOS_B03_ECG_SCOPE_GATE: "ECG gate",
      CLINICIAN_12LEAD_ESCALATION_ACK: "12-lead order",
      GALENOS_M2_DUR_MISSING_EGFR_GATE: "eGFR gate",
      MERKLE_BATCH_WINDOW_CLOSE: "Batch close",
    },
    fit: "match", off: "mismatch", absent: "not supplied", root: "root", checkpoint: "Checkpoint", declared: "Declared", size: (n) => `size ${n}`,
    rowLabel: (seq, name, gate, state) => `Record ${seq}, ${name}, ${gate}, ${state}`,
    noteOk: (n, caps) => caps === 2 ? `${n === 1 ? "The record seats" : `All ${n} records seat`} up to the root, and both checkpoints name the same hashes.` : `${n === 1 ? "The record seats" : `All ${n} records seat`} up to the declared root.`,
    noteLeaf: (seqs, k, all) => `${k} ${k === 1 ? "joint stands" : "joints stand"} open between ${/,/.test(seqs) ? "records" : "record"} ${seqs} and the root.${all ? "" : " The other records are still seated."}`,
    noteCp4: (m) => `The records and the final root seat. Only the size-${m} checkpoint no longer fits node 1–${m}.`,
    noteRoot: "The computed root differs from the declared root. This bundle carries no sealed hashes for the nodes in between, so the level where they part cannot be shown.",
    noteRows: (seqs) => `The joints seat, but ${/,/.test(seqs) ? "records" : "record"} ${seqs} failed another check. The verdict gives the reason.`,
    noteOther: "Every joint seats, but another check failed. See the results by check below.",
    noteBig: (n) => `The drawing is left out for ${n} records. The table below has every result.`,
    noteNone: "This bundle has no data to draw a tree from. The table below has the results.",
    leafNow: "Leaf computed now", leafSealed: "Sealed leaf", sibling: (r) => `Sibling node ${r}`, node: (r) => `Computed node ${r}`,
    rootNow: "Computed root", rootSealed: "Declared root", cp4Now: (m) => `Computed node 1–${m}`, cp4Said: (m) => `Size-${m} checkpoint root`, inspectTitle: (seq, name) => `Path of record ${seq}, ${name}`,
    copy: "Copy command", copied: "Copied", copyFail: "Select the text to copy it",
  };

  /* ---------- tree ---------- */
  const bytes = (hex) => Uint8Array.from(hex.match(/../g), (h) => Number.parseInt(h, 16));
  const hashNode = async (left, right) => {
    if (!left || !right) return null;
    const data = new Uint8Array(65);
    data[0] = 1;
    data.set(bytes(left), 1);
    data.set(bytes(right), 33);
    return [...new Uint8Array(await crypto.subtle.digest("SHA-256", data))].map((b) => b.toString(16).padStart(2, "0")).join("");
  };
  const range = (n) => (n.hi - n.lo === 1 ? String(n.lo + 1) : `${n.lo + 1}–${n.hi}`);

  // Every node of the tree over [lo, hi), children before parents. `known` supplies hashes that
  // cannot be computed because the bundle carries only one record and its audit path.
  async function grow(leaves, known = new Map()) {
    const nodes = new Map();
    const visit = async (lo, hi) => {
      const key = `${lo}-${hi}`;
      const n = { key, lo, hi, kids: [], parent: null, level: Math.ceil(Math.log2(hi - lo)), hash: null };
      if (hi - lo === 1) n.hash = leaves[lo] || known.get(key) || null;
      else {
        let k = 1;
        while (k * 2 < hi - lo) k *= 2;
        n.kids = [await visit(lo, lo + k), await visit(lo + k, hi)];
        for (const c of n.kids) c.parent = n;
        n.hash = (await hashNode(n.kids[0].hash, n.kids[1].hash)) || known.get(key) || null;
      }
      nodes.set(key, n);
      return n;
    };
    const root = await visit(0, leaves.length);
    return { nodes, root };
  }
  // Names the nodes an audit path refers to, from the leaf upwards.
  function pathKeys(index, size) {
    const out = [];
    let lo = 0;
    let hi = size;
    while (hi - lo > 1) {
      let k = 1;
      while (k * 2 < hi - lo) k *= 2;
      const mid = lo + k;
      if (index < mid) { out.unshift(`${mid}-${hi}`); hi = mid; } else { out.unshift(`${lo}-${mid}`); lo = mid; }
    }
    return out;
  }

  /* ---------- what the verifier printed, and what the file supplied ---------- */
  function readPage() {
    const rows = [...tbody.rows].map((tr) => ({
      seq: tr.cells[0]?.textContent.replace("#", "").trim() || "",
      type: tr.querySelector(".cv-event-type")?.textContent || "",
      gate: tr.cells[2]?.textContent.trim() || "",
      leaf: tr.querySelector("code.cv-hash")?.textContent.trim() || "",
      ok: Boolean(tr.cells[4]?.querySelector(".cv-chip.ok")),
    }));
    const items = [...checks.children].map((li) => ({
      value: li.querySelector("code")?.textContent.trim() || "",
      ok: Boolean(li.querySelector(".cv-chip.ok")),
    }));
    const hash = (i) => (HEX.test(items[i]?.value) ? items[i].value : null);
    return { rows, root: hash(1), first: hash(2), signed: Boolean(items[4]?.ok), state: ["ok", "warn", "err"].find((c) => banner.classList.contains(c)) || "" };
  }
  function readFile(text) {
    let b;
    try { b = JSON.parse(text); } catch { return null; }
    const single = b?.event && b?.inclusion_proof ? b.inclusion_proof : null;
    if (single) return { index: single.leaf_index, size: b.checkpoint_8?.body?.tree_size, path: single.audit_path || [], stored: [single.leaf_hash], first: b.checkpoint_4?.body?.tree_size };
    const proofs = b?.merkle_commitment?.proofs || b?.inclusion_proofs;
    return { stored: Array.isArray(proofs) ? proofs.map((p) => p?.leaf_hash) : [], first: b?.root_statement?.checkpoint_4?.body?.tree_size };
  }

  // A tree counts as sealed only once its own root equals the declared root.
  const sealedByRoot = new Map();
  let filePending = null;
  let token = 0;

  async function model() {
    const page = readPage();
    const file = filePending ? await filePending : null;
    const single = file && Number.isInteger(file.index) && page.rows.length === 1;
    const size = single ? file.size : page.rows.length;
    if (!size || !page.root) return { page, none: true };
    if (size > MAX_LEAVES) return { page, big: size };
    if (single && !(file.index >= 0 && file.index < size)) return { page, none: true };

    const offset = single ? file.index : 0;
    const leaves = Array(size).fill(null);
    page.rows.forEach((r, i) => { if (HEX.test(r.leaf)) leaves[offset + i] = r.leaf; });
    const known = new Map();
    if (single) pathKeys(offset, size).forEach((k, i) => { if (HEX.test(file.path[i])) known.set(k, file.path[i]); });
    const now = await grow(leaves, known);

    if (file) {
      const stored = Array(size).fill(null);
      file.stored.forEach((h, i) => { if (HEX.test(h) && offset + i < size) stored[offset + i] = h; });
      const tree = await grow(stored, known);
      if (tree.root.hash === page.root && !sealedByRoot.has(page.root)) sealedByRoot.set(page.root, { tree, gates: [] });
    }
    if (now.root.hash === page.root && (!sealedByRoot.has(page.root) || (page.state !== "err" && !single))) {
      sealedByRoot.set(page.root, { tree: now, gates: page.rows.map((r) => r.gate) });
    }
    const sealed = sealedByRoot.get(page.root) || null;
    const firstSize = file ? file.first : 4;
    const cp4 = page.first && now.nodes.has(`0-${firstSize}`) && firstSize < size ? { size: firstSize, hash: page.first, node: `0-${firstSize}` } : null;
    return { page, now, sealed, offset, size, cp4 };
  }

  /* ---------- drawing ---------- */
  const el = (name, attrs = {}, parent = null) => {
    const n = document.createElementNS(NS, name);
    for (const [k, v] of Object.entries(attrs)) n.setAttribute(k, String(v));
    parent?.append(n);
    return n;
  };
  const html = (name, cls, text) => {
    const n = document.createElement(name);
    if (cls) n.className = cls;
    if (text !== undefined) n.textContent = text;
    return n;
  };
  const cut = (hash) => Array.from({ length: TEETH }, (_, i) => (hash ? Number.parseInt(hash[i], 16) / 15 : 0));
  const open = (moving, fixed) => Math.max(0, ...cut(moving).map((v, i) => v - cut(fixed)[i]));
  // Twelve steps along a side. `at` places (offset along the side, tooth depth) in the drawing.
  const steps = (hash, from, to, at) => cut(hash).flatMap((v, i) => {
    const s = (to - from) / TEETH;
    return [at(from + i * s, v), at(from + (i + 1) * s, v)];
  });
  const line = (pts) => pts.map(([x, y]) => `${x.toFixed(1)} ${y.toFixed(1)}`).join(" L");

  let current = null;
  let selected = 0;
  let hovered = null;
  let built = null;

  function layout(m) {
    const width = Math.floor(drawBox.clientWidth);
    const row = Number.parseFloat(getComputedStyle(rowsBox).getPropertyValue("--row")) || 52;
    const small = width < 420;
    const depth = small ? 7 : 13;
    const levels = m.now.root.level;
    const top = m.cp4 ? (small ? 44 : 54) : 4;
    const cap = small ? 34 : 92;
    const slack = Math.ceil((levels + 1) * (depth + 2));
    return { width, row, small, depth, levels, top, cap, slack, bw: (width - slack - cap - 1) / (levels + 1), height: top + m.size * row + 4 };
  }

  function build(m, g) {
    drawBox.textContent = "";
    const svg = el("svg", { width: g.width, height: g.height, viewBox: `0 0 ${g.width} ${g.height}`, "aria-hidden": "true", focusable: "false" }, drawBox);
    for (let i = 0; i < m.size; i++) el("line", { class: "rail", x1: 0, x2: g.slack + 4, y1: g.top + (i + 0.5) * g.row, y2: g.top + (i + 0.5) * g.row }, svg);
    const parts = new Map();
    const piece = (key, cls, level) => {
      const group = el("g", { class: `piece ${cls}`, "data-level": level }, svg);
      const p = { group, body: el("path", { class: "body" }, group), seam: el("path", { class: "seam" }, group), text: el("text", {}, group), sub: el("text", { class: "sub" }, group), dot: null };
      parts.set(key, p);
      return p;
    };
    for (const n of m.now.nodes.values()) {
      const p = piece(n.key, n.kids.length ? "node" : "leaf", n.level);
      if (!n.kids.length) {
        p.group.addEventListener("click", () => choose(n.lo));
        p.group.addEventListener("pointerenter", () => preview(n.lo));
        p.group.addEventListener("pointerleave", () => preview(null));
      }
    }
    const caps = [["cap", m.now.root.level + 1]];
    if (m.cp4) caps.push(["cp4", m.now.root.level + 1]);
    for (const [key, level] of caps) {
      const p = piece(key, "cap", level);
      p.dot = el("circle", { r: g.small ? 4 : 5 }, p.group);
    }
    rowsBox.textContent = "";
    for (let i = 0; i < m.size; i++) {
      const b = html("button", "stage-row");
      b.type = "button";
      b.append(html("span", "row-seq"), html("span", "row-name"), html("span", "row-gate"));
      b.addEventListener("click", () => choose(i));
      b.addEventListener("pointerenter", () => preview(i));
      b.addEventListener("pointerleave", () => preview(null));
      rowsBox.append(b);
    }
    rowsBox.style.setProperty("--top", `${g.top}px`);
    return { svg, parts, sig: signature(m, g) };
  }
  const signature = (m, g) => [m.size, Boolean(m.cp4), m.cp4?.size, g.width, g.row].join("|");

  function paint() {
    const m = current;
    if (!m?.now) return;
    const g = layout(m);
    if (g.width < 120) return;
    if (!built || built.sig !== signature(m, g)) built = build(m, g);
    const sealedHash = (key) => m.sealed?.tree.nodes.get(key)?.hash || null;
    const x0 = (level) => g.slack + level * g.bw;
    const y0 = (i) => g.top + i * g.row;
    const gap = 2;
    const broken = [];
    const shift = new Map();
    const text = (t, x, y, value, anchor = "middle") => { t.setAttribute("x", x.toFixed(1)); t.setAttribute("y", y.toFixed(1)); t.setAttribute("text-anchor", anchor); t.textContent = value; };

    const place = (n) => {
      const p = built.parts.get(n.key);
      const right = n.parent ? x0(n.parent.level) : x0(g.levels + 1);
      const left = x0(n.level);
      const top = y0(n.lo) + gap;
      const bottom = y0(n.hi) - gap;
      const fixed = n.parent ? sealedHash(n.key) : m.page.root;
      const off = Boolean(n.hash && fixed && n.hash !== fixed);
      if (off) broken.push(n.key);
      // A joint that does not match stands open: the piece backs away until no tooth collides.
      const own = off ? open(n.hash, fixed) * g.depth + 3 : 0;
      const dx = own + (n.parent ? shift.get(n.parent.key) : 0);
      shift.set(n.key, dx);

      const hasTopJoint = m.cp4?.node === n.key;
      const topSide = hasTopJoint ? steps(n.hash, left, right, (x, v) => [x, y0(n.lo) + v * g.depth]) : [[left, top], [right, top]];
      const rightSide = n.hash ? steps(n.hash, top, bottom, (y, v) => [right + v * g.depth, y]) : [[right, top], [right, bottom]];
      const leftSide = n.kids.flatMap((c) => {
        const a = y0(c.lo) + gap;
        const b = y0(c.hi) - gap;
        const h = sealedHash(c.key) || (m.sealed ? null : c.hash);
        return h ? steps(h, a, b, (y, v) => [left + v * g.depth, y]) : [[left, a], [left, b]];
      }).reverse();
      const body = [...topSide, ...rightSide, [right, bottom], [left, bottom], ...leftSide];
      p.body.setAttribute("d", `M${line(body)} Z`);
      p.seam.setAttribute("d", off ? `M${line(rightSide)}` : "");
      p.group.style.transform = `translate(${(-dx).toFixed(1)}px, 0)`;
      const altered = Boolean(n.hash && sealedHash(n.key) && n.hash !== sealedHash(n.key)) || (off && !n.parent);
      p.group.dataset.state = !n.hash ? "absent" : altered ? "fail" : "ok";
      const cx = left + g.depth * (n.kids.length ? 1 : 0.4) + (right - left - g.depth * (n.kids.length ? 1 : 0.4)) / 2;
      const cy = (top + bottom) / 2;
      const name = n.parent ? range(n) : T.root;
      const digits = n.hash ? n.hash.slice(0, g.bw < 62 ? 4 : 8) : "…";
      if (n.kids.length) { text(p.text, cx, cy - 4, name); text(p.sub, cx, cy + 13, digits); } else { text(p.text, cx, cy + 4, digits); p.sub.textContent = ""; }
      n.kids.forEach(place);
    };
    place(m.now.root);

    const signature1 = !m.page.first ? "none" : m.page.state === "warn" ? "unchecked" : m.page.signed ? "ok" : "fail";
    {
      const p = built.parts.get("cap");
      const left = x0(g.levels + 1);
      const right = g.width - 1;
      const a = y0(0) + gap;
      const b = y0(m.size) - gap;
      p.body.setAttribute("d", `M${line([[right, a], [right, b], ...steps(m.page.root, a, b, (y, v) => [left + v * g.depth, y]).reverse()])} Z`);
      p.seam.setAttribute("d", "");
      const cx = (left + g.depth + right) / 2;
      const cy = (a + b) / 2;
      text(p.text, cx, cy - 2, g.small ? "#2" : m.page.first ? T.checkpoint : T.declared);
      text(p.sub, cx, cy + 15, g.small ? "" : m.page.first ? T.size(m.size) : T.root);
      p.dot.setAttribute("cx", cx.toFixed(1));
      p.dot.setAttribute("cy", (cy - 24).toFixed(1));
      p.dot.dataset.seal = signature1;
      p.group.dataset.state = "ok";
    }
    let cp4Off = false;
    if (m.cp4) {
      const p = built.parts.get("cp4");
      const n = m.now.nodes.get(m.cp4.node);
      const left = x0(n.level);
      const right = n.parent ? x0(n.parent.level) : x0(g.levels + 1);
      cp4Off = Boolean(n.hash) && n.hash !== m.cp4.hash;
      const own = cp4Off ? open(m.cp4.hash, n.hash) * g.depth + 3 : 0;
      const topY = g.depth + 5;
      const bottom = steps(m.cp4.hash, left, right, (x, v) => [x, y0(0) + v * g.depth]);
      p.body.setAttribute("d", `M${line([[right, topY], [left, topY], ...bottom])} Z`);
      p.seam.setAttribute("d", cp4Off ? `M${line(bottom)}` : "");
      p.group.style.transform = `translate(${(-shift.get(n.key)).toFixed(1)}px, ${(-own).toFixed(1)}px)`;
      p.group.dataset.state = cp4Off ? "fail" : "ok";
      const cy = (topY + y0(0)) / 2 + 4;
      const wide = right - left > 128;
      text(p.text, (left + right) / 2 + 7, cy, wide ? `${T.checkpoint} ${T.size(m.cp4.size)}` : right - left > 74 ? T.size(m.cp4.size) : "#1");
      p.sub.textContent = "";
      p.dot.setAttribute("cx", (left + (wide ? 13 : 9)).toFixed(1));
      p.dot.setAttribute("cy", (cy - 4).toFixed(1));
      p.dot.dataset.seal = signature1;
    }

    m.broken = broken;
    m.cp4Off = cp4Off;
    const badRows = m.page.rows.filter((r) => !r.ok).map((r) => r.seq).join(", ");
    // Name the records whose own joint is open; a wrong root also fails the records beside them.
    const openRows = m.page.rows.filter((r, i) => broken.includes(`${i + m.offset}-${i + m.offset + 1}`)).map((r) => r.seq).join(", ");
    note.textContent = broken.length && badRows && m.sealed ? T.noteLeaf(openRows || badRows, broken.length + (cp4Off ? 1 : 0), m.page.rows.every((r) => !r.ok))
      : broken.length ? T.noteRoot
      : cp4Off ? T.noteCp4(m.cp4.size)
      : badRows ? T.noteRows(badRows)
      : m.page.state === "err" ? T.noteOther
      : T.noteOk(m.page.rows.length, m.cp4 ? 2 : 1);

    [...rowsBox.children].forEach((b, i) => {
      const r = m.page.rows[i - m.offset];
      const was = m.sealed?.gates[i];
      const name = r ? T.events[r.type] || r.type : T.absent;
      const changed = Boolean(r && was && was !== r.gate);
      b.disabled = !r;
      b.dataset.state = !r ? "absent" : r.ok ? "ok" : "fail";
      b.children[0].textContent = r ? r.seq : String(i + 1);
      b.children[1].textContent = name;
      b.children[2].textContent = r ? (changed ? `${was}→${r.gate}` : r.gate) : "";
      if (r) b.setAttribute("aria-label", T.rowLabel(r.seq, name, changed ? `${was}→${r.gate}` : r.gate, r.ok ? T.fit : T.off));
    });
    light();
  }

  /* ---------- the chosen record ---------- */
  const active = () => hovered ?? selected;
  const isPage = (i) => Boolean(current?.page.rows[i - (current.offset || 0)]);
  function preview(i) { if (i === null || isPage(i)) { hovered = i; light(); } }
  function choose(i) { if (isPage(i)) { selected = i; hovered = null; light(); detail(); } }

  function light() {
    const m = current;
    if (!m?.now || !built) return;
    const on = new Set();
    for (let n = m.now.nodes.get(`${active()}-${active() + 1}`); n; n = n.parent) on.add(n.key);
    const beside = new Set(pathKeys(active(), m.size));
    for (const [key, p] of built.parts) p.group.dataset.path = on.has(key) ? "on" : beside.has(key) ? "beside" : "off";
    [...rowsBox.children].forEach((b, i) => { b.setAttribute("aria-pressed", String(i === selected)); b.classList.toggle("is-lit", i === active()); });
    [...tbody.rows].forEach((tr, i) => tr.classList.toggle("is-lit", i + m.offset === active()));
  }

  function detail() {
    const m = current;
    const r = m?.page.rows[selected - m.offset];
    inspect.hidden = !r;
    if (!r) return;
    const key = `${selected}-${selected + 1}`;
    const sealed = (k) => m.sealed?.tree.nodes.get(k)?.hash || null;
    const lines = [[T.leafNow, r.leaf, Boolean(sealed(key)) && sealed(key) !== r.leaf]];
    if (sealed(key)) lines.push([T.leafSealed, sealed(key), false]);
    for (let n = m.now.nodes.get(key); n?.parent; n = n.parent) {
      const beside = n.parent.kids.find((c) => c !== n);
      if (beside.hash) lines.push([T.sibling(range(beside)), beside.hash, Boolean(sealed(beside.key)) && sealed(beside.key) !== beside.hash]);
      if (n.parent.hash) lines.push([n.parent.parent ? T.node(range(n.parent)) : T.rootNow, n.parent.hash, n.parent.parent ? Boolean(sealed(n.parent.key)) && sealed(n.parent.key) !== n.parent.hash : n.parent.hash !== m.page.root]);
    }
    lines.push([T.rootSealed, m.page.root, false]);
    if (m.cp4Off) {
      const node = m.now.nodes.get(m.cp4.node);
      if (!lines.some(([, value]) => value === node.hash)) lines.push([T.cp4Now(m.cp4.size), node.hash, false]);
      lines.push([T.cp4Said(m.cp4.size), m.cp4.hash, true]);
    }
    const dl = html("dl");
    for (const [label, value, off] of lines) {
      const div = html("div");
      const dd = html("dd");
      dd.append(html("code", "", value));
      if (off) { div.dataset.state = "fail"; dd.append(html("span", "off", T.off)); }
      div.append(html("dt", "", label), dd);
      dl.append(div);
    }
    inspect.replaceChildren(html("h3", "", T.inspectTitle(r.seq, T.events[r.type] || r.type)), dl);
  }

  /* ---------- following the verifier ---------- */
  function blank(message) {
    built = null;
    drawBox.textContent = "";
    rowsBox.textContent = "";
    inspect.hidden = true;
    note.textContent = message;
  }
  async function refresh() {
    const mine = ++token;
    const m = await model().catch(() => null);
    if (mine !== token) return;
    label();
    if (!m || m.none || m.big) {
      current = m;
      blank(m?.big ? T.noteBig(m.big) : T.noteNone);
      return;
    }
    current = m;
    const bad = m.page.rows.findIndex((r) => !r.ok);
    if (bad >= 0) selected = bad + m.offset;
    else if (!isPage(selected)) selected = m.offset;
    hovered = null;
    paint();
    detail();
  }

  // Tables become stacked rows on a phone, where each cell carries its column name.
  function label() {
    for (const table of document.querySelectorAll(".ledger-table")) {
      const heads = [...table.tHead.rows[0].cells].map((c) => c.textContent);
      for (const tr of table.tBodies[0].rows) [...tr.cells].forEach((td, i) => { td.dataset.label = heads[i]; });
    }
    for (const tr of tbody.rows) {
      const type = tr.querySelector(".cv-event-type");
      const name = type && T.events[type.textContent];
      if (name && !tr.querySelector(".event-name")) type.before(html("span", "event-name", name));
      tr.querySelector(".cv-event-sum")?.setAttribute("lang", "en");
    }
  }

  // The verifier redraws the table and the verdict together. When only the verdict changes, the
  // file could not be read and everything else still shows the previous bundle.
  new MutationObserver((records) => {
    if (records.some((r) => r.target === tbody)) {
      if (stale) stale.hidden = true;
      delete document.body.dataset.stale;
      refresh();
    } else if (stale && filePending && banner.classList.contains("err") && records.some((r) => banner.contains(r.target))) {
      stale.hidden = false;
      document.body.dataset.stale = "true";
    }
  }).observe(document.querySelector("main"), { subtree: true, childList: true });

  const scenarios = ["btnVerifyClean", "btnTamperEcg", "btnTamperRollback"].map($);
  for (const b of scenarios) {
    b?.addEventListener("click", () => {
      filePending = null;
      if (fileInput) fileInput.value = "";
      for (const s of scenarios) s?.setAttribute("aria-pressed", String(s === b));
    });
  }
  fileInput?.addEventListener("change", () => {
    const f = fileInput.files?.[0];
    if (!f) return;
    filePending = f.text().then(readFile, () => null);
    for (const s of scenarios) s?.setAttribute("aria-pressed", "false");
  });
  const rowAt = (e) => { const tr = e.target.closest("tr"); return tr && tr.parentElement === tbody && current?.now ? [...tbody.rows].indexOf(tr) + current.offset : null; };
  tbody.addEventListener("click", (e) => { const i = rowAt(e); if (i !== null && !String(getSelection())) choose(i); });
  tbody.addEventListener("pointerover", (e) => { if (e.pointerType === "mouse") preview(rowAt(e)); });
  tbody.addEventListener("pointerleave", () => preview(null));
  new ResizeObserver(() => paint()).observe(drawBox);

  for (const pre of document.querySelectorAll(".cv-cli-pre")) {
    const b = html("button", "btn-text", T.copy);
    b.type = "button";
    b.addEventListener("click", async () => {
      try { await navigator.clipboard.writeText(pre.textContent); b.textContent = T.copied; } catch { b.textContent = T.copyFail; }
      setTimeout(() => { b.textContent = T.copy; }, 2200);
    });
    pre.previousElementSibling?.append(b);
  }
  const menu = document.querySelector(".menu");
  menu?.addEventListener("click", (e) => { if (e.target.closest("a")) menu.open = false; });
  addEventListener("keydown", (e) => { if (e.key === "Escape" && menu?.open) { menu.open = false; menu.querySelector("summary").focus(); } });
  addEventListener("pointerdown", (e) => { if (menu?.open && !menu.contains(e.target)) menu.open = false; });

  if (tbody.rows.length) refresh(); else label();
})();
