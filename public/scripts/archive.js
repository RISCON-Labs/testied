// Long-term preservation, read from the published files: the RFC 4998 renewal record, the
// post-quantum receipt, the Z3 receipt and the verification corpus. Each is fetched when its
// section comes near, and shown as stored.
import { hex, parseLedgerJson, sha256, verifyChain } from "/scripts/ledger-core.js";

const S = JSON.parse(document.getElementById("tw-strings").textContent).archive;
const TRUST = JSON.parse(document.getElementById("tw-trust").textContent);
const $ = (id) => document.getElementById(id);
const lang = document.documentElement.lang || "en";
const fmt = (tpl, vars) => tpl.replace(/\{(\w+)\}/g, (_, k) => (k in vars ? String(vars[k]) : ""));
const day = (iso) => new Intl.DateTimeFormat(lang === "en" ? "en-GB" : lang, { timeZone: "UTC", year: "numeric", month: "short", day: "numeric" }).format(new Date(iso));
const num = (n) => new Intl.NumberFormat(lang === "en" ? "en-GB" : lang).format(n);
const make = (tag, cls, text) => {
  const n = document.createElement(tag);
  if (cls) n.className = cls;
  if (text !== undefined) n.textContent = text;
  return n;
};
async function json(path) {
  const r = await fetch(path, { cache: "no-cache" });
  if (!r.ok) throw new Error(String(r.status));
  return r.json();
}
const bytes = async (path) => {
  const r = await fetch(path, { cache: "no-cache" });
  if (!r.ok) throw new Error(String(r.status));
  return new Uint8Array(await r.arrayBuffer());
};

async function renewal() {
  const host = $("shells-stage");
  const d = await json("/data/ers/sample-ledger-renewal.ers.json");
  const [c0, c1] = d.renewal_chains;
  const health = d.preservation_health;
  const stamp = (s, ca, name) => ({ name, when: s.gen_time_utc.slice(0, 10), iso: s.gen_time_utc, digest: s.root_digest_hex || s.message_imprint_hex, until: health[ca].not_after_utc });
  const layers = [
    { name: S.core, when: `${num(d.source_ledger.bytes)} B`, iso: null, digest: d.source_ledger.sha256, until: null, alg: "SHA-256" },
    { ...stamp(c0.stamps[0], "freetsa_ca", "FreeTSA"), alg: "SHA-256", covers: S.coversInitial },
    { ...stamp(c0.stamps[1], "digicert_ca", "DigiCert"), alg: "SHA-256", covers: fmt(S.coversRenewal, { n: c0.stamps[1].reduced_hashtree_leaf_count }) },
    { ...stamp(c1.stamps[0], "certum_ca", "Certum"), alg: "SHA-384", covers: fmt(S.coversRehash, { n: c1.stamps[0].reduced_hashtree_leaf_count }) },
  ];
  const list = $("shells-list");
  const rows = layers.map((l, i) => {
    const li = make("li");
    const b = make("button", "shell-row");
    b.type = "button";
    b.setAttribute("aria-pressed", "false");
    b.append(make("span", "shell-name", l.name), make("span", "shell-when", l.iso ? day(l.iso) : l.when), make("span", "shell-alg", l.alg));
    b.append(make("span", "shell-covers", i ? l.covers : S.coreNote));
    b.append(make("code", "shell-digest", `${l.digest.slice(0, 32)}…`));
    const st = make("span", "shell-state");
    b.append(st);
    li.append(b);
    return { li, b, st };
  });
  list.replaceChildren(...rows.map((r) => r.li).reverse());

  const pull = $("shells-pull");
  const year = $("shells-year");
  let scene = null;
  const choose = (i) => {
    rows.forEach((r, k) => r.b.setAttribute("aria-pressed", String(k === i)));
    scene?.select(i);
  };
  rows.forEach((r, i) => r.b.addEventListener("click", () => choose(r.b.getAttribute("aria-pressed") === "true" ? -1 : i)));
  const outer = layers.at(-1);
  function look() {
    const y = Number(year.value);
    const now = Date.UTC(y, 0, 1);
    $("shells-year-out").textContent = String(y);
    const expired = layers.map((l) => Boolean(l.until) && Date.parse(l.until) < now);
    layers.forEach((l, i) => {
      rows[i].b.dataset.state = !l.until ? "none" : expired[i] ? "past" : "ok";
      rows[i].st.textContent = !l.until ? "" : fmt(expired[i] ? S.rootPast : S.rootUntil, { d: day(l.until) });
    });
    const note = $("shells-note");
    note.dataset.state = expired[3] ? "past" : "ok";
    note.textContent = fmt(expired[3] ? S.tooLate : S.renewBefore, { d: day(outer.until), y });
    scene?.setExpired(expired);
  }
  year.addEventListener("input", look);
  pull.addEventListener("input", () => scene?.setPull(Number(pull.value) / 100));
  year.disabled = pull.disabled = false;
  look();
  try {
    await document.fonts.ready;
    const { mountShells } = await import("/scripts/shells3d.js");
    scene = mountShells({ host, canvas: $("shells-canvas"), layers, onPull(v, i) {
      pull.value = String(Math.round(v * 100));
      if (i !== null) choose(i);
    } });
    scene.setPull(Number(pull.value) / 100);
    look();
  } catch {
    host.dataset.state = "nogl";
    host.querySelector(".gl-loader")?.setAttribute("hidden", "");
  }
}

async function pqc() {
  const d = await json("/data/pqc/pqc-hybrid-demo-receipt.json");
  const names = { ed25519: "Ed25519", ml_dsa_65: "ML-DSA-65", slh_dsa_sha2_128s: "SLH-DSA-SHA2-128s" };
  const max = Math.max(...Object.values(d.signatures).map((s) => s.signature_bytes));
  $("pqc-bars").replaceChildren(...Object.entries(d.signatures).map(([k, s]) => {
    const li = make("li");
    li.append(make("span", "pqc-name", names[k] || k), make("span", "pqc-std", s.standard.replace(/\s*\(OID.*\)/, "")), make("span", "pqc-size", `${num(s.signature_bytes)} B`));
    const bar = make("meter", "pqc-bar");
    bar.min = 0;
    bar.max = max;
    bar.value = s.signature_bytes;
    bar.setAttribute("aria-label", `${names[k] || k} ${num(s.signature_bytes)} B`);
    li.append(bar);
    return li;
  }));
  $("pqc-root").textContent = d.payload_sha256;
}

async function z3() {
  const d = await json("/data/verification-corpus/z3-invariants-receipt.json");
  const grid = $("z3-grid");
  const out = $("z3-detail");
  const show = (inv, btn) => {
    grid.querySelectorAll("[aria-pressed=true]").forEach((b) => b.setAttribute("aria-pressed", "false"));
    btn.setAttribute("aria-pressed", "true");
    const body = make("div");
    body.lang = "en";
    body.append(make("h4", "", inv.title), make("p", "", inv.detail));
    const p = make("p", "z3-assume");
    p.append(make("span", "", `${S.assumes} `), inv.assumptions.join(" "));
    body.append(p, make("code", "", inv.code_correspondence));
    out.replaceChildren(body);
  };
  const buttons = d.proved_invariants.map((inv) => {
    const b = make("button", "z3-key", inv.id.replace("INV-", ""));
    b.type = "button";
    b.setAttribute("aria-label", `${inv.id} ${inv.title}`);
    b.setAttribute("aria-pressed", "false");
    b.addEventListener("click", () => show(inv, b));
    return b;
  });
  grid.replaceChildren(...buttons);
  $("z3-count").textContent = fmt(S.z3Count, { n: d.proved_count, v: d.z3_version });
  show(d.proved_invariants[6], buttons[6]);
}

async function corpus() {
  const d = await json("/data/verification-corpus/corpus-manifest.json");
  const list = $("corpus-list");
  const items = [...d.positive_vectors.map((v) => ({ v, good: true })), ...d.negative_vectors.map((v) => ({ v, good: false }))].map(({ v, good }) => {
    const li = make("li");
    li.dataset.expect = good ? "pass" : "fail";
    const file = v.bundle || (v.id.startsWith("NEG-01") ? v.ledger : v.ers);
    const a = make("a", "", file.split("/").pop());
    a.href = file;
    a.setAttribute("download", "");
    const res = make("span", "corpus-result", S.notRun);
    li.append(make("span", "corpus-expect", good ? S.mustPass : S.mustFail), make("span", "corpus-id", v.id), a, res);
    return { v, good, file, li, res };
  });
  list.replaceChildren(...items.map((x) => x.li));
  const good = Object.fromEntries(d.positive_vectors.map((v) => [v.type, v]));
  const run = $("corpus-run");
  run.disabled = false;
  run.addEventListener("click", async () => {
    run.disabled = true;
    for (const it of items) {
      it.li.dataset.state = "pending";
      it.res.textContent = S.running;
      let ok = null;
      let text;
      try {
        if (it.good) {
          ok = hex(await sha256(await bytes(it.file))) === (it.v.ers_sha256 || it.v.bundle_sha256);
          text = ok ? S.matches : S.differsBad;
        } else if (it.v.id.startsWith("NEG-01")) {
          const l = parseLedgerJson(new TextDecoder().decode(await bytes(it.file)));
          const r = await verifyChain({ records: l.records, checkpoint: l.checkpoint, pinnedKeyHex: TRUST.keyHex });
          const bad = r.rows.find((x) => !x.hashOk);
          ok = !r.ok;
          text = ok ? fmt(S.rejected, { seq: bad?.seq ?? "?" }) : S.differsBad;
        } else if (it.v.wrong_digicert_ca) {
          text = S.offlineOnly;
        } else {
          const ref = it.v.bundle ? good.GALENOS_DSI_EXEMPLAR.bundle_sha256 : d.positive_vectors[0].ers_sha256;
          ok = hex(await sha256(await bytes(it.file))) !== ref;
          text = ok ? S.differs : S.differsBad;
        }
      } catch {
        text = S.loadFailed;
      }
      it.li.dataset.state = ok === null ? "warn" : ok ? "ok" : "fail";
      it.res.textContent = text;
    }
    run.disabled = false;
  });
}

const failed = (id) => () => { const el = $(id); if (el) el.textContent = S.loadFailed; };
const once = (id, fn, errorId) => {
  const el = $(id);
  if (!el) return;
  const io = new IntersectionObserver((es) => {
    if (!es.some((e) => e.isIntersecting)) return;
    io.disconnect();
    fn().catch(() => {
      failed(errorId)();
      if (id === "shells-stage") { el.dataset.state = "nogl"; el.querySelector(".gl-loader")?.setAttribute("hidden", ""); }
    });
  }, { rootMargin: "700px 0px" });
  io.observe(el);
};
once("shells-stage", renewal, "shells-note");
once("pqc-bars", pqc, "pqc-bars");
once("z3-grid", z3, "z3-count");
once("corpus-list", corpus, "corpus-list");
