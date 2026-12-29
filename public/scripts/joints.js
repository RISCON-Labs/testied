// The joint every record is drawn with. A record's right edge is cut from the first twelve hex
// digits of its SHA-256 (0 = flush, f = deepest). The next record's left edge is cut from the
// prev_hash it stores. Equal digits mate; different digits leave a gap, and the gap is computed.
export const TEETH = 12;
const NS = "http://www.w3.org/2000/svg";

export const digits = (hash) => Array.from({ length: TEETH }, (_, i) => {
  const v = Number.parseInt(String(hash || "")[i], 16);
  return Number.isNaN(v) ? 0 : v;
});

// How far two edges must stand apart so that no tooth runs into the other side, in units of 0..1.
export function clearance(right, left) {
  let need = 0;
  for (let i = 0; i < TEETH; i++) need = Math.max(need, right[i] - left[i]);
  return need / 15;
}
export const mates = (right, left) => right.every((v, i) => v === left[i]);

const node = (name, attrs) => {
  const n = document.createElementNS(NS, name);
  for (const [k, v] of Object.entries(attrs)) n.setAttribute(k, String(v));
  return n;
};
const stair = (x, h, teeth, depth, down) => {
  const step = h / TEETH;
  const pts = [];
  const order = down ? [...teeth.keys()] : [...teeth.keys()].reverse();
  for (const i of order) {
    const px = (x + (teeth[i] / 15) * depth).toFixed(2);
    const a = (i * step).toFixed(2);
    const b = ((i + 1) * step).toFixed(2);
    pts.push(...(down ? [`${px} ${a}`, `${px} ${b}`] : [`${px} ${b}`, `${px} ${a}`]));
  }
  return pts;
};

// Flat drawing of a run of records. items: [{prev, hash, w, state, label}]
export function strip(items, { height = 56, depth = 14, gapScale = 1, cap = null } = {}) {
  let x = 0;
  const shapes = [];
  let last = null;
  const all = cap ? [...items, { prev: cap.hash, hash: null, w: cap.w || 26, state: cap.state, cap: true }] : items;
  for (const it of all) {
    const left = digits(it.prev);
    const right = it.hash ? digits(it.hash) : Array(TEETH).fill(0);
    if (last) x += clearance(last, left) * depth * gapScale;
    const w = it.w || 60;
    const d = `M${stair(x, height, left, depth, false).join(" L")} L${stair(x + w, height, right, it.hash ? depth : 0, true).join(" L")} Z`;
    shapes.push({ d, it, x, w });
    x += w;
    last = right;
  }
  const width = x + depth;
  const svg = node("svg", { viewBox: `-1 -1 ${(width + 2).toFixed(1)} ${height + 2}`, class: "joint-strip", "aria-hidden": "true", focusable: "false" });
  for (const s of shapes) {
    svg.append(node("path", { d: s.d, "data-state": s.it.state || "ok", class: s.it.cap ? "joint-cap" : "joint-block" }));
    if (s.it.label) {
      const t = node("text", { x: (s.x + depth + (s.w - depth) / 2).toFixed(1), y: height / 2 + 4, "text-anchor": "middle" });
      t.textContent = s.it.label;
      svg.append(t);
    }
  }
  return svg;
}

// Two half-pieces face to face: the sealed side and the side being compared.
export function pair(a, b, { width = 520, height = 168, depth = 46, labels = true } = {}) {
  const A = digits(a);
  const B = digits(b);
  const open = clearance(A, B) * depth;
  const mid = width / 2 - depth / 2;
  const svg = node("svg", { viewBox: `0 0 ${width} ${height}`, class: "joint-pair", "data-fit": String(mates(A, B)), "aria-hidden": "true", focusable: "false" });
  const left = `M1 1 L${stair(mid - open / 2, height - 2, A, depth, true).join(" L")} L1 ${height - 2} Z`;
  const right = `M${width - 1} ${height - 2} L${stair(mid + open / 2, height - 2, B, depth, false).join(" L")} L${width - 1} 0 Z`;
  svg.append(node("path", { d: left, class: "joint-a" }), node("path", { d: right, class: "joint-b" }));
  if (labels) {
    const step = (height - 2) / TEETH;
    for (let i = 0; i < TEETH; i++) {
      const same = A[i] === B[i];
      for (const [x, v, anchor] of [[mid - open / 2 - 10, a?.[i], "end"], [mid + depth + open / 2 + 10, b?.[i], "start"]]) {
        if (!v) continue;
        const t = node("text", { x: x.toFixed(1), y: ((i + 0.5) * step + 4).toFixed(1), "text-anchor": anchor, class: same ? "" : "off" });
        t.textContent = v;
        svg.append(t);
      }
    }
  }
  return svg;
}
