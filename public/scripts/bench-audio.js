// Short synthesized knocks for the bench. Silent until the visitor turns sound on. The context is
// created and resumed inside that click, so browsers that need a gesture allow it.
let ctx = null;
let out = null;
let analyser = null;
let on = false;

export const isOn = () => on;
export const getAnalyser = () => analyser;

export function setSound(next) {
  on = Boolean(next);
  if (!on) return;
  if (!ctx) {
    const Ctor = window.AudioContext || window.webkitAudioContext;
    if (!Ctor) { on = false; return; }
    ctx = new Ctor();
    out = ctx.createGain();
    out.gain.value = 0.5;
    analyser = ctx.createAnalyser();
    analyser.fftSize = 2048;
    out.connect(analyser);
    analyser.connect(ctx.destination);
  }
  if (ctx.state === "suspended") ctx.resume();
}

function tone(freq, gain, decay, at = 0, type = "sine") {
  const t = ctx.currentTime + at;
  const o = ctx.createOscillator();
  const g = ctx.createGain();
  o.type = type;
  o.frequency.setValueAtTime(freq, t);
  o.frequency.exponentialRampToValueAtTime(freq * 0.94, t + decay);
  g.gain.setValueAtTime(0.0001, t);
  g.gain.exponentialRampToValueAtTime(gain, t + 0.002);
  g.gain.exponentialRampToValueAtTime(0.0001, t + decay);
  o.connect(g).connect(out);
  o.start(t);
  o.stop(t + decay + 0.02);
}
function hiss(gain, decay, freq, at = 0) {
  const t = ctx.currentTime + at;
  const n = Math.max(1, Math.floor(ctx.sampleRate * decay));
  const buf = ctx.createBuffer(1, n, ctx.sampleRate);
  const d = buf.getChannelData(0);
  for (let i = 0; i < n; i++) d[i] = (Math.random() * 2 - 1) * (1 - i / n) ** 2;
  const s = ctx.createBufferSource();
  s.buffer = buf;
  const f = ctx.createBiquadFilter();
  f.type = "bandpass";
  f.frequency.value = freq;
  f.Q.value = 0.9;
  const g = ctx.createGain();
  g.gain.value = gain;
  s.connect(f).connect(g).connect(out);
  s.start(t);
}

export function play(kind) {
  if (!on || !ctx || ctx.state !== "running") return;
  if (kind === "seat") { hiss(0.5, 0.03, 2400); tone(1460, 0.22, 0.13); tone(2310, 0.1, 0.08); tone(210, 0.3, 0.09); }
  else if (kind === "jam") { hiss(0.4, 0.05, 900); tone(320, 0.26, 0.12, 0, "triangle"); tone(287, 0.2, 0.16, 0.02, "triangle"); }
  else if (kind === "lift") { hiss(0.22, 0.09, 3200); tone(980, 0.06, 0.07); }
  else if (kind === "tick") { hiss(0.2, 0.012, 4200); }
  else if (kind === "lever") { hiss(0.4, 0.02, 1800); tone(620, 0.16, 0.06); }
  else if (kind === "cut") { hiss(0.25, 0.22, 5200); hiss(0.2, 0.18, 3000, 0.06); }
}
