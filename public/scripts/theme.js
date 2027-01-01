// Sets the colour theme before first paint. Follows the system unless the visitor has chosen.
(() => {
  "use strict";
  const KEY = "testied-theme";
  const root = document.documentElement;
  const dark = matchMedia("(prefers-color-scheme: dark)");
  let chosen = null;
  try { chosen = localStorage.getItem(KEY); } catch { /* storage unavailable */ }
  if (chosen !== "light" && chosen !== "dark") chosen = null;
  const apply = () => {
    root.dataset.theme = chosen || (dark.matches ? "dark" : "light");
    const btn = document.querySelector("[data-theme-button]");
    if (btn) btn.setAttribute("aria-pressed", String(root.dataset.theme === "dark"));
    document.dispatchEvent(new CustomEvent("tw:theme", { detail: root.dataset.theme }));
  };
  apply();
  dark.addEventListener("change", apply);
  document.addEventListener("DOMContentLoaded", () => {
    apply();
    document.querySelector("[data-theme-button]")?.addEventListener("click", () => {
      chosen = root.dataset.theme === "dark" ? "light" : "dark";
      try { localStorage.setItem(KEY, chosen); } catch { /* storage unavailable */ }
      apply();
    });
  });
})();

// The needle on the quilt rule under the header. The style sheet draws the rule; the needle follows the reader and leaves a
// running stitch behind it, always on a division. Under prefers-reduced-motion it rests at zero.
document.addEventListener("DOMContentLoaded", () => {
  const root = document.documentElement;
  const header = document.querySelector(".site-header"), main = document.getElementById("main");
  if (!header || !main || matchMedia("(prefers-reduced-motion: reduce)").matches) return;
  let divisions = 10, range = 1, at = 0, queued = 0;
  const move = () => {
    queued = 0;
    const next = Math.round(Math.min(1, Math.max(0, scrollY / range)) * divisions);
    if (next === at) return;
    at = next;
    header.style.setProperty("--rule-at", String(at));
  };
  const queue = () => { if (!queued) queued = requestAnimationFrame(move); };
  new ResizeObserver(() => {
    // Ten divisions to every 80px of rule, rounded as in the style sheet.
    divisions = Math.round((Math.floor(parseFloat(getComputedStyle(header, "::after").width)) - 1) / 80) * 10;
    range = Math.max(1, root.scrollHeight - innerHeight);
    queue();
  }).observe(main);
  addEventListener("scroll", queue, { passive: true });
});
