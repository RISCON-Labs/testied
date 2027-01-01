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

// The header menu (details.menu), on every page that has one. Dismissed by a press outside, a link inside, or Escape; opening
// it closes the group and language switchers beside it.
document.addEventListener("DOMContentLoaded", () => {
  const menus = [...document.querySelectorAll("details.menu")];
  if (!menus.length) return;
  const closeOutside = (e) => { for (const menu of menus) if (menu.open && !menu.contains(e.target)) menu.open = false; };
  document.addEventListener("pointerdown", closeOutside);
  document.addEventListener("click", closeOutside);
  document.addEventListener("keydown", (e) => {
    if (e.key !== "Escape") return;
    for (const menu of menus) if (menu.open) { menu.open = false; menu.querySelector("summary")?.focus(); }
  });
  for (const menu of menus) {
    menu.addEventListener("click", (e) => { if (e.target.closest("a")) menu.open = false; });
    menu.addEventListener("toggle", () => {
      if (!menu.open) return;
      for (const group of document.querySelectorAll("details[data-group-switcher][open]")) group.open = false;
      for (const lang of document.querySelectorAll("[data-lang-switcher]")) {
        const panel = lang.querySelector("[data-lang-menu]");
        if (!panel || panel.hidden) continue;
        panel.hidden = true;
        lang.querySelector("[data-lang-trigger]")?.setAttribute("aria-expanded", "false");
      }
    });
  }
});
