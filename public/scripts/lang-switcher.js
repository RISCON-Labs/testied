/* Accessible 7-language globe dropdown for Testied (zero inline JS per strict CSP). */
(() => {
  'use strict';
  document.querySelectorAll('[data-lang-switcher]').forEach((switcher) => {
    const trigger = switcher.querySelector('[data-lang-trigger]');
    const menu = switcher.querySelector('[data-lang-menu]');
    const options = [...switcher.querySelectorAll('[data-lang-option]')];
    if (!trigger || !menu || !options.length) return;

    const setOpen = (open, { focusTrigger = false } = {}) => {
      menu.hidden = !open;
      trigger.setAttribute('aria-expanded', String(open));
      if (!open && focusTrigger) trigger.focus({ preventScroll: true });
    };

    trigger.addEventListener('click', (event) => {
      event.stopPropagation();
      const willOpen = menu.hidden;
      setOpen(willOpen);
      if (willOpen) {
        const active = options.find((opt) => opt.getAttribute('aria-current') === 'true') || options[0];
        active.focus({ preventScroll: true });
      }
    });

    trigger.addEventListener('keydown', (event) => {
      if (event.key === 'ArrowDown' || event.key === 'Enter' || event.key === ' ') {
        event.preventDefault();
        setOpen(true);
        options[0].focus({ preventScroll: true });
      } else if (event.key === 'ArrowUp') {
        event.preventDefault();
        setOpen(true);
        options[options.length - 1].focus({ preventScroll: true });
      }
    });

    menu.addEventListener('keydown', (event) => {
      const idx = options.indexOf(document.activeElement);
      if (event.key === 'Escape') {
        event.preventDefault();
        setOpen(false, { focusTrigger: true });
      } else if (event.key === 'ArrowDown') {
        event.preventDefault();
        options[(idx + 1 + options.length) % options.length].focus({ preventScroll: true });
      } else if (event.key === 'ArrowUp') {
        event.preventDefault();
        options[(idx - 1 + options.length) % options.length].focus({ preventScroll: true });
      } else if (event.key === 'Home') {
        event.preventDefault();
        options[0].focus({ preventScroll: true });
      } else if (event.key === 'End') {
        event.preventDefault();
        options[options.length - 1].focus({ preventScroll: true });
      } else if (event.key === 'Tab') {
        setOpen(false);
      }
    });

    options.forEach((opt) => {
      opt.addEventListener('click', () => {
        const chosen = opt.getAttribute('data-lang-option');
        if (chosen) {
          try { localStorage.setItem('galenos-lang', chosen); } catch { /* ignore storage errors */ }
        }
        setOpen(false);
      });
    });

    document.addEventListener('click', (event) => {
      if (!menu.hidden && !switcher.contains(event.target)) setOpen(false);
    });
    document.addEventListener('keydown', (event) => {
      if (!menu.hidden && event.key === 'Escape') setOpen(false, { focusTrigger: true });
    });
  });
})();
