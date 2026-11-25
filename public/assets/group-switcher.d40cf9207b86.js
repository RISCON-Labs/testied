/* Native details is the no-script baseline. This file adds dismissal and live language parity. */
(() => {
  'use strict';
  const selector = 'details[data-group-switcher]';
  function syncLanguage() {
    const ko = document.documentElement.lang.toLowerCase().startsWith('ko');
    document.querySelectorAll(selector).forEach(details => {
      details.querySelector('[data-group-label]').textContent = ko ? '그룹' : 'Group';
      details.querySelector('[data-group-navigation]').setAttribute('aria-label', ko ? '의료 연구 패밀리 사이트' : 'Medical research family sites');
      details.querySelectorAll('[data-group-current]').forEach(label => { label.textContent = ko ? '현재' : 'Current'; });
      details.querySelector('[data-group-directory]').textContent = ko ? '그룹 전체 지도' : 'Group directory';
      details.querySelectorAll('[data-group-href-en]').forEach(link => {
        link.href = ko ? link.dataset.groupHrefKo : link.dataset.groupHrefEn;
      });
      details.querySelectorAll('[data-group-new-tab]').forEach(link => {
        const name = link.dataset.groupName || (ko ? '그룹 전체 지도' : 'Group directory');
        link.setAttribute('aria-label', name + (ko ? ' — 새 탭에서 열림' : ' — opens in a new tab'));
      });
    });
  }
  document.addEventListener('pointerdown', event => {
    document.querySelectorAll(selector + '[open]').forEach(details => {
      if (!details.contains(event.target)) details.open = false;
    });
  });
  document.addEventListener('keydown', event => {
    if (event.key !== 'Escape') return;
    const opened = [...document.querySelectorAll(selector + '[open]')];
    if (!opened.length) return;
    const focused = opened.find(details => details.contains(document.activeElement));
    opened.forEach(details => { details.open = false; });
    if (focused) focused.querySelector('summary').focus();
    event.preventDefault();
    event.stopPropagation();
  }, true);
  new MutationObserver(syncLanguage).observe(document.documentElement, { attributes: true, attributeFilter: ['lang'] });
  syncLanguage();
})();
