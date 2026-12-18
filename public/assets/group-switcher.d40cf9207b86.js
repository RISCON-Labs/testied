/* Native details is the no-script baseline. This file adds dismissal and 7-language parity. */
(() => {
  'use strict';
  const selector = 'details[data-group-switcher]';
  const STRINGS = {
    en: { label: 'Group', nav: 'Medical research family sites', current: 'Current', dir: 'Group directory', newTab: ' — opens in a new tab' },
    fr: { label: 'Groupe', nav: 'Sites de la famille de recherche médicale', current: 'Actuel', dir: 'Répertoire du groupe', newTab: ' — ouvre dans un nouvel onglet' },
    es: { label: 'Grupo', nav: 'Sitios de la familia de investigación médica', current: 'Actual', dir: 'Directorio del grupo', newTab: ' — se abre en una nueva pestaña' },
    de: { label: 'Gruppe', nav: 'Websites der medizinischen Forschungsgruppe', current: 'Aktuell', dir: 'Gruppenverzeichnis', newTab: ' — öffnet in einem neuen Tab' },
    ko: { label: '그룹', nav: '의료 연구 패밀리 사이트', current: '현재', dir: '그룹 전체 지도', newTab: ' — 새 탭에서 열림' },
    zh: { label: '研究组', nav: '医学研究家族网站', current: '当前', dir: '研究组目录', newTab: ' — 在新标签页中打开' },
    ja: { label: 'グループ', nav: '医学研究ファミリーサイト', current: '現在', dir: 'グループ全体マップ', newTab: ' — 新しいタブで開きます' },
  };
  function localizeUrl(enUrl, koUrl, lang) {
    if (lang === 'ko') return koUrl || enUrl;
    if (lang === 'en' || !enUrl) return enUrl;
    if (enUrl === '/') return '/' + lang + '/';
    if (enUrl.includes('?lang=en')) return enUrl.replace('?lang=en', '?lang=' + lang);
    try {
      const u = new URL(enUrl);
      const path = u.pathname === '/' ? '/' + lang + '/' : '/' + lang + u.pathname;
      return u.origin + path + u.search + u.hash;
    } catch {
      return enUrl;
    }
  }
  function syncLanguage() {
    const raw = (document.documentElement.lang || 'en').toLowerCase().slice(0, 2);
    const lang = Object.prototype.hasOwnProperty.call(STRINGS, raw) ? raw : 'en';
    const copy = STRINGS[lang];
    document.querySelectorAll(selector).forEach(details => {
      const labelEl = details.querySelector('[data-group-label]');
      const navEl = details.querySelector('[data-group-navigation]');
      const dirEl = details.querySelector('[data-group-directory]');
      if (labelEl) labelEl.textContent = copy.label;
      if (navEl) navEl.setAttribute('aria-label', copy.nav);
      details.querySelectorAll('[data-group-current]').forEach(el => { el.textContent = copy.current; });
      if (dirEl) dirEl.textContent = copy.dir;
      details.querySelectorAll('[data-group-href-en]').forEach(link => {
        link.href = localizeUrl(link.dataset.groupHrefEn, link.dataset.groupHrefKo, lang);
      });
      details.querySelectorAll('[data-group-new-tab]').forEach(link => {
        const name = link.dataset.groupName || copy.dir;
        link.setAttribute('aria-label', name + copy.newTab);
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
