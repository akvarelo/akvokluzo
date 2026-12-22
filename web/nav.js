// nav.js: Akvokluzo's header (see kit.js).
(() => {
  'use strict';

  const LOGO = `<svg class="brand-mark" viewBox="0 0 256 256" aria-hidden="true">
    <circle cx="128" cy="128" r="92" fill="none" stroke="currentColor" stroke-opacity=".45" stroke-width="4" stroke-dasharray="10 11" stroke-linecap="round"/>
    <g stroke="#7d8ea8" stroke-width="9" stroke-linecap="round" fill="none">
      <path d="M58 128 H118"/><path d="M138 100 H198"/><path d="M138 156 H198"/>
    </g>
    <rect x="118" y="70" width="20" height="116" rx="6" fill="#f87171"/>
    <circle cx="70" cy="128" r="18" fill="#60a5fa"/>
    <circle cx="190" cy="100" r="14" fill="#34d399"/>
    <circle cx="190" cy="156" r="14" fill="#fbbf24"/>
  </svg>`;

  Kit.header({
    name: 'Akvokluzo',
    logo: LOGO,
    pages: [['rules', './', 'Rules']],
    settings: 'settings.html',
    themeKey: 'akvokluzo:theme',
    health: 'api/health',
  });
})();
