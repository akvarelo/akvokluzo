// nav.js: Akvokluzo's header (see kit.js).
(() => {
  'use strict';

  Kit.header({
    name: 'Akvokluzo',
    logo: 'akvokluzo',
    pages: [['rules', './', 'Rules'], ['log', 'log.html', 'Syslog']],
    settings: 'settings.html',
    health: 'api/health',
  });
})();
