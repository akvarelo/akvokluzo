// conns.js: how addresses and services are written, on every page.
(() => {
  'use strict';

  const { esc } = Kit;
  let names = new Map(); // address -> device name (-names)

  const load = Kit.api('GET', 'api/names').then((m) => { names = new Map(Object.entries(m)); }).catch(() => {});

  // who writes an address with its device name.
  const who = (a) => (names.get(a) ? `${esc(names.get(a))} <span class="muted">${esc(a)}</span>` : esc(a));
  const svc = (c) => `${esc(c.proto)}${c.dport ? '/' + c.dport : ''}${c.bidir ? ' <span class="muted" title="Direction unknown (no ports): both ways in one">↔</span>' : ''}`;
  const act = (a) => `<span class="fw-act fw-${esc(a)}">${esc(a)}</span>`;

  // address turns a device name into its address; anything else stays.
  const address = (text) => {
    const t = text.trim().toLowerCase();
    for (const [a, n] of names) if (n.toLowerCase() === t) return a;
    return text.trim();
  };

  // logLink is the syslog page with a filter filled in.
  const logLink = (filter) => 'log.html?' + new URLSearchParams(Object.entries(filter).filter(([, v]) => v));

  window.Conns = { load, who, svc, act, address, logLink, names: () => names };
})();
