// Firewall page: talks to the firewall service (/api/*).
(() => {
  'use strict';

  const $ = (id) => document.getElementById(id);
  const esc = (s) => String(s ?? '').replace(/[&<>"']/g, (c) =>
    ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
  const num = (n) => (n ?? 0).toLocaleString('en-US');
  const bytes = (n) => {
    const u = ['B', 'kB', 'MB', 'GB', 'TB'];
    let i = 0;
    for (n = n || 0; n >= 1000 && i < u.length - 1; i++) n /= 1000;
    return `${n.toFixed(i && n < 10 ? 1 : 0)} ${u[i]}`;
  };
  const ago = (t) => {
    if (!t) return '';
    const s = (Date.now() - new Date(t)) / 1000;
    if (s < 90) return 'just now';
    if (s < 5400) return `${Math.round(s / 60)} min ago`;
    if (s < 129600) return `${Math.round(s / 3600)} h ago`;
    return `${Math.round(s / 86400)} d ago`;
  };

  async function api(method, url, body) {
    const res = await fetch(url, {
      method,
      headers: body === undefined ? {} : { 'Content-Type': 'application/json' },
      body: body === undefined ? undefined : JSON.stringify(body),
    });
    if (!res.ok) throw new Error((await res.json().catch(() => ({}))).error || res.statusText);
    return res.status === 204 ? null : res.json();
  }
  function toast(msg) {
    const t = $('toast');
    t.textContent = msg; t.hidden = false;
    clearTimeout(t._h); t._h = setTimeout(() => { t.hidden = true; }, 4000);
  }
  function showErr(id, err) { $(id).textContent = err ? err.message : ''; $(id).hidden = !err; }

  let status = null;
  let data = null;          // last /api/rules answer
  let kind = 'outbound';
  const skip = new Set();   // rule refs left out in the what-if
  let tests = [];           // test rules of the what-if
  let openRef = null;       // rule whose hits are shown
  const hitsCache = new Map(); // ref -> answer, for the rules loaded
  let names = new Map();    // address -> device name (-names)

  // ---- connection --------------------------------------------------------

  function renderState() {
    const s = status;
    const parts = [];
    if (s.configured) parts.push(`${s.firewall.group ? s.firewall.group + ' / ' : ''}${s.firewall.name}`);
    else parts.push('not connected yet');
    if (s.syncing) parts.push('syncing…');
    else if (s.last_sync) parts.push(`synced ${ago(s.last_sync)}`);
    if (s.last_change) parts.push(`rules changed ${ago(s.last_change)}`);
    $('fw-state').textContent = parts.join(' · ');
    if (s.last_error) { $('fw-state').textContent += ` · error: ${s.last_error}`; }
    $('no-conn').hidden = s.configured;
    $('rules-sec').hidden = !s.configured;
    $('whatif-sec').hidden = !s.configured;
    // Without a flow table there is no NetFlow to pick, show or replay.
    document.body.classList.toggle('no-netflow', !s.netflow);
    if (!s.netflow || !s.exporter) $('wi-src').value = 'logs';
  }

  $('sync').addEventListener('click', async () => {
    try {
      await api('POST', 'api/sync');
      toast('Synced');
      await refresh();
    } catch (err) { toast(err.message); }
  });

  // ---- rules ---------------------------------------------------------------

  async function loadHistory() {
    const list = await api('GET', 'api/history');
    const cur = $('version').value;
    $('version').innerHTML = list.map((v, i) =>
      `<option value="${i === 0 ? 0 : v.id}">${i === 0 ? 'current rules' : 'rules of ' + new Date(v.fetched).toLocaleString()} (${v.hash})</option>`).join('');
    if (cur) $('version').value = cur;
    $('version').hidden = list.length < 2;
  }

  async function loadRules() {
    showErr('rules-err');
    $('rules-note').textContent = 'Loading…';
    try {
      data = await api('GET', `api/rules?window=${$('window').value}&version=${$('version').value || 0}`);
    } catch (err) {
      $('rules-note').textContent = '';
      showErr('rules-err', err);
      return;
    }
    hitsCache.clear();
    renderRules();
  }

  const refOf = (rules, ref) => rules.find((r) => r.ref === ref);

  function renderRules() {
    const rules = data.rules.filter((r) => r.kind === kind);
    const notes = [`${num(data.log_lines)} syslog lines in the window`];
    if (data.exporter) {
      notes.push(`${num(data.flow_conns)} NetFlow connections of ${data.exporter}${data.flow_cut ? ' (only the busiest)' : ''}`);
      if (kind !== 'outbound') notes.push('NetFlow is replayed through outbound rules only');
    } else if (status.netflow) notes.push('no NetFlow exporter picked: hits come from syslog only');
    $('rules-note').textContent = notes.join(' · ');
    if (data.errors?.length) showErr('rules-err', new Error(data.errors.join('; ')));

    $('rules-body').innerHTML = rules.map((r) => {
      const n = [];
      if (r.shadow) {
        const by = refOf(data.rules, r.shadow.by);
        n.push(`<span class="fw-warn">${r.shadow.redundant ? 'redundant' : 'never applies'}: covered by #${by ? by.position : esc(r.shadow.by)}</span>`);
      }
      if (r.unresolved?.length) n.push(`<span class="fw-warn" title="${esc(r.unresolved.join('\n'))}">matches nothing in replay: ${esc(r.unresolved.join(', '))}</span>`);
      const hits = (r.log?.count || 0) + (r.flow?.conns || 0);
      if (!hits && !r.default) n.push('<span class="muted">no hits</span>');
      if (!r.logging && kind === 'outbound' && !r.default) n.push('<span class="muted" title="Syslog is off for this rule: hits come from NetFlow only">not logged</span>');
      const log = r.log ? `${num(r.log.count)}<div class="muted">${ago(r.log.last)}${r.log.approx ? ` · ${num(r.log.approx)} by replay` : ''}</div>` : '';
      const flow = r.flow ? `${num(r.flow.conns)}<div class="muted">${bytes(r.flow.bytes)}</div>` : '';
      const canSkip = kind === 'outbound' && !r.default && data.version.id === 0;
      return `<tr data-ref="${esc(r.ref)}" title="Click for the connections behind the hits" class="fw-row${r.action === 'deny' ? ' fw-deny' : ''}${skip.has(r.ref) ? ' fw-skipped' : ''}${openRef === r.ref ? ' fw-open' : ''}">
        <td>${canSkip ? `<input type="checkbox" data-skip="${esc(r.ref)}"${skip.has(r.ref) ? ' checked' : ''}>` : ''}</td>
        <td>${r.default ? 'default' : r.position}</td>
        <td><span class="fw-act fw-${esc(r.action)}">${esc(r.action)}</span></td>
        <td>${esc(r.protocol)}</td>
        <td>${esc(r.src_text)}</td>
        <td>${esc(r.dst_text)}</td>
        <td>${esc(r.port_text)}</td>
        <td>${esc(r.comment)}</td>
        <td class="num">${log}</td>
        <td class="num col-flow">${flow}</td>
        <td>${n.join('<br>')}</td></tr>${openRef === r.ref ? '<tr class="fw-detail"><td colspan="11" id="fw-hits">Loading …</td></tr>' : ''}`;
    }).join('') || '<tr><td colspan="11" class="muted">No rules of this kind.</td></tr>';

    $('unmatched-sec').hidden = !data.unmatched.length;
    $('unmatched-body').innerHTML = data.unmatched.map((p) => `<tr>
      <td>${esc(p.direction)}</td><td>${esc(p.action)}</td><td><code>${esc(p.pattern)}</code></td>
      <td class="num">${num(p.count)}</td><td>${ago(p.last)}</td></tr>`).join('');
    if (openRef && $('fw-hits')) loadHits(openRef);
  }

  // ---- hits of one rule ------------------------------------------------------

  const who = (a) => (names.get(a) ? `${esc(names.get(a))} <span class="muted">${esc(a)}</span>` : esc(a));
  const svc = (c) => `${esc(c.proto)}${c.dport ? '/' + c.dport : ''}${c.bidir ? ' <span class="muted" title="Direction unknown (no ports): both ways in one">↔</span>' : ''}`;

  function top(list, key, label) {
    const m = new Map();
    for (const c of list) {
      const k = key(c);
      const e = m.get(k) || { k, n: 0, b: 0, c };
      e.n += c.count; e.b += c.bytes || 0;
      m.set(k, e);
    }
    const rows = [...m.values()].sort((a, b) => b.n - a.n).slice(0, 8);
    return `<div><h4>${label}</h4><table class="inv-table">${rows.map((e) =>
      `<tr><td>${label === 'Service' ? svc(e.c) : who(e.k)}</td><td class="num">${num(e.n)}</td></tr>`).join('')}</table></div>`;
  }

  function connTable(list) {
    return `<div class="fw-scroll"><table class="inv-table"><thead><tr><th>Source</th><th>Destination</th><th>Service</th>
      <th class="num">Lines</th><th class="num">Last</th></tr></thead><tbody>
      ${list.map((c) => `<tr><td>${who(c.src)}</td><td>${who(c.dst)}</td><td>${svc(c)}</td>
        <td class="num">${num(c.count)}</td><td class="num">${ago(c.last)}</td></tr>`).join('')}</tbody></table></div>`;
  }

  // loadHits shows the syslog lines of a rule: what the firewall decided.
  async function loadHits(ref) {
    let h = hitsCache.get(ref);
    if (!h) {
      try {
        h = await api('GET', `api/rules/${encodeURIComponent(ref)}/hits?window=${$('window').value}&version=${$('version').value || 0}`);
      } catch (err) { if ($('fw-hits')) $('fw-hits').textContent = err.message; return; }
      hitsCache.set(ref, h);
    }
    if (openRef !== ref || !$('fw-hits')) return;
    const rule = refOf(data.rules, ref);
    const lines = h.log.reduce((a, c) => a + c.count, 0);
    let head = `${num(lines)} syslog lines, ${num(h.log.length)} connections${h.log.length >= 300 ? ' (busiest 300 listed)' : ''}.`;
    if (!h.log.length) {
      head = rule && !rule.logging && rule.kind === 'outbound'
        ? 'Logging is off for this rule on the firewall, so there are no syslog lines. Turn it on in the Dashboard to analyse it here.'
        : 'No syslog lines in the window.';
    }
    $('fw-hits').innerHTML = `<p>${head}</p>
      ${h.errors?.length ? `<p class="inv-err">${esc(h.errors.join('; '))}</p>` : ''}
      ${h.log.length ? `<div class="fw-tops">${top(h.log, (c) => c.proto + '/' + c.dport, 'Service')}${top(h.log, (c) => c.src, 'Sources')}${top(h.log, (c) => c.dst, 'Destinations')}</div>
      <h4>Connections</h4>${connTable(h.log)}` : ''}`;
  }

  $('rules-body').addEventListener('click', (ev) => {
    if (ev.target.closest('input, .fw-detail')) return;
    const tr = ev.target.closest('tr[data-ref]');
    if (!tr) return;
    openRef = openRef === tr.dataset.ref ? null : tr.dataset.ref;
    renderRules();
  });

  $('rules-body').addEventListener('change', (ev) => {
    const ref = ev.target.dataset.skip;
    if (!ref) return;
    if (ev.target.checked) skip.add(ref); else skip.delete(ref);
    ev.target.closest('tr').classList.toggle('fw-skipped', ev.target.checked);
  });
  $('kinds').addEventListener('click', (ev) => {
    const a = ev.target.closest('a[data-kind]');
    if (!a) return;
    ev.preventDefault();
    kind = a.dataset.kind;
    $('kinds').querySelectorAll('a').forEach((x) => x.classList.toggle('on', x === a));
    if (data) renderRules();
  });
  $('window').addEventListener('change', loadRules);
  $('version').addEventListener('change', () => { skip.clear(); loadRules(); });

  // ---- what-if ---------------------------------------------------------------

  function renderTests() {
    $('wi-tests').hidden = !tests.length;
    $('wi-tests-body').innerHTML = tests.map((t, i) => `<tr data-i="${i}">
      <td><input data-k="position" type="number" min="1" value="${t.position || ''}" placeholder="default"></td>
      <td><select data-k="action"><option${t.action === 'deny' ? ' selected' : ''}>deny</option><option${t.action === 'allow' ? ' selected' : ''}>allow</option></select></td>
      <td><select data-k="protocol">${['any', 'tcp', 'udp', 'icmp'].map((p) => `<option${t.protocol === p ? ' selected' : ''}>${p}</option>`).join('')}</select></td>
      <td><input data-k="src" value="${esc(t.src)}" placeholder="any or 192.0.2.0/24, …"></td>
      <td><input data-k="dst" value="${esc(t.dst)}" placeholder="any"></td>
      <td><input data-k="dst_port" value="${esc(t.dst_port)}" placeholder="any or 443, 1024-2048"></td>
      <td class="acts"><button type="button" data-del="${i}">Remove</button></td></tr>`).join('');
  }
  function readTests() {
    return [...$('wi-tests-body').querySelectorAll('tr[data-i]')].map((tr) => {
      const v = (k) => tr.querySelector(`[data-k="${k}"]`).value.trim();
      return { position: Number(v('position')) || 0, action: v('action'), protocol: v('protocol'), src: v('src'), dst: v('dst'), dst_port: v('dst_port') };
    });
  }
  $('wi-add').addEventListener('click', () => {
    tests = readTests();
    tests.push({ position: 0, action: 'deny', protocol: 'any', src: '', dst: '', dst_port: '' });
    renderTests();
  });
  $('wi-tests-body').addEventListener('click', (ev) => {
    const d = ev.target.closest('[data-del]');
    if (!d) return;
    tests = readTests();
    tests.splice(+d.dataset.del, 1);
    renderTests();
  });

  const decision = (d) => {
    const r = d.ref ? refOf(data.rules, d.ref) : null;
    const which = !d.ref ? 'no rule' : d.ref.startsWith('test-') ? `test rule ${d.ref.slice(5)}` : r?.default ? 'default rule' : `#${r ? r.position : d.ref}`;
    return `<span class="fw-act fw-${esc(d.action)}">${esc(d.action)}</span> <span class="muted">${esc(which)}</span>`;
  };

  $('f-wi').addEventListener('submit', async (ev) => {
    ev.preventDefault();
    showErr('wi-err');
    tests = readTests();
    $('wi-sum').textContent = 'Running…';
    $('wi-table').hidden = true;
    try {
      const o = await api('POST', 'api/whatif', {
        source: $('wi-src').value, window: $('window').value, skip: [...skip], add: tests, default: $('wi-def').value,
      });
      const skipped = [...skip].map((ref) => '#' + (refOf(data.rules, ref)?.position ?? ref)).join(', ');
      const change = [skipped && `without ${skipped}`, tests.length && `${tests.length} test rule(s)`, $('wi-def').value && `default ${$('wi-def').value}`].filter(Boolean).join(', ') || 'no change';
      $('wi-sum').innerHTML = `${esc(change)}: of ${num(o.conns)} connections (${num(o.total.count)} flows), `
        + `<strong class="fw-deny-text">${num(o.blocked.conns)} would be blocked</strong> (${num(o.blocked.count)} flows, ${bytes(o.blocked.bytes)}) and `
        + `<strong>${num(o.allowed.conns)} would be allowed</strong> (${num(o.allowed.count)} flows).`
        + (o.changed_total > o.changed.length ? ` <span class="muted">Showing the busiest ${num(o.changed.length)}.</span>` : '');
      $('wi-table').hidden = !o.changed.length;
      $('wi-body').innerHTML = o.changed.map((c) => `<tr>
        <td>${esc(c.conn.src)}</td><td>${esc(c.conn.dst)}</td><td>${esc(c.conn.proto)}</td><td class="num">${c.conn.dport || ''}</td>
        <td class="num">${num(c.conn.count)}</td><td class="num">${c.conn.bytes ? bytes(c.conn.bytes) : ''}</td>
        <td>${decision(c.before)}</td><td>${decision(c.after)}</td></tr>`).join('');
    } catch (err) {
      $('wi-sum').textContent = '';
      showErr('wi-err', err);
    }
  });

  // ---- start -------------------------------------------------------------------

  api('GET', 'api/names').then((m) => {
    names = new Map(Object.entries(m));
    if (data) renderRules();
  }).catch(() => {});

  async function refresh() {
    status = await api('GET', 'api/status');
    renderState();
    if (status.configured) {
      await loadHistory().catch(() => {});
      await loadRules();
    }
  }

  api('GET', 'api/status').then(async (s) => {
    status = s;
    renderState();
    $('main').hidden = false;
    if (s.configured) {
      await loadHistory().catch(() => {});
      await loadRules();
    }
  }).catch(() => { $('na').hidden = false; });
})();
