// Syslog page: searches the stored log lines (/api/log).
(() => {
  'use strict';

  const { $, esc, num, api, showErr } = Kit;
  const { who, svc, act } = Conns;
  const form = $('f-log');
  const fields = ['window', 'src', 'dst', 'port', 'proto', 'action', 'direction', 'text'];

  let pattern = '';      // rule text to filter by, from a link
  let lines = [];
  let total = 0;
  let query = null;      // of the lines shown; older ones follow it
  let run = 0;           // the latest search; answers of older ones are dropped
  let rules = new Map(); // ref -> rule
  const open = new Set(); // lines whose raw text is shown

  const ruleName = (ref) => {
    const r = rules.get(ref);
    if (!r) return ref ? esc(ref) : '<span class="muted">none</span>';
    const where = { outbound: '', inbound: 'inbound ', forward: 'NAT ', service: 'firewall ' }[r.kind] ?? '';
    return `<span title="${esc(r.comment)}">${where}${r.default ? 'default' : '#' + r.position}</span>`;
  };

  function render() {
    const raw = $('log-raw').checked;
    $('log-body').innerHTML = lines.map((l, i) => {
      const text = l.message || 'Stored without its raw text (before this version).';
      return `<tr class="fw-row" data-i="${i}" title="Click for the raw line">
        <td class="fw-time">${esc(new Date(l.time).toLocaleString())}</td><td>${act(l.action)}</td><td>${esc(l.direction)}</td>
        <td>${who(l.src)}</td><td class="num">${l.sport || ''}</td><td>${who(l.dst)}</td><td>${svc(l)}</td>
        <td>${ruleName(l.ref)}</td><td><code>${esc(l.pattern)}</code></td></tr>
        ${raw || open.has(i) ? `<tr class="fw-detail"><td colspan="9"><code class="fw-raw">${esc(text)}</code></td></tr>` : ''}`;
    }).join('') || '<tr><td colspan="9" class="muted">No lines match.</td></tr>';
    $('log-state').textContent = `${num(lines.length)} of ${num(total)} lines`;
    $('log-more').hidden = lines.length >= total || lines.length > 10000;
  }

  async function search() {
    const id = ++run;
    showErr('log-err');
    const q = new URLSearchParams();
    for (const f of fields) {
      let v = form.elements[f].value.trim();
      if (f === 'src' || f === 'dst') v = Conns.address(v);
      if (v) q.set(f, v);
    }
    if (pattern) q.set('pattern', pattern);
    history.replaceState(null, '', '?' + q);
    $('log-pattern').hidden = !pattern;
    $('log-pattern').querySelector('code').textContent = pattern;
    $('log-state').textContent = 'searching …';
    try {
      const a = await api('GET', 'api/log?' + q);
      if (id !== run) return;
      lines = a.lines; total = a.total;
      q.set('to', a.to);
      query = q;
      open.clear();
      render();
    } catch (err) {
      if (id !== run) return;
      $('log-state').textContent = '';
      showErr('log-err', err);
    }
  }

  $('log-more').addEventListener('click', async () => {
    const id = run;
    $('log-more').disabled = true;
    try {
      const a = await api('GET', `api/log?${query}&offset=${lines.length}`);
      if (id === run) { lines = lines.concat(a.lines); render(); }
    } catch (err) { showErr('log-err', err); }
    $('log-more').disabled = false;
  });
  form.addEventListener('submit', (ev) => { ev.preventDefault(); search(); });
  form.addEventListener('change', (ev) => { if (ev.target.tagName === 'SELECT') search(); });
  $('log-reset').addEventListener('click', () => { form.reset(); pattern = ''; search(); });
  $('log-pattern').querySelector('button').addEventListener('click', () => { pattern = ''; search(); });
  $('log-raw').addEventListener('change', render);
  $('log-body').addEventListener('click', (ev) => {
    const tr = ev.target.closest('tr[data-i]');
    if (!tr || getSelection().toString()) return; // selecting text is no click
    const i = +tr.dataset.i;
    if (!open.delete(i)) open.add(i);
    render();
  });

  // ---- start -----------------------------------------------------------------

  const given = new URLSearchParams(location.search);
  for (const f of fields) if (given.has(f)) form.elements[f].value = given.get(f);
  pattern = given.get('pattern') || '';
  api('GET', 'api/ruleset').then((list) => {
    rules = new Map(list.map((r) => [r.ref, r]));
    if (lines.length) render();
  }).catch(() => {});
  Conns.load.then(() => {
    $('log-names').innerHTML = [...Conns.names().values()].map((n) => `<option value="${esc(n)}">`).join('');
    search();
  });
})();
