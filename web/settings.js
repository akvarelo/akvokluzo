// Settings page: the firewall connection (API key, network, NetFlow
// exporter) and syslog. The layout (section list, search) comes from kit.js.
(() => {
  'use strict';

  const { $, esc, ago, api, toast, showErr } = Kit;

  let status = null;

  function renderState() {
    const s = status;
    const parts = [];
    if (s.configured) parts.push(`Connected to ${s.firewall.group ? s.firewall.group + ' / ' : ''}${s.firewall.name}`);
    else parts.push('Not connected yet.');
    if (s.syncing) parts.push('syncing…');
    else if (s.last_sync) parts.push(`synced ${ago(s.last_sync)}`);
    if (s.last_error) parts.push(`error: ${s.last_error}`);
    $('fw-state').textContent = parts.join(' · ');
    $('key').placeholder = s.key_set ? 'stored; paste a new one to replace it' : 'paste the key';
    // Without a flow table there is no NetFlow exporter to pick.
    $('exp-label').hidden = !s.netflow;
    $('exp-hint').hidden = !s.netflow;
  }

  function fillFirewalls(list) {
    const cur = status.firewall?.id;
    $('fw-pick').innerHTML = list.map((f, i) =>
      `<option value="${i}"${f.id === cur ? ' selected' : ''}>${esc(f.group ? f.group + ' / ' : '')}${esc(f.name)}</option>`).join('');
    $('fw-pick')._list = list;
  }
  async function loadExporters() {
    try {
      const list = await api('GET', 'api/exporters');
      const names = new Set(list.map((e) => e.name));
      if (status.exporter && !names.has(status.exporter)) list.push({ name: status.exporter, addr: '', flows: 0 });
      $('exp-pick').innerHTML = '<option value="">none</option>' + list.map((e) =>
        `<option value="${esc(e.name)}"${e.name === status.exporter ? ' selected' : ''}>${esc(e.name)}${e.addr ? ' (' + esc(e.addr) + ')' : ''}</option>`).join('');
    } catch (_) { /* ClickHouse not there: keep "none" */ }
  }

  $('f-key').addEventListener('submit', async (ev) => {
    ev.preventDefault();
    showErr('cfg-err');
    try {
      const list = await api('POST', 'api/check', { api_key: $('key').value.trim() });
      if (!list.length) throw new Error('The key reaches no network with an MX.');
      fillFirewalls(list);
      toast(`${list.length} network(s) with an MX`);
    } catch (err) { showErr('cfg-err', err); }
  });
  $('f-cfg').addEventListener('submit', async (ev) => {
    ev.preventDefault();
    showErr('cfg-err');
    const list = $('fw-pick')._list || [];
    const fw = list[+$('fw-pick').value] || status.firewall;
    if (!fw || !fw.id) { showErr('cfg-err', new Error('Load the networks first.')); return; }
    try {
      await api('PUT', 'api/config', { api_key: $('key').value.trim(), firewall: fw, exporter: $('exp-pick').value });
      $('key').value = '';
      toast('Saved; syncing the rules');
      setTimeout(async () => { status = await api('GET', 'api/status'); renderState(); }, 2500);
    } catch (err) { showErr('cfg-err', err); }
  });

  api('GET', 'api/status').then((s) => {
    status = s;
    renderState();
    if (s.configured) fillFirewalls([s.firewall]);
    loadExporters();
    $('main').hidden = false;
    Kit.settings();
  }).catch(() => { $('na').hidden = false; });
})();
