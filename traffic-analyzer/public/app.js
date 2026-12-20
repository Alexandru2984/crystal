(function () {
  'use strict';
  const C = window.CrystalCore;
  const $ = id => document.getElementById(id);
  const CAPACITY = 1000;
  const state = {access: [], threats: [], errors: [], pending: [], paused: false, replay: false, snapshot: [], cursor: 0, dropped: false, defcon: 5, dirty: true, rps: 0, bytes: 0, peak: 0, filters: {query: '', chip: '', score: 0, minutes: 0}, alerts: []};
  let socket, retryTimer, replayTimer, attempts = 0, expired = false, audio, lastSound = 0, modalRequest = 0;
  let overviewBusy = false;
  const baseTitle = document.title;
  const tabOrder = ['tab-charts', 'tab-stream', 'tab-security', 'tab-incidents', 'tab-analytics', 'tab-workspace', 'tab-access', 'tab-errors'];
  let incidentWorkspace = null;
  let accessCenter = null;
  let ux = null;
  let ruleCatalog = [];
  let trendRange = 'retained';
  let trendBusy = false;
  const cooldowns = new Map();
  const history = Array(60).fill(0);
  const storage = {
    get(key, fallback) { try { const raw = localStorage.getItem('crystal_' + key); return raw && raw.length < 16384 ? JSON.parse(raw) : fallback; } catch { return fallback; } },
    set(key, value) { try { localStorage.setItem('crystal_' + key, JSON.stringify(value)); } catch { toast('Browser storage is unavailable; changes last for this visit.'); } }
  };
  let theme = storage.get('theme_v3', 'nordic');
  let sound = storage.get('sound_v3', false) === true;
  let desktopAlerts = storage.get('desktop_alerts', false) === true;
  let views = storage.get('views', []);
  views = Array.isArray(views) ? views.filter(v => v && typeof v.name === 'string' && v.filters && typeof v.filters === 'object').slice(0, 12) : [];
  let watchlist = storage.get('watchlist', []);
  watchlist = Array.isArray(watchlist) ? watchlist.filter(ip => typeof ip === 'string' && /^[\da-f:.]{3,45}$/i.test(ip)).slice(0, 32) : [];
  let rules = storage.get('rules', {enabled: true, score: 90, errors: 20, rps: 25});
  if (!rules || typeof rules !== 'object') rules = {};
  rules = {enabled: rules.enabled !== false, score: Math.min(100, Math.max(60, Number(rules.score) || 90)), errors: Math.min(100, Math.max(1, Number(rules.errors) || 20)), rps: Math.min(10000, Math.max(1, Number(rules.rps) || 25))};

  function node(tag, text, className) { const el = document.createElement(tag); if (text !== undefined) el.textContent = String(text); if (className) el.className = className; return el; }
  function set(id, value) { $(id).textContent = String(value); }
  function bytes(value) { if (!value) return '0 B'; const i = Math.min(3, Math.max(0, Math.floor(Math.log(value) / Math.log(1024)))); return (value / 1024 ** i).toFixed(i ? 1 : 0) + ' ' + ['B','KB','MB','GB'][i]; }
  function toast(message) { set('toast', message); $('toast').hidden = false; clearTimeout(toast.timer); toast.timer = setTimeout(() => { $('toast').hidden = true; }, 4500); }
  function announceError(message) { toast(message); }
  async function copy(text) { try { await navigator.clipboard.writeText(text); toast('Copied to clipboard.'); } catch { toast('Clipboard unavailable. Select the text to copy it.'); } }
  function download(content, name, type) { const url = URL.createObjectURL(new Blob([content], {type})); const link = node('a'); link.href = url; link.download = name; document.body.append(link); link.click(); link.remove(); setTimeout(() => URL.revokeObjectURL(url), 1000); }
  function sessionExpired() { if (expired) return; expired = true; clearTimeout(retryTimer); socket?.close(); state.access.length = 0; state.threats.length = 0; state.errors.length = 0; window.location.replace('/login'); }
  async function api(path, text = false) { const response = await fetch(path, {cache: 'no-store', credentials: 'same-origin'}); if (response.status === 401) { sessionExpired(); throw new Error('Session expired'); } if (!response.ok) throw new Error(response.status === 404 ? 'Profile is no longer retained.' : 'Server request failed (' + response.status + ').'); return text ? response.text() : response.json(); }
  async function post(path) { const response = await fetch(path, {method: 'POST', cache: 'no-store', credentials: 'same-origin'}); if (response.status === 401) { sessionExpired(); throw new Error('Session expired'); } if (!response.ok) { let msg = 'Server request failed (' + response.status + ').'; try { const data = await response.json(); if (data && data.error) msg = data.error; } catch {} throw new Error(msg); } return response.json(); }
  function beep(critical = false) {
    if (!sound || Date.now() - lastSound < 1000) return;
    try { lastSound = Date.now(); audio ||= new (window.AudioContext || window.webkitAudioContext)(); if (audio.state === 'suspended') return; const osc = audio.createOscillator(), gain = audio.createGain(); osc.frequency.value = critical ? 660 : 320; gain.gain.setValueAtTime(0.06, audio.currentTime); gain.gain.exponentialRampToValueAtTime(0.001, audio.currentTime + 0.2); osc.connect(gain); gain.connect(audio.destination); osc.start(); osc.stop(audio.currentTime + 0.2); } catch { /* Audio is optional. */ }
  }

  Chart.defaults.color = '#aab9ce';
  Chart.defaults.borderColor = 'rgba(255,255,255,.07)';
  Chart.defaults.font.family = 'system-ui, sans-serif';
  const options = {responsive: true, maintainAspectRatio: false, animation: false, plugins: {legend: {display: false}}};
  const trafficChart = new Chart($('trafficChart'), {type: 'line', data: {labels: Array.from({length: 60}, (_, i) => String(i - 59) + 's'), datasets: [{label: 'Live requests / second', data: history, borderColor: '#38bdf8', backgroundColor: 'rgba(56,189,248,.09)', borderWidth: 2, pointRadius: 0, fill: true, tension: .3}]}, options: {...options, scales: {y: {beginAtZero: true, ticks: {precision: 0}}, x: {ticks: {maxTicksLimit: 6}, grid: {display: false}}}}});
  const statusChart = new Chart($('statusChart'), {type: 'doughnut', data: {labels: ['2xx','3xx','4xx','5xx'], datasets: [{data: [0,0,0,0], backgroundColor: ['#34d399','#818cf8','#fbbf24','#fb7185'], borderWidth: 0}]}, options: {...options, cutout: '72%', plugins: {legend: {position: 'bottom', labels: {boxWidth: 10, padding: 18}}}}});
  const methodChart = new Chart($('methodChart'), {type: 'bar', data: {labels: ['GET','POST','PUT','DELETE','HEAD','OTHER'], datasets: [{data: [0,0,0,0,0,0], backgroundColor: '#38bdf8', borderRadius: 4}]}, options: {...options, indexAxis: 'y', scales: {x: {beginAtZero: true, ticks: {precision: 0}}, y: {grid: {display: false}}}}});
  const trendsChart = new Chart($('trendsChart'), {type: 'bar', data: {labels: [], datasets: [
    {label: '2xx', data: [], backgroundColor: '#34d399', stack: 'status', borderRadius: 2},
    {label: '3xx', data: [], backgroundColor: '#818cf8', stack: 'status', borderRadius: 2},
    {label: '4xx', data: [], backgroundColor: '#fbbf24', stack: 'status', borderRadius: 2},
    {label: '5xx', data: [], backgroundColor: '#fb7185', stack: 'status', borderRadius: 2},
    {label: 'Matches', data: [], type: 'line', borderColor: '#f43f5e', backgroundColor: 'rgba(244,63,94,.18)', borderWidth: 2, pointRadius: 1.5, tension: .25, fill: false, yAxisID: 'y'}
  ]}, options: {...options, scales: {x: {stacked: true, ticks: {maxTicksLimit: 10}, grid: {display: false}}, y: {stacked: true, beginAtZero: true, ticks: {precision: 0}}}, plugins: {legend: {display: true, position: 'bottom', labels: {boxWidth: 10, padding: 14}}}}});
  function formatBucketLabel(unixSec, range) {
    const d = new Date(unixSec * 1000);
    if (range === '30d') return d.toLocaleDateString([], {month: 'short', day: 'numeric'});
    if (range === '7d') return d.toLocaleDateString([], {weekday: 'short', hour: '2-digit', hour12: false});
    return d.toLocaleTimeString([], {hour: '2-digit', minute: '2-digit', hour12: false});
  }
  function updateTrendsChart(labels, s2, s3, s4, s5, threats, totals, subtitle, badgeText, persistent) {
    trendsChart.data.labels = labels;
    trendsChart.data.datasets[0].data = s2;
    trendsChart.data.datasets[1].data = s3;
    trendsChart.data.datasets[2].data = s4;
    trendsChart.data.datasets[3].data = s5;
    trendsChart.data.datasets[4].data = threats;
    trendsChart.update('none');
    set('trends-total-req', (totals.requests || 0).toLocaleString());
    set('trends-error-rate', Number(totals.error_rate || 0).toFixed(1) + '%');
    set('trends-bots', (totals.bots || 0).toLocaleString());
    set('trends-threats', (totals.threats || 0).toLocaleString());
    set('trends-bytes', bytes(totals.bytes || 0));
    set('trends-subtitle', subtitle);
    set('trends-storage-badge', badgeText);
    $('trends-storage-badge').className = 'badge ' + (persistent ? 'badge-2xx' : 'badge-4xx');
  }
  function renderRetainedTimeline() {
    const map = new Map();
    const totals = {requests: 0, errors: 0, bots: 0, threats: 0, bytes: 0};
    for (const ev of state.access) {
      const ms = C.timestamp(ev.time);
      if (!ms) continue;
      const min = Math.floor(ms / 60000) * 60;
      const b = map.get(min) || {t: min, s2: 0, s3: 0, s4: 0, s5: 0, threats: 0};
      const cat = Math.floor(ev.status / 100);
      if (cat === 2) b.s2++; else if (cat === 3) b.s3++; else if (cat === 4) { b.s4++; totals.errors++; } else if (cat === 5) { b.s5++; totals.errors++; }
      if (ev.threat_score > 0) { b.threats++; totals.threats++; }
      if (ev.is_bot) totals.bots++;
      totals.requests++; totals.bytes += Number(ev.bytes) || 0;
      map.set(min, b);
    }
    const items = [...map.values()].sort((a, b) => a.t - b.t).slice(-60);
    totals.error_rate = totals.requests ? (totals.errors * 100 / totals.requests) : 0;
    updateTrendsChart(
      items.map(b => formatBucketLabel(b.t, '1h')),
      items.map(b => b.s2), items.map(b => b.s3), items.map(b => b.s4), items.map(b => b.s5), items.map(b => b.threats),
      totals, 'Per-minute status breakdown (retained sample, last 60 active minutes)', 'Retained sample', false
    );
  }
  async function loadTrends(range = trendRange) {
    trendRange = range;
    document.querySelectorAll('.trend-range-btn').forEach(btn => {
      const active = btn.dataset.range === range;
      btn.classList.toggle('active', active);
      btn.setAttribute('aria-pressed', String(active));
    });
    if (range === 'retained') return renderRetainedTimeline();
    if (trendBusy || expired) return;
    trendBusy = true;
    try {
      const data = await api('/api/trends?range=' + encodeURIComponent(range));
      const buckets = data.buckets || [];
      const labels = {
        '1h': 'Last 60 minutes (1-minute buckets)',
        '24h': 'Last 24 hours (15-minute buckets)',
        '7d': 'Last 7 days (hourly buckets)',
        '30d': 'Last 30 days (daily UTC buckets)'
      };
      updateTrendsChart(
        buckets.map(b => formatBucketLabel(b.t, range)),
        buckets.map(b => b.s2xx), buckets.map(b => b.s3xx), buckets.map(b => b.s4xx), buckets.map(b => b.s5xx), buckets.map(b => b.threats),
        data.totals || {}, labels[range] + ' · Aggregate counters only', data.persistent ? 'Persisted (0600)' : 'Memory only', Boolean(data.persistent)
      );
    } catch (err) {
      set('trends-subtitle', err.message || 'Could not load trends.');
    } finally {
      trendBusy = false;
    }
  }
  document.querySelectorAll('.trend-range-btn').forEach(btn => btn.addEventListener('click', () => loadTrends(btn.dataset.range)));
  function applyTheme(value) {
    theme = ['cyberpunk','matrix','nordic','daylight','auto'].includes(value) ? value : 'nordic';
    const resolved = theme === 'auto' ? (matchMedia('(prefers-color-scheme: light)').matches ? 'daylight' : 'nordic') : theme;
    document.documentElement.dataset.theme = resolved;
    $('theme-selector').value = theme;
    storage.set('theme_v3', theme);
    const isLight = resolved === 'daylight';
    const textColor = isLight ? '#475569' : '#aab9ce';
    const gridColor = isLight ? 'rgba(15,23,42,.10)' : 'rgba(255,255,255,.07)';
    Chart.defaults.color = textColor;
    Chart.defaults.borderColor = gridColor;
    const accent = resolved === 'matrix' ? '#4ade80' : resolved === 'cyberpunk' ? '#a78bfa' : resolved === 'daylight' ? '#2563eb' : '#38bdf8';
    trafficChart.data.datasets[0].borderColor = accent;
    [trafficChart, statusChart, methodChart, trendsChart].forEach(ch => {
      if (ch.options.scales) Object.values(ch.options.scales).forEach(s => { if (s.ticks) s.ticks.color = textColor; if (s.grid) s.grid.color = gridColor; });
      if (ch.options.plugins?.legend?.labels) ch.options.plugins.legend.labels.color = textColor;
      ch.update('none');
    });
  }
  applyTheme(theme);
  matchMedia('(prefers-color-scheme: light)').addEventListener('change', () => { if (theme === 'auto') applyTheme('auto'); });
  $('theme-selector').addEventListener('change', e => applyTheme(e.target.value));
  function soundUI() { $('icon-sound-on').hidden = !sound; $('icon-sound-off').hidden = sound; $('btn-sound').setAttribute('aria-pressed', String(sound)); $('btn-sound').title = sound ? 'Mute alerts' : 'Enable alert sounds'; }
  soundUI();
  $('btn-sound').addEventListener('click', async () => { sound = !sound; storage.set('sound_v3', sound); soundUI(); if (sound) { try { audio ||= new (window.AudioContext || window.webkitAudioContext)(); await audio.resume(); beep(); } catch { toast('Audio is unavailable in this browser.'); } } });

  function defcon(level, count) {
    state.defcon = Math.min(5, Math.max(1, Number(level) || 5));
    const labels = {5: 'QUIET', 4: 'GUARDED', 3: 'ELEVATED', 2: 'HIGH', 1: 'CRITICAL'};
    $('defcon-pill').className = 'defcon-badge defcon-' + state.defcon;
    set('defcon-text', 'DEFCON ' + state.defcon + ' · ' + labels[state.defcon]);
    $('defcon-banner').className = 'defcon-banner defcon-bg-' + state.defcon;
    set('defcon-large-text', 'DEFCON ' + state.defcon);
    set('defcon-desc', state.defcon === 5 ? 'No heuristic matches in the last 60 seconds' : 'Heuristic matches need review · Detection does not confirm a successful attack');
    set('threats-1m', count ?? 0);
  }
  function connectionUI() {
    const connected = socket?.readyState === WebSocket.OPEN;
    $('connection-dot').className = 'status-dot ' + (state.paused || state.replay ? 'paused' : connected ? '' : 'offline');
    set('connection-text', state.replay ? 'Replaying' : state.paused ? 'Paused' : connected ? 'Live' : attempts ? 'Reconnecting…' : 'Connecting…');
    $('icon-pause').hidden = state.paused; $('icon-play').hidden = !state.paused; set('label-pause', state.paused ? 'Resume' : 'Pause'); $('btn-pause').setAttribute('aria-pressed', String(state.paused));
  }
  function connect() {
    clearTimeout(retryTimer);
    socket = new WebSocket((location.protocol === 'https:' ? 'wss://' : 'ws://') + location.host + '/live');
    connectionUI();
    socket.onopen = () => { attempts = 0; connectionUI(); };
    socket.onmessage = event => { try { incoming(JSON.parse(event.data)); } catch { announceError('A telemetry message could not be read.'); } };
    socket.onerror = () => { set('connection-text', 'Connection interrupted'); };
    socket.onclose = async event => {
      if (expired) return;
      if (event.code === 4001) return sessionExpired();
      attempts++; connectionUI();
      if (attempts === 1) { try { await api('/api/overview'); } catch { /* reconnect handles transient failures */ } }
      retryTimer = setTimeout(connect, Math.min(15000, 1000 * 1.6 ** attempts) + Math.random() * 300);
    };
  }
  function incoming(data) {
    if (data.type === 'heartbeat') {
      set('viewers-count', data.viewers ?? 0); defcon(data.defcon, data.threats_last_min);
      if (socket.readyState === WebSocket.OPEN) socket.send('pong');
      return;
    }
    if (data.type === 'init') {
      clearInterval(replayTimer);
      state.replay = false; state.paused = false; state.snapshot = []; state.pending = []; state.dropped = false;
      // The server snapshot replaces retained data, including after reconnect.
      state.access = (data.access_history || []).slice(-CAPACITY).reverse();
      state.threats = (data.threat_history || []).slice(-200).reverse();
      state.errors = (data.error_history || []).slice(-100).reverse();
      state.rps = 0; state.bytes = 0; history.fill(0);
      set('label-replay', 'Replay'); $('tm-slider').value = '100'; set('tm-status', 'Live stream');
      set('viewers-count', data.viewers ?? 0); defcon(data.defcon, data.threats_last_min);
      connectionUI(); state.dirty = true; render(); renderMetrics(); refreshOverview(); return;
    }
    if (!['access','threat','error'].includes(data.type)) return;
    if (state.paused || state.replay) {
      if (state.pending.length < 2000) state.pending.push(data);
      else state.dropped = true;
      set('tm-status', (state.replay ? 'Replay' : 'Paused') + ' · ' + state.pending.length + (state.dropped ? '+ queued; resume to resync' : ' queued'));
      return;
    }
    ingest(data);
  }
  function ingest(data, alert = true) {
    const key = data.type === 'access' ? 'access' : data.type === 'threat' ? 'threats' : 'errors';
    state[key].unshift(data); state[key].length = Math.min(state[key].length, key === 'access' ? CAPACITY : key === 'threats' ? 200 : 100);
    if (key === 'access') {
      if (alert) { state.rps++; state.bytes += Number(data.bytes) || 0; }
      if (alert && rules.enabled) {
        if (data.threat_score >= rules.score) addAlert('score', 'High-score signature', data.ip + ' · ' + data.threat_tag + ' · score ' + data.threat_score, data.ip);
        if (watchlist.includes(data.ip)) addAlert('watch:' + data.ip, 'Watchlist activity', data.ip + ' requested ' + data.path, data.ip);
      }
    }
    state.dirty = true;
  }
  function visibleEvents() { return state.access.filter(event => C.matches(event, state.filters)); }
  function ipButton(ip) { const button = node('button', ip, 'ip-clickable'); button.type = 'button'; button.dataset.ip = ip; button.title = 'Inspect ' + ip; return button; }
  function cell(tr, value, className) { const td = node('td', undefined, className); td.append(value instanceof Node ? value : document.createTextNode(String(value ?? '—'))); tr.append(td); return td; }
  function timeLabel(value) { const date = C.timestamp(value); return date ? new Date(date).toLocaleTimeString([], {hour12: false}) : value || '—'; }
  function badge(text, className) { return node('span', text, 'badge ' + className); }
  function requestRow(event) {
    const row = node('tr', undefined, 'stream-row-clickable');
    cell(row, timeLabel(event.time), 'time-cell');
    cell(row, badge(event.method, 'badge-' + (['GET','POST','PUT','DELETE','HEAD'].includes(event.method) ? event.method.toLowerCase() : 'other')));
    cell(row, badge(event.status, 'badge-' + Math.floor(event.status / 100) + 'xx'));
    const pathBtn = node('button', event.path, 'endpoint-button row-detail-trigger');
    pathBtn.type = 'button';
    pathBtn.title = 'Inspect request details: ' + event.path;
    pathBtn.addEventListener('click', () => ux?.openRequestDetail(event));
    cell(row, pathBtn, 'path-cell');
    cell(row, ipButton(event.ip));
    cell(row, bytes(event.bytes));
    cell(row, badge(event.threat_score ? event.threat_tag : event.is_bot ? 'BOT' : 'USER', event.threat_score ? 'badge-threat-flag' : event.is_bot ? 'badge-bot' : 'badge-user'));
    row.addEventListener('click', ev => { if (!ev.target.closest('button, a')) ux?.openRequestDetail(event); });
    return row;
  }
  function emptyTable(target, columns, message) { const row = node('tr'); const td = cell(row, message, 'empty-state'); td.colSpan = columns; target.append(row); }
  function renderStream(events) { const tbody = $('stream-tbody'); tbody.replaceChildren(); const list = events || visibleEvents(); list.slice(0, 200).forEach(event => tbody.append(requestRow(event))); if (!list.length) emptyTable(tbody, 7, state.access.length ? 'No requests match this view. Clear a filter to widen your search.' : 'Waiting for log events. Check source health in Investigate.'); set('stream-count', Math.min(200, list.length) + ' of ' + list.length); if ($('chk-autoscroll').checked) tbody.parentElement.parentElement.scrollTop = 0; }
  function rank(map, id, isIp = false) { const target = $(id); target.replaceChildren(); const entries = [...map.entries()].sort((a,b) => b[1] - a[1]).slice(0, 10); if (!entries.length) { target.append(node('p', 'No matching telemetry yet.', 'empty-state')); return; } entries.forEach(([key, count]) => { const item = node('div', undefined, 'rank-item'); const line = node('div', undefined, 'rank-row'); const label = isIp ? ipButton(key) : node('span', key, 'rank-key'); label.title = key; line.append(label, node('span', count.toLocaleString(), 'rank-val')); const track = node('div', undefined, 'rank-bar-bg'), fill = node('div', undefined, 'rank-bar-fill'); fill.style.width = Math.round(count / entries[0][1] * 100) + '%'; track.append(fill); item.append(line, track); target.append(item); }); }
  function renderSecurity() {
    const tbody = $('threat-tbody'); tbody.replaceChildren();
    state.threats.slice(0, 100).forEach(event => { const row = node('tr'); cell(row, timeLabel(event.time), 'time-cell'); cell(row, badge(event.score, event.score >= 80 ? 'score-high' : 'score-med')); cell(row, badge(event.tag, 'badge-threat-flag')); cell(row, ipButton(event.ip)); cell(row, event.method + ' ' + event.path, 'path-cell'); cell(row, event.reason); tbody.append(row); });
    if (!state.threats.length) emptyTable(tbody, 6, 'No heuristic matches in the retained threat buffer.');
    rank(C.summary(state.access).attackers, 'top-attackers-list', true);
    renderRulesCatalog();
  }
  async function loadRulesCatalog() {
    if (ruleCatalog.length || expired) return;
    try { const data = await api('/api/rules'); if (Array.isArray(data.rules)) { ruleCatalog = data.rules; renderRulesCatalog(); } } catch { /* non-fatal */ }
  }
  function renderRulesCatalog() {
    const target = $('rules-catalog-list');
    if (!target) return;
    target.replaceChildren();
    const counts = new Map();
    for (const ev of state.access) if (ev.threat_tag) counts.set(ev.threat_tag, (counts.get(ev.threat_tag) || 0) + 1);
    set('rules-count-label', ruleCatalog.length ? ruleCatalog.length + ' active rules' : 'Loading rules…');
    ruleCatalog.forEach(rule => {
      const btn = node('button', undefined, 'rule-card');
      btn.type = 'button';
      const hits = counts.get(rule.tag) || 0;
      const head = node('div', undefined, 'rule-card-head');
      head.append(node('strong', rule.tag), badge(rule.score + ' · ' + rule.category, rule.score >= 90 ? 'score-high' : rule.score >= 70 ? 'score-med' : 'badge-4xx'));
      const meta = node('div', undefined, 'rule-card-meta');
      meta.append(node('span', hits + (hits === 1 ? ' match' : ' matches'), hits ? 'rule-hits active' : 'rule-hits'), node('span', rule.severity, 'incident-severity severity-' + rule.severity));
      btn.append(head, node('p', rule.description, 'rule-card-desc'), meta);
      btn.addEventListener('click', () => { state.filters.query = 'tag:"' + rule.tag + '"'; syncFilters(); activateTab('tab-stream'); });
      target.append(btn);
    });
  }
  function renderErrors() { const target = $('error-log-list'); target.replaceChildren(); state.errors.slice(0, 50).forEach(event => { const item = node('article', undefined, 'error-log-item'); item.append(node('div', [event.time, event.level, event.server, event.client].filter(Boolean).join(' · '), 'error-meta'), node('p', event.message, 'error-message')); target.append(item); }); if (!state.errors.length) target.append(node('p', 'No server errors in the retained buffer.', 'empty-state')); }
  function render() {
    state.dirty = false;
    const active = document.querySelector('.tab-content.active')?.id;
    if (active === 'tab-stream' && !state.replay) renderStream(state.paused && state.snapshot.length ? state.snapshot.slice(state.cursor).filter(e => C.matches(e, state.filters)) : undefined);
    if (active === 'tab-security') renderSecurity();
    if (active === 'tab-errors') renderErrors();
    if (active === 'tab-analytics') { const stats = C.summary(visibleEvents()); rank(stats.ips, 'top-ips-list', true); rank(stats.endpoints, 'top-endpoints-list'); rank(stats.agents, 'top-ua-list'); rank(stats.referrers, 'top-referrers-list'); rank(stats.browsers, 'top-browsers-list'); rank(stats.oses, 'top-os-list'); rank(stats.clientTypes, 'top-client-types-list'); }
    if (active === 'tab-workspace') renderWorkspace();
    incidentWorkspace?.render(active === 'tab-incidents');
    set('buf-size', state.access.length); set('error-badge', state.errors.length); set('threat-tab-badge', state.threats.length); set('matched-count', visibleEvents().length + ' / ' + state.access.length + ' requests match');
  }
  function renderMetrics() {
    const stats = C.summary(state.access);
    set('total-requests', stats.requests.toLocaleString()); set('total-errors', stats.errors.toLocaleString()); set('error-rate', (stats.requests ? stats.errors / stats.requests * 100 : 0).toFixed(1) + '%'); set('bandwidth-total', bytes(stats.bytes)); set('unique-ips', stats.ips.size); set('bot-count', stats.bots); set('bot-pct', (stats.requests ? stats.bots / stats.requests * 100 : 0).toFixed(0) + '%'); set('threat-counter', stats.threats); set('threat-types-count', stats.tags.size); set('attackers-total', stats.attackers.size);
    statusChart.data.datasets[0].data = stats.statuses; methodChart.data.datasets[0].data = stats.methods;
    statusChart.update('none'); methodChart.update('none');
    if (trendRange === 'retained') renderRetainedTimeline();
  }
  function syncHash() {
    const active = document.querySelector('.tab-content.active')?.id || 'tab-charts';
    const params = new URLSearchParams();
    params.set('tab', active);
    if (state.filters.query) params.set('q', state.filters.query);
    if (state.filters.chip) params.set('chip', state.filters.chip);
    if (state.filters.score) params.set('score', String(state.filters.score));
    if (state.filters.minutes) params.set('min', String(state.filters.minutes));
    const next = '#' + params.toString();
    if (location.hash !== next) window.history.replaceState(null, '', next);
  }
  function applyHash() {
    const params = new URLSearchParams(location.hash.replace(/^#/, ''));
    const tab = params.get('tab');
    state.filters = {
      query: (params.get('q') || '').slice(0, 512),
      chip: ['','threat','error','bot','POST','200'].includes(params.get('chip') || '') ? (params.get('chip') || '') : '',
      score: [0, 60, 75, 90].includes(Number(params.get('score'))) ? Number(params.get('score')) : 0,
      minutes: [0, 5, 15, 60].includes(Number(params.get('min'))) ? Number(params.get('min')) : 0
    };
    syncFilters(false);
    return tabOrder.includes(tab) ? tab : 'tab-charts';
  }
  function activateTab(id, focus = false) { document.querySelector('.app-wrapper').dataset.activeTab = id; document.querySelectorAll('.tab-btn').forEach(button => { const active = button.dataset.tab === id; button.classList.toggle('active', active); button.setAttribute('aria-selected', String(active)); button.tabIndex = active ? 0 : -1; if (active && focus) button.focus(); }); document.querySelectorAll('.tab-content').forEach(panel => panel.classList.toggle('active', panel.id === id)); if (id === 'tab-access') accessCenter?.load(); if (id === 'tab-security') loadRulesCatalog(); if (id === 'tab-charts' && trendRange !== 'retained') loadTrends(trendRange); render(); [trafficChart, statusChart, methodChart, trendsChart].forEach(chart => chart.resize()); syncHash(); }
  document.querySelectorAll('.tab-btn').forEach(button => button.addEventListener('click', () => activateTab(button.dataset.tab)));
  $('tabs').addEventListener('keydown', event => { const buttons = [...document.querySelectorAll('.tab-btn')], index = buttons.indexOf(document.activeElement); if (index < 0) return; let next = index; if (event.key === 'ArrowRight') next = (index + 1) % buttons.length; else if (event.key === 'ArrowLeft') next = (index - 1 + buttons.length) % buttons.length; else if (event.key === 'Home') next = 0; else if (event.key === 'End') next = buttons.length - 1; else return; event.preventDefault(); activateTab(buttons[next].dataset.tab, true); });

  function syncFilters(updateHash = true) { $('filter-input').value = state.filters.query; $('filter-score').value = state.filters.score; $('filter-time').value = state.filters.minutes; $('filter-clear').hidden = !state.filters.query; document.querySelectorAll('.chip').forEach(chip => { const active = chip.dataset.filter === state.filters.chip; chip.classList.toggle('active', active); chip.setAttribute('aria-pressed', String(active)); }); state.dirty = true; render(); if (updateHash) syncHash(); }
  $('filter-input').addEventListener('input', event => { state.filters.query = event.target.value.slice(0, 512); $('filter-clear').hidden = !state.filters.query; state.dirty = true; syncHash(); });
  $('filter-clear').addEventListener('click', () => { state.filters.query = ''; syncFilters(); $('filter-input').focus(); });
  $('filter-score').addEventListener('change', event => { state.filters.score = Number(event.target.value); state.dirty = true; syncHash(); });
  $('filter-time').addEventListener('change', event => { state.filters.minutes = Number(event.target.value); state.dirty = true; syncHash(); });
  document.querySelectorAll('.chip').forEach(chip => chip.addEventListener('click', () => { state.filters.chip = chip.dataset.filter; syncFilters(); }));
  $('reset-filters').addEventListener('click', () => { state.filters = {query: '', chip: '', score: 0, minutes: 0}; syncFilters(); });
  function renderViews() { const select = $('saved-views'); select.replaceChildren(node('option', 'Saved views')); select.firstChild.value = ''; views.forEach((view, index) => { const option = node('option', view.name); option.value = index; select.append(option); }); }
  renderViews();
  $('save-view').addEventListener('click', () => { const name = $('view-name').value.trim().slice(0, 40); if (!name) return toast('Give this view a name first.'); const index = views.findIndex(v => v.name === name); const view = {name, filters: {...state.filters}}; if (index >= 0) views[index] = view; else if (views.length < 12) views.push(view); else return toast('You can save 12 views. Delete one to make room.'); storage.set('views', views); renderViews(); $('saved-views').value = views.findIndex(v => v.name === name); $('view-name').value = ''; toast('View saved in this browser.'); });
  $('saved-views').addEventListener('change', event => { const view = views[Number(event.target.value)]; if (event.target.value === '' || !view) return; state.filters = {query: String(view.filters.query || '').slice(0, 512), chip: String(view.filters.chip || ''), score: Number(view.filters.score) || 0, minutes: Number(view.filters.minutes) || 0}; syncFilters(); });
  $('delete-view').addEventListener('click', () => { const index = $('saved-views').value; if (index === '') return toast('Select a saved view to delete.'); views.splice(Number(index), 1); storage.set('views', views); renderViews(); });

  function resume() {
    clearInterval(replayTimer); state.replay = false; state.paused = false; state.snapshot = []; state.cursor = 0; $('tm-slider').value = '100'; set('tm-status', 'Live stream'); set('label-replay', 'Replay');
    if (state.dropped) { state.pending = []; state.dropped = false; socket?.close(); toast('Refreshing the server snapshot after the pause buffer filled.'); }
    else { const pending = state.pending; state.pending = []; pending.forEach(event => ingest(event, false)); }
    connectionUI(); state.dirty = true; render();
  }
  function pause() { if (state.paused || state.replay) return resume(); state.paused = true; state.snapshot = [...state.access]; state.cursor = 0; set('tm-status', 'Paused · presentation frozen'); connectionUI(); }
  $('btn-pause').addEventListener('click', pause);
  $('return-live').addEventListener('click', resume);
  $('tm-slider').addEventListener('input', event => { if (Number(event.target.value) === 100) return resume(); clearInterval(replayTimer); state.replay = false; set('label-replay', 'Replay'); if (!state.paused) state.snapshot = [...state.access]; state.paused = true; state.cursor = Math.round((100 - Number(event.target.value)) / 100 * Math.max(0, state.snapshot.length - 1)); activateTab('tab-stream'); set('tm-status', state.cursor + ' events back · ' + state.pending.length + ' queued'); connectionUI(); });
  $('btn-replay').addEventListener('click', () => {
    if (state.replay) return resume();
    if (state.access.length < 2) return toast('At least two requests are needed to replay history.');
    clearInterval(replayTimer); state.snapshot = [...state.access]; state.replay = true; state.paused = false; activateTab('tab-stream'); set('label-replay', 'Stop'); set('tm-status', 'Replaying retained requests'); connectionUI();
    const replayEvents = [...state.snapshot].reverse(); let index = 0; const shown = [];
    replayTimer = setInterval(() => { shown.unshift(replayEvents[index++]); renderStream(shown.filter(event => C.matches(event, state.filters))); $('tm-slider').value = Math.round(index / replayEvents.length * 100); if (index >= replayEvents.length) { resume(); toast('Replay complete. Live stream resumed.'); } }, Number($('replay-speed').value));
  });
  $('btn-clear').addEventListener('click', () => { if (!confirm('Clear this browser’s retained view and in-tab incident notes? Server buffers remain available on reconnect.')) return; resume(); state.access = []; state.threats = []; state.errors = []; incidentWorkspace?.clear(); state.rps = 0; state.bytes = 0; state.peak = 0; history.fill(0); state.dirty = true; render(); renderMetrics(); });
  $('btn-export').setAttribute('aria-expanded', 'false');
  $('btn-export').addEventListener('click', () => { const open = $('btn-export').parentElement.classList.toggle('open'); $('btn-export').setAttribute('aria-expanded', String(open)); });
  document.addEventListener('click', event => { if (!event.target.closest('.dropdown')) { $('btn-export').parentElement.classList.remove('open'); $('btn-export').setAttribute('aria-expanded', 'false'); } });
  $('export-json').addEventListener('click', event => { event.preventDefault(); const events = visibleEvents(); download(JSON.stringify({exported_at: new Date().toISOString(), scope: 'Filtered retained request buffer', filters: state.filters, events}, null, 2), 'crystal-filtered-' + Date.now() + '.json', 'application/json'); });
  $('export-csv').addEventListener('click', event => { event.preventDefault(); download(C.csv(visibleEvents()), 'crystal-filtered-' + Date.now() + '.csv', 'text/csv;charset=utf-8'); });

  function focusableElements(modal) {
    const closed = [...modal.querySelectorAll('details:not([open])')];
    return [...modal.querySelectorAll('button:not(:disabled), a[href], input:not(:disabled), select:not(:disabled), textarea:not(:disabled), summary, [tabindex="0"]')]
      .filter(element => element.getClientRects().length > 0 && closed.every(detail => !detail.contains(element) || detail.querySelector(':scope > summary') === element));
  }
  let previousFocus;
  function showModal(id) { previousFocus = document.activeElement; $(id).hidden = false; $(id).setAttribute('aria-hidden', 'false'); document.body.classList.add('dialog-open'); $(id).querySelector('button')?.focus(); }
  function closeModal(id) { $(id).hidden = true; $(id).setAttribute('aria-hidden', 'true'); document.body.classList.remove('dialog-open'); (previousFocus?.isConnected ? previousFocus : document.querySelector('.tab-btn[aria-selected="true"]'))?.focus({preventScroll: true}); }
  let currentIp = '';
  async function inspectIp(ip) {
    currentIp = ip; const request = ++modalRequest;
    set('modal-ip-display', ip); set('modal-threat-score-badge', 'Loading…'); ['modal-total-reqs','modal-err-rate','modal-threat-events','modal-seen-times'].forEach(id => set(id, '—'));
    $('modal-endpoints-list').replaceChildren(node('li', 'Loading profile…')); $('modal-ua-list').replaceChildren();
    $('link-abuseipdb').href = 'https://www.abuseipdb.com/check/' + encodeURIComponent(ip); $('link-ipinfo').href = 'https://ipinfo.io/' + encodeURIComponent(ip); watchButton(); showModal('ip-modal');
    try { const data = await api('/api/ip/' + encodeURIComponent(ip)); if (request !== modalRequest) return; set('modal-threat-score-badge', 'Max score: ' + data.max_threat_score); set('modal-total-reqs', data.total_requests.toLocaleString()); set('modal-err-rate', (data.total_errors / Math.max(1, data.total_requests) * 100).toFixed(1) + '%'); set('modal-threat-events', data.threat_count); set('modal-seen-times', data.first_seen + ' / ' + data.last_seen); $('modal-endpoints-list').replaceChildren(...data.recent_paths.map(path => node('li', path))); $('modal-ua-list').replaceChildren(...data.user_agents.map(agent => node('li', agent))); } catch (error) { if (request !== modalRequest) return; set('modal-threat-score-badge', 'Unavailable'); $('modal-endpoints-list').replaceChildren(node('li', error.message)); }
  }
  document.addEventListener('click', event => { const button = event.target.closest('[data-ip]'); if (button) inspectIp(button.dataset.ip); });
  $('btn-close-ip-modal').addEventListener('click', () => closeModal('ip-modal'));
  $('btn-close-report-modal').addEventListener('click', () => closeModal('report-modal'));
  ['ip-modal','report-modal','incident-modal'].forEach(id => $(id).addEventListener('click', event => { if (event.target === $(id)) closeModal(id); }));
  $('btn-copy-ip').addEventListener('click', () => copy(currentIp));
  $('btn-filter-this-ip').addEventListener('click', () => { state.filters.query = 'ip:' + currentIp; closeModal('ip-modal'); syncFilters(); activateTab('tab-stream'); });
  $('btn-report').addEventListener('click', async () => { set('report-content-text', 'Generating report…'); $('btn-download-report').disabled = true; $('btn-copy-report').disabled = true; showModal('report-modal'); try { set('report-content-text', await api('/api/report', true)); $('btn-download-report').disabled = false; $('btn-copy-report').disabled = false; } catch (error) { set('report-content-text', error.message); } });
  $('btn-copy-report').addEventListener('click', () => copy($('report-content-text').textContent));
  $('btn-download-report').addEventListener('click', () => download($('report-content-text').textContent, 'crystal-incident-' + Date.now() + '.md', 'text/markdown'));
  document.addEventListener('keydown', event => {
    const modal = [...document.querySelectorAll('.modal-backdrop')].find(el => !el.hidden);
    if ((event.ctrlKey || event.metaKey) && event.key.toLowerCase() === 'k') { event.preventDefault(); if (modal) closeModal(modal.id); ux?.openPalette(); return; }
    if (event.key === 'Escape' && modal) { closeModal(modal.id); return; }
    if (event.key === 'Tab' && modal) {
      const focusable = focusableElements(modal);
      const first = focusable[0], last = focusable.at(-1);
      if (event.shiftKey && document.activeElement === first) { event.preventDefault(); last.focus(); }
      else if (!event.shiftKey && document.activeElement === last) { event.preventDefault(); first.focus(); }
      return;
    }
    if (modal || /INPUT|TEXTAREA|SELECT/.test(document.activeElement.tagName) || document.activeElement.isContentEditable) return;
    if (event.key === '?' && !event.ctrlKey && !event.metaKey && !event.altKey) { event.preventDefault(); ux?.openShortcuts(); return; }
    if (/BUTTON|A|SUMMARY/.test(document.activeElement.tagName)) return;
    if (event.ctrlKey || event.altKey || event.metaKey) return;
    if (event.code === 'Space') { event.preventDefault(); pause(); }
    if (event.key === '/') { event.preventDefault(); $('view-controls').open = true; $('filter-input').focus(); }
    if (/^[1-8]$/.test(event.key)) { const targetTab = tabOrder[Number(event.key) - 1]; if (targetTab) { event.preventDefault(); activateTab(targetTab, true); } }
  });

  function watchButton() { const watching = watchlist.includes(currentIp); set('watch-ip', watching ? 'Remove from watchlist' : 'Watch this IP'); $('watch-ip').setAttribute('aria-pressed', String(watching)); }
  $('watch-ip').addEventListener('click', () => { if (watchlist.includes(currentIp)) watchlist = watchlist.filter(ip => ip !== currentIp); else if (watchlist.length < 32) watchlist.push(currentIp); else return toast('Watchlist is limited to 32 IPs.'); storage.set('watchlist', watchlist); watchButton(); renderWatchlist(); });
  function renderWatchlist() { const target = $('watchlist'); target.replaceChildren(); watchlist.forEach(ip => { const item = node('div', undefined, 'watch-item'); const remove = node('button', 'Remove', 'btn btn-sm btn-secondary'); remove.type = 'button'; remove.setAttribute('aria-label', 'Remove ' + ip + ' from watchlist'); remove.addEventListener('click', () => { watchlist = watchlist.filter(value => value !== ip); storage.set('watchlist', watchlist); renderWatchlist(); }); item.append(ipButton(ip), remove); target.append(item); }); if (!watchlist.length) target.append(node('p', 'Inspect an IP and choose “Watch this IP” to follow new activity.', 'empty-state')); }
  renderWatchlist();
  function desktopAlertsUI() { const btn = $('btn-desktop-alerts'); if (!btn) return; const supported = 'Notification' in window; btn.disabled = !supported; const active = supported && desktopAlerts && Notification.permission === 'granted'; btn.textContent = active ? 'Desktop alerts on' : 'Desktop alerts'; btn.setAttribute('aria-pressed', String(active)); }
  desktopAlertsUI();
  $('btn-desktop-alerts')?.addEventListener('click', async () => {
    if (!('Notification' in window)) return toast('Desktop notifications are not supported in this browser.');
    if (desktopAlerts && Notification.permission === 'granted') { desktopAlerts = false; storage.set('desktop_alerts', false); desktopAlertsUI(); return toast('Desktop alerts disabled.'); }
    const permission = await Notification.requestPermission();
    desktopAlerts = permission === 'granted';
    storage.set('desktop_alerts', desktopAlerts);
    desktopAlertsUI();
    toast(desktopAlerts ? 'Desktop alerts enabled for background tab notifications.' : 'Notification permission was denied.');
  });
  function addAlert(key, title, detail, ip) { if (Date.now() - (cooldowns.get(key) || 0) < 60000) return; cooldowns.set(key, Date.now()); if (cooldowns.size > 40) cooldowns.delete(cooldowns.keys().next().value); state.alerts.unshift({title, detail, ip, time: new Date().toLocaleTimeString(), acknowledged: false}); state.alerts.length = Math.min(20, state.alerts.length); renderAlerts(); beep(true); if (desktopAlerts && document.hidden && 'Notification' in window && Notification.permission === 'granted') { try { new Notification('Crystal Traffic: ' + title, {body: detail}); } catch { /* Optional. */ } } }
  function renderAlerts() { const target = $('alert-list'); target.replaceChildren(); const unread = state.alerts.filter(alert => !alert.acknowledged).length; set('alert-count', unread); document.title = unread ? '(' + unread + ') ' + baseTitle : baseTitle; state.alerts.forEach(alert => { const item = node('article', undefined, 'alert-item' + (alert.acknowledged ? ' acknowledged' : '')); const header = node('div', undefined, 'alert-heading'); header.append(node('strong', alert.title), node('time', alert.time)); item.append(header, node('p', alert.detail)); if (alert.ip) item.append(ipButton(alert.ip)); const ack = node('button', alert.acknowledged ? 'Acknowledged' : 'Acknowledge', 'btn btn-sm btn-secondary'); ack.disabled = alert.acknowledged; ack.addEventListener('click', () => { alert.acknowledged = true; renderAlerts(); }); item.append(ack); target.append(item); }); if (!state.alerts.length) target.append(node('p', 'No alerts this visit. Rules evaluate new traffic while this page is open.', 'empty-state')); }
  renderAlerts();
  $('alert-enabled').checked = rules.enabled; $('alert-score').value = rules.score; $('alert-errors').value = rules.errors; $('alert-rps').value = rules.rps;
  $('alert-rules').addEventListener('submit', event => { event.preventDefault(); rules = {enabled: $('alert-enabled').checked, score: Number($('alert-score').value), errors: Number($('alert-errors').value), rps: Number($('alert-rps').value)}; storage.set('rules', rules); toast('Alert rules saved in this browser.'); });
  $('ack-all').addEventListener('click', () => { state.alerts.forEach(alert => { alert.acknowledged = true; }); renderAlerts(); });
  function renderWorkspace() { const events = visibleEvents(), stats = C.summary(events); set('investigation-count', events.length + ' matching requests'); set('investigation-error-rate', (stats.requests ? stats.errors / stats.requests * 100 : 0).toFixed(1) + '%'); set('investigation-bots', stats.bots); set('investigation-threats', stats.threats); const target = $('endpoint-tbody'); target.replaceChildren(); C.endpoints(events).forEach(endpoint => { const row = node('tr'); const button = node('button', endpoint.path, 'endpoint-button'); button.type = 'button'; button.addEventListener('click', () => { state.filters.query = 'endpoint:"' + endpoint.path + '"'; syncFilters(); activateTab('tab-stream'); }); cell(row, button, 'path-cell'); cell(row, endpoint.requests); cell(row, endpoint.errors); cell(row, (endpoint.errors / endpoint.requests * 100).toFixed(1) + '%'); cell(row, endpoint.threats); target.append(row); }); if (!events.length) emptyTable(target, 5, 'No requests match the current filters.'); }
  async function refreshOverview() {
    if (overviewBusy || expired) return;
    overviewBusy = true;
    try { const data = await api('/api/overview'); const ok = data.sources.access.available && data.sources.error.available; set('source-status', ok ? 'Log sources readable' : 'Log source unavailable'); $('source-status').classList.toggle('warning-color', !ok); set('pipeline-health', data.pipeline.parsed_live + ' live records parsed · ' + data.pipeline.rejected_lines + ' rejected'); set('retention-health', data.retention.access + ' / ' + data.retention.access_capacity + ' requests · Memory only'); set('profile-health', data.profiles.total_ips + ' / ' + data.profiles.profile_capacity + ' IP profiles · ' + data.profiles.evicted_profiles + ' evicted'); set('uptime-health', Math.floor(data.uptime_seconds / 60) + ' minutes'); const last = data.pipeline.last_event_at ? new Date(data.pipeline.last_event_at) : null; set('last-event', last ? 'Last ingestion ' + last.toLocaleTimeString() : 'Waiting for the first live log record'); $('last-event').title = 'Ingestion time; seeded history does not count as live traffic.'; set('health-updated', 'Checked ' + new Date().toLocaleTimeString()); } catch (error) { set('source-status', 'Source health unavailable'); set('health-updated', 'Could not refresh source health'); } finally { overviewBusy = false; }
  }
  $('refresh-health').addEventListener('click', refreshOverview);
  setInterval(refreshOverview, 30000);
  setInterval(() => { if (trendRange !== 'retained' && document.querySelector('#tab-charts').classList.contains('active')) loadTrends(trendRange); }, 60000);
  setInterval(() => { if (state.dirty) render(); }, 250);
  setInterval(() => {
    const rps = state.rps, rateBytes = state.bytes; state.rps = 0; state.bytes = 0; state.peak = Math.max(state.peak, rps); set('rps-counter', state.paused || state.replay ? '—' : rps); set('rps-peak', state.peak); set('bandwidth-rate', state.paused || state.replay ? '—' : bytes(rateBytes) + '/s'); if (!state.paused && !state.replay) { history.shift(); history.push(rps); trafficChart.update('none'); } renderMetrics();
    if (rules.enabled && !state.paused && !state.replay && socket?.readyState === WebSocket.OPEN) {
      if (rps >= rules.rps) addAlert('rps', 'Traffic spike', rps + ' requests received in the last second');
      const recent = state.access.filter(event => C.timestamp(event.time) > Date.now() - 60000); const errors = recent.filter(event => event.status >= 400).length;
      if (recent.length >= 10 && errors / recent.length * 100 >= rules.errors) addAlert('errors', 'Elevated error rate', (errors / recent.length * 100).toFixed(1) + '% errors across ' + recent.length + ' retained requests in the last minute');
    }
    if (state.filters.minutes) state.dirty = true;
  }, 1000);
  incidentWorkspace = window.CrystalIncidents.create({
    getEvents: visibleEvents, openDialog: showModal, closeDialog: closeModal, download, toast,
    filterRequests: incident => {
      state.filters = {query: incident.kind === 'security' ? 'ip:' + incident.subject : 'endpoint:"' + incident.subject + '"', chip: '', score: 0, minutes: 0};
      syncFilters(); activateTab('tab-stream');
    }
  });
  accessCenter = window.CrystalAccess.create({api, post, copy, toast, sessionExpired, ipButton});
  ux = window.CrystalUX.create({
    openDialog: showModal, closeDialog: closeModal, copy, inspectIp, formatBytes: bytes,
    applyFilter: q => { state.filters.query = q; syncFilters(); activateTab('tab-stream'); },
    getActions: () => [
      {group: 'Navigate', label: 'Overview & Trends', keywords: 'charts home 1', run: () => activateTab('tab-charts')},
      {group: 'Navigate', label: 'Requests Stream', keywords: 'logs live 2', run: () => activateTab('tab-stream')},
      {group: 'Navigate', label: 'Radar & Detection Rules', keywords: 'threats defcon 3', run: () => activateTab('tab-security')},
      {group: 'Navigate', label: 'Incidents & Triage', keywords: 'clusters 4', run: () => activateTab('tab-incidents')},
      {group: 'Navigate', label: 'Analytics & Client Intelligence', keywords: 'browser os bot 5', run: () => activateTab('tab-analytics')},
      {group: 'Navigate', label: 'Investigate & Watchlist', keywords: 'alerts health 6', run: () => activateTab('tab-workspace')},
      {group: 'Navigate', label: 'Access & Security Center', keywords: 'mfa totp sessions audit 7', run: () => activateTab('tab-access')},
      {group: 'Navigate', label: 'Server Errors', keywords: 'nginx 500 8', run: () => activateTab('tab-errors')},
      {group: 'Trends', label: 'Show 1-hour trend', run: () => { activateTab('tab-charts'); loadTrends('1h'); }},
      {group: 'Trends', label: 'Show 24-hour trend', run: () => { activateTab('tab-charts'); loadTrends('24h'); }},
      {group: 'Trends', label: 'Show 7-day trend', run: () => { activateTab('tab-charts'); loadTrends('7d'); }},
      {group: 'Trends', label: 'Show 30-day trend', run: () => { activateTab('tab-charts'); loadTrends('30d'); }},
      {group: 'Filters', label: 'Show threats only', run: () => { state.filters.chip = 'threat'; syncFilters(); activateTab('tab-stream'); }},
      {group: 'Filters', label: 'Show 5xx server errors', run: () => { state.filters.query = 'status:5xx'; syncFilters(); activateTab('tab-stream'); }},
      {group: 'Filters', label: 'Reset all filters', run: () => { state.filters = {query: '', chip: '', score: 0, minutes: 0}; syncFilters(); }},
      {group: 'Actions', label: state.paused ? 'Resume live stream' : 'Pause live stream', run: pause},
      {group: 'Actions', label: 'Generate incident report', run: () => $('btn-report').click()},
      {group: 'Actions', label: 'Keyboard shortcuts', keywords: 'help', run: () => ux.openShortcuts()},
      {group: 'Theme', label: 'Theme: Auto (System)', run: () => applyTheme('auto')},
      {group: 'Theme', label: 'Theme: Nordic Midnight', run: () => applyTheme('nordic')},
      {group: 'Theme', label: 'Theme: Daylight Light', run: () => applyTheme('daylight')},
      {group: 'Theme', label: 'Theme: Cyberpunk Neon', run: () => applyTheme('cyberpunk')},
      {group: 'Theme', label: 'Theme: Matrix Terminal', run: () => applyTheme('matrix')}
    ]
  });
  window.addEventListener('hashchange', () => { activateTab(applyHash()); });
  const compactLayout = matchMedia('(max-width: 768px)');
  const compactControls = () => { $('view-controls').open = !compactLayout.matches; };
  compactControls(); compactLayout.addEventListener('change', compactControls);
  const initialTab = applyHash();
  activateTab(initialTab); renderMetrics(); connect();
})();
