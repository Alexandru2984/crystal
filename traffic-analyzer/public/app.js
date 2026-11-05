(function() {
  'use strict';

  // --- Configuration & Constants ---
  const wsProtocol = window.location.protocol === 'https:' ? 'wss:' : 'ws:';
  const wsUrl = `${wsProtocol}//${window.location.host}/live`;
  const MAX_STREAM_ROWS = 500;
  const MAX_THREAT_ROWS = 150;
  const MAX_HISTORY_SECONDS = 60;

  // --- Application State ---
  let ws = null;
  let reconnectAttempts = 0;
  let reconnectTimeout = null;
  let isPaused = false;
  let pausedBuffer = [];
  let isReplaying = false;
  let replayInterval = null;

  let soundEnabled = localStorage.getItem('crystal_sound') === 'true';
  let currentTheme = localStorage.getItem('crystal_theme') || 'cyberpunk';

  let totalRequests = 0;
  let totalErrors = 0;
  let totalBytes = 0;
  let currentRpsCount = 0;
  let currentBytesCount = 0;
  let peakRps = 0;
  let botCount = 0;
  let totalThreats = 0;
  let currentDefcon = 5;

  const statusCounts = { '2xx': 0, '3xx': 0, '4xx': 0, '5xx': 0 };
  const methodCounts = { 'GET': 0, 'POST': 0, 'PUT': 0, 'DELETE': 0, 'HEAD': 0, 'OTHER': 0 };
  const ipCounts = {};
  const endpointCounts = {};
  const uaCounts = {};
  const referrerCounts = {};
  const threatTags = {};
  const attackerIpCounts = {};

  const trafficHistory = Array(MAX_HISTORY_SECONDS).fill(0);
  const streamEvents = [];
  const threatEvents = [];
  const errorEvents = [];

  let textFilter = '';
  let chipFilter = '';

  // --- DOM Elements ---
  const defconPill = document.getElementById('defcon-pill');
  const defconText = document.getElementById('defcon-text');
  const defconBanner = document.getElementById('defcon-banner');
  const defconLargeText = document.getElementById('defcon-large-text');
  const defconDesc = document.getElementById('defcon-desc');
  const threats1mEl = document.getElementById('threats-1m');
  const attackersTotalEl = document.getElementById('attackers-total');

  const connDot = document.getElementById('connection-dot');
  const connText = document.getElementById('connection-text');
  const viewersCount = document.getElementById('viewers-count');
  const themeSelector = document.getElementById('theme-selector');

  const rpsEl = document.getElementById('rps-counter');
  const rpsPeakEl = document.getElementById('rps-peak');
  const totalReqEl = document.getElementById('total-requests');
  const bufSizeEl = document.getElementById('buf-size');
  const bandwidthRateEl = document.getElementById('bandwidth-rate');
  const bandwidthTotalEl = document.getElementById('bandwidth-total');
  const threatCounterEl = document.getElementById('threat-counter');
  const threatTypesCountEl = document.getElementById('threat-types-count');
  const totalErrorsEl = document.getElementById('total-errors');
  const errorRateEl = document.getElementById('error-rate');
  const uniqueIpsEl = document.getElementById('unique-ips');
  const botCountEl = document.getElementById('bot-count');
  const botPctEl = document.getElementById('bot-pct');

  const btnPause = document.getElementById('btn-pause');
  const iconPause = document.getElementById('icon-pause');
  const iconPlay = document.getElementById('icon-play');
  const labelPause = document.getElementById('label-pause');
  const btnReport = document.getElementById('btn-report');
  const btnClear = document.getElementById('btn-clear');
  const btnSound = document.getElementById('btn-sound');
  const iconSoundOn = document.getElementById('icon-sound-on');
  const iconSoundOff = document.getElementById('icon-sound-off');
  const exportJsonBtn = document.getElementById('export-json');
  const exportCsvBtn = document.getElementById('export-csv');

  const tmSlider = document.getElementById('tm-slider');
  const tmStatus = document.getElementById('tm-status');
  const btnReplay = document.getElementById('btn-replay');
  const labelReplay = document.getElementById('label-replay');

  const filterInput = document.getElementById('filter-input');
  const filterClearBtn = document.getElementById('filter-clear');
  const quickChips = document.querySelectorAll('.chip');
  const tabButtons = document.querySelectorAll('.tab-btn');
  const tabContents = document.querySelectorAll('.tab-content');

  const streamTbody = document.getElementById('stream-tbody');
  const streamCountEl = document.getElementById('stream-count');
  const chkAutoscroll = document.getElementById('chk-autoscroll');
  const threatTbody = document.getElementById('threat-tbody');
  const threatTabBadge = document.getElementById('threat-tab-badge');
  const topAttackersList = document.getElementById('top-attackers-list');
  const errorLogList = document.getElementById('error-log-list');
  const errorBadge = document.getElementById('error-badge');

  const topIpsList = document.getElementById('top-ips-list');
  const topEndpointsList = document.getElementById('top-endpoints-list');
  const topUaList = document.getElementById('top-ua-list');
  const topReferrersList = document.getElementById('top-referrers-list');

  // Modal elements
  const ipModal = document.getElementById('ip-modal');
  const btnCloseIpModal = document.getElementById('btn-close-ip-modal');
  const modalIpDisplay = document.getElementById('modal-ip-display');
  const modalThreatScoreBadge = document.getElementById('modal-threat-score-badge');
  const modalTotalReqs = document.getElementById('modal-total-reqs');
  const modalErrRate = document.getElementById('modal-err-rate');
  const modalThreatEvents = document.getElementById('modal-threat-events');
  const modalSeenTimes = document.getElementById('modal-seen-times');
  const linkAbuseIpDb = document.getElementById('link-abuseipdb');
  const linkIpInfo = document.getElementById('link-ipinfo');
  const btnCopyIp = document.getElementById('btn-copy-ip');
  const btnFilterThisIp = document.getElementById('btn-filter-this-ip');
  const modalEndpointsList = document.getElementById('modal-endpoints-list');
  const modalUaList = document.getElementById('modal-ua-list');

  const reportModal = document.getElementById('report-modal');
  const btnCloseReportModal = document.getElementById('btn-close-report-modal');
  const reportContentText = document.getElementById('report-content-text');
  const btnCopyReport = document.getElementById('btn-copy-report');
  const btnDownloadReport = document.getElementById('btn-download-report');

  let currentModalIp = '';

  // --- Theme Engine ---
  function applyTheme(theme) {
    currentTheme = theme;
    document.documentElement.setAttribute('data-theme', theme);
    themeSelector.value = theme;
    localStorage.setItem('crystal_theme', theme);

    if (trafficChart) {
      const isMatrix = theme === 'matrix';
      const isNordic = theme === 'nordic';
      const accent = isMatrix ? '#00ff66' : (isNordic ? '#38bdf8' : '#7c4dff');
      trafficChart.data.datasets[0].borderColor = accent;
      trafficChart.update();
    }
  }

  themeSelector.addEventListener('change', (e) => applyTheme(e.target.value));
  applyTheme(currentTheme);

  // --- Web Audio Synthesizer (Cyberpunk Soundscape) ---
  let audioCtx = null;
  function getAudioContext() {
    if (!audioCtx) {
      audioCtx = new (window.AudioContext || window.webkitAudioContext)();
    }
    if (audioCtx.state === 'suspended') {
      audioCtx.resume();
    }
    return audioCtx;
  }

  function playSynth(type) {
    if (!soundEnabled) return;
    try {
      const ctx = getAudioContext();
      const now = ctx.currentTime;
      const osc = ctx.createOscillator();
      const gain = ctx.createGain();

      if (type === 'threat') {
        // Red alert klaxon pulse
        osc.type = 'sawtooth';
        osc.frequency.setValueAtTime(650, now);
        osc.frequency.exponentialRampToValueAtTime(880, now + 0.15);
        osc.frequency.exponentialRampToValueAtTime(440, now + 0.35);
        gain.gain.setValueAtTime(0.2, now);
        gain.gain.exponentialRampToValueAtTime(0.01, now + 0.4);
        osc.connect(gain);
        gain.connect(ctx.destination);
        osc.start(now);
        osc.stop(now + 0.4);
      } else if (type === '5xx') {
        // Deep error buzz
        osc.type = 'square';
        osc.frequency.setValueAtTime(220, now);
        osc.frequency.exponentialRampToValueAtTime(110, now + 0.25);
        gain.gain.setValueAtTime(0.15, now);
        gain.gain.exponentialRampToValueAtTime(0.01, now + 0.25);
        osc.connect(gain);
        gain.connect(ctx.destination);
        osc.start(now);
        osc.stop(now + 0.25);
      } else if (type === '4xx') {
        // Tech alert blip
        osc.type = 'sine';
        osc.frequency.setValueAtTime(440, now);
        osc.frequency.exponentialRampToValueAtTime(330, now + 0.12);
        gain.gain.setValueAtTime(0.08, now);
        gain.gain.exponentialRampToValueAtTime(0.01, now + 0.12);
        osc.connect(gain);
        gain.connect(ctx.destination);
        osc.start(now);
        osc.stop(now + 0.12);
      }
    } catch (e) {}
  }

  function updateSoundUI() {
    if (soundEnabled) {
      iconSoundOn.style.display = 'block';
      iconSoundOff.style.display = 'none';
      btnSound.title = 'Mute Audio Soundscape';
    } else {
      iconSoundOn.style.display = 'none';
      iconSoundOff.style.display = 'block';
      btnSound.title = 'Enable Audio Soundscape';
    }
  }
  updateSoundUI();

  btnSound.addEventListener('click', () => {
    soundEnabled = !soundEnabled;
    localStorage.setItem('crystal_sound', soundEnabled);
    updateSoundUI();
  });

  // --- DEFCON Threat Level UI ---
  const DEFCON_CONFIG = {
    5: { text: 'DEFCON 5 — ALL CLEAR', desc: 'NORMAL TELEMETRY • ZERO THREATS DETECTED', cls: 'defcon-5', bgCls: 'defcon-bg-5' },
    4: { text: 'DEFCON 4 — GUARDED', desc: 'LOW-LEVEL SCANNING OR CRAWLER PROBING ACTIVE', cls: 'defcon-4', bgCls: 'defcon-bg-4' },
    3: { text: 'DEFCON 3 — ELEVATED', desc: 'REPEATED SENSITIVE PROBES OR ERROR SPIKES', cls: 'defcon-3', bgCls: 'defcon-bg-3' },
    2: { text: 'DEFCON 2 — SUBSTANTIAL', desc: 'ACTIVE SQLi / PATH TRAVERSAL ATTACKS IN PROGRESS', cls: 'defcon-2', bgCls: 'defcon-bg-2' },
    1: { text: 'DEFCON 1 — CRITICAL', desc: 'MASSIVE INTRUSION ATTEMPT OR VELOCITY BURST DoS', cls: 'defcon-1', bgCls: 'defcon-bg-1' }
  };

  function updateDefconUI(level, threatsCount) {
    const prevDefcon = currentDefcon;
    currentDefcon = Math.min(Math.max(parseInt(level, 10) || 5, 1), 5);
    const cfg = DEFCON_CONFIG[currentDefcon];

    defconPill.className = `defcon-badge ${cfg.cls}`;
    defconText.textContent = cfg.text;

    if (defconBanner) {
      defconBanner.className = `defcon-banner ${cfg.bgCls}`;
      defconLargeText.textContent = `DEFCON ${currentDefcon}`;
      defconDesc.textContent = cfg.desc;
    }

    if (threatsCount !== undefined) {
      threats1mEl.textContent = threatsCount;
    }

    if (currentDefcon < prevDefcon && currentDefcon <= 2) {
      playSynth('threat');
    }
  }

  // --- Chart.js Setup ---
  Chart.defaults.color = '#94a3b8';
  Chart.defaults.borderColor = 'rgba(255, 255, 255, 0.06)';
  Chart.defaults.font.family = '-apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif';

  // 1. Traffic Chart (Line)
  const trafficCtx = document.getElementById('trafficChart').getContext('2d');
  const trafficGradient = trafficCtx.createLinearGradient(0, 0, 0, 300);
  trafficGradient.addColorStop(0, 'rgba(124, 77, 255, 0.35)');
  trafficGradient.addColorStop(1, 'rgba(124, 77, 255, 0.0)');

  const trafficChart = new Chart(trafficCtx, {
    type: 'line',
    data: {
      labels: Array(MAX_HISTORY_SECONDS).fill(''),
      datasets: [{
        label: 'Requests / sec',
        data: trafficHistory,
        borderColor: '#7c4dff',
        backgroundColor: trafficGradient,
        borderWidth: 2,
        fill: true,
        tension: 0.35,
        pointRadius: 0
      }]
    },
    options: {
      responsive: true,
      maintainAspectRatio: false,
      scales: {
        y: {
          beginAtZero: true,
          suggestedMax: 5,
          grid: { color: 'rgba(255, 255, 255, 0.05)' },
          ticks: { precision: 0 }
        },
        x: { grid: { display: false } }
      },
      plugins: { legend: { display: false } },
      animation: { duration: 0 }
    }
  });

  // 2. Status Chart (Doughnut)
  const statusCtx = document.getElementById('statusChart').getContext('2d');
  const statusChart = new Chart(statusCtx, {
    type: 'doughnut',
    data: {
      labels: ['2xx OK', '3xx Redir', '4xx Client', '5xx Server'],
      datasets: [{
        data: [0, 0, 0, 0],
        backgroundColor: ['#00e676', '#3d5afe', '#ff9100', '#ff1744'],
        borderWidth: 0
      }]
    },
    options: {
      responsive: true,
      maintainAspectRatio: false,
      cutout: '72%',
      plugins: {
        legend: {
          position: 'right',
          labels: { boxWidth: 12, padding: 14 }
        }
      }
    }
  });

  // 3. Method Chart (Bar)
  const methodCtx = document.getElementById('methodChart').getContext('2d');
  const methodChart = new Chart(methodCtx, {
    type: 'bar',
    data: {
      labels: ['GET', 'POST', 'PUT', 'DEL', 'HEAD'],
      datasets: [{
        data: [0, 0, 0, 0, 0],
        backgroundColor: ['#00e676', '#7c4dff', '#ff9100', '#ff1744', '#94a3b8'],
        borderRadius: 4
      }]
    },
    options: {
      responsive: true,
      maintainAspectRatio: false,
      indexAxis: 'y',
      scales: {
        x: {
          beginAtZero: true,
          grid: { color: 'rgba(255, 255, 255, 0.05)' },
          ticks: { precision: 0 }
        },
        y: { grid: { display: false } }
      },
      plugins: { legend: { display: false } }
    }
  });

  // --- WebSocket Connection ---
  function connectWebSocket() {
    if (ws) {
      try { ws.close(); } catch (e) {}
    }

    connDot.className = 'status-dot reconnecting pulse';
    connText.textContent = reconnectAttempts > 0 ? `Reconnecting (${reconnectAttempts})...` : 'Connecting...';

    ws = new WebSocket(wsUrl);

    ws.onopen = () => {
      reconnectAttempts = 0;
      connDot.className = 'status-dot pulse';
      connText.textContent = 'Live';
    };

    ws.onclose = () => {
      connDot.className = 'status-dot offline';
      connText.textContent = 'Disconnected';
      reconnectAttempts++;
      const delay = Math.min(1000 * Math.pow(1.5, reconnectAttempts), 10000);
      clearTimeout(reconnectTimeout);
      reconnectTimeout = setTimeout(connectWebSocket, delay);
    };

    ws.onerror = () => {
      connDot.className = 'status-dot offline';
    };

    ws.onmessage = (event) => {
      try {
        const data = JSON.parse(event.data);
        handleIncomingData(data);
      } catch (e) {
        console.error('Failed to parse websocket message', e);
      }
    };
  }

  // --- Message Handling ---
  function handleIncomingData(data) {
    if (data.type === 'init') {
      if (data.viewers) viewersCount.textContent = data.viewers;
      if (data.defcon) updateDefconUI(data.defcon, data.threats_last_min);

      if (Array.isArray(data.access_history)) {
        data.access_history.forEach(evt => ingestAccessEvent(evt, false));
      }
      if (Array.isArray(data.threat_history)) {
        data.threat_history.forEach(evt => ingestThreatEvent(evt, false));
      }
      if (Array.isArray(data.error_history)) {
        data.error_history.forEach(evt => ingestErrorEvent(evt, false));
      }
      renderStreamTable();
      renderThreatTable();
      updateTopRankings();
      updateAttackerRanking();
      return;
    }

    if (data.type === 'heartbeat') {
      if (data.viewers) viewersCount.textContent = data.viewers;
      if (data.defcon) updateDefconUI(data.defcon, data.threats_last_min);
      if (ws && ws.readyState === WebSocket.OPEN) {
        ws.send('pong');
      }
      return;
    }

    if (isPaused || isReplaying) {
      pausedBuffer.push(data);
      return;
    }

    if (data.type === 'access') {
      ingestAccessEvent(data, true);
    } else if (data.type === 'threat') {
      ingestThreatEvent(data, true);
    } else if (data.type === 'error') {
      ingestErrorEvent(data, true);
    }
  }

  function ingestAccessEvent(evt, isLive) {
    totalRequests++;
    currentRpsCount++;
    totalBytes += (evt.bytes || 0);
    currentBytesCount += (evt.bytes || 0);

    const method = (evt.method || 'GET').toUpperCase();
    if (methodCounts[method] !== undefined) {
      methodCounts[method]++;
    } else {
      methodCounts['OTHER']++;
    }

    const status = parseInt(evt.status, 10);
    if (status >= 200 && status < 300) {
      statusCounts['2xx']++;
    } else if (status >= 300 && status < 400) {
      statusCounts['3xx']++;
    } else if (status >= 400 && status < 500) {
      statusCounts['4xx']++;
      totalErrors++;
      if (isLive) playSynth('4xx');
    } else if (status >= 500) {
      statusCounts['5xx']++;
      totalErrors++;
      if (isLive) {
        triggerErrorFlash();
        playSynth('5xx');
      }
    }

    if (evt.ip) ipCounts[evt.ip] = (ipCounts[evt.ip] || 0) + 1;
    if (evt.path) endpointCounts[evt.path] = (endpointCounts[evt.path] || 0) + 1;

    if (evt.user_agent) {
      const simplifiedUa = simplifyUserAgent(evt.user_agent);
      uaCounts[simplifiedUa] = (uaCounts[simplifiedUa] || 0) + 1;
    }

    if (evt.referer && evt.referer !== '-') {
      referrerCounts[evt.referer] = (referrerCounts[evt.referer] || 0) + 1;
    }

    if (evt.is_bot) botCount++;

    streamEvents.unshift(evt);
    if (streamEvents.length > MAX_STREAM_ROWS) {
      streamEvents.pop();
    }
    bufSizeEl.textContent = streamEvents.length;

    if (isLive) {
      prependStreamRow(evt);
    }
  }

  function ingestThreatEvent(evt, isLive) {
    totalThreats++;
    threatCounterEl.textContent = totalThreats;

    const tag = evt.tag || 'Unknown Threat';
    threatTags[tag] = (threatTags[tag] || 0) + 1;
    threatTypesCountEl.textContent = Object.keys(threatTags).length;

    if (evt.ip) {
      attackerIpCounts[evt.ip] = (attackerIpCounts[evt.ip] || 0) + 1;
      attackersTotalEl.textContent = Object.keys(attackerIpCounts).length;
    }

    threatEvents.unshift(evt);
    if (threatEvents.length > MAX_THREAT_ROWS) {
      threatEvents.pop();
    }
    threatTabBadge.textContent = threatEvents.length;

    if (isLive) {
      prependThreatRow(evt);
      triggerThreatFlash();
      playSynth('threat');
      updateAttackerRanking();
    }
  }

  function ingestErrorEvent(evt, isLive) {
    errorEvents.unshift(evt);
    if (errorEvents.length > 100) {
      errorEvents.pop();
    }
    errorBadge.textContent = errorEvents.length;

    const div = document.createElement('div');
    div.className = 'error-log-item';

    const meta = document.createElement('div');
    meta.className = 'error-meta';
    meta.textContent = `${evt.time || 'now'} • ${evt.server || 'default'} • ${evt.client || 'unknown'}`;

    const msg = document.createElement('div');
    msg.className = 'error-message';
    msg.textContent = evt.message;

    div.appendChild(meta);
    div.appendChild(msg);

    errorLogList.prepend(div);
    if (errorLogList.children.length > 50) {
      errorLogList.removeChild(errorLogList.lastChild);
    }

    if (isLive) {
      triggerErrorFlash();
    }
  }

  function triggerErrorFlash() {
    const card = document.getElementById('card-errors');
    if (card) {
      card.classList.remove('flash-spike');
      void card.offsetWidth;
      card.classList.add('flash-spike');
    }
  }

  function triggerThreatFlash() {
    const card = document.getElementById('card-threats');
    if (card) {
      card.classList.remove('flash-spike');
      void card.offsetWidth;
      card.classList.add('flash-spike');
    }
  }

  function simplifyUserAgent(ua) {
    if (!ua || ua === '-') return 'Empty / Direct';
    if (ua.includes('Googlebot')) return 'Googlebot';
    if (ua.includes('Bingbot')) return 'Bingbot';
    if (ua.includes('YandexBot')) return 'YandexBot';
    if (ua.includes('curl')) return 'curl';
    if (ua.includes('python')) return 'Python Script';
    if (ua.includes('Chrome')) return 'Chrome';
    if (ua.includes('Safari') && !ua.includes('Chrome')) return 'Safari';
    if (ua.includes('Firefox')) return 'Firefox';
    if (ua.includes('Edge')) return 'Edge';
    return ua.length > 25 ? ua.substring(0, 22) + '...' : ua;
  }

  // --- Filtering & Row Creation ---
  function eventMatchesFilter(evt) {
    if (chipFilter === 'threat') {
      if (!evt.threat_score || evt.threat_score <= 0) return false;
    } else if (chipFilter === 'error') {
      if (evt.status < 400) return false;
    } else if (chipFilter === 'bot') {
      if (!evt.is_bot) return false;
    } else if (chipFilter === 'POST') {
      if (evt.method !== 'POST') return false;
    } else if (chipFilter === '200') {
      if (evt.status !== 200) return false;
    }

    if (textFilter) {
      const q = textFilter.toLowerCase();
      const ip = (evt.ip || '').toLowerCase();
      const path = (evt.path || '').toLowerCase();
      const method = (evt.method || '').toLowerCase();
      const status = String(evt.status || '');
      const ua = (evt.user_agent || '').toLowerCase();
      const tag = (evt.threat_tag || '').toLowerCase();
      return ip.includes(q) || path.includes(q) || method.includes(q) || status.includes(q) || ua.includes(q) || tag.includes(q);
    }
    return true;
  }

  function createStreamRow(evt) {
    const tr = document.createElement('tr');

    const tdTime = document.createElement('td');
    tdTime.className = 'time-cell';
    tdTime.textContent = (evt.time || '').split(' ')[0] || '—';

    const tdMethod = document.createElement('td');
    const badgeMethod = document.createElement('span');
    const m = (evt.method || 'GET').toUpperCase();
    badgeMethod.className = `badge badge-${m.toLowerCase()}`;
    if (!['get', 'post', 'put', 'delete', 'head'].includes(m.toLowerCase())) {
      badgeMethod.className = 'badge badge-other';
    }
    badgeMethod.textContent = m;
    tdMethod.appendChild(badgeMethod);

    const tdStatus = document.createElement('td');
    const badgeStatus = document.createElement('span');
    const s = parseInt(evt.status, 10);
    const cat = `${Math.floor(s / 100)}xx`;
    badgeStatus.className = `badge badge-${cat}`;
    badgeStatus.textContent = s;
    tdStatus.appendChild(badgeStatus);

    const tdPath = document.createElement('td');
    tdPath.className = 'path-cell';
    tdPath.textContent = evt.path || '/';
    tdPath.title = evt.path || '/';

    const tdIp = document.createElement('td');
    const ipSpan = document.createElement('span');
    ipSpan.className = 'ip-clickable';
    ipSpan.textContent = evt.ip || '—';
    ipSpan.setAttribute('data-ip', evt.ip);
    ipSpan.title = 'Click to inspect IP intelligence';
    tdIp.appendChild(ipSpan);

    const tdSize = document.createElement('td');
    tdSize.textContent = formatBytes(evt.bytes || 0);

    const tdSec = document.createElement('td');
    if (evt.threat_score && evt.threat_score > 0) {
      const badgeThreat = document.createElement('span');
      badgeThreat.className = 'badge badge-threat-flag';
      badgeThreat.textContent = evt.threat_tag || 'THREAT';
      badgeThreat.title = `${evt.threat_reason || ''} (Score: ${evt.threat_score})`;
      tdSec.appendChild(badgeThreat);
    } else if (evt.is_bot) {
      const badgeBot = document.createElement('span');
      badgeBot.className = 'badge badge-bot';
      badgeBot.textContent = 'BOT';
      tdSec.appendChild(badgeBot);
    } else {
      const badgeUser = document.createElement('span');
      badgeUser.className = 'badge badge-user';
      badgeUser.textContent = 'USER';
      tdSec.appendChild(badgeUser);
    }

    tr.appendChild(tdTime);
    tr.appendChild(tdMethod);
    tr.appendChild(tdStatus);
    tr.appendChild(tdPath);
    tr.appendChild(tdIp);
    tr.appendChild(tdSize);
    tr.appendChild(tdSec);

    return tr;
  }

  function prependStreamRow(evt) {
    if (!eventMatchesFilter(evt)) return;
    const tr = createStreamRow(evt);
    streamTbody.prepend(tr);
    if (streamTbody.children.length > MAX_STREAM_ROWS) {
      streamTbody.removeChild(streamTbody.lastChild);
    }
    streamCountEl.textContent = streamTbody.children.length;
    if (chkAutoscroll.checked) {
      streamTbody.parentElement.scrollTop = 0;
    }
  }

  function renderStreamTable() {
    streamTbody.innerHTML = '';
    const filtered = streamEvents.filter(eventMatchesFilter);
    filtered.slice(0, MAX_STREAM_ROWS).forEach(evt => {
      streamTbody.appendChild(createStreamRow(evt));
    });
    streamCountEl.textContent = streamTbody.children.length;
  }

  // --- Threat Table Rendering ---
  function createThreatRow(evt) {
    const tr = document.createElement('tr');

    const tdTime = document.createElement('td');
    tdTime.className = 'time-cell';
    tdTime.textContent = (evt.time || '').split(' ')[0] || '—';

    const tdScore = document.createElement('td');
    const scorePill = document.createElement('span');
    const score = parseInt(evt.score, 10) || 0;
    const scoreClass = score >= 80 ? 'score-high' : (score >= 60 ? 'score-med' : 'score-low');
    scorePill.className = `score-badge ${scoreClass}`;
    scorePill.textContent = score;
    tdScore.appendChild(scorePill);

    const tdTag = document.createElement('td');
    const tagBadge = document.createElement('span');
    tagBadge.className = 'badge badge-threat-flag';
    tagBadge.textContent = evt.tag || 'Threat';
    tdTag.appendChild(tagBadge);

    const tdIp = document.createElement('td');
    const ipSpan = document.createElement('span');
    ipSpan.className = 'ip-clickable';
    ipSpan.textContent = evt.ip || '—';
    ipSpan.setAttribute('data-ip', evt.ip);
    tdIp.appendChild(ipSpan);

    const tdPath = document.createElement('td');
    tdPath.className = 'path-cell';
    tdPath.textContent = `${evt.method || 'GET'} ${evt.path || '/'}`;
    tdPath.title = evt.path || '/';

    const tdReason = document.createElement('td');
    tdReason.textContent = evt.reason || 'Heuristic violation';

    tr.appendChild(tdTime);
    tr.appendChild(tdScore);
    tr.appendChild(tdTag);
    tr.appendChild(tdIp);
    tr.appendChild(tdPath);
    tr.appendChild(tdReason);

    return tr;
  }

  function prependThreatRow(evt) {
    const tr = createThreatRow(evt);
    threatTbody.prepend(tr);
    if (threatTbody.children.length > MAX_THREAT_ROWS) {
      threatTbody.removeChild(threatTbody.lastChild);
    }
  }

  function renderThreatTable() {
    threatTbody.innerHTML = '';
    threatEvents.slice(0, MAX_THREAT_ROWS).forEach(evt => {
      threatTbody.appendChild(createThreatRow(evt));
    });
  }

  function updateAttackerRanking() {
    const entries = Object.entries(attackerIpCounts).sort((a, b) => b[1] - a[1]).slice(0, 15);
    const maxVal = entries.length > 0 ? entries[0][1] : 1;
    topAttackersList.innerHTML = '';

    if (entries.length === 0) {
      topAttackersList.innerHTML = '<div style="color:var(--text-muted); font-size:0.8rem; padding:10px;">No hostile IPs identified yet.</div>';
      return;
    }

    entries.forEach(([ip, count]) => {
      const pct = Math.round((count / maxVal) * 100);
      const item = document.createElement('div');
      item.className = 'rank-item';

      const row = document.createElement('div');
      row.className = 'rank-row';

      const ipSpan = document.createElement('span');
      ipSpan.className = 'rank-key ip-clickable';
      ipSpan.textContent = ip;
      ipSpan.setAttribute('data-ip', ip);

      const valSpan = document.createElement('span');
      valSpan.className = 'rank-val error-color';
      valSpan.textContent = `${count} hits`;

      row.appendChild(ipSpan);
      row.appendChild(valSpan);

      const barBg = document.createElement('div');
      barBg.className = 'rank-bar-bg';
      const barFill = document.createElement('div');
      barFill.className = 'rank-bar-fill-threat';
      barFill.style.width = `${pct}%`;
      barBg.appendChild(barFill);

      item.appendChild(row);
      item.appendChild(barBg);
      topAttackersList.appendChild(item);
    });
  }

  // --- IP Inspector Modal ---
  async function openIpInspector(ip) {
    if (!ip || ip === '—') return;
    currentModalIp = ip;
    modalIpDisplay.textContent = ip;
    modalThreatScoreBadge.textContent = 'Loading...';
    modalThreatScoreBadge.className = 'badge';
    modalTotalReqs.textContent = '—';
    modalErrRate.textContent = '—';
    modalThreatEvents.textContent = '—';
    modalSeenTimes.textContent = '—';
    modalEndpointsList.innerHTML = '<li>Loading endpoints...</li>';
    modalUaList.innerHTML = '<li>Loading user agents...</li>';

    linkAbuseIpDb.href = `https://www.abuseipdb.com/check/${encodeURIComponent(ip)}`;
    linkIpInfo.href = `https://ipinfo.io/${encodeURIComponent(ip)}`;

    ipModal.style.display = 'flex';

    try {
      const res = await fetch(`/api/ip/${encodeURIComponent(ip)}`);
      if (!res.ok) throw new Error('Not found');
      const data = await res.json();

      const score = data.max_threat_score || 0;
      if (score >= 80) {
        modalThreatScoreBadge.className = 'badge score-high';
        modalThreatScoreBadge.textContent = `Score: ${score} (Critical)`;
      } else if (score >= 50) {
        modalThreatScoreBadge.className = 'badge score-med';
        modalThreatScoreBadge.textContent = `Score: ${score} (Suspicious)`;
      } else {
        modalThreatScoreBadge.className = 'badge badge-2xx';
        modalThreatScoreBadge.textContent = 'Score: 0 (Normal)';
      }

      modalTotalReqs.textContent = data.total_requests.toLocaleString();
      const errRate = data.total_requests > 0 ? ((data.total_errors / data.total_requests) * 100).toFixed(1) : 0;
      modalErrRate.textContent = `${errRate}%`;
      modalThreatEvents.textContent = data.threat_count;
      modalSeenTimes.textContent = `${data.first_seen} → ${data.last_seen}`;

      modalEndpointsList.innerHTML = '';
      if (data.recent_paths && data.recent_paths.length > 0) {
        data.recent_paths.forEach(p => {
          const li = document.createElement('li');
          li.textContent = p;
          modalEndpointsList.appendChild(li);
        });
      } else {
        modalEndpointsList.innerHTML = '<li>No paths recorded</li>';
      }

      modalUaList.innerHTML = '';
      if (data.user_agents && data.user_agents.length > 0) {
        data.user_agents.forEach(ua => {
          const li = document.createElement('li');
          li.textContent = ua;
          modalUaList.appendChild(li);
        });
      } else {
        modalUaList.innerHTML = '<li>No user agents recorded</li>';
      }

    } catch (e) {
      modalThreatScoreBadge.textContent = 'Buffer Expired';
      modalEndpointsList.innerHTML = '<li>Telemetry purged from memory ring buffer</li>';
    }
  }

  document.addEventListener('click', (e) => {
    const target = e.target.closest('.ip-clickable');
    if (target) {
      const ip = target.getAttribute('data-ip');
      if (ip) openIpInspector(ip);
    }
  });

  btnCloseIpModal.addEventListener('click', () => { ipModal.style.display = 'none'; });
  ipModal.addEventListener('click', (e) => {
    if (e.target === ipModal) ipModal.style.display = 'none';
  });

  btnCopyIp.addEventListener('click', () => {
    navigator.clipboard.writeText(currentModalIp).then(() => {
      btnCopyIp.textContent = 'Copied!';
      setTimeout(() => btnCopyIp.textContent = 'Copy IP', 1500);
    });
  });

  btnFilterThisIp.addEventListener('click', () => {
    filterInput.value = currentModalIp;
    textFilter = currentModalIp;
    filterClearBtn.style.display = 'block';
    ipModal.style.display = 'none';
    renderStreamTable();
  });

  // --- Incident Report Modal ---
  btnReport.addEventListener('click', async () => {
    reportContentText.textContent = 'Generating live incident telemetry report from Crystal engine...';
    reportModal.style.display = 'flex';
    try {
      const res = await fetch('/api/report');
      const text = await res.text();
      reportContentText.textContent = text;
    } catch (e) {
      reportContentText.textContent = 'Failed to load report from server.';
    }
  });

  btnCloseReportModal.addEventListener('click', () => { reportModal.style.display = 'none'; });
  reportModal.addEventListener('click', (e) => {
    if (e.target === reportModal) reportModal.style.display = 'none';
  });

  btnCopyReport.addEventListener('click', () => {
    navigator.clipboard.writeText(reportContentText.textContent).then(() => {
      btnCopyReport.textContent = 'Copied!';
      setTimeout(() => btnCopyReport.textContent = 'Copy Markdown', 1500);
    });
  });

  btnDownloadReport.addEventListener('click', () => {
    const blob = new Blob([reportContentText.textContent], { type: 'text/markdown' });
    const a = document.createElement('a');
    a.href = URL.createObjectURL(blob);
    a.download = `crystal-incident-report-${Date.now()}.md`;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
  });

  // --- Time Machine & Replay ---
  tmSlider.addEventListener('input', (e) => {
    const val = parseInt(e.target.value, 10);
    if (val === 100) {
      tmStatus.textContent = 'Live Stream';
      isPaused = false;
    } else {
      const offsetEvents = Math.round(((100 - val) / 100) * streamEvents.length);
      tmStatus.textContent = `-${offsetEvents} events in past`;
      isPaused = true;
    }
  });

  btnReplay.addEventListener('click', () => {
    if (isReplaying) {
      clearInterval(replayInterval);
      isReplaying = false;
      btnReplay.classList.remove('btn-outline');
      labelReplay.textContent = 'Replay';
      tmStatus.textContent = 'Live Stream';
      tmSlider.value = 100;
      return;
    }

    if (streamEvents.length < 5) {
      alert('Need more stream events to replay.');
      return;
    }

    isReplaying = true;
    btnReplay.classList.add('btn-outline');
    labelReplay.textContent = 'Stop';
    tmStatus.textContent = 'Replaying History...';

    streamTbody.innerHTML = '';
    const eventsToReplay = [...streamEvents].reverse();
    let idx = 0;

    replayInterval = setInterval(() => {
      if (idx >= eventsToReplay.length) {
        clearInterval(replayInterval);
        isReplaying = false;
        labelReplay.textContent = 'Replay';
        btnReplay.classList.remove('btn-outline');
        tmStatus.textContent = 'Replay Complete';
        return;
      }
      prependStreamRow(eventsToReplay[idx]);
      idx++;
      tmSlider.value = Math.round((idx / eventsToReplay.length) * 100);
    }, 120);
  });

  // --- Analytics Rankings ---
  function updateRankList(counts, containerEl, limit = 10, isIp = false) {
    const entries = Object.entries(counts).sort((a, b) => b[1] - a[1]).slice(0, limit);
    const maxVal = entries.length > 0 ? entries[0][1] : 1;
    containerEl.innerHTML = '';

    if (entries.length === 0) {
      containerEl.innerHTML = '<div style="color:var(--text-muted); font-size:0.8rem; padding:10px;">No telemetry data yet.</div>';
      return;
    }

    entries.forEach(([key, val]) => {
      const pct = Math.round((val / maxVal) * 100);
      const item = document.createElement('div');
      item.className = 'rank-item';

      const row = document.createElement('div');
      row.className = 'rank-row';

      const keySpan = document.createElement('span');
      keySpan.className = isIp ? 'rank-key ip-clickable' : 'rank-key';
      keySpan.textContent = key;
      keySpan.title = key;
      if (isIp) keySpan.setAttribute('data-ip', key);

      const valSpan = document.createElement('span');
      valSpan.className = 'rank-val';
      valSpan.textContent = val.toLocaleString();

      row.appendChild(keySpan);
      row.appendChild(valSpan);

      const barBg = document.createElement('div');
      barBg.className = 'rank-bar-bg';
      const barFill = document.createElement('div');
      barFill.className = 'rank-bar-fill';
      barFill.style.width = `${pct}%`;
      barBg.appendChild(barFill);

      item.appendChild(row);
      item.appendChild(barBg);
      containerEl.appendChild(item);
    });
  }

  function updateTopRankings() {
    updateRankList(ipCounts, topIpsList, 10, true);
    updateRankList(endpointCounts, topEndpointsList);
    updateRankList(uaCounts, topUaList);
    updateRankList(referrerCounts, topReferrersList);
  }

  function formatBytes(bytes) {
    if (bytes === 0) return '0 B';
    const k = 1024;
    const sizes = ['B', 'KB', 'MB', 'GB'];
    const i = Math.floor(Math.log(bytes) / Math.log(k));
    return parseFloat((bytes / Math.pow(k, i)).toFixed(1)) + ' ' + sizes[i];
  }

  // --- 1-Second Interval Loop ---
  setInterval(() => {
    const rps = currentRpsCount;
    currentRpsCount = 0;
    const bytesRate = currentBytesCount;
    currentBytesCount = 0;

    if (rps > peakRps) {
      peakRps = rps;
      rpsPeakEl.textContent = peakRps;
    }

    rpsEl.textContent = rps;
    totalReqEl.textContent = totalRequests.toLocaleString();
    totalErrorsEl.textContent = totalErrors.toLocaleString();

    const errRate = totalRequests > 0 ? ((totalErrors / totalRequests) * 100).toFixed(1) : '0.0';
    errorRateEl.textContent = `${errRate}%`;

    bandwidthRateEl.innerHTML = `${(bytesRate / 1024).toFixed(1)} <span class="kpi-unit">KB/s</span>`;
    bandwidthTotalEl.textContent = formatBytes(totalBytes);

    uniqueIpsEl.textContent = Object.keys(ipCounts).length.toLocaleString();

    botCountEl.textContent = botCount.toLocaleString();
    const botPct = totalRequests > 0 ? Math.round((botCount / totalRequests) * 100) : 0;
    botPctEl.textContent = `${botPct}%`;

    // Traffic Chart
    trafficHistory.shift();
    trafficHistory.push(rps);
    trafficChart.update();

    // Status Chart
    statusChart.data.datasets[0].data = [
      statusCounts['2xx'],
      statusCounts['3xx'],
      statusCounts['4xx'],
      statusCounts['5xx']
    ];
    statusChart.update();

    // Method Chart
    methodChart.data.datasets[0].data = [
      methodCounts['GET'],
      methodCounts['POST'],
      methodCounts['PUT'],
      methodCounts['DELETE'],
      methodCounts['HEAD']
    ];
    methodChart.update();

    updateTopRankings();
  }, 1000);

  // --- Pause & Resume Controls ---
  function togglePause() {
    isPaused = !isPaused;
    if (isPaused) {
      connDot.className = 'status-dot paused';
      connText.textContent = 'Paused';
      iconPause.style.display = 'none';
      iconPlay.style.display = 'block';
      labelPause.textContent = 'Resume';
      btnPause.classList.add('btn-outline');
    } else {
      connDot.className = 'status-dot pulse';
      connText.textContent = 'Live';
      iconPause.style.display = 'block';
      iconPlay.style.display = 'none';
      labelPause.textContent = 'Pause';
      btnPause.classList.remove('btn-outline');

      while (pausedBuffer.length > 0) {
        const item = pausedBuffer.shift();
        if (item.type === 'access') ingestAccessEvent(item, true);
        else if (item.type === 'threat') ingestThreatEvent(item, true);
        else if (item.type === 'error') ingestErrorEvent(item, true);
      }
    }
  }

  btnPause.addEventListener('click', togglePause);
  window.addEventListener('keydown', (e) => {
    if (e.code === 'Space' && document.activeElement !== filterInput && ipModal.style.display !== 'flex' && reportModal.style.display !== 'flex') {
      e.preventDefault();
      togglePause();
    }
    if (e.code === 'Escape') {
      ipModal.style.display = 'none';
      reportModal.style.display = 'none';
    }
  });

  // --- Clear Stream Data ---
  btnClear.addEventListener('click', () => {
    if (confirm('Clear telemetry buffers and reset counters?')) {
      streamEvents.length = 0;
      threatEvents.length = 0;
      errorEvents.length = 0;
      streamTbody.innerHTML = '';
      threatTbody.innerHTML = '';
      errorLogList.innerHTML = '';
      errorBadge.textContent = '0';
      threatTabBadge.textContent = '0';
      streamCountEl.textContent = '0';
      totalRequests = 0;
      totalErrors = 0;
      totalBytes = 0;
      botCount = 0;
      totalThreats = 0;
      threatCounterEl.textContent = '0';
      threatTypesCountEl.textContent = '0';
      attackersTotalEl.textContent = '0';
      peakRps = 0;
      rpsPeakEl.textContent = '0';
      bufSizeEl.textContent = '0';
      for (const k in statusCounts) statusCounts[k] = 0;
      for (const k in methodCounts) methodCounts[k] = 0;
      for (const k in ipCounts) delete ipCounts[k];
      for (const k in endpointCounts) delete endpointCounts[k];
      for (const k in uaCounts) delete uaCounts[k];
      for (const k in referrerCounts) delete referrerCounts[k];
      for (const k in threatTags) delete threatTags[k];
      for (const k in attackerIpCounts) delete attackerIpCounts[k];
      trafficHistory.fill(0);
      trafficChart.update();
      statusChart.update();
      methodChart.update();
      updateTopRankings();
      updateAttackerRanking();
    }
  });

  // --- Export Data ---
  function downloadFile(content, fileName, contentType) {
    const a = document.createElement('a');
    const file = new Blob([content], { type: contentType });
    a.href = URL.createObjectURL(file);
    a.download = fileName;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    URL.revokeObjectURL(a.href);
  }

  exportJsonBtn.addEventListener('click', (e) => {
    e.preventDefault();
    const data = {
      exported_at: new Date().toISOString(),
      defcon_level: currentDefcon,
      summary: {
        total_requests: totalRequests,
        total_errors: totalErrors,
        total_bytes: totalBytes,
        total_threats: totalThreats,
        bot_requests: botCount
      },
      status_counts: statusCounts,
      method_counts: methodCounts,
      threat_tags: threatTags,
      top_attackers: Object.entries(attackerIpCounts).sort((a,b) => b[1]-a[1]).slice(0, 50),
      top_ips: Object.entries(ipCounts).sort((a,b) => b[1]-a[1]).slice(0, 50),
      recent_threats: threatEvents.slice(0, 100),
      recent_events: streamEvents.slice(0, 300)
    };
    downloadFile(JSON.stringify(data, null, 2), `crystal-telemetry-${Date.now()}.json`, 'application/json');
  });

  exportCsvBtn.addEventListener('click', (e) => {
    e.preventDefault();
    let csv = 'Time,Method,Status,Path,IP,Bytes,IsBot,ThreatScore,ThreatTag,UserAgent,Referer\n';
    streamEvents.forEach(evt => {
      const cleanUa = `"${(evt.user_agent || '').replace(/"/g, '""')}"`;
      const cleanRef = `"${(evt.referer || '').replace(/"/g, '""')}"`;
      const cleanTag = `"${(evt.threat_tag || '').replace(/"/g, '""')}"`;
      csv += `"${evt.time || ''}","${evt.method || 'GET'}",${evt.status},"${evt.path || '/'}",${evt.ip || ''},${evt.bytes || 0},${evt.is_bot ? 1 : 0},${evt.threat_score || 0},${cleanTag},${cleanUa},${cleanRef}\n`;
    });
    downloadFile(csv, `crystal-telemetry-${Date.now()}.csv`, 'text/csv');
  });

  // --- Filter Bar ---
  filterInput.addEventListener('input', () => {
    textFilter = filterInput.value.trim();
    filterClearBtn.style.display = textFilter ? 'block' : 'none';
    renderStreamTable();
  });

  filterClearBtn.addEventListener('click', () => {
    filterInput.value = '';
    textFilter = '';
    filterClearBtn.style.display = 'none';
    renderStreamTable();
  });

  quickChips.forEach(chip => {
    chip.addEventListener('click', () => {
      quickChips.forEach(c => c.classList.remove('active'));
      chip.classList.add('active');
      chipFilter = chip.getAttribute('data-filter');
      renderStreamTable();
    });
  });

  // --- Tabs Navigation ---
  tabButtons.forEach(btn => {
    btn.addEventListener('click', () => {
      tabButtons.forEach(b => b.classList.remove('active'));
      tabContents.forEach(c => c.classList.remove('active'));

      btn.classList.add('active');
      const targetId = btn.getAttribute('data-tab');
      const targetContent = document.getElementById(targetId);
      if (targetContent) {
        targetContent.classList.add('active');
      }
    });
  });

  // Initialize
  connectWebSocket();
})();
