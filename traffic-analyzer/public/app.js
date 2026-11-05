(function() {
  'use strict';

  // --- Configuration & Constants ---
  const wsProtocol = window.location.protocol === 'https:' ? 'wss:' : 'ws:';
  const wsUrl = `${wsProtocol}//${window.location.host}/live`;
  const MAX_STREAM_ROWS = 300;
  const MAX_HISTORY_SECONDS = 60;

  // --- Application State ---
  let ws = null;
  let reconnectAttempts = 0;
  let reconnectTimeout = null;
  let isPaused = false;
  let pausedBuffer = [];
  let soundEnabled = localStorage.getItem('crystal_sound') === 'true';

  let totalRequests = 0;
  let totalErrors = 0;
  let totalBytes = 0;
  let currentRpsCount = 0;
  let currentBytesCount = 0;
  let peakRps = 0;
  let botCount = 0;

  const statusCounts = { '2xx': 0, '3xx': 0, '4xx': 0, '5xx': 0 };
  const methodCounts = { 'GET': 0, 'POST': 0, 'PUT': 0, 'DELETE': 0, 'HEAD': 0, 'OTHER': 0 };
  const ipCounts = {};
  const endpointCounts = {};
  const uaCounts = {};
  const referrerCounts = {};

  const trafficHistory = Array(MAX_HISTORY_SECONDS).fill(0);
  const streamEvents = [];
  const errorEvents = [];

  let textFilter = '';
  let chipFilter = '';

  // --- DOM Elements ---
  const connDot = document.getElementById('connection-dot');
  const connText = document.getElementById('connection-text');
  const viewersCount = document.getElementById('viewers-count');
  
  const rpsEl = document.getElementById('rps-counter');
  const rpsPeakEl = document.getElementById('rps-peak');
  const totalReqEl = document.getElementById('total-requests');
  const bandwidthRateEl = document.getElementById('bandwidth-rate');
  const bandwidthTotalEl = document.getElementById('bandwidth-total');
  const totalErrorsEl = document.getElementById('total-errors');
  const errorRateEl = document.getElementById('error-rate');
  const uniqueIpsEl = document.getElementById('unique-ips');
  const botCountEl = document.getElementById('bot-count');
  const botPctEl = document.getElementById('bot-pct');

  const btnPause = document.getElementById('btn-pause');
  const iconPause = document.getElementById('icon-pause');
  const iconPlay = document.getElementById('icon-play');
  const labelPause = document.getElementById('label-pause');
  const btnClear = document.getElementById('btn-clear');
  const btnSound = document.getElementById('btn-sound');
  const iconSoundOn = document.getElementById('icon-sound-on');
  const iconSoundOff = document.getElementById('icon-sound-off');
  const exportJsonBtn = document.getElementById('export-json');
  const exportCsvBtn = document.getElementById('export-csv');

  const filterInput = document.getElementById('filter-input');
  const filterClearBtn = document.getElementById('filter-clear');
  const quickChips = document.querySelectorAll('.chip');
  const tabButtons = document.querySelectorAll('.tab-btn');
  const tabContents = document.querySelectorAll('.tab-content');

  const streamTbody = document.getElementById('stream-tbody');
  const streamCountEl = document.getElementById('stream-count');
  const chkAutoscroll = document.getElementById('chk-autoscroll');
  const errorLogList = document.getElementById('error-log-list');
  const errorBadge = document.getElementById('error-badge');

  const topIpsList = document.getElementById('top-ips-list');
  const topEndpointsList = document.getElementById('top-endpoints-list');
  const topUaList = document.getElementById('top-ua-list');
  const topReferrersList = document.getElementById('top-referrers-list');

  // --- Audio Alert Synth (Web Audio API) ---
  let audioCtx = null;
  function playAlertChime() {
    if (!soundEnabled) return;
    try {
      if (!audioCtx) {
        audioCtx = new (window.AudioContext || window.webkitAudioContext)();
      }
      if (audioCtx.state === 'suspended') {
        audioCtx.resume();
      }
      const osc = audioCtx.createOscillator();
      const gain = audioCtx.createGain();
      osc.type = 'sine';
      osc.frequency.setValueAtTime(587.33, audioCtx.currentTime); // D5
      osc.frequency.exponentialRampToValueAtTime(880, audioCtx.currentTime + 0.15); // A5
      gain.gain.setValueAtTime(0.12, audioCtx.currentTime);
      gain.gain.exponentialRampToValueAtTime(0.01, audioCtx.currentTime + 0.35);
      osc.connect(gain);
      gain.connect(audioCtx.destination);
      osc.start();
      osc.stop(audioCtx.currentTime + 0.35);
    } catch (e) {
      // Audio not supported or blocked
    }
  }

  // --- Sound Toggle Initial State ---
  function updateSoundUI() {
    if (soundEnabled) {
      iconSoundOn.style.display = 'block';
      iconSoundOff.style.display = 'none';
      btnSound.title = 'Mute 5xx Error Alerts';
    } else {
      iconSoundOn.style.display = 'none';
      iconSoundOff.style.display = 'block';
      btnSound.title = 'Enable 5xx Error Sound Alert';
    }
  }
  updateSoundUI();

  btnSound.addEventListener('click', () => {
    soundEnabled = !soundEnabled;
    localStorage.setItem('crystal_sound', soundEnabled);
    updateSoundUI();
  });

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
      plugins: {
        legend: { display: false }
      },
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
      plugins: {
        legend: { display: false }
      }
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

    ws.onerror = (err) => {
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
      // Batch initialization from server ring buffer
      if (data.viewers) viewersCount.textContent = data.viewers;

      if (Array.isArray(data.access_history)) {
        data.access_history.forEach(evt => ingestAccessEvent(evt, false));
      }
      if (Array.isArray(data.error_history)) {
        data.error_history.forEach(evt => ingestErrorEvent(evt, false));
      }
      renderStreamTable();
      updateTopRankings();
      return;
    }

    if (data.type === 'heartbeat') {
      if (data.viewers) viewersCount.textContent = data.viewers;
      if (ws && ws.readyState === WebSocket.OPEN) {
        ws.send('pong');
      }
      return;
    }

    if (isPaused) {
      pausedBuffer.push(data);
      return;
    }

    if (data.type === 'access') {
      ingestAccessEvent(data, true);
    } else if (data.type === 'error') {
      ingestErrorEvent(data, true);
    }
  }

  function ingestAccessEvent(evt, isLive) {
    totalRequests++;
    currentRpsCount++;
    totalBytes += (evt.bytes || 0);
    currentBytesCount += (evt.bytes || 0);

    // Method counts
    const method = (evt.method || 'GET').toUpperCase();
    if (methodCounts[method] !== undefined) {
      methodCounts[method]++;
    } else {
      methodCounts['OTHER']++;
    }

    // Status counts
    const status = parseInt(evt.status, 10);
    if (status >= 200 && status < 300) statusCounts['2xx']++;
    else if (status >= 300 && status < 400) statusCounts['3xx']++;
    else if (status >= 400 && status < 500) {
      statusCounts['4xx']++;
      totalErrors++;
    } else if (status >= 500) {
      statusCounts['5xx']++;
      totalErrors++;
      if (isLive) {
        triggerErrorFlash();
        playAlertChime();
      }
    }

    // IP counts
    if (evt.ip) {
      ipCounts[evt.ip] = (ipCounts[evt.ip] || 0) + 1;
    }

    // Endpoint counts
    if (evt.path) {
      endpointCounts[evt.path] = (endpointCounts[evt.path] || 0) + 1;
    }

    // User-agent counts
    if (evt.user_agent) {
      const simplifiedUa = simplifyUserAgent(evt.user_agent);
      uaCounts[simplifiedUa] = (uaCounts[simplifiedUa] || 0) + 1;
    }

    // Referrer counts
    if (evt.referer && evt.referer !== '-') {
      referrerCounts[evt.referer] = (referrerCounts[evt.referer] || 0) + 1;
    }

    // Bot detection
    if (evt.is_bot) {
      botCount++;
    }

    // Stream buffer
    streamEvents.unshift(evt);
    if (streamEvents.length > MAX_STREAM_ROWS) {
      streamEvents.pop();
    }

    if (isLive) {
      prependStreamRow(evt);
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
      void card.offsetWidth; // Trigger reflow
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

  // --- Stream Row Rendering ---
  function eventMatchesFilter(evt) {
    if (chipFilter === 'error') {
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
      return ip.includes(q) || path.includes(q) || method.includes(q) || status.includes(q) || ua.includes(q);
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
    tdIp.className = 'ip-cell';
    tdIp.textContent = evt.ip || '—';

    const tdSize = document.createElement('td');
    tdSize.textContent = formatBytes(evt.bytes || 0);

    const tdType = document.createElement('td');
    const badgeType = document.createElement('span');
    if (evt.is_bot) {
      badgeType.className = 'badge badge-bot';
      badgeType.textContent = 'BOT';
    } else {
      badgeType.className = 'badge badge-user';
      badgeType.textContent = 'USER';
    }
    tdType.appendChild(badgeType);

    tr.appendChild(tdTime);
    tr.appendChild(tdMethod);
    tr.appendChild(tdStatus);
    tr.appendChild(tdPath);
    tr.appendChild(tdIp);
    tr.appendChild(tdSize);
    tr.appendChild(tdType);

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

  // --- Analytics Rankings ---
  function updateRankList(counts, containerEl, limit = 10) {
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
      keySpan.className = 'rank-key';
      keySpan.textContent = key;
      keySpan.title = key;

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
    updateRankList(ipCounts, topIpsList);
    updateRankList(endpointCounts, topEndpointsList);
    updateRankList(uaCounts, topUaList);
    updateRankList(referrerCounts, topReferrersList);
  }

  // --- Formatters ---
  function formatBytes(bytes) {
    if (bytes === 0) return '0 B';
    const k = 1024;
    const sizes = ['B', 'KB', 'MB', 'GB'];
    const i = Math.floor(Math.log(bytes) / Math.log(k));
    return parseFloat((bytes / Math.pow(k, i)).toFixed(1)) + ' ' + sizes[i];
  }

  // --- 1-Second Interval Heartbeat Loop ---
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

    // Error rate
    const errRate = totalRequests > 0 ? ((totalErrors / totalRequests) * 100).toFixed(1) : '0.0';
    errorRateEl.textContent = `${errRate}%`;

    // Bandwidth
    bandwidthRateEl.innerHTML = `${(bytesRate / 1024).toFixed(1)} <span class="kpi-unit">KB/s</span>`;
    bandwidthTotalEl.textContent = formatBytes(totalBytes);

    // Unique IPs
    uniqueIpsEl.textContent = Object.keys(ipCounts).length.toLocaleString();

    // Bots
    botCountEl.textContent = botCount.toLocaleString();
    const botPct = totalRequests > 0 ? Math.round((botCount / totalRequests) * 100) : 0;
    botPctEl.textContent = `${botPct}%`;

    // Update Traffic Chart
    trafficHistory.shift();
    trafficHistory.push(rps);
    trafficChart.update();

    // Update Status Chart
    statusChart.data.datasets[0].data = [
      statusCounts['2xx'],
      statusCounts['3xx'],
      statusCounts['4xx'],
      statusCounts['5xx']
    ];
    statusChart.update();

    // Update Method Chart
    methodChart.data.datasets[0].data = [
      methodCounts['GET'],
      methodCounts['POST'],
      methodCounts['PUT'],
      methodCounts['DELETE'],
      methodCounts['HEAD']
    ];
    methodChart.update();

    // Update rankings periodically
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

      // Flush paused buffer
      while (pausedBuffer.length > 0) {
        const item = pausedBuffer.shift();
        if (item.type === 'access') ingestAccessEvent(item, true);
        else if (item.type === 'error') ingestErrorEvent(item, true);
      }
    }
  }

  btnPause.addEventListener('click', togglePause);
  window.addEventListener('keydown', (e) => {
    if (e.code === 'Space' && document.activeElement !== filterInput) {
      e.preventDefault();
      togglePause();
    }
  });

  // --- Clear Stream Data ---
  btnClear.addEventListener('click', () => {
    if (confirm('Clear telemetry buffers and reset counters?')) {
      streamEvents.length = 0;
      errorEvents.length = 0;
      streamTbody.innerHTML = '';
      errorLogList.innerHTML = '';
      errorBadge.textContent = '0';
      streamCountEl.textContent = '0';
      totalRequests = 0;
      totalErrors = 0;
      totalBytes = 0;
      botCount = 0;
      peakRps = 0;
      rpsPeakEl.textContent = '0';
      for (const k in statusCounts) statusCounts[k] = 0;
      for (const k in methodCounts) methodCounts[k] = 0;
      for (const k in ipCounts) delete ipCounts[k];
      for (const k in endpointCounts) delete endpointCounts[k];
      for (const k in uaCounts) delete uaCounts[k];
      for (const k in referrerCounts) delete referrerCounts[k];
      trafficHistory.fill(0);
      trafficChart.update();
      statusChart.update();
      methodChart.update();
      updateTopRankings();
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
      summary: {
        total_requests: totalRequests,
        total_errors: totalErrors,
        total_bytes: totalBytes,
        bot_requests: botCount
      },
      status_counts: statusCounts,
      method_counts: methodCounts,
      top_ips: Object.entries(ipCounts).sort((a,b) => b[1]-a[1]).slice(0, 50),
      top_endpoints: Object.entries(endpointCounts).sort((a,b) => b[1]-a[1]).slice(0, 50),
      recent_events: streamEvents.slice(0, 300)
    };
    downloadFile(JSON.stringify(data, null, 2), `crystal-telemetry-${Date.now()}.json`, 'application/json');
  });

  exportCsvBtn.addEventListener('click', (e) => {
    e.preventDefault();
    let csv = 'Time,Method,Status,Path,IP,Bytes,IsBot,UserAgent,Referer\n';
    streamEvents.forEach(evt => {
      const cleanUa = `"${(evt.user_agent || '').replace(/"/g, '""')}"`;
      const cleanRef = `"${(evt.referer || '').replace(/"/g, '""')}"`;
      csv += `"${evt.time || ''}","${evt.method || 'GET'}",${evt.status},"${evt.path || '/'}",${evt.ip || ''},${evt.bytes || 0},${evt.is_bot ? 1 : 0},${cleanUa},${cleanRef}\n`;
    });
    downloadFile(csv, `crystal-telemetry-${Date.now()}.csv`, 'text/csv');
  });

  // --- Search & Filter Bar ---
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
