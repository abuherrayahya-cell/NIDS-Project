/**
 * AI-NIDS Monitor — Strictly Aligned with live_bridge.py
 * Flask endpoint: GET http://127.0.0.1:5000/api/detections (exact 13 detection_data keys)
 * Timezone: UTC (matching datetime.datetime.now(datetime.timezone.utc) in live_bridge.py)
 */

document.addEventListener('DOMContentLoaded', () => {
  // =========================================================================
  // 1. API ENDPOINT (FROM live_bridge.py)
  // =========================================================================
  const FLASK_API_URL = 'http://127.0.0.1:5000/api/detections';
  const FLASK_EXPORT_URL = 'http://127.0.0.1:5000/api/export';

  // =========================================================================
  // 2. APPLICATION STATE
  // =========================================================================
  const state = {
    isRunning: true,
    sourceMode: 'flask', // Default: strictly real data from live_bridge.py (:5000)
    flaskOnline: false,
    dbTotal: 0,
    dbFile: 'nids_logs.db',
    verdictFilter: 'all', // 'all' | 'Attack' | 'Normal'
    searchQuery: '',
    items: [], // Strictly up to 50 items matching deque(maxlen=50) in live_bridge.py
    seenKeys: new Set(),
    latestAttackItem: null,
    recentNormalTick: 0,
    recentAttackTick: 0
  };

  // =========================================================================
  // 3. UTC TIME FORMATTERS (MATCHING live_bridge.py timezone.utc)
  // =========================================================================
  const utcTimeFormatter = new Intl.DateTimeFormat('en-GB', {
    timeZone: 'UTC',
    hour: '2-digit',
    minute: '2-digit',
    second: '2-digit',
    hour12: false
  });

  const utcDateFormatter = new Intl.DateTimeFormat('en-CA', {
    timeZone: 'UTC',
    year: 'numeric',
    month: '2-digit',
    day: '2-digit'
  });

  function parseTimestamp(rawTs) {
    if (!rawTs) return new Date();
    // Fix "+00:00Z" suffix produced by datetime.now(timezone.utc).isoformat() + "Z" in live_bridge.py
    const cleaned = String(rawTs).replace(/\+00:00Z$/, 'Z');
    const dt = new Date(cleaned);
    return isNaN(dt.getTime()) ? new Date() : dt;
  }

  function formatUtcTime(rawOrDate, includeMs = true, includeZone = true) {
    const dt = rawOrDate instanceof Date ? rawOrDate : parseTimestamp(rawOrDate);
    const hms = utcTimeFormatter.format(dt);
    const ms = includeMs ? '.' + String(dt.getUTCMilliseconds()).padStart(3, '0').slice(0, 2) : '';
    const zone = includeZone ? ' UTC' : '';
    return `${hms}${ms}${zone}`;
  }

  function formatUtcDate(dateObj) {
    return utcDateFormatter.format(dateObj);
  }

  // =========================================================================
  // 4. EXACT detection_data NORMALIZER & DEMO GENERATOR (13 KEYS ONLY)
  // =========================================================================
  // Matches lines 166-180 in live_bridge.py:
  // id, verdict, type, source, target, port, protocol, confidence, severity, packets, bytes, model, timestamp
  function normalizeDetection(raw) {
    const verdict = raw.verdict === 'Attack' ? 'Attack' : 'Normal';
    const pred = verdict === 'Attack' ? 1 : 0;
    const packets = Number(raw.packets ?? 1);
    const bytesStr = typeof raw.bytes === 'string' ? raw.bytes : `${Number(raw.bytes || 0)} B`;
    const bytesNum = parseInt(bytesStr.replace(/[^\d]/g, ''), 10) || 0;

    const id = Number(raw.id || Date.now());
    const source = String(raw.source || '0.0.0.0');
    const target = String(raw.target || '0.0.0.0');
    const port = String(raw.port ?? '0');
    const protocol = String(raw.protocol || 'TCP');
    const timestamp = String(raw.timestamp || new Date().toISOString());

    return {
      id: id,
      verdict: verdict,
      type: String(raw.type || 'Network Flow'),
      source: source,
      target: target,
      port: port,
      protocol: protocol,
      confidence: Number(raw.confidence ?? 0.0),
      severity: raw.severity || (pred === 1 ? 'High' : 'Low'),
      packets: packets,
      bytes: bytesStr,
      model: String(raw.model || 'Random Forest'),
      timestamp: timestamp,
      // Internal helpers for sorting/deduplication
      _bytesNum: bytesNum,
      _uid: `${id}_${source}_${target}_${port}_${protocol}_${packets}_${timestamp}`
    };
  }

  // =========================================================================
  // 5. CHARTS INITIALIZATION
  // =========================================================================
  let timelineChart = null;
  let protocolChart = null;

  function initCharts() {
    const ctxTime = document.getElementById('trafficThroughputChart').getContext('2d');
    const labels = [];
    const normData = [];
    const atkData = [];
    const now = new Date();

    for (let i = 14; i >= 0; i--) {
      const d = new Date(now.getTime() - i * 2000);
      labels.push(formatUtcTime(d, false, false));
      normData.push(0);
      atkData.push(0);
    }

    const gradNormal = ctxTime.createLinearGradient(0, 0, 0, 240);
    gradNormal.addColorStop(0, 'rgba(52, 211, 153, 0.22)');
    gradNormal.addColorStop(1, 'rgba(52, 211, 153, 0.01)');

    const gradAttack = ctxTime.createLinearGradient(0, 0, 0, 240);
    gradAttack.addColorStop(0, 'rgba(248, 113, 113, 0.25)');
    gradAttack.addColorStop(1, 'rgba(248, 113, 113, 0.01)');

    timelineChart = new Chart(ctxTime, {
      type: 'line',
      data: {
        labels,
        datasets: [
          {
            label: 'Normal (pred=0)',
            data: normData,
            borderColor: '#34d399',
            backgroundColor: gradNormal,
            borderWidth: 2,
            tension: 0.32,
            fill: true,
            pointRadius: 2,
            pointBackgroundColor: '#34d399'
          },
          {
            label: 'Attack (pred=1)',
            data: atkData,
            borderColor: '#f87171',
            backgroundColor: gradAttack,
            borderWidth: 2,
            tension: 0.32,
            fill: true,
            pointRadius: 2.5,
            pointBackgroundColor: '#f87171'
          }
        ]
      },
      options: {
        responsive: true,
        maintainAspectRatio: false,
        animation: { duration: 200 },
        plugins: {
          legend: { display: false },
          tooltip: {
            backgroundColor: '#0f1623',
            titleColor: '#f8fafc',
            bodyColor: '#cbd5e1',
            borderColor: '#334155',
            borderWidth: 1
          }
        },
        scales: {
          x: {
            grid: { color: '#1e293b' },
            ticks: { color: '#94a3b8', font: { family: 'JetBrains Mono', size: 10 }, maxTicksLimit: 8 }
          },
          y: {
            grid: { color: '#1e293b' },
            ticks: { color: '#94a3b8', font: { family: 'JetBrains Mono', size: 10 }, precision: 0 },
            beginAtZero: true
          }
        }
      }
    });

    const ctxProto = document.getElementById('protocolDistributionChart').getContext('2d');
    protocolChart = new Chart(ctxProto, {
      type: 'doughnut',
      data: {
        labels: ['TCP', 'UDP', 'ICMP'],
        datasets: [{
          data: [1, 1, 1],
          backgroundColor: ['#38bdf8', '#818cf8', '#64748b'],
          borderColor: '#0f1623',
          borderWidth: 2
        }]
      },
      options: {
        responsive: true,
        maintainAspectRatio: false,
        cutout: '68%',
        plugins: {
          legend: { display: false },
          tooltip: {
            backgroundColor: '#0f1623',
            titleColor: '#f8fafc',
            bodyColor: '#cbd5e1',
            borderColor: '#334155',
            borderWidth: 1
          }
        }
      }
    });
  }

  // =========================================================================
  // 6. UI RENDERING (STRICTLY FROM detection_data)
  // =========================================================================
  function matchesFilter(item) {
    if (state.verdictFilter !== 'all' && item.verdict !== state.verdictFilter) return false;
    if (state.searchQuery.trim() !== '') {
      const q = state.searchQuery.toLowerCase();
      const hay = `${item.id} ${item.source} ${item.target} ${item.port} ${item.protocol} ${item.verdict} ${item.severity} ${item.model}`.toLowerCase();
      if (!hay.includes(q)) return false;
    }
    return true;
  }

  function refreshDashboard() {
    const items = state.items;
    const total = items.length;
    let normalCount = 0;
    let attackCount = 0;
    let totalPackets = 0;
    let totalBytes = 0;
    let confSum = 0;
    const protoCounts = { TCP: 0, UDP: 0, ICMP: 0 };

    items.forEach(item => {
      if (item.verdict === 'Attack') attackCount++;
      else normalCount++;

      totalPackets += item.packets;
      totalBytes += item._bytesNum;
      confSum += item.confidence;

      if (protoCounts[item.protocol] !== undefined) {
        protoCounts[item.protocol]++;
      }
    });

    // Update Nav Counter
    document.getElementById('navAlertBadge').textContent = attackCount;

    // Update KPI Cards
    document.getElementById('kpiTotalFlows').textContent = total;
    document.getElementById('kpiDequeCount').textContent = `${total} / 50 in deque`;
    document.getElementById('kpiTotalPackets').textContent = totalPackets.toLocaleString();
    document.getElementById('kpiTotalBytes').textContent = `${totalBytes.toLocaleString()} B`;

    const normPct = total > 0 ? ((normalCount / total) * 100).toFixed(1) : '0.0';
    const atkPct = total > 0 ? ((attackCount / total) * 100).toFixed(1) : '0.0';

    document.getElementById('kpiNormalFlows').textContent = normalCount;
    document.getElementById('kpiNormalRatio').textContent = `${normPct}%`;
    document.getElementById('kpiNormalProgress').style.width = `${normPct}%`;

    document.getElementById('kpiAttackFlows').textContent = attackCount;
    document.getElementById('kpiAttackRatio').textContent = `${atkPct}%`;
    document.getElementById('kpiAttackProgress').style.width = `${atkPct}%`;

    const meanConf = total > 0 ? (confSum / total).toFixed(1) : '0.0';
    document.getElementById('kpiAvgConfidence').textContent = `${meanConf}%`;
    if (items[0]) {
      document.getElementById('kpiModelName').textContent = items[0].model;
    }

    // Update Protocol Doughnut Chart
    if (protocolChart) {
      protocolChart.data.datasets[0].data = [protoCounts.TCP, protoCounts.UDP, protoCounts.ICMP];
      protocolChart.update('none');
    }

    document.getElementById('protocolSummaryList').innerHTML = [
      { name: 'TCP (proto=6)', count: protoCounts.TCP, color: '#38bdf8' },
      { name: 'UDP (proto=17)', count: protoCounts.UDP, color: '#818cf8' },
      { name: 'ICMP (proto=1)', count: protoCounts.ICMP, color: '#64748b' }
    ].map(p => `
      <div class="doughnut-stat-item">
        <span class="doughnut-stat-label">
          <span class="dot" style="background:${p.color}"></span>
          ${p.name}
        </span>
        <span class="doughnut-stat-count">${p.count}</span>
      </div>
    `).join('');

    // Render Detections Table
    const filtered = items.filter(matchesFilter);
    document.getElementById('liveAlertCounter').textContent = `${filtered.length} items`;

    const tbody = document.getElementById('alertsTableBody');
    if (filtered.length === 0) {
      const msg = state.flaskOnline
        ? 'Connected to live_bridge.py (:5000) — Waiting for active flows to complete (FLOW_TIMEOUT_SECONDS = 10.0s)...'
        : 'Waiting for connection to live_bridge.py at http://127.0.0.1:5000/api/detections ...';
      tbody.innerHTML = `
        <tr>
          <td colspan="13" style="text-align:center; padding: 2.2rem 1rem; color: #94a3b8; font-family: var(--font-mono); font-size: 0.82rem;">
            <i class="fa-solid fa-satellite-dish" style="margin-right: 0.4rem; color: #38bdf8;"></i>
            ${msg}
          </td>
        </tr>
      `;
      return;
    }

    tbody.innerHTML = filtered.map((item, idx) => `
      <tr data-idx="${idx}">
        <td class="mono-cell">${item.id}</td>
        <td class="time-cell">${formatUtcTime(item.timestamp, true, true)}</td>
        <td>
          <span class="verdict-tag ${item.verdict === 'Attack' ? 'verdict-attack' : 'verdict-normal'}">
            <i class="fa-solid ${item.verdict === 'Attack' ? 'fa-triangle-exclamation' : 'fa-check'}"></i>
            ${item.verdict}
          </span>
        </td>
        <td><span class="sev-badge sev-${item.severity}">${item.severity}</span></td>
        <td class="mono-cell">${item.type}</td>
        <td class="ip-cell">${item.source}</td>
        <td class="ip-cell">${item.target}</td>
        <td class="mono-cell">${item.port}</td>
        <td><span class="proto-badge">${item.protocol}</span></td>
        <td class="mono-cell">${item.packets}</td>
        <td class="mono-cell">${item.bytes}</td>
        <td>
          <div class="confidence-wrapper">
            <div class="confidence-bar">
              <div class="confidence-fill ${item.verdict === 'Attack' ? 'attack' : ''}" style="width:${item.confidence}%"></div>
            </div>
            <span class="confidence-value">${item.confidence}%</span>
          </div>
        </td>
        <td class="mono-cell">${item.model}</td>
      </tr>
    `).join('');

    tbody.querySelectorAll('tr[data-idx]').forEach(tr => {
      tr.addEventListener('click', () => {
        const selected = filtered[Number(tr.dataset.idx)];
        if (selected) openDrawer(selected);
      });
    });
  }

  // =========================================================================
  // 7. RAW JSON DRAWER (EXACT 13 KEYS OF detection_data)
  // =========================================================================
  const drawer = document.getElementById('detailsDrawer');
  const backdrop = document.getElementById('drawerBackdrop');

  function openDrawer(item) {
    if (!item) return;

    document.getElementById('drawerFlowId').textContent = `ID: ${item.id}`;
    document.getElementById('drawerTitle').textContent = `${item.verdict} (${item.severity}) — ${item.source} → ${item.target}:${item.port}`;

    const rawJson = {
      id: item.id,
      verdict: item.verdict,
      type: item.type,
      source: item.source,
      target: item.target,
      port: item.port,
      protocol: item.protocol,
      confidence: item.confidence,
      severity: item.severity,
      packets: item.packets,
      bytes: item.bytes,
      model: item.model,
      timestamp: item.timestamp
    };

    document.getElementById('drawerBody').innerHTML = `
      <div class="drawer-kv-grid">
        <div class="drawer-kv-item">
          <div class="drawer-kv-label">id</div>
          <div class="drawer-kv-val">${item.id}</div>
        </div>
        <div class="drawer-kv-item">
          <div class="drawer-kv-label">timestamp (UTC)</div>
          <div class="drawer-kv-val">${formatUtcTime(item.timestamp, true, true)}</div>
        </div>
        <div class="drawer-kv-item">
          <div class="drawer-kv-label">verdict</div>
          <div class="drawer-kv-val">${item.verdict}</div>
        </div>
        <div class="drawer-kv-item">
          <div class="drawer-kv-label">severity</div>
          <div class="drawer-kv-val">${item.severity}</div>
        </div>
        <div class="drawer-kv-item">
          <div class="drawer-kv-label">type</div>
          <div class="drawer-kv-val">${item.type}</div>
        </div>
        <div class="drawer-kv-item">
          <div class="drawer-kv-label">model</div>
          <div class="drawer-kv-val">${item.model}</div>
        </div>
        <div class="drawer-kv-item">
          <div class="drawer-kv-label">source</div>
          <div class="drawer-kv-val">${item.source}</div>
        </div>
        <div class="drawer-kv-item">
          <div class="drawer-kv-label">target</div>
          <div class="drawer-kv-val">${item.target}</div>
        </div>
        <div class="drawer-kv-item">
          <div class="drawer-kv-label">port</div>
          <div class="drawer-kv-val">${item.port}</div>
        </div>
        <div class="drawer-kv-item">
          <div class="drawer-kv-label">protocol</div>
          <div class="drawer-kv-val">${item.protocol}</div>
        </div>
        <div class="drawer-kv-item">
          <div class="drawer-kv-label">packets</div>
          <div class="drawer-kv-val">${item.packets}</div>
        </div>
        <div class="drawer-kv-item">
          <div class="drawer-kv-label">bytes</div>
          <div class="drawer-kv-val">${item.bytes}</div>
        </div>
        <div class="drawer-kv-item">
          <div class="drawer-kv-label">confidence</div>
          <div class="drawer-kv-val">${item.confidence}%</div>
        </div>
      </div>

      <div>
        <div class="drawer-kv-label" style="margin-bottom:0.4rem;">Exact JSON Object from <code>GET /api/detections</code></div>
        <pre style="background:#070a12;border:1px solid #1e293b;padding:0.75rem;border-radius:6px;font-family:var(--font-mono);font-size:0.74rem;overflow-x:auto;color:#e2e8f0;">${JSON.stringify(rawJson, null, 2)}</pre>
      </div>
    `;

    backdrop.hidden = false;
    drawer.classList.add('open');
  }

  function closeDrawer() {
    drawer.classList.remove('open');
    backdrop.hidden = true;
  }

  document.getElementById('btnCloseDrawer').addEventListener('click', closeDrawer);
  backdrop.addEventListener('click', closeDrawer);

  // =========================================================================
  // 8. REAL-TIME SECURITY ALERT BANNER & POLLING LOOP
  // =========================================================================
  const alertBanner = document.getElementById('liveAlertBanner');
  const alertDetails = document.getElementById('liveAlertDetails');

  function triggerAlertBanner(attackItem) {
    state.latestAttackItem = attackItem;
    if (!alertBanner || !alertDetails) return;
    alertDetails.innerHTML = `From: <code>${attackItem.source}</code> &rarr; To: <code>${attackItem.target}:${attackItem.port}</code> (<code>${attackItem.protocol}</code>) | Confidence: <code>${attackItem.confidence}%</code>`;
    alertBanner.hidden = false;
  }

  function hideAlertBanner() {
    if (alertBanner) alertBanner.hidden = true;
  }

  document.getElementById('btnDismissAlert')?.addEventListener('click', hideAlertBanner);
  document.getElementById('btnInspectLatestAttack')?.addEventListener('click', () => {
    if (state.latestAttackItem) openDrawer(state.latestAttackItem);
  });

  function prependItem(item, refresh = true) {
    if (state.seenKeys.has(item._uid)) return;
    state.seenKeys.add(item._uid);

    state.items.unshift(item);
    // Keep maxlen=50 just like recent_detections = deque(maxlen=50) in live_bridge.py
    while (state.items.length > 50) {
      state.items.pop();
    }

    if (item.verdict === 'Attack') {
      state.recentAttackTick++;
      triggerAlertBanner(item);
    } else {
      state.recentNormalTick++;
    }

    if (refresh) refreshDashboard();
  }

  function updateSqliteBadge() {
    const badge = document.getElementById('sqliteStatusBadge');
    if (!badge) return;
    const count = state.dbTotal > 0 ? state.dbTotal : state.items.length;
    badge.innerHTML = `<i class="fa-solid fa-database"></i> SQLite: ${state.dbFile} (${count})`;
  }

  async function pollFlask() {
    try {
      const controller = new AbortController();
      const t = setTimeout(() => controller.abort(), 2500);
      const res = await fetch(FLASK_API_URL, { signal: controller.signal, cache: 'no-store' });
      clearTimeout(t);
      if (!res.ok) throw new Error('HTTP ' + res.status);
      const data = await res.json();

      const wasOffline = !state.flaskOnline;
      state.flaskOnline = true;
      if (typeof data.db_total === 'number') state.dbTotal = data.db_total;
      if (typeof data.db_file === 'string' && data.db_file) state.dbFile = data.db_file;
      updateStatusBox();
      updateSqliteBadge();

      if (Array.isArray(data.items)) {
        if (data.items.length === 0 && state.items.length > 0) {
          state.items = [];
          state.seenKeys.clear();
          refreshDashboard();
          return true;
        }
        const chronological = [...data.items].reverse();
        let changed = wasOffline;
        chronological.forEach(raw => {
          const item = normalizeDetection(raw);
          if (!state.seenKeys.has(item._uid)) {
            prependItem(item, false);
            changed = true;
          }
        });
        if (changed) refreshDashboard();
      }
      return true;
    } catch {
      const wasOnline = state.flaskOnline;
      state.flaskOnline = false;
      updateStatusBox();
      if (wasOnline) refreshDashboard();
      return false;
    }
  }

  function updateStatusBox() {
    const dot = document.getElementById('backendStatusDot');
    const txt = document.getElementById('backendStatusText');
    const sub = document.getElementById('backendSubText');

    if (!state.isRunning) {
      dot.className = 'status-dot paused';
      txt.textContent = 'POLLING PAUSED';
      sub.textContent = 'Paused by user';
      return;
    }

    dot.className = 'status-dot';
    if (state.flaskOnline) {
      txt.textContent = 'CONNECTED TO FLASK (:5000)';
      sub.textContent = 'Live from live_bridge.py';
    } else {
      dot.className = 'status-dot paused';
      txt.textContent = 'FLASK OFFLINE (:5000)';
      sub.textContent = 'Run python live_bridge.py';
    }
  }

  // =========================================================================
  // 8B. EXPORT EXCEL / CSV SECURITY REPORT (SQLITE BACKEND + CLIENT FALLBACK)
  // =========================================================================
  function downloadClientCsv() {
    const headers = [
      'id', 'timestamp', 'verdict', 'severity', 'type',
      'source', 'target', 'port', 'protocol',
      'packets', 'bytes', 'confidence', 'model'
    ];
    const escapeCell = (v) => `"${String(v ?? '').replace(/"/g, '""')}"`;
    const rows = state.items.map(it =>
      headers.map(h => escapeCell(it[h])).join(',')
    );
    const csvContent = '\uFEFF' + [headers.join(','), ...rows].join('\r\n');
    const blob = new Blob([csvContent], { type: 'text/csv;charset=utf-8;' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `AI_NIDS_Security_Report_${new Date().toISOString().slice(0, 10)}.csv`;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    URL.revokeObjectURL(url);
  }

  async function exportCsvReport() {
    if (state.flaskOnline) {
      try {
        const res = await fetch(FLASK_EXPORT_URL, { cache: 'no-store' });
        if (res.ok) {
          const blob = await res.blob();
          const url = URL.createObjectURL(blob);
          const a = document.createElement('a');
          a.href = url;
          a.download = `AI_NIDS_Security_Report_${new Date().toISOString().slice(0, 10)}.csv`;
          document.body.appendChild(a);
          a.click();
          document.body.removeChild(a);
          URL.revokeObjectURL(url);
          return;
        }
      } catch {
        // Fallback to current table items if /api/export is unavailable
      }
    }
    downloadClientCsv();
  }

  document.getElementById('btnExportCsv')?.addEventListener('click', exportCsvReport);

  setInterval(async () => {
    if (!state.isRunning) return;
    await pollFlask();
  }, 1200);

  // Slide timeline every 2 seconds
  setInterval(() => {
    if (!state.isRunning || !timelineChart) return;
    timelineChart.data.labels.push(formatUtcTime(new Date(), false, false));
    timelineChart.data.datasets[0].data.push(state.recentNormalTick);
    timelineChart.data.datasets[1].data.push(state.recentAttackTick);

    if (timelineChart.data.labels.length > 20) {
      timelineChart.data.labels.shift();
      timelineChart.data.datasets[0].data.shift();
      timelineChart.data.datasets[1].data.shift();
    }
    timelineChart.update('none');
    state.recentNormalTick = 0;
    state.recentAttackTick = 0;
  }, 2000);

  // =========================================================================
  // 9. UI EVENTS & CLOCK
  // =========================================================================
  document.getElementById('btnToggleMonitoring').addEventListener('click', () => {
    state.isRunning = !state.isRunning;
    const btn = document.getElementById('btnToggleMonitoring');
    const icon = document.getElementById('toggleIcon');
    const text = document.getElementById('toggleText');
    if (state.isRunning) {
      btn.classList.remove('paused-state');
      icon.className = 'fa-solid fa-pause';
      text.textContent = 'Pause Polling';
    } else {
      btn.classList.add('paused-state');
      icon.className = 'fa-solid fa-play';
      text.textContent = 'Resume Polling';
    }
    updateStatusBox();
  });

  document.getElementById('dataSourceMode').addEventListener('change', (e) => {
    state.sourceMode = e.target.value;
    updateStatusBox();
  });

  document.getElementById('btnClearTable').addEventListener('click', () => {
    state.items = [];
    state.seenKeys.clear();
    state.latestAttackItem = null;
    hideAlertBanner();
    refreshDashboard();
  });

  document.getElementById('filterInput').addEventListener('input', (e) => {
    state.searchQuery = e.target.value;
    refreshDashboard();
  });

  document.querySelectorAll('.filter-pill').forEach(pill => {
    pill.addEventListener('click', () => {
      document.querySelectorAll('.filter-pill').forEach(p => p.classList.remove('active'));
      pill.classList.add('active');
      state.verdictFilter = pill.dataset.filter;
      refreshDashboard();
    });
  });

  function updateClock() {
    const now = new Date();
    document.getElementById('liveTime').textContent = formatUtcTime(now, false, true);
    document.getElementById('liveDate').textContent = formatUtcDate(now) + ' (UTC)';
  }
  setInterval(updateClock, 1000);
  updateClock();

  // =========================================================================
  // 10. BOOTSTRAP (ZERO FAKE DATA — STRICTLY REAL LIVE CAPTURE BY DEFAULT)
  // =========================================================================
  initCharts();
  refreshDashboard();
  updateStatusBox();
  pollFlask();
});
