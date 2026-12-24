/* Interceptor live dashboard — consumes the real Flask API (live_bridge_v5.py).
   Every number on every page comes from /api/* ; nothing here is simulated.
   The one approximation left is the map's pin placement (lat/long based,
   approximate against the stylized illustration) — the Actions page's
   "Block" button is a real Windows Firewall rule via netsh, not a local
   note. */

const API_BASE = "http://127.0.0.1:5000";
// nids_launcher.py — a separate, tiny always-on helper (different port) that
// can start/stop the real engine; see that file's own docstring for setup.
const LAUNCHER_BASE = "http://127.0.0.1:5057";
const REFRESH_INTERVAL_MS = 3000;
const PAGE_SIZE = 50;

// --- Login (single fixed admin account, token held in memory on the
// server only — restarting live_bridge_v5.py invalidates every token, which
// just bounces the dashboard back to the login screen, handled below). ---
const AUTH_TOKEN_KEY = "ai_nids_token";
const AUTH_USERNAME_KEY = "ai_nids_username";
let authToken = localStorage.getItem(AUTH_TOKEN_KEY) || null;
const $ = (selector, root = document) => root.querySelector(selector);
const $$ = (selector, root = document) => [...root.querySelectorAll(selector)];

let latestItems = [];           // last 50, from /api/detections (Dashboard)
let selectedDetectionId = null;
let currentFilter = "All";      // Dashboard alert-list severity filter
let searchTerm = "";            // Dashboard global search
let currentPage = "Dashboard";
let pollTimer = null;

// --- Hunt / Detections page local state ---
let huntVerdict = "All";
let detVerdict = "All";
let detOffset = 0;

// --- Geolocation (client-side, best-effort) ---
const geoCache = new Map();     // ip -> {lat, lon} | "private" | "pending" | "failed"
const PRIVATE_PREFIXES = ["10.", "192.168.", "127.", "169.254.", "0."];
function isPrivateIp(ip) {
  if (!ip) return true;
  if (PRIVATE_PREFIXES.some(p => ip.startsWith(p))) return true;
  const m = ip.match(/^172\.(\d+)\./);
  if (m) { const n = Number(m[1]); if (n >= 16 && n <= 31) return true; }
  return false;
}

// ---------------------------------------------------------------- utilities
function toast(message) {
  const el = $("#toast");
  if (!el) return;
  el.textContent = message;
  el.classList.add("show");
  clearTimeout(window.toastTimer);
  window.toastTimer = setTimeout(() => el.classList.remove("show"), 2600);
}
function setApiStatus(connected, message = "") {
  const el = $("#apiStatus");
  if (!el) return;
  el.classList.toggle("online", connected);
  el.classList.toggle("offline", !connected);
  el.innerHTML = `<i></i>${connected ? "API CONNECTED" : "API DISCONNECTED"}`;
  el.title = message || (connected ? "Flask API is responding" : "Cannot reach Flask at 127.0.0.1:5000");
}
function safe(value, fallback = "—") {
  return value === null || value === undefined || value === "" ? fallback : String(value);
}
function formatTime(value) {
  if (!value) return "Time unavailable";
  const date = new Date(value);
  return Number.isNaN(date.getTime()) ? String(value) : date.toLocaleString();
}
function formatBytes(value) {
  if (typeof value === "string") {
    const n = parseInt(value, 10);
    if (Number.isNaN(n)) return value;
    value = n;
  }
  const n = Number(value);
  if (!Number.isFinite(n)) return "—";
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`;
  return `${(n / (1024 * 1024)).toFixed(1)} MB`;
}
function formatUptime(seconds) {
  seconds = Math.max(0, Math.floor(seconds));
  const h = Math.floor(seconds / 3600);
  const m = Math.floor((seconds % 3600) / 60);
  const s = seconds % 60;
  if (h > 0) return `${h}h ${m}m`;
  if (m > 0) return `${m}m ${s}s`;
  return `${s}s`;
}
function severityClass(value) {
  const v = String(value || "Low").toLowerCase();
  if (v === "critical") return "critical";
  if (v === "high") return "high";
  if (v === "medium") return "medium";
  return "low";
}
function isAttack(item) {
  return String(item.verdict || "").toLowerCase() === "attack";
}
function detectionTitle(item) {
  return `${safe(item.verdict, "Unknown")}: ${safe(item.type, "Network Flow")}`;
}
async function getJSON(url) {
  const headers = authToken ? { Authorization: `Bearer ${authToken}` } : {};
  const response = await fetch(url, { cache: "no-store", headers });
  if (response.status === 401) {
    showLoginOverlay("Session expired — please log in again.");
    throw new Error("Unauthorized");
  }
  if (!response.ok) throw new Error(`HTTP ${response.status}`);
  return response.json();
}

// ------------------------------------------------------------------- login
function showLoginOverlay(message) {
  authToken = null;
  localStorage.removeItem(AUTH_TOKEN_KEY);
  if (pollTimer) { clearInterval(pollTimer); pollTimer = null; }
  const overlay = $("#loginOverlay");
  if (!overlay) return;
  overlay.classList.remove("hidden");
  const err = $("#loginError");
  if (err) err.textContent = message || "";
  setTimeout(() => $("#loginUsername")?.focus(), 50);
}
function hideLoginOverlay() {
  $("#loginOverlay")?.classList.add("hidden");
  const u = $("#usersUsername");
  if (u) u.textContent = localStorage.getItem(AUTH_USERNAME_KEY) || "admin";
}
function startApp() {
  hideLoginOverlay();
  pollCurrentPage();
  pollTimer = setInterval(pollCurrentPage, REFRESH_INTERVAL_MS);
}

$("#loginForm").addEventListener("submit", async (e) => {
  e.preventDefault();
  const username = $("#loginUsername").value.trim();
  const password = $("#loginPassword").value;
  const btn = $("#loginSubmit");
  const err = $("#loginError");
  err.textContent = "";
  btn.disabled = true;
  try {
    const res = await fetch(`${API_BASE}/api/login`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ username, password }),
    });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) { err.textContent = data.error || "Login failed"; return; }
    authToken = data.token;
    localStorage.setItem(AUTH_TOKEN_KEY, authToken);
    localStorage.setItem(AUTH_USERNAME_KEY, username);
    startApp();
  } catch {
    err.textContent = "Cannot reach the API at 127.0.0.1:5000 — is live_bridge_v5.py running?";
  } finally {
    btn.disabled = false;
  }
});

$("#logoutBtn")?.addEventListener("click", async () => {
  try {
    await fetch(`${API_BASE}/api/logout`, { method: "POST", headers: { Authorization: `Bearer ${authToken}` } });
  } catch { /* logging out locally still works even if the API is unreachable */ }
  showLoginOverlay("Logged out.");
});

$("#exportCsvBtn")?.addEventListener("click", async () => {
  try {
    const res = await fetch(`${API_BASE}/api/export`, { headers: { Authorization: `Bearer ${authToken}` } });
    if (res.status === 401) { showLoginOverlay("Session expired — please log in again."); return; }
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    const blob = await res.blob();
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = "nids_report.csv";
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
  } catch {
    toast("Export failed — is the API running?");
  }
});

// -------------------------------------------------------------- Dashboard page
function visibleItems() {
  return latestItems.filter(item => {
    const level = safe(item.severity, "Low");
    const matchesLevel = currentFilter === "All" || level.toLowerCase() === currentFilter.toLowerCase();
    const haystack = [item.verdict, item.severity, item.type, item.source, item.target, item.port, item.protocol, item.model].join(" ").toLowerCase();
    return matchesLevel && haystack.includes(searchTerm);
  });
}

function renderStats(payload) {
  const attacks = latestItems.filter(isAttack);
  const uniqueIps = new Set(latestItems.flatMap(item => [item.source, item.target]).filter(Boolean));
  $("#activeAlertsValue").textContent = attacks.length;
  $("#attacksValue").textContent = attacks.length;
  $("#detectionsValue").textContent = Number(payload.db_total ?? latestItems.length).toLocaleString();
  $("#systemsValue").textContent = uniqueIps.size;
  $("#activeAlertsTrend").textContent = "LIVE";
  const normalShare = latestItems.length ? Math.round(((latestItems.length - attacks.length) / latestItems.length) * 100) : 0;
  const postureNormalPct = $("#postureNormalPct");
  if (postureNormalPct) postureNormalPct.textContent = `${normalShare}%`;
  const postureSystems = $("#postureSystems");
  if (postureSystems) postureSystems.textContent = uniqueIps.size;
}

function renderThreatTable() {
  const tbody = $("#threatTable");
  const attacks = latestItems.filter(isAttack);
  if (!attacks.length) {
    tbody.innerHTML = '<tr><td colspan="6" class="empty-state">No Attack verdicts in the latest 50 records. Normal traffic may still be recorded.</td></tr>';
    return;
  }
  tbody.innerHTML = attacks.slice(0, 30).map(item => `
    <tr data-id="${safe(item.id, "")}">
      <td class="ip">${safe(item.source)}</td>
      <td>${safe(item.protocol)} → ${safe(item.target)}</td>
      <td>${safe(item.packets, "0")}</td>
      <td>${Number(item.confidence || 0).toFixed(1)}%</td>
      <td><span class="severity ${severityClass(item.severity)}">${safe(item.severity)}</span></td>
      <td>${formatTime(item.timestamp)}</td>
    </tr>`).join("");
}

function renderAlerts() {
  const list = $("#alertList");
  const items = visibleItems();
  if (!items.length) {
    list.innerHTML = `<div class="empty-state">${latestItems.length ? "No detections match this filter." : "No detections received yet. Generate network traffic or check TShark."}</div>`;
    renderIncident(null);
    return;
  }
  list.innerHTML = items.slice(0, 50).map(item => {
    const selected = String(item.id) === String(selectedDetectionId);
    const score = Math.round(Number(item.confidence || 0));
    return `<button class="alert-item ${selected ? "selected" : ""}" data-id="${safe(item.id, "")}">
      <span class="score ${isAttack(item) ? "yellow-bg" : "green-bg"}">${score}</span>
      <span class="alert-copy"><b>${detectionTitle(item)}</b><small>${formatTime(item.timestamp)} · ${safe(item.protocol)} · Port ${safe(item.port)}</small></span>
      <i class="alert-indicator ${isAttack(item) ? "" : "normal-indicator"}"></i>
    </button>`;
  }).join("");
  $$(".alert-item", list).forEach(button => button.addEventListener("click", () => {
    selectedDetectionId = button.dataset.id;
    const item = latestItems.find(entry => String(entry.id) === String(selectedDetectionId));
    renderAlerts();
    renderIncident(item);
  }));
  if (selectedDetectionId === null || !items.some(item => String(item.id) === String(selectedDetectionId))) {
    selectedDetectionId = items[0].id;
    renderIncident(items[0]);
  }
}

function renderIncident(item) {
  if (!item) {
    $("#incidentTitle").textContent = "No detection selected";
    $("#incidentMeta").textContent = "Waiting for Flask API data";
    $("#incidentDescription").textContent = "When the NIDS engine records a network flow, its details will appear here automatically.";
    $("#incidentSeverity").textContent = "—";
    $("#incidentSeverity").className = "tag medium-tag";
    $("#actorIp").textContent = "—";
    $("#incidentProtocol").textContent = "—";
    $("#incidentTarget").textContent = "—";
    $("#incidentPort").textContent = "—";
    $("#totalScore").textContent = "—";
    $("#incidentPackets").textContent = "0";
    $("#incidentBytes").textContent = "0 B";
    $("#incidentModel").textContent = "—";
    $("#incidentDbId").textContent = "—";
    return;
  }
  $("#incidentTitle").textContent = detectionTitle(item);
  $("#incidentMeta").textContent = `${formatTime(item.timestamp)} · Detection ID ${safe(item.id)}`;
  $("#incidentDescription").textContent = `${safe(item.verdict)} verdict from ${safe(item.source)} to ${safe(item.target)} using ${safe(item.protocol)} on destination port ${safe(item.port)}. Model: ${safe(item.model)}.`;
  $("#incidentSeverity").textContent = safe(item.severity);
  $("#incidentSeverity").className = `tag ${severityClass(item.severity)}-tag`;
  $("#actorIp").textContent = safe(item.source);
  $("#incidentProtocol").textContent = safe(item.protocol);
  $("#incidentTarget").textContent = safe(item.target);
  $("#incidentPort").textContent = safe(item.port);
  $("#totalScore").textContent = `${safe(item.confidence, "0")}%`;
  $("#incidentPackets").textContent = safe(item.packets, "0");
  $("#incidentBytes").textContent = formatBytes(item.bytes);
  $("#incidentModel").textContent = safe(item.model);
  $("#incidentDbId").textContent = `#${safe(item.id)}`;
}

// --- Real, interactive 2D map (Leaflet + dark-recolored OpenStreetMap tiles) ---
// A flat world map at OpenStreetMap's real max detail (individual streets and
// building outlines) — a 3D globe was tried, but every free dark-styled tile
// source for it topped out at a much lower zoom with no real detail past
// that point, so this keeps the full street/house-level detail the old map
// had. Every pin is a real geolocation result for a real IP seen in the
// detection history. Private IPs are never sent anywhere and never plotted
// (they can't be geolocated).
let leafletMap = null;
let markerLayer = null;
const markersByIp = new Map();        // ip -> its Leaflet marker (for update-in-place + click/lookup)
const lastAlertCountByIp = new Map(); // detects *new* attacks (vs. ones already drawn) to trigger the attack line
const lastNormalLineAt = new Map();   // throttles the (far more frequent) normal-traffic line per IP
const NORMAL_LINE_COOLDOWN_MS = 8000; // normal traffic can be constant; don't flood the map with lines
let geoFirstDraw = true; // suppress attack-line bursts for pre-existing history on first load
let homeMarker = null;
let homeLatLng = null;

function makePinIcon(color, size, pulseClass) {
  return L.divIcon({
    className: "geo-pin-wrap",
    html: `<span class="geo-pin ${pulseClass || ""}" style="--pin-color:${color};--pin-size:${size}px"></span>`,
    iconSize: [size, size],
    iconAnchor: [size / 2, size / 2],
    popupAnchor: [0, -size / 2],
    tooltipAnchor: [0, -size / 2],
  });
}

function initMap() {
  if (leafletMap || typeof L === "undefined" || !document.getElementById("leafletMap")) return;
  leafletMap = L.map("leafletMap", { worldCopyJump: true, minZoom: 2 }).setView([20, 10], 2);
  // CARTO's free dark-matter tiles now require an API key (shows an
  // "API KEY REQUIRED" watermark without one), so this uses OpenStreetMap's
  // own standard tile server instead — no key, no registration, ever, and
  // it goes all the way to zoom 19 (individual streets/building outlines). A
  // CSS filter (see style.css, .leaflet-tile-pane) recolors the light OSM
  // tiles to match the dashboard's dark navy/sky/indigo theme without losing
  // any of that detail — it's the exact same tiles, just recolored.
  L.tileLayer("https://tile.openstreetmap.org/{z}/{x}/{y}.png", {
    attribution: '&copy; <a href="https://www.openstreetmap.org/copyright">OpenStreetMap</a> contributors',
    maxZoom: 19,
  }).addTo(leafletMap);
  // Overlapping pins bundle into a count bubble until the user zooms in
  // (colors overridden in style.css to the navy/sky/indigo palette).
  markerLayer = (typeof L.markerClusterGroup === "function")
    ? L.markerClusterGroup({ maxClusterRadius: 45, disableClusteringAtZoom: 9, spiderfyOnMaxZoom: true })
    : L.layerGroup();
  markerLayer.addTo(leafletMap);
  const fitBtn = $("#mapFitAll");
  if (fitBtn) fitBtn.addEventListener("click", () => {
    const latlngs = [...markersByIp.values()].map(m => m.getLatLng());
    if (homeMarker) latlngs.push(homeMarker.getLatLng());
    if (latlngs.length) leafletMap.flyToBounds(L.latLngBounds(latlngs), { padding: [30, 30], maxZoom: 6 });
    else leafletMap.flyTo([20, 10], 2);
  });
  const demoBtn = $("#mapDemoBtn");
  if (demoBtn) demoBtn.addEventListener("click", runMapDemo);
  const demoClearBtn = $("#mapDemoClear");
  if (demoClearBtn) demoClearBtn.addEventListener("click", clearMapDemo);
  addHomeMarker();
}

// --- Demo pins: preview the map's visuals (pulse, size, clustering, the
// attack line) without waiting for real public-IP traffic to arrive. These
// are clearly fake (the popup says so) and never touch latestItems/the
// stats tiles/tables — purely a map preview, fully reversible via "Clear demo".
const demoIps = new Set();
function runMapDemo() {
  initMap();
  const spots = [
    { ip: "203.0.113.45", lat: 52.52, lon: 13.40, city: "Berlin", country: "Germany", alerts: 6 },
    { ip: "198.51.100.77", lat: 35.68, lon: 139.69, city: "Tokyo", country: "Japan", alerts: 2 },
    { ip: "192.0.2.10", lat: 40.71, lon: -74.01, city: "New York", country: "United States", alerts: 9 },
  ];
  spots.forEach(s => {
    geoCache.set(s.ip, { lat: s.lat, lon: s.lon, city: s.city, country: s.country });
    demoIps.add(s.ip);
  });
  drawGeoPins();
  spots.forEach((s, i) => setTimeout(() => fireAttackLine(s), i * 450));
  toast("Demo pins added — clearly fake data, just to preview the map. Click \"Clear demo\" when done.");
}
function clearMapDemo() {
  for (const ip of demoIps) {
    geoCache.delete(ip);
    lastAlertCountByIp.delete(ip);
    const m = markersByIp.get(ip);
    if (m) { markerLayer.removeLayer(m); markersByIp.delete(ip); }
  }
  demoIps.clear();
  drawGeoPins();
}

// Where is *this* NIDS system running? There's no sensor GPS to ask, so the
// only honest signal available is: geolocate the public IP this browser is
// browsing from. Uses ip-api.com (no key, 45 req/min, HTTP-only on the free
// tier — fine here since this dashboard itself is served over plain http://).
// Since this dashboard runs on the same machine as the capture engine, that's
// a real, if approximate, answer — typically accurate to the city/ISP level,
// not the exact building.
// Cached in localStorage for a day so a page reload (or restarting the
// server while testing) doesn't re-spend API calls on the same answer, and
// so one bad/rate-limited lookup doesn't need re-fetching every reload.
const HOME_GEO_CACHE_KEY = "interceptor_home_geo";
const HOME_GEO_CACHE_MS = 24 * 60 * 60 * 1000;
function placeHomeMarker(data) {
  const place = [data.city, data.regionName, data.country].filter(Boolean).join(", ");
  homeLatLng = [data.lat, data.lon];
  homeMarker = L.marker(homeLatLng, { icon: makePinIcon("#e6c15b", 16) }).addTo(leafletMap);
  homeMarker.bindPopup(
    `<b>This NIDS system</b><br>${place || "Location unavailable"}<br>Public IP: ${data.query || "—"}` +
    `<br><small>Approximate — based on your public IP's registered location, not exact GPS.</small>`
  );
  homeMarker.bindTooltip(`This system · ${place || data.query || ""}`, { className: "geo-tooltip", direction: "top" });
  // No click->flyTo handler here — it used to fight Leaflet's own popup-open
  // pan animation and could freeze the map mid-way through (see the note on
  // the attacker/monitored markers below for the full story/fix).
  const badge = $("#homeLocationBadge");
  if (badge) badge.textContent = place ? `· This system: ${place}` : "";
}
function addHomeMarker() {
  try {
    const cached = JSON.parse(localStorage.getItem(HOME_GEO_CACHE_KEY) || "null");
    if (cached && Date.now() - cached.at < HOME_GEO_CACHE_MS) { placeHomeMarker(cached.data); return; }
  } catch { /* ignore a corrupt cache entry and just re-fetch */ }
  fetch("http://ip-api.com/json/?fields=status,message,country,regionName,city,lat,lon,query")
    .then(r => r.json()).then(data => {
      if (!data || data.status !== "success" || typeof data.lat !== "number") return;
      try { localStorage.setItem(HOME_GEO_CACHE_KEY, JSON.stringify({ at: Date.now(), data })); } catch { /* storage full/unavailable — just skip caching */ }
      placeHomeMarker(data);
    }).catch(() => {});
}

// Builds the points of a curved (quadratic-bezier) arc between two lat/lngs
// instead of a straight line — it bulges to one side partway along, so it
// visually rises and falls like a flight path. The bulge is a fixed fraction
// of the line's own length, so short hops get a gentle curve and long hops a
// more dramatic one.
function arcLatLngs(from, to, segments = 48) {
  const [lat1, lon1] = from, [lat2, lon2] = to;
  const midLat = (lat1 + lat2) / 2, midLon = (lon1 + lon2) / 2;
  const dLat = lat2 - lat1, dLon = lon2 - lon1;
  const dist = Math.hypot(dLat, dLon) || 0.0001;
  const perpLat = -dLon / dist, perpLon = dLat / dist; // perpendicular unit vector
  const bulge = dist * 0.22;
  const ctrlLat = midLat + perpLat * bulge, ctrlLon = midLon + perpLon * bulge;
  const pts = [];
  for (let i = 0; i <= segments; i++) {
    const t = i / segments, u = 1 - t;
    pts.push([
      u * u * lat1 + 2 * u * t * ctrlLat + t * t * lat2,
      u * u * lon1 + 2 * u * t * ctrlLon + t * t * lon2,
    ]);
  }
  return pts;
}

// Briefly animates a curved arc from a pin to "this system"'s pin — indigo/
// dashed for an attack verdict, sky/thin for ordinary traffic — so the two
// kinds of activity are visually distinct on the map, not just in the pin
// color. Fired only when *new* activity of that kind is seen for the IP (not
// on every redraw) — a lightweight, honest way to show "this is happening
// right now" since the browser has no server-push, just polling.
function fireFlowLine(entry, kind) {
  if (!homeLatLng || !leafletMap) return;
  const isAttack = kind === "attack";
  const line = L.polyline(arcLatLngs([entry.lat, entry.lon], homeLatLng), {
    color: isAttack ? "#5a5fe0" : "#38e0ff",
    weight: isAttack ? 2 : 2.2,
    opacity: isAttack ? 0.85 : 0.85,
    className: isAttack ? "attack-line" : "normal-line",
  }).addTo(leafletMap);
  // Kept alive long enough to show a few pulse repeats (CSS animation cycles
  // every 2.2s/3s) before fading, rather than cutting off after just one.
  const life = isAttack ? 6600 : 9000;
  setTimeout(() => line.setStyle({ opacity: 0 }), life);
  setTimeout(() => leafletMap.removeLayer(line), life + 2000);
}
// Kept as an alias — demo pins and older call sites use this name.
function fireAttackLine(entry) { fireFlowLine(entry, "attack"); }

// Jump to the Hunt page pre-filtered to one IP — lets a map pin act as a
// shortcut into the full searchable history instead of being a dead end.
function goToHuntForIp(ip) {
  $$(".nav-item").forEach(item => item.classList.toggle("active", item.dataset.page === "Hunt"));
  showPage("Hunt");
  const q = $("#huntQuery");
  if (q) q.value = ip;
  huntVerdict = "All";
  $$("[data-hunt-verdict]").forEach(b => b.classList.toggle("active", b.dataset.huntVerdict === "All"));
  loadHunt();
}

// A real network can surface many distinct public IPs at once. ip-api.com's
// free tier allows 45 requests/minute (documented: "If you go over the limit
// your requests will be throttled (HTTP 429) until your rate limit window is
// reset" — ip-api.com/docs/api:json), so lookups go through a single queue,
// paced well under that (one every 1.5s ≈ 40/min), and a 429 just gets
// retried later instead of giving up on that IP.
const geoQueue = [];
let geoQueueBusy = false;

function processGeoQueue() {
  if (geoQueueBusy || !geoQueue.length) return;
  geoQueueBusy = true;
  const ip = geoQueue.shift();
  geoCache.set(ip, "pending");
  const cooldown = (ms) => setTimeout(() => { geoQueueBusy = false; processGeoQueue(); }, ms);

  fetch(`http://ip-api.com/json/${ip}?fields=status,message,country,city,lat,lon,query`).then(async (r) => {
    if (r.status === 429) {
      geoCache.delete(ip);          // not a real failure — retry it once it's queued again
      geoQueue.push(ip);             // put it back at the end of the line
      cooldown(10000);               // back off longer after being rate-limited
      return;
    }
    const data = await r.json();
    if (data && data.status === "success" && typeof data.lat === "number") {
      geoCache.set(ip, {
        lat: data.lat, lon: data.lon,
        city: data.city || "", country: data.country || "",
      });
    } else {
      geoCache.set(ip, "failed");
    }
    drawGeoPins();
    cooldown(1500);
  }).catch(() => {
    geoCache.set(ip, "failed");
    drawGeoPins();
    cooldown(1500);
  });
}

function renderGeoMap() {
  initMap();
  const badge = $("#localTrafficBadge");
  const ips = new Set(latestItems.flatMap(i => [i.source, i.target]).filter(Boolean));
  const privateCount = [...ips].filter(isPrivateIp).length;
  if (badge) badge.textContent = `· ${privateCount} local-network flow${privateCount === 1 ? "" : "s"} (no public geolocation)`;

  // Queue up any public IP we haven't tried (or queued) yet; the queue
  // itself paces the actual requests out, well under the free-tier limit.
  [...ips].filter(ip => !isPrivateIp(ip) && !geoCache.has(ip) && !geoQueue.includes(ip))
    .forEach(ip => { if (geoQueue.length < 300) geoQueue.push(ip); });
  processGeoQueue();

  [...ips].filter(isPrivateIp).forEach(ip => geoCache.set(ip, "private"));
  drawGeoPins();
}

function drawGeoPins() {
  if (!leafletMap || !markerLayer) return;
  const attackerIps = new Set([...latestItems.filter(isAttack).map(i => i.source), ...demoIps]);
  const seenThisRender = new Set();
  const RECENT_MS = 2 * 60 * 1000; // pulse a pin if it had activity in the last 2 minutes

  for (const [ip, entry] of geoCache.entries()) {
    if (!entry || typeof entry !== "object") continue;
    seenThisRender.add(ip);
    const isAttacker = attackerIps.has(ip);
    const isDemo = demoIps.has(ip);
    // Demo pins have no real history in latestItems, so they carry their own
    // canned "just happened" stats purely to preview the pulse/size visuals.
    const stats = isDemo ? [] : latestItems.filter(i => i.source === ip || i.target === ip);
    const alertCount = isDemo ? 6 : stats.filter(isAttack).length;
    const lastSeen = isDemo ? new Date().toISOString()
      : stats.reduce((latest, i) => !latest || new Date(i.timestamp) > new Date(latest) ? i.timestamp : latest, null);
    const place = [entry.city, entry.country].filter(Boolean).join(", ") || "Location unknown";
    const isRecent = lastSeen && (Date.now() - new Date(lastSeen).getTime()) < RECENT_MS;
    // More attack verdicts from this IP → a visibly bigger pin, capped so it
    // never overwhelms the map.
    const size = isAttacker ? Math.min(28, 12 + Math.sqrt(alertCount) * 2.5) : 13;
    // Monitored pins use a brighter cyan than the site's usual sky accent —
    // the plain sky blue read as too faint on top of the tinted map tiles.
    const color = isAttacker ? "#5a5fe0" : "#38e0ff";
    const pulseClass = isRecent ? (isAttacker ? "pulse-attacker" : "pulse-monitored") : "";
    const popup = `<b>${isAttacker ? "Attacker" : "Monitored host"}</b><br>${ip}<br>${place}` +
      (alertCount ? `<br>${alertCount} attack verdict${alertCount === 1 ? "" : "s"} in recent feed` : "") +
      (lastSeen ? `<br><small>Last seen: ${formatTime(lastSeen)}</small>` : "") +
      (isDemo ? `<br><small><i>Demo pin — not real traffic</i></small>` : "") +
      `<br><button class="popup-view-ip" type="button">View all activity for ${ip} →</button>` +
      `<br><a class="popup-whois-link" href="https://ipinfo.io/${ip}" target="_blank" rel="noopener noreferrer">🔍 Who owns this IP? (ipinfo.io) →</a>`;

    const prevCount = lastAlertCountByIp.get(ip) || 0;
    if (!geoFirstDraw && isAttacker && alertCount > prevCount && homeLatLng) fireFlowLine(entry, "attack");
    lastAlertCountByIp.set(ip, alertCount);
    // Ordinary traffic can be near-constant (streaming, browsing), so its
    // line is throttled by a cooldown instead of "new count since last draw"
    // — otherwise a busy normal host would flood the map with lines.
    if (!geoFirstDraw && !isAttacker && !isDemo && isRecent && homeLatLng) {
      const lastFired = lastNormalLineAt.get(ip) || 0;
      if (Date.now() - lastFired > NORMAL_LINE_COOLDOWN_MS) {
        fireFlowLine(entry, "normal");
        lastNormalLineAt.set(ip, Date.now());
      }
    }

    let marker = markersByIp.get(ip);
    if (!marker) {
      marker = L.marker([entry.lat, entry.lon], { icon: makePinIcon(color, size, pulseClass) }).addTo(markerLayer);
      // No click->flyTo handler here: it used to fight Leaflet's own
      // popup-open pan animation and could freeze the map mid-way through.
      // The popup button below also stops its click from bubbling to the
      // map and closes the popup *before* switching pages (deferred to the
      // next tick), instead of mid-animation — that combination was the
      // map's other freeze cause ("View all activity" hanging).
      marker.on("popupopen", (e) => {
        const btn = e.popup.getElement()?.querySelector(".popup-view-ip");
        if (btn) btn.addEventListener("click", (ev) => {
          ev.stopPropagation();
          marker.closePopup();
          setTimeout(() => goToHuntForIp(ip), 0);
        });
      });
      markersByIp.set(ip, marker);
    } else {
      marker.setIcon(makePinIcon(color, size, pulseClass));
    }
    marker.bindPopup(popup);
    marker.bindTooltip(`${isAttacker ? "Attacker" : "Monitored"} · ${ip} · ${place}`, { className: "geo-tooltip", direction: "top" });
  }
  geoFirstDraw = false;
  // Drop pins for IPs no longer present in the cache (shouldn't normally happen, but keeps things tidy).
  for (const [ip, marker] of markersByIp.entries()) {
    if (!seenThisRender.has(ip)) { markerLayer.removeLayer(marker); markersByIp.delete(ip); lastAlertCountByIp.delete(ip); lastNormalLineAt.delete(ip); }
  }

  const status = $("#mapStatus");
  const count = markersByIp.size;
  if (status) status.textContent = count
    ? `LIVE FEED · ${count} PUBLIC IP${count === 1 ? "" : "S"} GEOLOCATED — CLICK A PIN FOR DETAILS`
    : "LIVE FEED · NO PUBLIC IPS SEEN YET";

  renderTopCountries(attackerIps);
}

// Ranked list of countries attacker IPs geolocate to, weighted by how many
// attack verdicts each IP produced. Pure read of data already in geoCache /
// latestItems — no extra GeoIP lookups.
function renderTopCountries(attackerIps) {
  const el = $("#topCountries");
  if (!el) return;
  const tally = new Map();
  for (const [ip, entry] of geoCache.entries()) {
    if (!entry || typeof entry !== "object" || !attackerIps.has(ip)) continue;
    const country = entry.country || "Unknown";
    const alertCount = latestItems.filter(i => i.source === ip && isAttack(i)).length;
    tally.set(country, (tally.get(country) || 0) + alertCount);
  }
  const top = [...tally.entries()].filter(([, n]) => n > 0).sort((a, b) => b[1] - a[1]).slice(0, 5);
  if (!top.length) {
    el.innerHTML = '<span class="mc-label">Top attack sources</span><span class="mc-empty">No geolocated attacker data yet.</span>';
    return;
  }
  el.innerHTML = '<span class="mc-label">Top attack sources</span>' +
    top.map(([country, count]) => `<span class="mc-chip">${country} <b>${count}</b></span>`).join("");
}

function renderDashboard(payload) {
  latestItems = Array.isArray(payload.items) ? payload.items : [];
  renderStats(payload);
  renderThreatTable();
  renderAlerts();
  renderGeoMap();
}

// ----------------------------------------------------------------- Hunt page
async function loadHunt() {
  const tbody = $("#huntTable");
  const q = $("#huntQuery").value.trim();
  try {
    const params = new URLSearchParams({ limit: "200", verdict: huntVerdict });
    if (q) params.set("q", q);
    const payload = await getJSON(`${API_BASE}/api/history?${params}`);
    $("#huntCount").textContent = `${payload.total.toLocaleString()} results`;
    if (!payload.items.length) {
      tbody.innerHTML = '<tr><td colspan="9" class="empty-state">No matching flows.</td></tr>';
      return;
    }
    tbody.innerHTML = payload.items.map(item => `
      <tr><td>${formatTime(item.timestamp)}</td>
      <td><span class="severity ${isAttack(item) ? "high" : "low"}">${safe(item.verdict)}</span></td>
      <td class="ip">${safe(item.source)}</td><td>${safe(item.target)}</td>
      <td>${safe(item.port)}</td><td>${safe(item.protocol)}</td>
      <td>${safe(item.packets, "0")}</td><td>${formatBytes(item.bytes)}</td>
      <td>${Number(item.confidence || 0).toFixed(1)}%</td></tr>`).join("");
  } catch (e) {
    tbody.innerHTML = '<tr><td colspan="9" class="empty-state">Cannot reach the Flask API.</td></tr>';
  }
}

// ------------------------------------------------------------ Detections page
async function loadDetections() {
  const tbody = $("#detTable");
  try {
    const params = new URLSearchParams({ limit: String(PAGE_SIZE), offset: String(detOffset), verdict: detVerdict });
    const payload = await getJSON(`${API_BASE}/api/history?${params}`);
    $("#detCount").textContent = `${payload.total.toLocaleString()} results · showing ${detOffset + 1}-${detOffset + payload.items.length}`;
    if (!payload.items.length) {
      tbody.innerHTML = '<tr><td colspan="12" class="empty-state">No stored detections yet.</td></tr>';
      return;
    }
    tbody.innerHTML = payload.items.map(item => `
      <tr><td>#${safe(item.id)}</td><td>${formatTime(item.timestamp)}</td>
      <td><span class="severity ${isAttack(item) ? "high" : "low"}">${safe(item.verdict)}</span></td>
      <td>${safe(item.severity)}</td><td class="ip">${safe(item.source)}</td><td>${safe(item.target)}</td>
      <td>${safe(item.port)}</td><td>${safe(item.protocol)}</td>
      <td>${safe(item.packets, "0")}</td><td>${formatBytes(item.bytes)}</td>
      <td>${Number(item.confidence || 0).toFixed(1)}%</td><td>${safe(item.model)}</td></tr>`).join("");
  } catch (e) {
    tbody.innerHTML = '<tr><td colspan="12" class="empty-state">Cannot reach the Flask API.</td></tr>';
  }
}

// --------------------------------------------------------------- Threats page
async function loadThreats() {
  const tbody = $("#threatsFullTable");
  try {
    const payload = await getJSON(`${API_BASE}/api/threats`);
    if (!payload.items.length) {
      tbody.innerHTML = '<tr><td colspan="7" class="empty-state">No Attack verdicts recorded yet.</td></tr>';
      return;
    }
    tbody.innerHTML = payload.items.map(item => `
      <tr><td class="ip">${safe(item.source)}</td><td>${item.alerts}</td>
      <td>${item.avg_confidence}%</td><td>${item.distinct_targets}</td><td>${item.distinct_ports}</td>
      <td>${formatTime(item.last_seen)}</td>
      <td>${item.is_private ? "Private (local network)" : "Public"}</td></tr>`).join("");
  } catch (e) {
    tbody.innerHTML = '<tr><td colspan="7" class="empty-state">Cannot reach the Flask API.</td></tr>';
  }
}

// ---------------------------------------------------------------- Actions page
async function loadActions() {
  const tbody = $("#actionsTable");
  const subtitleEl = $("#actionsSubtitle");
  const descEl = $("#actionsDescription");
  try {
    const [threats, blocklist] = await Promise.all([
      getJSON(`${API_BASE}/api/threats`),
      getJSON(`${API_BASE}/api/blocklist`),
    ]);
    if (subtitleEl) {
      subtitleEl.textContent = blocklist.firewall_available
        ? "WINDOWS FIREWALL — REAL BLOCKING"
        : "WINDOWS FIREWALL — UNAVAILABLE ON THIS MACHINE";
    }
    if (descEl && !blocklist.firewall_available) {
      descEl.textContent = "netsh (Windows Firewall) was not found on this machine, so blocking is disabled here — this feature only works when live_bridge_v5.py runs on Windows.";
    }
    const blockedMap = new Map(blocklist.items.map(b => [b.ip, b]));
    if (!threats.items.length) {
      tbody.innerHTML = '<tr><td colspan="5" class="empty-state">No attacker IPs recorded yet.</td></tr>';
      return;
    }
    tbody.innerHTML = threats.items.slice(0, 30).map(item => {
      const blocked = blockedMap.get(item.source);
      let statusHtml, actionHtml;
      if (blocked && !blocked.last_error) {
        statusHtml = `<span class="severity low">Blocked${blocked.blocked_at ? " · " + formatTime(blocked.blocked_at) : ""}</span>`;
        actionHtml = `<button class="text-button block-toggle" data-action="unblock">Unblock</button>`;
      } else if (blocked && blocked.last_error) {
        statusHtml = `<span class="severity high">Block failed</span>`;
        actionHtml = `<button class="text-button block-toggle" data-action="block">Retry block</button>`;
      } else {
        statusHtml = `<span class="status-muted">Not blocked</span>`;
        actionHtml = `<button class="text-button block-toggle" data-action="block">Block</button>`;
      }
      return `<tr data-ip="${item.source}">
        <td class="ip">${item.source}</td><td>${item.alerts}</td><td>${formatTime(item.last_seen)}</td>
        <td>${statusHtml}</td><td>${actionHtml}</td>
      </tr>`;
    }).join("");
    $$(".block-toggle", tbody).forEach(btn => btn.addEventListener("click", async () => {
      const ip = btn.closest("tr").dataset.ip;
      const action = btn.dataset.action;
      btn.disabled = true;
      try {
        const res = await fetch(`${API_BASE}/api/${action}`, {
          method: "POST",
          headers: { "Content-Type": "application/json", Authorization: `Bearer ${authToken}` },
          body: JSON.stringify({ ip }),
        });
        if (res.status === 401) { showLoginOverlay("Session expired — please log in again."); return; }
        const data = await res.json().catch(() => ({}));
        if (!res.ok) toast(data.error || `Failed to ${action} ${ip}`);
        else toast(action === "block" ? `${ip} blocked on Windows Firewall` : `${ip} unblocked`);
      } catch {
        toast("Cannot reach the API.");
      } finally {
        loadActions();
      }
    }));
  } catch (e) {
    tbody.innerHTML = '<tr><td colspan="5" class="empty-state">Cannot reach the Flask API.</td></tr>';
  }
}

// --------------------------------------------------------------- Sensors page
async function loadSensors() {
  try {
    const s = await getJSON(`${API_BASE}/api/sensor`);
    $("#sensorCaptureState").textContent = s.capture_running
      ? "Running"
      : "Restarting..." + (s.capture_restarts ? ` (auto-recovered ${s.capture_restarts}x)` : "");
    $("#sensorInterface").textContent = `interface ${s.interface}`;
    $("#sensorUptime").textContent = formatUptime(s.uptime_seconds);
    $("#sensorStarted").textContent = `since ${formatTime(s.started_at)}`;
    $("#sensorDbTotal").textContent = s.db_total.toLocaleString();
    $("#sensorModel").textContent = `model ${s.model_name}`;
    $("#sensorConfig").textContent =
      `Flow timeout: ${s.flow_timeout_seconds}s · Attack confidence threshold: ${s.attack_confidence_threshold}% · ` +
      `API: ${s.host}:${s.port} · Model file: ${s.model_file} · DB file: ${s.db_file}`;
    const errBox = $("#sensorError");
    if (s.capture_error) {
      errBox.style.display = "";
      $("#sensorErrorText").textContent = s.capture_error;
    } else {
      errBox.style.display = "none";
    }
    return s;
  } catch (e) {
    $("#sensorCaptureState").textContent = "Unknown";
    $("#sensorConfig").textContent = "Cannot reach the Flask API.";
    return null;
  } finally {
    refreshLauncherStatus();
  }
}

// ------------------------------------------------------- engine launcher
// Talks to nids_launcher.py (a separate always-on helper on its own port,
// no login required) so the engine can be started/stopped with a button.
// This control is duplicated in two places in the markup — the login
// screen (since logging in needs the engine already running, so it must
// be reachable BEFORE login) and the Sensors page (for afterwards) — tied
// together here through shared classes rather than ids, so one status
// check updates both copies at once.
async function refreshLauncherStatus() {
  const subtitleEls = $$(".engine-subtitle");
  const textEls = $$(".engine-status-text");
  const startBtns = $$(".engine-start-btn");
  const stopBtns = $$(".engine-stop-btn");
  if (!textEls.length) return;
  try {
    const res = await fetch(`${LAUNCHER_BASE}/status`, { cache: "no-store" });
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    const s = await res.json();
    subtitleEls.forEach(el => { el.textContent = "LAUNCHER REACHABLE"; });
    let html, startDisabled, stopDisabled;
    if (s.running) {
      html = `<span class="severity low">Engine running</span> (PID ${s.pid})`;
      startDisabled = true; stopDisabled = false;
    } else if (!s.script_found) {
      html = `<span class="severity high">live_bridge_v5.py not found</span> at ${s.script_path}`;
      startDisabled = true; stopDisabled = true;
    } else {
      html = '<span class="status-muted">Engine stopped</span>';
      startDisabled = false; stopDisabled = true;
    }
    if (s.last_start_error) html += ` — <span class="severity high">last error: ${s.last_start_error}</span>`;
    textEls.forEach(el => { el.innerHTML = html; });
    startBtns.forEach(b => { b.disabled = startDisabled; });
    stopBtns.forEach(b => { b.disabled = stopDisabled; });
  } catch {
    subtitleEls.forEach(el => { el.textContent = "LAUNCHER NOT REACHABLE"; });
    textEls.forEach(el => {
      el.innerHTML = "Can't reach nids_launcher.py on port 5057 — is it running? (See the setup notes at the bottom of that file.)";
    });
    startBtns.forEach(b => { b.disabled = true; });
    stopBtns.forEach(b => { b.disabled = true; });
  }
}

$$(".engine-start-btn").forEach(btn => btn.addEventListener("click", async () => {
  $$(".engine-start-btn").forEach(b => { b.disabled = true; });
  try {
    const res = await fetch(`${LAUNCHER_BASE}/start`, { method: "POST" });
    const data = await res.json().catch(() => ({}));
    if (!res.ok || data.ok === false) toast(data.error || "Failed to start the engine");
    else toast(data.already_running ? "Engine already running" : "Engine starting…");
  } catch {
    toast("Can't reach the launcher.");
  } finally {
    refreshLauncherStatus();
  }
}));

$$(".engine-stop-btn").forEach(btn => btn.addEventListener("click", async () => {
  $$(".engine-stop-btn").forEach(b => { b.disabled = true; });
  try {
    const res = await fetch(`${LAUNCHER_BASE}/stop`, { method: "POST" });
    const data = await res.json().catch(() => ({}));
    if (!res.ok || data.ok === false) toast(data.error || "Failed to stop the engine");
    else toast("Engine stopped");
  } catch {
    toast("Can't reach the launcher.");
  } finally {
    refreshLauncherStatus();
  }
}));

$$(".engine-refresh-btn").forEach(btn => btn.addEventListener("click", refreshLauncherStatus));

// --------------------------------------------------------------- Network page
function renderBars(container, rows, labelKey, countKey, attackHighlight) {
  const max = Math.max(1, ...rows.map(r => r[countKey]));
  container.innerHTML = rows.map(r => {
    const pct = Math.round((r[countKey] / max) * 100);
    const cls = attackHighlight && String(r[labelKey]).toLowerCase() === "attack" ? " attack" : "";
    return `<div class="bar-row"><span class="bar-label">${safe(r[labelKey])}</span>
      <div class="bar-track"><div class="bar-fill${cls}" style="width:${pct}%"></div></div>
      <span class="bar-count">${r[countKey]}</span></div>`;
  }).join("") || '<div class="empty-state">No data yet.</div>';
}
async function loadNetwork() {
  try {
    const n = await getJSON(`${API_BASE}/api/network`);
    renderBars($("#protocolBars"), n.by_protocol, "protocol", "count", false);
    renderBars($("#verdictBars"), n.by_verdict, "verdict", "count", true);
    $("#networkBytes").textContent = `${formatBytes(n.total_bytes)} total transferred`;
    const tbody = $("#portsTable");
    tbody.innerHTML = n.top_ports.length
      ? n.top_ports.map(p => `<tr><td>${p.port}</td><td>${p.protocol}</td><td>${p.count}</td></tr>`).join("")
      : '<tr><td colspan="3" class="empty-state">No data yet.</td></tr>';
  } catch (e) {
    $("#protocolBars").innerHTML = '<div class="empty-state">Cannot reach the Flask API.</div>';
  }
}

// ----------------------------------------------------------- Integrations page
async function loadIntegrations() {
  const s = await loadSensors().catch(() => null);
  const capEl = $("#intCaptureStatus");
  const modEl = $("#intModelStatus");
  const alertStatusEl = $("#intAlertStatus");
  const alertDetailEl = $("#intAlertDetail");
  const fwStatusEl = $("#intFirewallStatus");
  const fwDetailEl = $("#intFirewallDetail");
  if (s) {
    const restartNote = s.capture_restarts
      ? ` <span class="status-muted">(auto-recovered ${s.capture_restarts} time${s.capture_restarts === 1 ? "" : "s"})</span>`
      : "";
    capEl.innerHTML = s.capture_running
      ? `<span class="severity low">Running</span>${restartNote}`
      : `<span class="severity high">Restarting...${s.capture_error ? " (" + s.capture_error + ")" : ""}</span>${restartNote}`;
    modEl.innerHTML = `<span class="severity low">Loaded (${s.model_name})</span>`;

    // Honest status for the email-alert feature (live_bridge_v5.py) — never
    // claims "connected" unless an email has actually sent successfully.
    if (!s.email_alerts_enabled) {
      alertStatusEl.innerHTML = '<span class="status-muted">Not enabled</span>';
      alertDetailEl.textContent = "Set ALERT_EMAIL_ENABLED = True in live_bridge_v5.py to turn this on.";
    } else if (!s.email_alerts_configured) {
      alertStatusEl.innerHTML = '<span class="severity medium">Enabled, not configured</span>';
      alertDetailEl.textContent = "Fill in SMTP_USER / SMTP_PASSWORD / ALERT_EMAIL_TO in live_bridge_v5.py to finish setup.";
    } else if (s.email_alerts_last_error) {
      alertStatusEl.innerHTML = '<span class="severity high">Error</span>';
      alertDetailEl.textContent = s.email_alerts_last_error;
    } else {
      alertStatusEl.innerHTML = '<span class="severity low">Active</span>';
      const cooldownMin = Math.round((s.email_alerts_cooldown_seconds || 300) / 60);
      alertDetailEl.textContent = s.email_alerts_last_sent_at
        ? `Max 1 email per source IP every ${cooldownMin} min. Last sent: ${formatTime(s.email_alerts_last_sent_at)}`
        : `Max 1 email per source IP every ${cooldownMin} min. No Attack verdict has fired one yet.`;
    }

    // Honest status for the Windows Firewall blocking feature (Actions page)
    // — distinguishes "no OS support here" from "blocked IPs right now".
    if (!s.firewall_available) {
      fwStatusEl.innerHTML = '<span class="status-muted">Unavailable</span>';
      fwDetailEl.textContent = "netsh was not found — this feature only works when live_bridge_v5.py runs on Windows.";
    } else if (s.blocked_ip_count > 0) {
      fwStatusEl.innerHTML = '<span class="severity low">Active</span>';
      fwDetailEl.textContent = `${s.blocked_ip_count} IP${s.blocked_ip_count === 1 ? "" : "s"} currently blocked. Manage them from the Actions page.`;
    } else {
      fwStatusEl.innerHTML = '<span class="severity low">Ready</span>';
      fwDetailEl.textContent = "Windows Firewall is reachable via netsh. No IPs blocked yet — use the Actions page.";
    }
  } else {
    capEl.innerHTML = '<span class="severity high">Unreachable</span>';
    modEl.innerHTML = '<span class="severity high">Unknown</span>';
    alertStatusEl.innerHTML = '<span class="severity high">Unreachable</span>';
    alertDetailEl.textContent = "—";
    fwStatusEl.innerHTML = '<span class="severity high">Unreachable</span>';
    fwDetailEl.textContent = "—";
  }
}

// ---------------------------------------------------------- page dispatch
const PAGE_LOADERS = {
  Hunt: loadHunt, Detections: loadDetections, Threats: loadThreats,
  Actions: loadActions, Sensors: loadSensors, Network: loadNetwork,
  Integrations: loadIntegrations,
};
function showPage(name) {
  // "Alerts" has no separate page of its own - it is the Dashboard's alert
  // list/incident panel, just switched to the "Alerts" sub-tab instead of
  // "Security Posture".
  const targetPage = name === "Alerts" ? "Dashboard" : name;
  currentPage = targetPage;
  $$(".page").forEach(section => section.classList.toggle("hidden", section.id !== `page-${targetPage}`));
  if (name === "Alerts") {
    $$(".tab").forEach(tab => tab.classList.toggle("active", tab.dataset.tab === "alerts"));
    $("#alertsView").classList.remove("hidden");
    $("#postureView").classList.add("hidden");
  }
  if (targetPage === "Dashboard") {
    fetchDetections();
    setTimeout(() => { if (leafletMap) leafletMap.invalidateSize(); }, 50);
  }
  else if (PAGE_LOADERS[targetPage]) PAGE_LOADERS[targetPage]();
}

// ------------------------------------------------------------- main polling
async function fetchDetections() {
  let payload;
  try {
    payload = await getJSON(`${API_BASE}/api/detections`);
    if (!payload || !Array.isArray(payload.items)) throw new Error("Unexpected API response: expected { items: [] }");
  } catch (error) {
    // The FETCH itself failed - this is a real "can't reach the backend" case.
    setApiStatus(false, error.message);
    if (!latestItems.length) {
      $("#alertList").innerHTML = '<div class="empty-state">Cannot connect to Flask. Start your NIDS backend on 127.0.0.1:5000, then refresh.</div>';
      $("#threatTable").innerHTML = '<tr><td colspan="6" class="empty-state">API unavailable — no live data</td></tr>';
    }
    console.error("Interceptor API error:", error);
    return;
  }
  // The fetch succeeded - the API IS connected, full stop. Mark it connected
  // BEFORE rendering, and keep rendering in its own try/catch below. If a
  // rendering bug throws here (e.g. in the map/pulse drawing code), it must
  // never flip the status back to "disconnected" - that was the actual bug:
  // a harmless rendering exception was being mislabeled as a lost API
  // connection, forcing a manual page refresh to "fix" something that was
  // never actually broken on the backend side.
  setApiStatus(true);
  try {
    renderDashboard(payload);
  } catch (error) {
    console.error("Interceptor rendering error (API is fine, this is a display bug):", error);
  }
}

// Poll the currently visible page only, so background pages don't hammer
// the API or the GeoIP lookups while the user isn't looking at them.
async function pollCurrentPage() {
  if (currentPage === "Dashboard") {
    await fetchDetections();
    try {
      const t = await getJSON(`${API_BASE}/api/threats`);
      const el = $("#postureOpenThreats");
      if (el) el.textContent = t.items.length.toLocaleString();
    } catch { /* posture tile just stays blank if this fails */ }
  } else if (PAGE_LOADERS[currentPage]) {
    PAGE_LOADERS[currentPage]();
  }
}

// --------------------------------------------------------------- wiring
$$(".nav-item").forEach(button => button.addEventListener("click", () => {
  $$(".nav-item").forEach(item => item.classList.remove("active"));
  button.classList.add("active");
  showPage(button.dataset.page);
}));
$$(".tab").forEach(button => button.addEventListener("click", () => {
  $$(".tab").forEach(tab => tab.classList.toggle("active", tab === button));
  const isAlerts = button.dataset.tab === "alerts";
  $("#alertsView").classList.toggle("hidden", !isAlerts);
  $("#postureView").classList.toggle("hidden", isAlerts);
}));
$$(".filter").forEach(button => button.addEventListener("click", () => {
  $$(".filter").forEach(filter => filter.classList.toggle("active", filter === button));
  currentFilter = button.dataset.filter;
  renderAlerts();
}));
$("#globalSearch").addEventListener("input", event => {
  searchTerm = event.target.value.trim().toLowerCase();
  renderAlerts();
  $$("#threatTable tr").forEach(row => row.classList.toggle("hidden", !row.textContent.toLowerCase().includes(searchTerm)));
});
$("#adminToggle").addEventListener("click", event => {
  const active = event.currentTarget.classList.toggle("enabled");
  event.currentTarget.innerHTML = active ? "◉ &nbsp; ADMIN MODE ON" : "◉ &nbsp; ADMIN MODE";
  toast(active ? "Admin display mode enabled" : "Admin display mode disabled");
});
$("#refreshTable").addEventListener("click", async () => { await fetchDetections(); toast("Detection feed refreshed"); });
$("#viewAll").addEventListener("click", () => {
  currentFilter = "All";
  $$(".filter").forEach(filter => filter.classList.toggle("active", filter.dataset.filter === "All"));
  renderAlerts();
});
$("#viewIncident").addEventListener("click", () => toast("Selected detection details are displayed above"));

// Hunt page wiring
let huntDebounce = null;
$("#huntQuery").addEventListener("input", () => {
  clearTimeout(huntDebounce);
  huntDebounce = setTimeout(loadHunt, 350);
});
$$("[data-hunt-verdict]").forEach(btn => btn.addEventListener("click", () => {
  $$("[data-hunt-verdict]").forEach(b => b.classList.toggle("active", b === btn));
  huntVerdict = btn.dataset.huntVerdict;
  loadHunt();
}));

// Detections page wiring
$$("[data-det-verdict]").forEach(btn => btn.addEventListener("click", () => {
  $$("[data-det-verdict]").forEach(b => b.classList.toggle("active", b === btn));
  detVerdict = btn.dataset.detVerdict;
  detOffset = 0;
  loadDetections();
}));
$("#detOlder").addEventListener("click", () => { detOffset += PAGE_SIZE; loadDetections(); });
$("#detNewer").addEventListener("click", () => { detOffset = Math.max(0, detOffset - PAGE_SIZE); loadDetections(); });

// Collapsible sidebar: click the arrow to shrink it to icons-only (more room
// for the map/tables) or bring the labels back. Remembered across reloads.
const collapseBtn = $(".collapse-btn");
const sidebarEl = $(".sidebar");
function setSidebarCollapsed(collapsed) {
  if (!sidebarEl || !collapseBtn) return;
  sidebarEl.classList.toggle("collapsed", collapsed);
  // The arrow glyph stays "‹"; CSS rotates it 180deg when collapsed so it
  // visually points the other way (outward = "click to expand").
  collapseBtn.setAttribute("aria-label", collapsed ? "Expand sidebar" : "Collapse sidebar");
  localStorage.setItem("interceptor_sidebar_collapsed", collapsed ? "1" : "0");
  // The globe's container width just changed; make it recompute its canvas
  // size once the CSS transition finishes, or it'll look offset/clipped.
  setTimeout(() => { if (leafletMap) leafletMap.invalidateSize(); }, 220);
}
if (collapseBtn && sidebarEl) {
  collapseBtn.addEventListener("click", () => setSidebarCollapsed(!sidebarEl.classList.contains("collapsed")));
  setSidebarCollapsed(localStorage.getItem("interceptor_sidebar_collapsed") === "1");
}

// Require a verified login before starting the live poll loop. A token left
// over from a previous session is tried once against a real endpoint first
// (the API process may have restarted since, which invalidates every
// token); getJSON()'s own 401 handling bounces back to the login screen if
// it no longer works, and the login overlay is visible by default in the
// markup, so there's nothing to do here when there's no stored token.
window.addEventListener("beforeunload", () => clearInterval(pollTimer));
if (authToken) {
  getJSON(`${API_BASE}/api/sensor`).then(startApp).catch(() => { /* getJSON already showed the login screen */ });
}

// The launcher (port 5057, no login needed) is checked independently of
// login state and kept polling even while the login screen is up — that
// screen's own Start Engine button is exactly how you get the main API
// running in the first place, so it can't wait for a login that depends on it.
refreshLauncherStatus();
setInterval(refreshLauncherStatus, 4000);
