/* Interceptor live dashboard — consumes the real Flask API (live_bridge_v5.py).
   Every number on every page comes from /api/* ; nothing here is simulated.
   The one approximation left is the map's pin placement (lat/long based,
   approximate against the stylized illustration) — the Actions page's
   "Block" button is a real Windows Firewall rule via netsh, not a local
   note. */

const API_BASE = "http://127.0.0.1:5000";
const REFRESH_INTERVAL_MS = 3000;

// --- Login (single fixed admin account, token held in memory on the
// server only — restarting live_bridge_v5.py invalidates every token, which
// just bounces the dashboard back to the login screen, handled below). ---
const AUTH_TOKEN_KEY = "ai_nids_token";
const AUTH_USERNAME_KEY = "ai_nids_username";
let authToken = localStorage.getItem(AUTH_TOKEN_KEY) || null;
const $ = (selector, root = document) => root.querySelector(selector);
const $$ = (selector, root = document) => [...root.querySelectorAll(selector)];

let latestItems = [];           // last 50, from /api/detections (Dashboard)
let currentPage = "Dashboard";
let pollTimer = null;

// --- Hunt / Detections page local state ---
let huntVerdict = "All";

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
function isAttack(item) {
  return String(item.verdict || "").toLowerCase() === "attack";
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
  if (replayTimer) stopReplay();
  lastAlarmId = null;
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
function renderStats(payload) {
  const attacks = latestItems.filter(isAttack);
  const uniqueIps = new Set(latestItems.flatMap(item => [item.source, item.target]).filter(Boolean));
  $("#attacksValue").textContent = attacks.length;
  $("#detectionsValue").textContent = Number(payload.db_total ?? latestItems.length).toLocaleString();
  $("#systemsValue").textContent = uniqueIps.size;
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
    ? L.markerClusterGroup({
        maxClusterRadius: 45, disableClusteringAtZoom: 9, spiderfyOnMaxZoom: true,
        // a group that contains any attacker is drawn red as well
        iconCreateFunction: cluster => L.divIcon({
          html: `<div><span>${cluster.getChildCount()}</span></div>`,
          className: `marker-cluster ${cluster.getAllChildMarkers().some(m => m.options.isAttacker) ? "cluster-attack" : "marker-cluster-small"}`,
          iconSize: L.point(40, 40),
        }),
      })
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
    color: isAttack ? "#ff2d2d" : "#38e0ff",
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
  huntPage = 1;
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
    const color = isAttacker ? "#ff2d2d" : "#38e0ff";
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
      marker.options.isAttacker = isAttacker;
      markersByIp.set(ip, marker);
    } else {
      marker.setIcon(makePinIcon(color, size, pulseClass));
      marker.options.isAttacker = isAttacker;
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
  if (markerLayer.refreshClusters) markerLayer.refreshClusters();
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
  renderGeoMap();
}

// ----------------------------------------------------------------- Hunt page
const HUNT_PAGE_SIZE = 10; // rows per page; page 1 holds the newest
let huntPage = 1;
let huntItems = [];
let huntOrder = "new"; // "new" = newest first, "old" = oldest first
let huntPages = 1;
let huntRequest = 0; // lets a slow, outdated response be ignored

async function loadHunt() {
  const tbody = $("#huntTable");
  const q = $("#huntQuery").value.trim();
  const request = ++huntRequest;
  try {
    const history = async (limit, offset) => {
      const params = new URLSearchParams({ limit: String(limit), offset: String(offset), verdict: huntVerdict });
      if (q) params.set("q", q);
      return getJSON(`${API_BASE}/api/history?${params}`);
    };
    let payload;
    if (huntOrder === "new") {
      payload = await history(HUNT_PAGE_SIZE, (huntPage - 1) * HUNT_PAGE_SIZE);
    } else {
      // The API returns newest first, so oldest-first pages are read from the end.
      const { total } = await history(1, 0);
      const end = total - (huntPage - 1) * HUNT_PAGE_SIZE;
      payload = { total, items: [] };
      if (end > 0) {
        const start = Math.max(0, end - HUNT_PAGE_SIZE);
        payload = await history(end - start, start);
        payload.items.reverse();
      }
    }
    if (request !== huntRequest) return;
    const pages = Math.max(1, Math.ceil(payload.total / HUNT_PAGE_SIZE));
    if (huntPage > pages) { huntPage = pages; return loadHunt(); }
    huntPages = pages;
    $("#huntJumpInput").max = pages;
    huntItems = payload.items.slice(0, HUNT_PAGE_SIZE);
    $("#huntCount").textContent = `${payload.total.toLocaleString()} results · page ${huntPage} of ${pages}`;
    renderHuntPager(pages);
    if (!huntItems.length) {
      tbody.innerHTML = '<tr><td colspan="9" class="empty-state">No matching flows.</td></tr>';
      return;
    }
    tbody.innerHTML = huntItems.map((item, index) => `
      <tr class="clickable" tabindex="0" data-index="${index}"><td>${formatTime(item.timestamp)}</td>
      <td><span class="severity ${isAttack(item) ? "high" : "low"}">${safe(item.verdict)}</span></td>
      <td class="ip">${safe(item.source)}</td><td>${safe(item.target)}</td>
      <td>${safe(item.port)}</td><td>${safe(item.protocol)}</td>
      <td>${safe(item.packets, "0")}</td><td>${formatBytes(item.bytes)}</td>
      <td>${Number(item.confidence || 0).toFixed(1)}%</td></tr>`).join("");
  } catch (e) {
    if (request !== huntRequest) return;
    huntItems = [];
    tbody.innerHTML = '<tr><td colspan="9" class="empty-state">Cannot reach the Flask API.</td></tr>';
  }
}

// 1 … 4 5 6 … 20 : first, last and the neighbours of the current page
function renderHuntPager(pages) {
  const wanted = [...new Set([1, huntPage - 2, huntPage - 1, huntPage, huntPage + 1, huntPage + 2, pages])]
    .filter(n => n >= 1 && n <= pages).sort((a, b) => a - b);
  let previous = 0;
  $("#huntPager").innerHTML = pages < 2 ? "" : wanted.map(n => {
    const gap = n - previous > 1 ? "<span>…</span>" : "";
    previous = n;
    return `${gap}<button type="button" class="${n === huntPage ? "current" : ""}" data-page-number="${n}">${n}</button>`;
  }).join("");
}

function showReasons(verdict, reasons) {
  const box = $("#flowModalWhy");
  box.replaceChildren();
  box.classList.toggle("hidden", verdict !== "Attack");
  if (verdict !== "Attack") return;
  const title = document.createElement("h4");
  title.textContent = "Why was this flagged as an attack?";
  box.append(title);
  if (!reasons || !reasons.length) {
    const none = document.createElement("p");
    none.textContent = "No explanation stored (recorded before this feature was added).";
    box.append(none);
    return;
  }
  const list = document.createElement("ul");
  reasons.forEach(reason => {
    const li = document.createElement("li");
    li.textContent = reason.text + (reason.impact ? ` (impact ${reason.impact} pts)` : "");
    list.append(li);
  });
  const note = document.createElement("small");
  note.textContent = "Impact = how much the attack probability drops if that behaviour is replaced with typical normal traffic.";
  box.append(list, note);
}

function showModal(title, fields, verdict, reasons) {
  $("#flowModalTitle").textContent = title;
  $("#flowModalBody").replaceChildren(...fields.map(([label, value]) => {
    const box = document.createElement("div");
    const dt = document.createElement("dt");
    const dd = document.createElement("dd");
    dt.textContent = label;
    dd.textContent = safe(value);
    box.append(dt, dd);
    return box;
  }));
  showReasons(verdict, reasons);
  $("#flowModal").classList.remove("hidden");
  $("#flowModalClose").focus();
}

function openFlowModal(item) {
  let reasons = [];
  try { reasons = JSON.parse(item.reasons || "[]"); } catch { /* keep empty */ }
  const fields = [
    ["ID", item.id], ["Time", formatTime(item.timestamp)], ["Verdict", item.verdict],
    ["Severity", item.severity], ["Type", item.type], ["Source IP", item.source],
    ["Target IP", item.target], ["Destination port", item.port], ["Protocol", item.protocol],
    ["Packets", item.packets], ["Bytes", formatBytes(item.bytes)],
    ["Confidence", `${Number(item.confidence || 0).toFixed(1)}%`], ["Model", item.model],
  ];
  showModal("Packet details", fields, item.verdict, reasons);
}
function closeFlowModal() {
  $("#flowModal").classList.add("hidden");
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
    $("#sensorCaptureState").textContent = s.capture_running ? "Running" : "Stopped";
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
  }
}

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
  const fwStatusEl = $("#intFirewallStatus");
  const fwDetailEl = $("#intFirewallDetail");
  const alertStatusEl = $("#intAlertStatus");
  const alertDetailEl = $("#intAlertDetail");
  if (s) {
    capEl.innerHTML = s.capture_running
      ? '<span class="severity low">Running</span>'
      : `<span class="severity high">Stopped${s.capture_error ? ": " + s.capture_error : ""}</span>`;
    modEl.innerHTML = `<span class="severity low">Loaded (${s.model_name})</span>`;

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

    // Honest status for the email-alert feature (live_bridge_v5.py) — never
    // claims "connected" unless an email has actually sent successfully.
    if (!s.email_alerts_enabled) {
      alertStatusEl.innerHTML = '<span class="status-muted">Not enabled</span>';
      alertDetailEl.textContent = "Set ALERT_EMAIL_ENABLED = True in secrets_local.py to turn this on.";
    } else if (!s.email_alerts_configured) {
      alertStatusEl.innerHTML = '<span class="severity medium">Enabled, not configured</span>';
      alertDetailEl.textContent = "Fill in SMTP_USER / SMTP_PASSWORD / ALERT_EMAIL_TO in secrets_local.py to finish setup.";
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
  } else {
    capEl.innerHTML = '<span class="severity high">Unreachable</span>';
    modEl.innerHTML = '<span class="severity high">Unknown</span>';
    fwStatusEl.innerHTML = '<span class="severity high">Unreachable</span>';
    fwDetailEl.textContent = "—";
    alertStatusEl.innerHTML = '<span class="severity high">Unreachable</span>';
    alertDetailEl.textContent = "—";
  }
}

// ---------------------------------------------------------- page dispatch
const PAGE_LOADERS = {
  Hunt: loadHunt, Threats: loadThreats,
  Actions: loadActions, Sensors: loadSensors, Network: loadNetwork,
  Integrations: loadIntegrations,
};
function showPage(name) {
  const targetPage = name;
  currentPage = targetPage;
  if (targetPage !== "Replay") stopReplay();
  $$(".page").forEach(section => section.classList.toggle("hidden", section.id !== `page-${targetPage}`));
  if (targetPage === "Dashboard") {
    fetchDetections();
    setTimeout(() => { if (leafletMap) leafletMap.invalidateSize(); }, 50);
  }
  else if (PAGE_LOADERS[targetPage]) PAGE_LOADERS[targetPage]();
}

// ------------------------------------------------------------- main polling
// The newest attack in the whole history, not only in the latest 50 flows
let lastAttackSource = null;
async function loadLastAttack() {
  try {
    const payload = await getJSON(`${API_BASE}/api/history?verdict=Attack&limit=1`);
    const attack = payload.items[0];
    lastAttackSource = attack ? attack.source : null;
    $("#lastAttackIp").textContent = attack ? attack.source : "—";
    $("#lastAttackTime").textContent = attack ? formatTime(attack.timestamp) : "No attacks recorded";
  } catch { /* keep the last value; the API badge already shows the problem */ }
}

async function fetchDetections() {
  let payload;
  try {
    payload = await getJSON(`${API_BASE}/api/detections`);
    if (!payload || !Array.isArray(payload.items)) throw new Error("Unexpected API response: expected { items: [] }");
  } catch (error) {
    // The FETCH itself failed - this is a real "can't reach the backend" case.
    setApiStatus(false, error.message);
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
  loadLastAttack();
  try {
    renderDashboard(payload);
  } catch (error) {
    console.error("Interceptor rendering error (API is fine, this is a display bug):", error);
  }
}

// Poll the currently visible page only, so background pages don't hammer
// the API or the GeoIP lookups while the user isn't looking at them.
async function pollCurrentPage() {
  checkNewAttacks();
  if (currentPage === "Dashboard") {
    await fetchDetections();
  } else if (PAGE_LOADERS[currentPage]) {
    // keep the API CONNECTED / DISCONNECTED badge truthful on every page
    getJSON(`${API_BASE}/api/sensor`).then(() => setApiStatus(true), () => setApiStatus(false));
    PAGE_LOADERS[currentPage]();
  }
}

// --------------------------------------------------------------- wiring
$$(".nav-item").forEach(button => button.addEventListener("click", () => {
  $$(".nav-item").forEach(item => item.classList.remove("active"));
  button.classList.add("active");
  showPage(button.dataset.page);
}));
// Top search box: press Enter to search the full history on the Hunt page
$("#globalSearch").addEventListener("keydown", event => {
  if (event.key === "Enter") goToHuntForIp(event.target.value.trim());
});
// User menu: click to see the account details and log out
function setUserPanel(open) {
  $("#userPanel").classList.toggle("hidden", !open);
  $("#userMenuBtn").setAttribute("aria-expanded", String(open));
}
$("#userMenuBtn").addEventListener("click", () => setUserPanel($("#userPanel").classList.contains("hidden")));
document.addEventListener("click", event => { if (!event.target.closest(".user-wrap")) setUserPanel(false); });
document.addEventListener("keydown", event => { if (event.key === "Escape") setUserPanel(false); });
$("#logoutBtn").addEventListener("click", () => setUserPanel(false));
function openLastAttack() {
  if (lastAttackSource) goToHuntForIp(lastAttackSource);
}
$("#lastAttackCard").addEventListener("click", openLastAttack);
$("#lastAttackCard").addEventListener("keydown", event => { if (event.key === "Enter") openLastAttack(); });

// ------------------------------------------------------------- attack alarm
const ALARM_KEY = "ai_nids_alarm";
let alarmOn = localStorage.getItem(ALARM_KEY) !== "off";
let audio = null;
let lastAlarmId = null;   // newest attack already seen; null = first check
let lastAlarmAt = 0;
let bannerTimer = null;

function unlockAudio() { // browsers only allow sound after a click or key press
  try {
    audio = audio || new (window.AudioContext || window.webkitAudioContext)();
    if (audio.state === "suspended") audio.resume();
  } catch { audio = null; }
}
document.addEventListener("pointerdown", unlockAudio);
document.addEventListener("keydown", unlockAudio);

function beep() {
  if (!audio || audio.state !== "running") return;
  [0, 0.25, 0.5].forEach(delay => {
    const tone = audio.createOscillator();
    const volume = audio.createGain();
    tone.type = "square";
    tone.frequency.value = 880;
    volume.gain.value = 0.08;
    tone.connect(volume).connect(audio.destination);
    tone.start(audio.currentTime + delay);
    tone.stop(audio.currentTime + delay + 0.15);
  });
}

function raiseAlarm(message) {
  if (!alarmOn || Date.now() - lastAlarmAt < 4000) return;
  lastAlarmAt = Date.now();
  const flash = $("#attackFlash");
  flash.classList.remove("on");
  void flash.offsetWidth; // restart the animation
  flash.classList.add("on");
  const banner = $("#attackBanner");
  banner.textContent = `⚠ ${message}`;
  banner.classList.remove("hidden");
  clearTimeout(bannerTimer);
  bannerTimer = setTimeout(() => banner.classList.add("hidden"), 5000);
  beep();
  if ("Notification" in window && Notification.permission === "granted") {
    new Notification("AI NIDS", { body: message, icon: "logo.svg", tag: "nids-attack" });
  }
}

async function checkNewAttacks() {
  try {
    const payload = await getJSON(`${API_BASE}/api/history?verdict=Attack&limit=1`);
    const attack = payload.items[0];
    const id = attack ? Number(attack.id) : 0;
    if (lastAlarmId !== null && id > lastAlarmId) raiseAlarm(`Attack detected from ${attack.source} → ${attack.target}:${attack.port}`);
    lastAlarmId = id;
  } catch { /* the API badge already shows the problem */ }
}

function paintAlarmButton() {
  const button = $("#alarmToggle");
  button.textContent = alarmOn ? "🔔 Alarm on" : "🔕 Alarm off";
  button.setAttribute("aria-pressed", String(alarmOn));
}
$("#alarmToggle").addEventListener("click", () => {
  alarmOn = !alarmOn;
  localStorage.setItem(ALARM_KEY, alarmOn ? "on" : "off");
  paintAlarmButton();
  if (alarmOn && "Notification" in window && Notification.permission === "default") Notification.requestPermission();
});
paintAlarmButton();

// -------------------------------------------------------------- demo replay
let replayTimer = null;
let replayRows = [];
let replayCount = 0;
let replayCorrect = 0;

function stopReplay() {
  clearTimeout(replayTimer);
  replayTimer = null;
  $("#replayToggle").textContent = "▶ Start";
}

function renderReplay() {
  $("#replayStats").textContent = `${replayCount} records · ${replayCorrect} correct (${Math.round(replayCorrect / replayCount * 100)}%)`;
  $("#replayTable").innerHTML = replayRows.map((r, index) => `
    <tr class="clickable ${r.verdict === "Attack" ? "replay-attack" : ""}" tabindex="0" data-index="${index}"><td>${r.n}</td>
    <td><span class="severity ${r.verdict === "Attack" ? "high" : "low"}">${r.verdict}</span></td>
    <td>${r.actual}</td><td>${r.correct ? "✔ Correct" : "✘ Wrong"}</td>
    <td>${r.protocol}</td><td>${r.service}</td><td>${r.flag}</td><td>${r.confidence}%</td></tr>`).join("");
}

async function replayStep() {
  const myTimer = replayTimer;
  try {
    const record = await getJSON(`${API_BASE}/api/replay`);
    if (replayTimer !== myTimer) return; // stopped while waiting
    record.n = ++replayCount;
    if (record.correct) replayCorrect++;
    replayRows = [record, ...replayRows].slice(0, 10);
    renderReplay();
    if (record.verdict === "Attack") raiseAlarm(`DEMO: attack detected (${record.service}, ${record.protocol})`);
  } catch {
    stopReplay();
    toast("Replay failed — restart live_bridge_v5.py so it loads the new version.");
    return;
  }
  replayTimer = setTimeout(replayStep, 2000);
}

$("#replayToggle").addEventListener("click", () => {
  if (replayTimer) { stopReplay(); return; }
  $("#replayToggle").textContent = "⏸ Stop";
  replayTimer = setTimeout(replayStep, 0);
});
function openReplayRow(event) {
  const row = event.target.closest("tr[data-index]");
  if (!row) return;
  const r = replayRows[Number(row.dataset.index)];
  showModal("Demo record (KDDTest+)", [
    ["Model verdict", r.verdict], ["Actual label", r.actual], ["Confidence", `${r.confidence}%`],
    ["Protocol", r.protocol], ["Service", r.service], ["Flag", r.flag],
    ["Bytes sent", r.src_bytes], ["Bytes received", r.dst_bytes],
  ], r.verdict, r.reasons);
}
$("#replayTable").addEventListener("click", openReplayRow);
$("#replayTable").addEventListener("keydown", event => { if (event.key === "Enter") openReplayRow(event); });

// Hunt page wiring
let huntDebounce = null;
$("#huntQuery").addEventListener("input", () => {
  clearTimeout(huntDebounce);
  huntDebounce = setTimeout(() => { huntPage = 1; loadHunt(); }, 350);
});
$$("[data-hunt-verdict]").forEach(btn => btn.addEventListener("click", () => {
  $$("[data-hunt-verdict]").forEach(b => b.classList.toggle("active", b === btn));
  huntVerdict = btn.dataset.huntVerdict;
  huntPage = 1;
  loadHunt();
}));

$("#huntPager").addEventListener("click", event => {
  const button = event.target.closest("[data-page-number]");
  if (!button) return;
  huntPage = Number(button.dataset.pageNumber);
  loadHunt();
});
$$("[data-hunt-order]").forEach(btn => btn.addEventListener("click", () => {
  $$("[data-hunt-order]").forEach(b => b.classList.toggle("active", b === btn));
  huntOrder = btn.dataset.huntOrder;
  huntPage = 1;
  loadHunt();
}));
$("#huntJump").addEventListener("submit", event => {
  event.preventDefault();
  const wanted = Math.trunc(Number($("#huntJumpInput").value));
  if (!wanted) return;
  huntPage = Math.min(Math.max(wanted, 1), huntPages);
  $("#huntJumpInput").value = "";
  loadHunt();
});
$("#huntTable").addEventListener("click", event => {
  const row = event.target.closest("tr[data-index]");
  if (row) openFlowModal(huntItems[Number(row.dataset.index)]);
});
$("#huntTable").addEventListener("keydown", event => {
  const row = event.target.closest("tr[data-index]");
  if (row && event.key === "Enter") openFlowModal(huntItems[Number(row.dataset.index)]);
});
$("#flowModalClose").addEventListener("click", closeFlowModal);
$("#flowModal").addEventListener("click", event => { if (event.target.id === "flowModal") closeFlowModal(); });
document.addEventListener("keydown", event => { if (event.key === "Escape") closeFlowModal(); });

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
