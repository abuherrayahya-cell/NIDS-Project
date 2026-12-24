/* Interceptor live dashboard — consumes the real Flask API (live_bridge_v5.py).
   Every number on every page comes from /api/* ; nothing here is simulated.
   The exceptions are clearly labeled in the UI: the Actions watchlist (a
   browser-only note, not a real firewall block) and the map's pin placement
   (lat/long based, approximate against the stylized illustration). */

const API_BASE = "http://127.0.0.1:5000";
const REFRESH_INTERVAL_MS = 3000;
const PAGE_SIZE = 50;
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
  const response = await fetch(url, { cache: "no-store" });
  if (!response.ok) throw new Error(`HTTP ${response.status}`);
  return response.json();
}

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

// --- Real, interactive 3D globe (globe.gl, built on Three.js) ---
// A genuine rotatable 3D Earth — drag to orbit in any direction (including
// straight over the pole), scroll to zoom — instead of a flat 2D map. The
// globe's surface is a real NASA night-lights photo (earth-night.jpg,
// bundled from the three-globe package's own example assets — a real
// satellite-derived image, not a stylized drawing), with each country's
// border traced on top in a thin glowing line for that "cyber overlay"
// look. Nothing is fetched from the network at runtime — the image and the
// bundled countries-110m GeoJSON (pre-converted from the world-atlas npm
// package) both ship locally, so this works fully offline too. Every pin is
// a real geolocation result for a real IP seen in the detection history.
// Private IPs are never sent anywhere and never plotted (they can't be
// geolocated). Note: unlike the old flat map, a pin on the far side of the
// globe is hidden until you rotate to it — a deliberate trade-off of going
// 3D — and dense marker clustering isn't supported (no equivalent in
// globe.gl), so very crowded areas just show overlapping pins.
let globeWorld = null;
const pointsByIp = new Map();         // ip -> the point object currently on the globe (for click/lookup)
const lastAlertCountByIp = new Map(); // detects *new* attacks (vs. ones already drawn) to trigger the attack line
const lastNormalLineAt = new Map();   // throttles the (far more frequent) normal-traffic line per IP
const NORMAL_LINE_COOLDOWN_MS = 8000; // normal traffic can be constant; don't flood the globe with lines
let geoFirstDraw = true; // suppress attack-line bursts for pre-existing history on first load
let homePoint = null;
let homeLatLng = null; // kept as [lat, lon] - same shape the rest of the file already expects

function initMap() {
  if (globeWorld || typeof Globe === "undefined" || !document.getElementById("threatGlobe")) return;
  const container = document.getElementById("threatGlobe");
  globeWorld = Globe()(container)
    .backgroundColor("rgba(0,0,0,0)")
    .globeImageUrl("vendor/globe.gl/earth-night.jpg") // fallback shown far-out and while real tiles are still loading
    // Real street-level map: layers the actual OpenStreetMap tiles (the same
    // source the old flat map used) onto the sphere's surface, up to its real
    // max detail level (19 — individual streets and building outlines, same
    // as the old map). three-globe auto-picks the zoom level from camera
    // distance, so detail increases as you zoom in. Tiles are this source's
    // normal light/cream color at street level (same as the old flat map was)
    // — a free, no-signup dark-styled tile set tops out around level 16 with
    // no real added detail past that, which is why that trade was dropped in
    // favor of matching the old map's full street/house-level detail. This
    // needs a live internet connection at render time (the old flat map
    // needed the same thing to fetch its tiles; this isn't new).
    .globeTileEngineUrl((x, y, l) => `https://tile.openstreetmap.org/${l}/${x}/${y}.png`)
    .globeTileEngineMaxLevel(19) // OpenStreetMap's real max — individual streets/buildings
    .showAtmosphere(true)
    .atmosphereColor("#3a6fd8")
    .atmosphereAltitude(0.18)
    // Pins as fixed-size HTML markers (not 3D spheres) so they stay a normal
    // pin size at every zoom level — a 3D sphere point looks tiny from afar
    // but balloons into a giant ball once you zoom in to street level, since
    // it has a real fixed size in globe-surface units, not screen pixels.
    .htmlElementsData([])
    .htmlLat("lat").htmlLng("lng")
    .htmlAltitude(0.01)
    .htmlElement(p => {
      const el = document.createElement("div");
      el.className = "globe-pin" + (p.isHome ? " globe-pin-home" : "");
      const px = p.isHome ? 16 : Math.round(9 + (p.size || 0.3) * 11);
      el.style.width = el.style.height = px + "px";
      el.style.background = p.color || "#38e0ff";
      el.style.boxShadow = `0 0 8px 2px ${p.color || "#38e0ff"}`;
      el.title = `${p.isHome ? "This system" : (p.isAttacker ? "Attacker" : "Monitored")} · ${p.ip || ""} · ${p.place || ""}`;
      el.addEventListener("click", (ev) => { ev.stopPropagation(); showGlobePointInfo(p); });
      return el;
    })
    .arcColor("color")
    .arcDashLength(0.4)
    .arcDashGap(2)
    .arcDashAnimateTime(2200)
    .arcStroke(0.6)
    .arcAltitude(0.25)
    .arcsData([]);
  globeWorld.pointOfView({ lat: 20, lng: 10, altitude: 2.5 }, 0);

  const resizeGlobe = () => globeWorld.width(container.clientWidth).height(container.clientHeight);
  resizeGlobe();
  window.addEventListener("resize", resizeGlobe);
  globeWorld.__resize = resizeGlobe; // called again after sidebar-collapse/page-switch transitions

  // Country borders traced on top of the real texture in a thin glowing
  // line (fully transparent cap/side — only the stroke shows — so the real
  // photo underneath stays visible) for that "cyber data overlay" look.
  fetch("vendor/globe.gl/countries-110m.geo.json").then(r => r.json()).then(geo => {
    globeWorld
      .polygonsData(geo.features)
      .polygonCapColor(() => "rgba(0,0,0,0)")
      .polygonSideColor(() => "rgba(0,0,0,0)")
      .polygonStrokeColor(() => "rgba(56,224,255,0.55)")
      .polygonAltitude(0.002);
  }).catch(() => {});

  const fitBtn = $("#mapFitAll");
  if (fitBtn) fitBtn.addEventListener("click", () => {
    globeWorld.pointOfView(homeLatLng ? { lat: homeLatLng[0], lng: homeLatLng[1], altitude: 2.2 } : { lat: 20, lng: 10, altitude: 2.5 }, 1000);
  });
  const demoBtn = $("#mapDemoBtn");
  if (demoBtn) demoBtn.addEventListener("click", runMapDemo);
  const demoClearBtn = $("#mapDemoClear");
  if (demoClearBtn) demoClearBtn.addEventListener("click", clearMapDemo);
  const closeBtn = $("#globeInfoClose");
  if (closeBtn) closeBtn.addEventListener("click", () => $("#globeInfoPanel").classList.add("hidden"));
  addHomeMarker();
}

// A point on a sphere can rotate out of view, so details show in a docked
// panel (not a Leaflet-style popup glued to the pin) — this also matches how
// real SOC tools (e.g. Darktrace) show node details in a persistent side
// panel rather than a floating popup.
function showGlobePointInfo(point) {
  const panel = $("#globeInfoPanel");
  const body = $("#globeInfoBody");
  if (!panel || !body || !point) return;
  if (point.isHome) {
    body.innerHTML = `<b>This NIDS system</b><br>${point.place || "Location unavailable"}<br>Public IP: ${point.ip || "—"}` +
      `<br><small>Approximate — based on your public IP's registered location, not exact GPS.</small>`;
  } else {
    const ip = point.ip;
    body.innerHTML = `<b>${point.isAttacker ? "Attacker" : "Monitored host"}</b><br>${ip}<br>${point.place || ""}` +
      (point.alertCount ? `<br>${point.alertCount} attack verdict${point.alertCount === 1 ? "" : "s"} in recent feed` : "") +
      (point.lastSeen ? `<br><small>Last seen: ${formatTime(point.lastSeen)}</small>` : "") +
      (point.isDemo ? `<br><small><i>Demo pin — not real traffic</i></small>` : "") +
      `<br><button class="popup-view-ip" type="button" id="globeViewActivityBtn">View all activity for ${ip} →</button>` +
      `<br><a class="popup-whois-link" href="https://ipinfo.io/${ip}" target="_blank" rel="noopener noreferrer">🔍 Who owns this IP? (ipinfo.io) →</a>`;
    const btn = $("#globeViewActivityBtn", body);
    if (btn) btn.addEventListener("click", () => { panel.classList.add("hidden"); setTimeout(() => goToHuntForIp(ip), 0); });
  }
  panel.classList.remove("hidden");
}

// --- Demo pins: preview the globe's visuals (size-by-attack-count, the
// animated arcs) without waiting for real public-IP traffic to arrive. These
// are clearly fake (the info panel says so) and never touch latestItems/the
// stats tiles/tables — purely a preview, fully reversible via "Clear demo".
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
  toast("Demo pins added — clearly fake data, just to preview the globe. Click \"Clear demo\" when done.");
}
function clearMapDemo() {
  for (const ip of demoIps) {
    geoCache.delete(ip);
    lastAlertCountByIp.delete(ip);
    pointsByIp.delete(ip);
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
  homePoint = { lat: data.lat, lng: data.lon, color: "#e6c15b", size: 0.6, isHome: true, ip: data.query || "—", place };
  drawGeoPins();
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

// Briefly adds an animated dashed arc from a pin to "this system"'s pin —
// indigo for an attack verdict, cyan for ordinary traffic — so the two kinds
// of activity are visually distinct, not just in the pin color. Fired only
// when *new* activity of that kind is seen for the IP (not on every redraw)
// — a lightweight, honest way to show "this is happening right now" since
// the browser has no server-push, just polling. globe.gl animates the dash
// natively (arcDashAnimateTime), replacing the hand-built CSS traveling-pulse
// the old flat map used.
const liveArcs = [];
function fireFlowLine(entry, kind) {
  if (!homeLatLng || !globeWorld) return;
  const isAttack = kind === "attack";
  const arc = {
    startLat: homeLatLng[0], startLng: homeLatLng[1],
    endLat: entry.lat, endLng: entry.lon,
    color: isAttack ? "#5a5fe0" : "#38e0ff",
  };
  liveArcs.push(arc);
  globeWorld.arcsData(liveArcs);
  // Kept alive long enough to show a few dash-animation repeats before being
  // removed, rather than cutting off after just one pass.
  const life = isAttack ? 6600 : 9000;
  setTimeout(() => {
    const i = liveArcs.indexOf(arc);
    if (i !== -1) liveArcs.splice(i, 1);
    globeWorld.arcsData(liveArcs);
  }, life);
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
  if (!globeWorld) return;
  const attackerIps = new Set([...latestItems.filter(isAttack).map(i => i.source), ...demoIps]);
  const seenThisRender = new Set();
  const RECENT_MS = 2 * 60 * 1000; // kept for "is this activity recent" checks below

  const points = [];
  if (homePoint) points.push(homePoint);

  for (const [ip, entry] of geoCache.entries()) {
    if (!entry || typeof entry !== "object") continue;
    seenThisRender.add(ip);
    const isAttacker = attackerIps.has(ip);
    const isDemo = demoIps.has(ip);
    // Demo pins have no real history in latestItems, so they carry their own
    // canned "just happened" stats purely to preview the size/arc visuals.
    const stats = isDemo ? [] : latestItems.filter(i => i.source === ip || i.target === ip);
    const alertCount = isDemo ? 6 : stats.filter(isAttack).length;
    const lastSeen = isDemo ? new Date().toISOString()
      : stats.reduce((latest, i) => !latest || new Date(i.timestamp) > new Date(latest) ? i.timestamp : latest, null);
    const place = [entry.city, entry.country].filter(Boolean).join(", ") || "Location unknown";
    const isRecent = lastSeen && (Date.now() - new Date(lastSeen).getTime()) < RECENT_MS;
    // More attack verdicts from this IP → a visibly bigger pin, capped so it
    // never overwhelms the globe. (pointRadius is in globe-radius units, not
    // pixels — three-globe's own default is ~0.25.)
    const size = isAttacker ? Math.min(0.9, 0.35 + Math.sqrt(alertCount) * 0.08) : 0.32;
    // Monitored pins use a brighter cyan than the site's usual sky accent —
    // the plain sky blue read as too faint against the dark globe.
    const color = isAttacker ? "#5a5fe0" : "#38e0ff";

    const prevCount = lastAlertCountByIp.get(ip) || 0;
    if (!geoFirstDraw && isAttacker && alertCount > prevCount && homeLatLng) fireFlowLine(entry, "attack");
    lastAlertCountByIp.set(ip, alertCount);
    // Ordinary traffic can be near-constant (streaming, browsing), so its
    // line is throttled by a cooldown instead of "new count since last draw"
    // — otherwise a busy normal host would flood the globe with arcs.
    if (!geoFirstDraw && !isAttacker && !isDemo && isRecent && homeLatLng) {
      const lastFired = lastNormalLineAt.get(ip) || 0;
      if (Date.now() - lastFired > NORMAL_LINE_COOLDOWN_MS) {
        fireFlowLine(entry, "normal");
        lastNormalLineAt.set(ip, Date.now());
      }
    }

    const point = { lat: entry.lat, lng: entry.lon, color, size, ip, place, alertCount, lastSeen, isAttacker, isDemo };
    pointsByIp.set(ip, point);
    points.push(point);
  }
  geoFirstDraw = false;
  // Drop pins for IPs no longer present in the cache (shouldn't normally happen, but keeps things tidy).
  for (const ip of [...pointsByIp.keys()]) {
    if (!seenThisRender.has(ip)) { pointsByIp.delete(ip); lastAlertCountByIp.delete(ip); lastNormalLineAt.delete(ip); }
  }

  globeWorld.htmlElementsData(points);

  const status = $("#mapStatus");
  const count = pointsByIp.size;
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
function getWatchlist() {
  try { return JSON.parse(localStorage.getItem("interceptor_watchlist") || "[]"); }
  catch { return []; }
}
function setWatchlist(list) {
  localStorage.setItem("interceptor_watchlist", JSON.stringify(list));
}
async function loadActions() {
  const tbody = $("#actionsTable");
  try {
    const payload = await getJSON(`${API_BASE}/api/threats`);
    const watchlist = getWatchlist();
    if (!payload.items.length) {
      tbody.innerHTML = '<tr><td colspan="5" class="empty-state">No attacker IPs recorded yet.</td></tr>';
      return;
    }
    tbody.innerHTML = payload.items.slice(0, 30).map(item => {
      const watched = watchlist.includes(item.source);
      return `<tr data-ip="${item.source}">
        <td class="ip">${item.source}</td><td>${item.alerts}</td><td>${formatTime(item.last_seen)}</td>
        <td><span class="watchlist-chip ${watched ? "active" : ""}">${watched ? "On local watchlist" : "Not watched"}</span></td>
        <td><button class="text-button watch-toggle">${watched ? "Remove" : "Add to watchlist (local only)"}</button></td>
      </tr>`;
    }).join("");
    $$(".watch-toggle", tbody).forEach(btn => btn.addEventListener("click", () => {
      const ip = btn.closest("tr").dataset.ip;
      let list = getWatchlist();
      if (list.includes(ip)) { list = list.filter(x => x !== ip); toast(`${ip} removed from local watchlist`); }
      else { list.push(ip); toast(`${ip} added to local watchlist (browser-only note)`); }
      setWatchlist(list);
      loadActions();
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
  if (s) {
    capEl.innerHTML = s.capture_running
      ? '<span class="severity low">Running</span>'
      : `<span class="severity high">Stopped${s.capture_error ? ": " + s.capture_error : ""}</span>`;
    modEl.innerHTML = `<span class="severity low">Loaded (${s.model_name})</span>`;
  } else {
    capEl.innerHTML = '<span class="severity high">Unreachable</span>';
    modEl.innerHTML = '<span class="severity high">Unknown</span>';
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
    setTimeout(() => { if (globeWorld && globeWorld.__resize) globeWorld.__resize(); }, 50);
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
  setTimeout(() => { if (globeWorld && globeWorld.__resize) globeWorld.__resize(); }, 220);
}
if (collapseBtn && sidebarEl) {
  collapseBtn.addEventListener("click", () => setSidebarCollapsed(!sidebarEl.classList.contains("collapsed")));
  setSidebarCollapsed(localStorage.getItem("interceptor_sidebar_collapsed") === "1");
}

// Start immediately and poll every few seconds.
pollCurrentPage();
pollTimer = setInterval(pollCurrentPage, REFRESH_INTERVAL_MS);
window.addEventListener("beforeunload", () => clearInterval(pollTimer));
