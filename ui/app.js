"use strict";
/* wifi-scan UI. No frameworks, no network calls except to this app's own local server. */

// ---------- basics ----------
const $ = (s, r = document) => r.querySelector(s);
const REDUCED = matchMedia("(prefers-reduced-motion: reduce)");
const $$ = (s, r = document) => [...r.querySelectorAll(s)];
const esc = v => String(v ?? "").replace(/[&<>"']/g, c => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
const icon = (n, cls = "") => `<svg class="i ${cls}" aria-hidden="true"><use href="#i-${n}"/></svg>`;
const fmt = (n, d = 0) => n == null || isNaN(n) ? "–" : Number(n).toLocaleString(undefined, { maximumFractionDigits: d, minimumFractionDigits: d });
const when = iso => iso ? new Date(iso).toLocaleString(undefined, { dateStyle: "medium", timeStyle: "short" }) : "–";
const ago = iso => { if (!iso) return "never"; const s = (Date.now() - new Date(iso)) / 1000; return s < 60 ? "just now" : s < 3600 ? `${Math.round(s / 60)} min ago` : s < 86400 ? `${Math.round(s / 3600)} h ago` : `${Math.round(s / 86400)} days ago`; };
const sens = v => `<span class="sens">${esc(v)}</span>`;
const AREA = { wifi: "Wifi", nearby: "Nearby wifi", network: "Network", privacy: "Privacy", router: "Router", devices: "Devices", pc: "This PC", internet: "Internet" };
const SEV = { high: ["high", "High risk"], medium: ["medium", "Medium"], low: ["low", "Low"], info: ["info", "Info"], good: ["good", "Good"] };
const sevBadge = s => `<span class="badge ${s}">${icon(SEV[s][0])}${SEV[s][1]}</span>`;
const TYPE_ICON = { router: "router", printer: "printer", camera: "camera", tv: "tv", cast: "cast", speaker: "speaker", console: "console", nas: "nas", iot: "iot", phone: "phone", pc: "pc", unknown: "unknown" };
const PORT_INFO = {21:["FTP","high"],22:["SSH","low"],23:["Telnet","high"],25:["SMTP","low"],53:["DNS","info"],80:["HTTP","medium"],81:["HTTP","medium"],88:["Kerberos","info"],110:["POP3","low"],135:["MS-RPC","medium"],139:["NetBIOS","medium"],143:["IMAP","low"],443:["HTTPS","info"],445:["SMB","medium"],515:["LPD","low"],548:["AFP","low"],554:["RTSP","medium"],631:["IPP","low"],1080:["SOCKS","medium"],1433:["MSSQL","medium"],1883:["MQTT","medium"],1900:["UPnP","medium"],2049:["NFS","medium"],3306:["MySQL","medium"],3389:["RDP","high"],5000:["UPnP/HTTP","low"],5001:["HTTPS","low"],5353:["mDNS","info"],5357:["WSD","low"],5432:["Postgres","medium"],5555:["ADB","high"],5900:["VNC","high"],6379:["Redis","high"],7547:["TR-069","high"],8000:["HTTP","low"],8008:["Cast","info"],8009:["Cast","info"],8080:["HTTP","medium"],8443:["HTTPS","low"],8883:["MQTT-TLS","low"],9100:["JetDirect","low"],9200:["Elastic","high"],11211:["Memcached","medium"],27017:["MongoDB","high"],32400:["Plex","info"],49152:["UPnP","low"],62078:["iOS sync","info"]};
const portChip = p => { const [n, r] = PORT_INFO[p] || [String(p), "info"]; return `<span class="port ${r}" title="${esc(n)}">${p} ${esc(n)}</span>`; };
const wifiGen = r => ({ "802.11be": "Wi-Fi 7", "802.11ax": "Wi-Fi 6/6E", "802.11ac": "Wi-Fi 5", "802.11n": "Wi-Fi 4", "802.11g": "Wi-Fi 3", "802.11a": "Wi-Fi 2", "802.11b": "Wi-Fi 1" }[r] || r);
const quality = rssi => rssi == null ? ["–", "info"] : rssi >= -55 ? ["Excellent", "good"] : rssi >= -67 ? ["Good", "good"] : rssi >= -75 ? ["Fair", "medium"] : ["Weak", "high"];
const bars = (pct, cls = "") => `<span class="sig ${cls}" aria-hidden="true">${[25, 50, 70, 85].map((t, i) => `<i class="${pct >= t ? "on" : ""}" style="height:${5 + i * 3}px"></i>`).join("")}</span>`;
const mask = p => { if (p == null) return "–"; const m = (0xffffffff << (32 - p)) >>> 0; return [24, 16, 8, 0].map(s => (m >>> s) & 255).join("."); };
const devKey = d => d.mac || d.ip;
const devName = d => d.name || (d.upnp && d.upnp.name) || d.hostname || d.vendor || d.type_label;

// ---------- state & api ----------
const S = { last: null, history: [], checklist: {}, settings: {}, names: {}, services: [], oui: false, job: null, live: [], livePaused: false, filter: {}, sort: {} };
const readToken = () => { const m = location.hash.match(/t=([\w-]+)/); if (m) { sessionStorage.setItem("t", m[1]); history.replaceState(null, "", "#/overview"); } return sessionStorage.getItem("t"); };
let token = readToken();
async function api(path, body) {
  const r = await fetch(path, { method: body ? "POST" : "GET", headers: { "X-Token": token || "", "Content-Type": "application/json" }, body: body ? JSON.stringify(body) : undefined });
  const j = await r.json().catch(() => ({}));
  if (!r.ok) throw new Error(j.error || `Request failed (${r.status})`);
  return j;
}
function toast(msg, kind = "good") {
  const el = document.createElement("div");
  el.className = `toast ${kind}`;
  if (kind === "bad") sfx("warn");
  el.innerHTML = `${icon(kind === "bad" ? "high" : kind === "info" ? "info" : "good")}<span>${esc(msg)}</span>`;
  $("#toasts").append(el);
  const bye = () => { el.classList.add("out"); setTimeout(() => el.remove(), 180); };
  if (kind !== "bad") setTimeout(bye, 4500); else el.addEventListener("click", bye);
}
const saveSetting = (k, v) => { S.settings[k] = v; api("/api/settings", { [k]: v }).catch(() => {}); };

// ---------- sound: tiny synthesized cues, no audio files ----------
// each note: [frequency Hz, length s, volume, start offset s]
const TONES = { tap: [[1250, .03, .022]], start: [[523, .1, .05], [784, .16, .05, .09]], blip: [[988, .07, .028]],
  warn: [[392, .11, .045], [311, .18, .045, .1]], done: [[523, .14, .04], [659, .14, .04, .11], [784, .34, .04, .22]] };
let actx; const lastSfx = {};
function sfx(name) {
  if (S.settings.sound === false) return;
  const now = performance.now(); if (now - (lastSfx[name] || 0) < 90) return;  // a burst of events plays once
  lastSfx[name] = now;
  try {
    actx = actx || new AudioContext();
    if (actx.state === "suspended") actx.resume();
    for (const [f, dur, vol, at = 0] of TONES[name]) {
      const o = actx.createOscillator(), g = actx.createGain(), t = actx.currentTime + at;
      o.frequency.value = f;
      g.gain.setValueAtTime(0, t); g.gain.linearRampToValueAtTime(vol, t + .008); g.gain.exponentialRampToValueAtTime(.0001, t + dur);
      o.connect(g).connect(actx.destination); o.start(t); o.stop(t + dur + .02);
    }
  } catch { /* no audio device: stay silent */ }
}
document.addEventListener("click", e => {
  const el = e.target.closest("button, a, summary, [role=button], tr.clickable");
  if (el && !el.disabled && !el.closest("#scanBtn, #heroScan, #soundBtn")) sfx("tap");
}, true);

// ---------- routing ----------
const PAGES = [
  ["overview", "Overview", "overview"], ["connection", "Connection", "signal"], ["devices", "Devices", "devices"], ["router", "Router", "router"],
  ["nearby", "Nearby wifi", "radar"], ["internet", "Internet", "globe"], ["pc", "This PC", "laptop"], ["history", "History", "history"],
];
const route = () => (location.hash.match(/^#\/(\w+)/) || [])[1] || "overview";
window.addEventListener("hashchange", () => { if (/t=/.test(location.hash)) { token = readToken(); location.reload(); return; } S.scanView = false; render(); $("#main").focus({ preventScroll: true }); window.scrollTo(0, 0); });

function renderNav() {
  const cur = route(), L = S.last, f = L ? L.findings : [];
  const n = area => f.filter(x => x.area === area && (x.severity === "high" || x.severity === "medium")).length;
  const counts = { overview: L ? f.filter(x => x.severity === "high").length : 0, connection: n("wifi") + n("network") + n("privacy"), devices: L ? L.devices.length : 0, router: n("router"), nearby: n("nearby"), internet: n("internet"), pc: n("pc") };
  $("#nav").innerHTML = PAGES.map(([id, label, ic]) => {
    const c = counts[id]; const bad = id !== "devices" && c > 0;
    return `<a href="#/${id}" ${cur === id ? 'aria-current="page"' : ""}>${icon(ic)}<span>${label}</span>${c ? `<span class="count ${bad ? "bad" : ""}" aria-label="${c} ${id === "devices" ? "devices" : "issues"}">${c}</span>` : ""}</a>`;
  }).join("");
}

function renderTop() {
  const L = S.last, w = L && L.wifi, j = S.job && S.job.state === "running" ? S.job : null;
  const q = w ? quality(w.rssi) : null;
  $("#top").innerHTML = `
    <div class="net">${w ? `<span class="dot live" aria-hidden="true"></span><span class="net-name">${sens(w.ssid)}</span><span class="badge ${/WPA3/.test(w.auth) ? "good" : /Open|WEP/i.test(w.auth) ? "high" : "plain"}">${icon(/Open/i.test(w.auth) ? "unlock" : "lock")}${esc(w.auth)}</span><span class="meta">${bars(w.signal)} ${esc(q[0])} · ${esc(w.band)} ch ${esc(w.channel)}</span>` : `<span class="net-name">wifi-scan</span>`}</div>
    <div class="spacer"></div>
    ${j && j.view ? `<button class="scanning" id="scanPill" type="button" ${S.scanView ? 'aria-current="true"' : ""} title="Show what the scan is doing"><span class="spin" aria-hidden="true"></span><span class="msg">${esc(j.msg)}</span><b class="num">${Math.round(j.pct)}%</b></button>` : L ? `<span class="meta">Scanned ${esc(ago(L.time))}</span>` : ""}
    <button class="btn primary" id="scanBtn" type="button" ${j ? 'aria-busy="true" disabled' : ""}>${j ? '<span class="spin"></span> Scanning' : `${icon("refresh")} ${L ? "Scan again" : "Start scan"}`}</button>`;
  $("#scanBtn").onclick = () => startScan();
  const pill = $("#scanPill"); if (pill) pill.onclick = () => { S.scanView = true; render(); };
  $("#bar").style.width = j ? `${j.pct}%` : "0";
}

function render() {
  renderNav(); renderTop();
  const page = route(), m = $("#main");
  document.title = `${(PAGES.find(p => p[0] === page) || PAGES[0])[1]} · wifi-scan`;
  if (S.job && S.job.view && S.scanView) { m.innerHTML = scanView(); bindScanView(); updateScan([]); return; }
  if (!S.last && page !== "history") { m.innerHTML = firstRun(); bindFirstRun(); return; }
  const fn = { overview: pOverview, connection: pConnection, devices: pDevices, router: pRouter, nearby: pNearby, internet: pInternet, pc: pPC, history: pHistory }[page] || pOverview;
  const entering = page !== S.shownPage; S.shownPage = page;  // motion only when arriving, not on filter/sort re-renders
  m.innerHTML = fn();
  bind[page] && bind[page]();
  bindCommon(entering);
}

// ---------- scanning ----------
async function startScan(internet = S.settings.internet) {
  if (S.job && S.job.state === "running") return;
  sfx("start");
  try {
    const { job } = await api("/api/scan", { internet: !!internet });
    await follow(job, res => { S.last = res; toast(`Scan finished: ${res.score.value}/100 (${res.score.grade})`); refreshState(); }, true);
  } catch (e) { toast(e.message, "bad"); }
}
async function follow(id, onDone, view = false) {
  S.job = { id, state: "running", pct: 0, msg: "Starting", view, stages: [], counts: {}, events: [], event_total: 0, elapsed: 0 };
  S.scanView = view; S.seenIps = new Set();
  view ? render() : renderTop();
  while (true) {
    await new Promise(r => setTimeout(r, 400));
    let j; try { j = await api(`/api/job/${id}?since=${S.job.event_total}`); } catch (e) { S.job = null; toast(e.message, "bad"); render(); return; }
    const fresh = j.events;
    S.job = { ...j, view, events: S.job.events.concat(fresh).slice(-300) };
    renderTop();
    if (view && S.scanView) updateScan(fresh);
    if (j.state === "error") { S.job = null; S.scanView = false; toast(j.error, "bad"); render(); return; }
    if (j.state === "done") {
      if (view && S.scanView) { updateScan([]); await new Promise(r => setTimeout(r, 1100)); }  // let the user see it finish
      if (view) sfx("done");
      S.job = null; S.scanView = false; onDone(j.result); render(); return;
    }
  }
}

// ---------- live scan view ----------
const FEED = { found: ["radar", "found"], good: ["good", "good"], warn: ["medium", "warn"], info: ["info", "info"] };
function scanView() {
  const inet = S.job.kind === "internet";
  return `<section class="scanv" id="scanv" aria-labelledby="scTitle">
    ${head(inet ? "Testing your internet" : "Scanning your network", `<span id="scMsg">${esc(S.job.msg)}</span>`,
      `<button class="btn ghost" id="scBg" type="button" ${S.last ? "" : "disabled title=\"Available after your first scan\""}>${icon("overview")} Keep browsing</button>`)}
    <div class="scan-grid">
      <section class="card scan-radar" aria-label="Progress">
        <div class="radar2" aria-hidden="true"><div class="sweep"></div>
          <svg viewBox="-110 -110 220 220"><circle r="36"/><circle r="68"/><circle r="100"/><line x1="-100" x2="100"/><line y1="-100" y2="100"/><g id="rDots"></g></svg>
          <div class="core">${icon(inet ? "globe" : "wifi")}</div></div>
        <div class="scan-pct"><b class="num" id="scPct">0%</b><span id="scEl" class="num">0s</span></div>
        <div class="scan-bar" role="progressbar" aria-label="Scan progress" aria-valuemin="0" aria-valuemax="100" id="scBarW"><i id="scBar"></i></div>
        <dl class="scan-counts" id="scCounts"></dl>
      </section>
      <section class="card"><div class="card-h"><h2>Steps</h2></div><ol class="steps" id="scSteps"></ol></section>
      <section class="card feed-card"><div class="card-h"><h2>What it's finding</h2><span class="sub" id="scN"></span></div>
        <ol class="feed" id="scFeed" role="log" aria-label="Scan activity"></ol></section>
    </div></section>`;
}
function bindScanView() {
  const b = $("#scBg"); if (b) b.onclick = () => { S.scanView = false; render(); };
}
function updateScan(fresh) {
  const j = S.job; if (!j || !$("#scanv")) return;
  const pct = Math.round(j.pct), c = j.counts || {};
  $("#scMsg").textContent = j.msg;
  $("#scPct").textContent = `${pct}%`;
  $("#scEl").textContent = `${Math.round(j.elapsed)}s`;
  $("#scBar").style.width = `${pct}%`; $("#scBarW").setAttribute("aria-valuenow", pct);
  $("#scSteps").innerHTML = j.stages.map(s => `<li class="step ${s.state}">
    <span class="mark" aria-hidden="true">${s.state === "done" ? icon("good") : s.state === "active" ? '<span class="spin"></span>' : "<i></i>"}</span>
    <div><b>${esc(s.label)}</b>${s.state !== "pending" && s.detail ? `<span>${esc(s.detail)}</span>` : ""}</div>
    <span class="t num">${s.state === "done" ? `${(s.ended - s.started).toFixed(1)}s` : s.state === "active" ? "now" : ""}</span>
    <span class="sr-only">${s.state === "done" ? "done" : s.state === "active" ? "in progress" : "waiting"}</span></li>`).join("");
  const stat = (n, l) => n == null ? "" : `<div><dt>${l}</dt><dd class="num">${n}</dd></div>`;
  $("#scCounts").innerHTML = stat(c.devices, "Devices") + stat(c.to_check != null ? `${c.checked || 0}/${c.to_check}` : null, "Checked")
    + stat(c.ports, "Open ports") + stat(c.networks, "Nearby APs");
  const all = j.events, feed = $("#scFeed");
  const replay = !fresh.length && !feed.children.length;
  if (replay) { fresh = all; S.seenIps = new Set(); }  // view (re)opened mid-scan: redraw everything, silently
  if (!replay) { if (fresh.some(e => e.kind === "warn")) sfx("warn"); else if (fresh.some(e => e.kind === "found")) sfx("blip"); }
  fresh.forEach(e => {
    const [ic, cls] = FEED[e.kind] || FEED.info, li = document.createElement("li");
    li.className = `ev ${cls}`;
    li.innerHTML = `<span class="t num">${e.t.toFixed(1)}s</span>${icon(ic)}<span>${esc(e.text)}</span>`;
    feed.prepend(li);
    if (e.ip && !S.seenIps.has(e.ip)) addDot(e.ip, cls);
  });
  while (feed.children.length > 200) feed.lastChild.remove();
  $("#scN").textContent = all.length ? `${all.length} events` : "";
}
function addDot(ip, cls) {
  S.seenIps.add(ip);
  const n = +ip.split(".").pop() || 0, a = (n * 137.508) % 360 * Math.PI / 180, r = 44 + (n * 7919 % 50);
  const L = S.last, gw = L && L.net && L.net.gateway;
  const g = document.createElementNS("http://www.w3.org/2000/svg", "g");
  g.setAttribute("class", `blip ${ip === gw ? "router" : cls}`);
  g.setAttribute("transform", `translate(${(Math.cos(a) * r).toFixed(1)} ${(Math.sin(a) * r).toFixed(1)})`);
  g.innerHTML = `<circle class="ring" r="5"/><circle r="4.5"/><title>${esc(ip)}</title>`;
  $("#rDots").appendChild(g);
}
async function refreshState() {
  const s = await api("/api/state");
  Object.assign(S, { last: s.last, history: s.history, checklist: s.checklist, settings: s.settings, names: s.names, services: s.services, oui: s.oui });
  $("#ver").textContent = `wifi-scan ${s.version}`;
}

// ---------- charts ----------
// charts are drawn at their box's real pixel width (like the map): a fixed viewBox shrank the axis text to ~8px
const CHARTS = new Map(), chartRO = new ResizeObserver(es => es.forEach(e => drawChart(e.target)));
let chartN = 0;
function lineChart(cfg) {
  const { series, h = 180, unit = "" } = cfg;
  if (!series.some(s => s.values.some(v => v != null))) return `<div class="empty">${icon("signal")}<p>Waiting for data…</p></div>`;
  const id = `c${++chartN}`, label = series.map(s => `${s.label}: latest ${fmt(s.values.filter(v => v != null).at(-1), 1)}${unit}`).join("; ");
  CHARTS.set(id, cfg);
  return `<div class="chart" data-chart="${id}" role="img" aria-label="${esc(label)}" style="height:${h}px"></div>
    <div class="legend">${series.map(s => `<span><i class="${s.dash ? "dash" : ""}" style="background:${s.color};color:${s.color}"></i>${esc(s.label)}</span>`).join("")}</div>`;
}
function mountCharts(root = document, animate = false) {
  root.querySelectorAll("[data-chart]").forEach(b => { drawChart(b, animate && !REDUCED.matches); chartRO.observe(b); });
  for (const k of CHARTS.keys()) if (!document.querySelector(`[data-chart="${k}"]`)) CHARTS.delete(k);
}
function drawChart(box, animate = false) {
  const cfg = CHARTS.get(box.dataset.chart), W = Math.round(box.clientWidth);
  if (!cfg || !W || +box.dataset.w === W) return;
  box.dataset.w = W;
  const { series, h = 180, yMin = 0, yMax, xLabel = "" } = cfg, P = { l: 40, r: 12, t: 10, b: 22 };
  const all = series.flatMap(s => s.values.filter(v => v != null));
  const max = yMax ?? Math.max(1, ...all) * 1.15, min = yMin;
  const n = Math.max(...series.map(s => s.values.length));
  const x = i => P.l + (n <= 1 ? 0 : i * (W - P.l - P.r) / (n - 1));
  const y = v => P.t + (1 - (v - min) / (max - min || 1)) * (h - P.t - P.b);
  const ticks = [0, .25, .5, .75, 1].map(t => min + t * (max - min));
  const grid = ticks.map(t => `<line class="gridline" x1="${P.l}" x2="${W - P.r}" y1="${y(t)}" y2="${y(t)}"/><text x="${P.l - 6}" y="${y(t) + 4}" text-anchor="end">${fmt(t, max < 10 ? 1 : 0)}</text>`).join("");
  const paths = series.map(s => {
    const pts = s.values.map((v, i) => v == null ? null : [x(i), y(v)]);
    let d = "", pen = false;
    pts.forEach(p => { if (!p) { pen = false; return; } d += `${pen ? "L" : "M"}${p[0].toFixed(1)},${p[1].toFixed(1)}`; pen = true; });
    const valid = pts.filter(Boolean);
    const area = s.area && valid.length > 1 ? `<path class="area" fill="${s.color}" d="M${valid[0][0]},${y(min)} ${valid.map(p => `L${p[0].toFixed(1)},${p[1].toFixed(1)}`).join(" ")} L${valid.at(-1)[0]},${y(min)}Z"/>` : "";
    const last = valid.at(-1);
    return `${area}<path class="line" stroke="${s.color}" ${s.dash ? 'stroke-dasharray="5 4"' : animate ? 'pathLength="1"' : ""} d="${d}"/>${last ? `<circle cx="${last[0]}" cy="${last[1]}" r="3.5" fill="${s.color}"/>` : ""}`;
  }).join("");
  box.innerHTML = `<svg viewBox="0 0 ${W} ${h}" width="${W}" height="${h}" aria-hidden="true" ${animate ? 'class="draw"' : ""}>${grid}${paths}${xLabel ? `<text x="${W - P.r}" y="${h - 4}" text-anchor="end">${esc(xLabel)}</text>` : ""}</svg>`;
}
function dataTable(headers, rows, label = "Show data table") {
  return `<details class="data"><summary>${esc(label)}</summary><div class="table-wrap"><table><thead><tr>${headers.map(h => `<th scope="col">${esc(h)}</th>`).join("")}</tr></thead><tbody>${rows.map(r => `<tr>${r.map(c => `<td class="num">${esc(c)}</td>`).join("")}</tr>`).join("")}</tbody></table></div></details>`;
}
function scoreRing(v, grade) {
  const C = 2 * Math.PI * 54, color = v >= 75 ? "var(--good)" : v >= 40 ? "var(--warn)" : "var(--bad)";
  return `<div class="ring" role="img" aria-label="Security score ${v} out of 100, grade ${grade}"><svg viewBox="0 0 120 120"><circle class="track" cx="60" cy="60" r="54" fill="none" stroke-width="10"/><circle class="val" cx="60" cy="60" r="54" fill="none" stroke="${color}" stroke-width="10" stroke-linecap="round" stroke-dasharray="${C}" stroke-dashoffset="${C}" data-off="${C * (1 - v / 100)}"/></svg><div class="center"><b>${v}</b><span>of 100</span></div></div>`;
}
function netMap(L) {
  // drawn by drawMap() at the box's real pixel width: a fixed viewBox scaled icons and labels down to unreadable sizes
  return `<div class="map" id="netMap" role="group" aria-label="Network map: ${L.devices.length} devices connected to the router"></div>
    <div class="legend" style="padding:0 var(--s5) var(--s4)"><span><i style="background:var(--good)"></i>This PC</span><span><i style="background:var(--bad)"></i>High-risk port open</span><span><i style="background:var(--warn)"></i>Medium-risk port open</span><span><i style="background:var(--primary)"></i>Router</span></div>`;
}
const mapRO = new ResizeObserver(() => drawMap());
function drawMap() {
  const box = $("#netMap"); if (!box || !S.last) return;
  const W = Math.round(box.clientWidth); if (!W || +box.dataset.w === W) return;
  const first = !box.dataset.w, motion = !REDUCED.matches;  // pop-in only on the first draw, not on resize
  box.dataset.w = W;
  const small = W < 560, H = small ? 420 : 380, rN = small ? 22 : 26, rG = small ? 28 : 34;
  const devs = S.last.devices, gw = devs.find(d => d.gateway), others = devs.filter(d => !d.gateway), cx = W / 2, cy = H / 2;
  const rx = Math.min(cx - rN - (small ? 34 : 70), 300), ry = cy - rN - 28;
  const maxCh = Math.max(10, Math.min(26, Math.floor((others.length > 1 ? 2 * Math.PI * Math.min(rx, ry) / others.length : W) / 7)));
  const risk = d => (d.ports || []).some(p => (PORT_INFO[p] || [])[1] === "high") && !d.me ? "high" : (d.ports || []).some(p => (PORT_INFO[p] || [])[1] === "medium") && !d.me ? "medium" : "";
  const node = (d, x, y, r, i) => { const name = String(devName(d)), ic = Math.round(r * 0.95), rk = risk(d);
    return `<g class="node ${d.gateway ? "router" : ""} ${d.me ? "me" : ""} ${rk}" transform="translate(${x.toFixed(1)},${y.toFixed(1)})" tabindex="0" role="button" data-dev="${esc(devKey(d))}" aria-label="${esc(name)}, ${esc(d.type_label)}, ${esc(d.ip)}${rk ? ", has risky open ports" : ""}"><g class="nb" style="--i:${i}">
      ${d.gateway || rk === "high" ? `<circle class="halo" r="${r}"/>` : ""}<circle class="bg" r="${r}"/><svg class="i" viewBox="0 0 24 24" x="${-ic / 2}" y="${-ic / 2}" width="${ic}" height="${ic}" style="width:${ic}px;height:${ic}px"><use href="#i-${TYPE_ICON[d.type] || "unknown"}"/></svg>
      <text y="${r + 17}">${esc(name.length > maxCh ? name.slice(0, maxCh - 1) + "…" : name)}</text><title>${esc(name)} · ${esc(d.ip)}</title></g></g>`; };
  // one dot per link, travelling to or from the router at its own pace: reads as live traffic
  const pkt = ([d, x, y], i) => { if (!motion) return ""; const dur = (2.2 + (i * 0.37) % 1.4).toFixed(2), out = i % 2, a = out ? `${cx},${cy}` : `${x.toFixed(1)},${y.toFixed(1)}`, b = out ? `${x.toFixed(1)},${y.toFixed(1)}` : `${cx},${cy}`;
    return `<circle class="pkt ${risk(d)}" r="2.6"><animateMotion dur="${dur}s" begin="${(-i * 0.61).toFixed(2)}s" repeatCount="indefinite" path="M${a} L${b}"/><animate attributeName="opacity" values="0;1;1;0" keyTimes="0;.15;.8;1" dur="${dur}s" begin="${(-i * 0.61).toFixed(2)}s" repeatCount="indefinite"/></circle>`; };
  const pos = others.map((d, i) => { const a = -Math.PI / 2 + i * 2 * Math.PI / Math.max(1, others.length); return [d, cx + Math.cos(a) * rx, cy + Math.sin(a) * ry]; });
  box.innerHTML = `<svg viewBox="0 0 ${W} ${H}" width="${W}" height="${H}" ${first && motion ? 'class="enter"' : ""}>
    ${pos.map(([, x, y], i) => `<line class="edge" style="--i:${i}" x1="${cx}" y1="${cy}" x2="${x.toFixed(1)}" y2="${y.toFixed(1)}"/>`).join("")}
    ${pos.map(pkt).join("")}
    ${pos.map(([d, x, y], i) => node(d, x, y, rN, i + 1)).join("")}${gw ? node(gw, cx, cy, rG, 0) : ""}</svg>`;
}

// ---------- first run ----------
function firstRun() {
  const j = S.job && S.job.state === "running";
  return `<section class="hero">
    <div class="radar" aria-hidden="true"><span></span><span></span><span></span><div class="core">${icon("wifi")}</div></div>
    <h1>${j ? "Scanning your network…" : "Check the wifi you're on"}</h1>
    <p id="heroMsg">${j ? esc(S.job.msg) : "wifi-scan looks at your wifi security, every device on the network, your router, nearby networks and this PC's settings, then tells you what to fix. Everything runs on this PC."}</p>
    ${j ? "" : `<div class="opts">
      <button class="btn primary" id="heroScan" type="button" style="min-height:46px;padding:0 24px;font-size:15px">${icon("play")} Start scan</button>
      <label class="switch"><input type="checkbox" id="heroInet" ${S.settings.internet ? "checked" : ""}> Also run internet tests</label></div>
      <p style="font-size:13px">Internet tests contact Cloudflare, ipinfo.io and a few public DNS servers. Everything else stays on your network.</p>`}
  </section>`;
}
function bindFirstRun() {
  const b = $("#heroScan"); if (!b) return;
  b.onclick = () => startScan($("#heroInet").checked);
  $("#heroInet").onchange = e => saveSetting("internet", e.target.checked);
}

// ---------- pages ----------
function head(title, sub, actions = "") {
  return `<div class="page-head"><div><h1>${esc(title)}</h1>${sub ? `<p>${sub}</p>` : ""}</div>${actions ? `<div class="actions">${actions}</div>` : ""}</div>`;
}
function findingsList(list, empty = "Nothing to report here.") {
  if (!list.length) return `<div class="empty">${icon("good")}<h3>All clear</h3><p>${esc(empty)}</p></div>`;
  return `<div class="findings">${list.map(f => `<details class="finding" ${f.severity === "high" ? "open" : ""}>
    <summary>${sevBadge(f.severity)}<div><div class="ttl">${esc(f.title)}</div><div class="area">${esc(AREA[f.area] || f.area)}</div></div><span></span>${icon("chev", "chev")}</summary>
    <div class="body"><p>${esc(f.detail)}</p>${f.fix ? `<div class="fix">${icon("good")}<div><b>How to fix</b><p>${esc(f.fix)}</p></div></div>` : ""}</div></details>`).join("")}</div>`;
}

function pOverview() {
  const L = S.last, sc = L.score, w = L.wifi, sevF = S.filter.sev || "all";
  const list = L.findings.filter(f => sevF === "all" ? f.severity !== "good" : f.severity === sevF);
  const sp = L.internet && L.internet.speed, lat = L.internet && L.internet.latency && L.internet.latency.internet;
  const risky = L.devices.filter(d => !d.me && (d.ports || []).some(p => ["high", "medium"].includes((PORT_INFO[p] || [])[1]))).length;
  const hist = S.history.filter(h => h.ssid === w.ssid);
  const chip = (id, label, n) => `<button class="chip" type="button" data-sev="${id}" aria-pressed="${sevF === id}">${label} <span class="n">${n}</span></button>`;
  return head("Overview", `Security check of <b class="sens">${esc(w.ssid)}</b>, scanned ${esc(when(L.time))} in ${fmt(L.took, 1)} s.`,
    `<button class="btn" id="printBtn" type="button">${icon("file")} Report</button><button class="btn" id="jsonBtn" type="button">${icon("download")} Export</button>`) + `
  <div class="grid g-hero">
    <section class="card score" aria-labelledby="scoreH">
      <div class="score-top">${scoreRing(sc.value, sc.grade)}<div><h2 id="scoreH" class="sr-only">Score</h2><span class="grade ${sc.grade}" aria-hidden="true">${sc.grade}</span><p style="font-size:17px;font-weight:600;margin-top:8px">${esc(sc.summary)}</p><p style="color:var(--muted);font-size:13.5px">${sc.counts.high + sc.counts.medium ? `${sc.counts.high + sc.counts.medium} issue${sc.counts.high + sc.counts.medium === 1 ? "" : "s"} worth fixing` : "No serious issues found"}</p></div></div>
      <div><div class="meter" role="img" aria-label="Score scale: below 40 unsafe, 40 to 75 risky, above 75 safe"><i style="left:${sc.value}%"></i></div><div class="meter-l"><span>Unsafe</span><span>Risky</span><span>Safe</span></div></div>
      <div class="tally">${["high", "medium", "low", "good"].map(s => `<div><b>${sc.counts[s]}</b><span>${icon(s)}${SEV[s][1]}</span></div>`).join("")}</div>
    </section>
    <div class="grid" style="align-content:start">
      <div class="grid g-4">
        <div class="card stat"><span class="label">${icon("lock")}Security</span><span class="value" style="font-size:20px">${esc(w.auth)}</span><span class="note">${esc(w.akm_cipher || w.cipher)}</span></div>
        <div class="card stat"><span class="label">${icon("signal")}Signal</span><span class="value">${fmt(w.signal)}<small>%</small></span><span class="note">${bars(w.signal)} ${esc(quality(w.rssi)[0])} · ${fmt(w.rssi)} dBm</span></div>
        <a class="card stat" href="#/devices" style="text-decoration:none;color:inherit"><span class="label">${icon("devices")}Devices</span><span class="value">${L.devices.length}</span><span class="note">${risky ? `<span class="badge medium">${icon("medium")}${risky} with risky ports</span>` : `${L.devices.filter(d => d.new).length} new`}</span></a>
        <a class="card stat" href="#/internet" style="text-decoration:none;color:inherit"><span class="label">${icon("zap")}Internet</span>${sp && sp.down_mbps != null ? `<span class="value">${fmt(sp.down_mbps)}<small>Mbit/s</small></span><span class="note">↑ ${fmt(sp.up_mbps)} Mbit/s · ${fmt(lat && lat.avg)} ms</span>` : L.internet ? `<span class="value" style="font-size:16px">${fmt(lat && lat.avg)}<small>ms</small></span><span class="note">Speed test failed${/429/.test(sp && sp.down_error) ? " (server busy)" : ""}. Run it again later.</span>` : `<span class="value" style="font-size:16px;color:var(--primary)">Run tests →</span><span class="note">Speed, DNS, latency</span>`}</a>
      </div>
      <section class="card"><div class="card-h"><h2>Network map</h2><span class="sub">${L.devices.length} devices on ${esc(L.range)}</span><div class="right"><a class="btn sm ghost" href="#/devices">All devices ${icon("chev")}</a></div></div>${netMap(L)}</section>
    </div>
  </div>
  <section class="card" style="margin-top:var(--s4)" aria-labelledby="fH">
    <div class="card-h"><h2 id="fH">What we found</h2><div class="chips right" role="group" aria-label="Filter by severity">
      ${chip("all", "All issues", L.findings.filter(f => f.severity !== "good").length)}${chip("high", "High", sc.counts.high)}${chip("medium", "Medium", sc.counts.medium)}${chip("low", "Low", sc.counts.low)}${chip("info", "Info", sc.counts.info)}${chip("good", "Good", sc.counts.good)}</div></div>
    <div class="card-b flush">${findingsList(list)}</div>
  </section>
  ${hist.length > 1 ? `<section class="card" style="margin-top:var(--s4)"><div class="card-h"><h2>Score over time</h2><span class="sub">${hist.length} scans of this network</span></div><div class="card-b">${lineChart({ series: [{ label: "Score", values: hist.map(h => h.score), color: "var(--chart-1)", area: true }], h: 150, yMax: 100 })}${dataTable(["When", "Score", "Grade"], hist.map(h => [when(h.time), h.score, h.grade]))}</div></section>` : ""}`;
}

function pConnection() {
  const L = S.last, w = L.wifi, d = L.driver, n = L.net, ad = (L.pc && L.pc.adapter) || {}, pw = L.password, q = quality(w.rssi);
  const dnsName = ip => ({ "1.1.1.1": "Cloudflare", "1.0.0.1": "Cloudflare", "8.8.8.8": "Google", "8.8.4.4": "Google", "9.9.9.9": "Quad9" }[ip] || (ip === n.gateway ? "your router" : ""));
  const sec = /WPA3/.test(w.auth) ? "good" : /Open|WEP/i.test(w.auth) ? "high" : /TKIP/.test(w.cipher) ? "medium" : "plain";
  return head("Connection", "Everything about the link between this PC and the wifi.", `<button class="btn" id="liveBtn" type="button" aria-pressed="${!S.livePaused}">${icon(S.livePaused ? "play" : "pause")} ${S.livePaused ? "Resume live" : "Pause live"}</button>`) + `
  <div class="grid g-2">
    <section class="card"><div class="card-h"><h2>Signal strength</h2><span class="sub">live, every 2 s</span><div class="right"><span class="badge ${q[1]}">${esc(q[0])}</span></div></div><div class="card-b" id="sigChart">${liveCharts().sig}</div></section>
    <section class="card"><div class="card-h"><h2>Router response time</h2><span class="sub">ping to ${esc(n.gateway)}</span></div><div class="card-b" id="gwChart">${liveCharts().gw}</div></section>
  </div>
  <div class="grid g-3" style="margin-top:var(--s4)">
    <section class="card"><div class="card-h"><h2>${icon("wifi")} Wifi link</h2></div><div class="card-b"><dl class="kv">
      <dt>Network name</dt><dd>${sens(w.ssid)}</dd>
      <dt>Access point</dt><dd class="mono">${sens(w.bssid)}</dd>
      <dt>Security</dt><dd><span class="badge ${sec}">${esc(w.auth)}</span></dd>
      <dt>Key exchange</dt><dd>${esc(w.akm || "–")}</dd>
      <dt>Encryption</dt><dd>${esc(w.akm_cipher || w.cipher)}</dd>
      <dt>Standard</dt><dd>${esc(wifiGen(w.radio))} <span class="mono" style="color:var(--muted)">${esc(w.radio)}</span></dd>
      <dt>Band / channel</dt><dd>${esc(w.band)} · channel ${esc(w.channel)}</dd>
      <dt>Signal</dt><dd>${bars(w.signal)} ${fmt(w.signal)}% · ${fmt(w.rssi)} dBm</dd>
      <dt>Link speed</dt><dd class="num">↓ ${fmt(w.rx_mbps, 1)} / ↑ ${fmt(w.tx_mbps, 1)} Mbit/s</dd>
      <dt>Joined via</dt><dd>${esc(w.mode)}</dd></dl></div></section>
    <section class="card"><div class="card-h"><h2>${icon("route")} Addressing</h2></div><div class="card-b"><dl class="kv">
      <dt>IPv4 address</dt><dd class="mono">${esc(n.ip)}/${esc(n.prefix)}</dd>
      <dt>Subnet mask</dt><dd class="mono">${esc(mask(n.prefix))}</dd>
      <dt>Router</dt><dd class="mono">${esc(n.gateway)}</dd>
      <dt>Address from</dt><dd>${n.dhcp ? `DHCP (${esc(n.dhcp_server)})` : "Set by hand"}</dd>
      <dt>Lease</dt><dd>${esc(n.lease_obtained || "–")} → ${esc(n.lease_expires || "–")}</dd>
      <dt>DNS servers</dt><dd>${(n.dns4 || []).map(s => `<span class="mono">${esc(s)}</span>${dnsName(s) ? ` <span class="badge plain">${esc(dnsName(s))}</span>` : ""}`).join("<br>") || "–"}</dd>
      <dt>IPv6</dt><dd>${n.v6.length ? n.v6.map(a => `<span class="mono sens" style="font-size:12px">${esc(a.ip)}</span>${a.temporary ? ' <span class="badge good">private</span>' : ""}`).join("<br>") : "Not in use"}</dd>
      <dt>Windows profile</dt><dd><span class="badge ${n.category === "Public" ? "good" : "plain"}">${esc(n.category)}</span></dd>
      <dt>Connectivity</dt><dd>IPv4 ${esc(n.v4_conn)} · IPv6 ${esc(n.v6_conn)}</dd></dl></div></section>
    <section class="card"><div class="card-h"><h2>${icon("pc")} Wifi adapter</h2></div><div class="card-b"><dl class="kv">
      <dt>Adapter</dt><dd>${esc(w.description)}</dd>
      <dt>Driver</dt><dd>${esc(d.version || ad.driver)} <span style="color:var(--muted)">${esc(d.date || "")}</span></dd>
      <dt>Hardware address</dt><dd class="mono">${sens(w.mac)}</dd>
      <dt>Supports</dt><dd>${(d.radios || []).map(r => `<span class="badge plain">${esc(wifiGen(r))}</span>`).join(" ")}</dd>
      <dt>WPA3 capable</dt><dd>${d.wpa3 ? '<span class="badge good">Yes</span>' : '<span class="badge plain">No</span>'}</dd>
      <dt>Frame protection</dt><dd>${esc(d.pmf || "–")}</dd>
      <dt>MTU</dt><dd class="num">${esc(ad.mtu || "–")}</dd></dl></div></section>
  </div>
  <div class="grid g-2" style="margin-top:var(--s4)">
    <section class="card"><div class="card-h"><h2>${icon("key")} Wifi password strength</h2></div><div class="card-b">${pw ? `
      <div style="display:flex;align-items:center;gap:var(--s4)"><span class="big" style="font-size:28px">${esc(pw.label)}</span><span class="badge ${pw.level >= 3 ? "good" : pw.level === 2 ? "medium" : "high"}">${pw.length} characters · ~${pw.bits} bits</span></div>
      <div style="display:grid;grid-template-columns:repeat(5,1fr);gap:4px;margin:var(--s3) 0" role="img" aria-label="Strength ${pw.level + 1} of 5">${[0, 1, 2, 3, 4].map(i => `<i style="height:8px;border-radius:4px;background:${i <= pw.level ? (pw.level >= 3 ? "var(--good)" : pw.level === 2 ? "var(--warn)" : "var(--bad)") : "var(--card-2)"}"></i>`).join("")}</div>
      ${pw.notes.length ? `<ul style="margin:0;padding-left:18px;color:var(--fg-2)">${pw.notes.map(x => `<li>${esc(x)}</li>`).join("")}</ul>` : ""}
      <p style="color:var(--muted);font-size:13px;margin-top:var(--s3)">Checked on this PC from Windows' saved copy. The password itself is never shown, saved or sent.</p>`
      : `<p style="color:var(--muted)">Windows didn't share the saved password with this app, so its strength can't be checked. Running as administrator may help.</p>`}</div></section>
    <section class="card"><div class="card-h"><h2>${icon("checks")} Saved networks</h2><span class="sub">${L.profiles.length} networks this PC will rejoin</span></div><div class="card-b flush"><div class="table-wrap" style="max-height:340px"><table>
      <thead><tr><th scope="col">Name</th><th scope="col">Security</th><th scope="col">Auto-join</th><th scope="col">Random address</th></tr></thead>
      <tbody>${L.profiles.map(p => { const open = p.auth.some(a => /^(open|wep)$/i.test(a)); return `<tr><td>${sens(p.name)}${p.hidden ? ' <span class="badge low">hidden</span>' : ""}</td><td><span class="badge ${open ? "high" : p.auth.some(a => /WPA3/.test(a)) ? "good" : "plain"}">${esc(p.auth.join(" / ") || "–")}</span></td><td>${p.auto ? (open ? `<span class="badge medium">${icon("medium")}Yes</span>` : "Yes") : "No"}</td><td>${esc(p.randomized_mac || "–")}</td></tr>`; }).join("")}</tbody></table></div></div></section>
  </div>
  <section class="card" style="margin-top:var(--s4)"><div class="card-h"><h2>Findings</h2></div><div class="card-b flush">${findingsList(L.findings.filter(f => ["wifi", "network", "privacy"].includes(f.area)))}</div></section>`;
}

function liveCharts() {
  const live = S.live, t = p => new Date(p.t * 1000).toLocaleTimeString();
  return {
    sig: lineChart({ series: [{ label: "Signal %", values: live.map(p => p.signal), color: "var(--chart-1)", area: true }], yMax: 100, unit: "%", xLabel: "last 5 min" })
      + dataTable(["Time", "Signal %", "RSSI dBm", "Receive Mbit/s"], live.slice(-12).map(p => [t(p), p.signal, p.rssi, p.rx_mbps])),
    gw: lineChart({ series: [{ label: "Latency ms", values: live.map(p => p.gateway_ms), color: "var(--chart-2)" }], unit: " ms", xLabel: "last 5 min" })
      + dataTable(["Time", "Latency ms"], live.slice(-12).map(p => [t(p), p.gateway_ms ?? "lost"])),
  };
}
function deviceRows() {
  const L = S.last, f = S.filter.dev || "all", q = (S.filter.q || "").toLowerCase(), so = S.sort.dev || { k: "ip", d: 1 };
  const riskOf = d => Math.max(0, ...(d.ports || []).map(p => ({ high: 3, medium: 2, low: 1 })[(PORT_INFO[p] || [])[1]] || 0));
  let rows = L.devices.filter(d => f === "all" || (f === "new" && d.new) || (f === "risky" && !d.me && riskOf(d) >= 2) || (f === "unknown" && d.type === "unknown") || (f === "random" && d.randomized));
  if (q) rows = rows.filter(d => [devName(d), d.ip, d.mac, d.vendor, d.type_label, d.hostname].join(" ").toLowerCase().includes(q));
  const ipn = ip => ip.split(".").reduce((a, b) => a * 256 + +b, 0);
  const key = { ip: d => ipn(d.ip), name: d => String(devName(d)).toLowerCase(), type: d => d.type_label, ports: d => riskOf(d) * 100 + (d.ports || []).length, rtt: d => d.rtt ?? 1e9, seen: d => d.first_seen }[so.k];
  return rows.sort((a, b) => (key(a) > key(b) ? 1 : key(a) < key(b) ? -1 : 0) * so.d);
}
function pDevices() {
  const L = S.last, f = S.filter.dev || "all", so = S.sort.dev || { k: "ip", d: 1 };
  const cnt = { all: L.devices.length, new: L.devices.filter(d => d.new).length, risky: L.devices.filter(d => !d.me && (d.ports || []).some(p => ["high", "medium"].includes((PORT_INFO[p] || [])[1]))).length, unknown: L.devices.filter(d => d.type === "unknown").length, random: L.devices.filter(d => d.randomized).length };
  const th = (k, label, cls = "") => `<th scope="col" class="${cls}" aria-sort="${so.k === k ? (so.d > 0 ? "ascending" : "descending") : "none"}"><button type="button" data-sort="${k}">${label}</button></th>`;
  const rows = deviceRows();
  return head("Devices", `Everything that answered on <span class="mono">${esc(L.range)}</span>. Click a device for details, to name it or to wake it up.`,
    `${S.oui ? "" : `<button class="btn" id="ouiBtn" type="button">${icon("download")} Get maker names</button>`}<button class="btn" id="csvBtn" type="button">${icon("download")} CSV</button>`) + `
  ${S.oui ? "" : `<div class="notice" style="margin-bottom:var(--s4)">${icon("info")}<span>Device makers (Apple, Samsung, TP-Link…) need IEEE's public list of network-chip makers. <b>Get maker names</b> downloads it once (about 3 MB) from ieee.org; nothing about your network is sent.</span></div>`}
  <section class="card"><div class="card-h" style="padding-bottom:var(--s3)">
    <div class="search">${icon("search")}<label class="sr-only" for="devQ">Search devices</label><input class="input" id="devQ" type="search" placeholder="Search name, address, maker…  ( / )" value="${esc(S.filter.q || "")}"></div>
    <div class="chips" role="group" aria-label="Filter devices">${[["all", "All"], ["new", "New"], ["risky", "Risky ports"], ["unknown", "Unknown"], ["random", "Private address"]].map(([k, l]) => `<button class="chip" type="button" data-dev-f="${k}" aria-pressed="${f === k}">${l} <span class="n">${cnt[k]}</span></button>`).join("")}</div></div>
  <div class="table-wrap"><table><thead><tr>${th("name", "Device")}${th("type", "Type")}<th scope="col">Hardware address</th>${th("ports", "Open ports")}${th("rtt", "Ping", "num")}${th("seen", "First seen")}</tr></thead>
  <tbody>${rows.length ? rows.map(d => `<tr class="clickable" data-dev="${esc(devKey(d))}" tabindex="0" aria-label="Open details for ${esc(devName(d))}">
    <td><div class="dev"><span class="dev-ico">${icon(TYPE_ICON[d.type] || "unknown")}</span><div style="min-width:0"><div class="dev-name">${esc(devName(d))} ${d.me ? '<span class="badge good">You</span>' : ""}${d.gateway ? '<span class="badge plain">Router</span>' : ""}${d.new ? '<span class="badge low">New</span>' : ""}</div><div class="dev-sub mono">${esc(d.ip)}${d.hostname && d.hostname !== devName(d) ? ` · ${esc(d.hostname)}` : ""}</div></div></div></td>
    <td>${esc(d.type_label)}<div class="dev-sub">${esc(d.vendor || "")}</div></td>
    <td class="mono">${sens(d.mac || "–")}${d.randomized ? '<div class="dev-sub">private (random)</div>' : ""}</td>
    <td><div class="ports">${(d.ports || []).map(portChip).join("") || '<span style="color:var(--muted)">none</span>'}</div></td>
    <td class="num">${d.rtt == null ? "–" : `${fmt(d.rtt)} ms`}</td>
    <td>${esc(when(d.first_seen))}</td></tr>`).join("") : `<tr><td colspan="6"><div class="empty">${icon("search")}<p>No devices match.</p></div></td></tr>`}</tbody></table></div></section>
  <section class="card" style="margin-top:var(--s4)"><div class="card-h"><h2>Findings</h2></div><div class="card-b flush">${findingsList(L.findings.filter(f => f.area === "devices"))}</div></section>`;
}

function openDevice(key) {
  const L = S.last, d = L.devices.find(x => devKey(x) === key); if (!d) return;
  const dlg = $("#dlg"), nm = d.names || {};
  const PD = { 21: "Unencrypted file transfer.", 22: "Remote shell login.", 23: "Unencrypted remote login. Turn it off.", 53: "Answers DNS lookups.", 80: "Web page without encryption.", 135: "Windows RPC.", 139: "Old Windows file sharing.", 443: "Encrypted web page.", 445: "Windows file sharing.", 554: "Video stream (cameras).", 631: "Printing.", 1883: "Smart-home messages.", 1900: "UPnP control.", 3389: "Remote Desktop.", 5555: "Android debugging: full control of the device!", 5900: "Remote screen (VNC).", 7547: "ISP remote management.", 8008: "Google Cast.", 8009: "Google Cast.", 8080: "Web admin page.", 9100: "Raw printing.", 49152: "UPnP device control.", 62078: "Apple device sync." };
  dlg.innerHTML = `<div class="dlg-h"><span class="dev-ico">${icon(TYPE_ICON[d.type] || "unknown")}</span><div><h2 id="dlgTitle">${esc(devName(d))}</h2><div class="dev-sub">${esc(d.type_label)} · <span class="mono">${esc(d.ip)}</span></div></div><button class="btn icon ghost x" type="button" data-close aria-label="Close">${icon("x")}</button></div>
  <div class="dlg-b">
    <form id="renameForm" class="field"><label for="devNameIn">Your name for this device</label><div style="display:flex;gap:var(--s2)"><input class="input" id="devNameIn" maxlength="60" value="${esc(d.name || "")}" placeholder="${esc(d.hostname || d.vendor || "e.g. Living-room TV")}"><button class="btn primary" type="submit">Save</button></div></form>
    <dl class="kv">
      <dt>IP address</dt><dd class="mono">${esc(d.ip)}</dd>
      <dt>Hardware address</dt><dd class="mono">${sens(d.mac || "–")}${d.randomized ? ' <span class="badge low">private / random</span>' : ""}</dd>
      <dt>Maker</dt><dd>${esc(d.vendor || (S.oui ? "Unknown" : "Get maker names on the Devices page"))}</dd>
      <dt>Names it uses</dt><dd>${[["DNS", nm.dns], ["mDNS", nm.mdns], ["NetBIOS", nm.netbios], ["UPnP", nm.upnp]].filter(x => x[1]).map(([k, v]) => `<span class="badge plain">${k}</span> ${esc(v)}`).join("<br>") || "–"}${nm.workgroup ? `<br><span class="badge plain">Workgroup</span> ${esc(nm.workgroup)}` : ""}</dd>
      ${d.upnp ? `<dt>Model</dt><dd>${esc([d.upnp.maker, d.upnp.model, d.upnp.model_number].filter(Boolean).join(" "))}</dd><dt>Software</dt><dd class="mono" style="font-size:12px">${esc(d.upnp.server || "–")}</dd>` : ""}
      <dt>Ping</dt><dd>${d.rtt == null ? "Doesn't answer ping" : `${fmt(d.rtt)} ms`}</dd>
      <dt>First seen</dt><dd>${esc(when(d.first_seen))}</dd></dl>
    <div><h3 style="margin-bottom:var(--s2)">Open ports</h3>${(d.ports || []).length ? `<div class="table-wrap"><table><thead><tr><th scope="col">Port</th><th scope="col">Service</th><th scope="col">Risk</th><th scope="col">What it means</th></tr></thead><tbody>${d.ports.map(p => { const [n, r] = PORT_INFO[p] || [String(p), "info"]; return `<tr><td class="mono">${p}</td><td>${esc(n)}${d.banners && d.banners[p] ? `<div class="dev-sub mono">${esc(d.banners[p])}</div>` : ""}</td><td>${sevBadge(r)}</td><td>${esc(PD[p] || "")}</td></tr>`; }).join("")}</tbody></table></div>` : `<p style="color:var(--muted)">No common ports open. That's good.</p>`}</div>
    <div style="display:flex;gap:var(--s2);flex-wrap:wrap">${d.mac && !d.randomized && !d.me ? `<button class="btn" id="wolBtn" type="button">${icon("power")} Wake up (Wake-on-LAN)</button>` : ""}${(d.ports || []).some(p => [80, 8080, 8000, 81].includes(p)) ? `<a class="btn" href="http://${esc(d.ip)}:${d.ports.find(p => [80, 8080, 8000, 81].includes(p))}" target="_blank" rel="noopener noreferrer">${icon("external")} Open its web page</a>` : ""}</div>
  </div>`;
  dlg.showModal();
  $("[data-close]", dlg).onclick = () => dlg.close();
  $("#renameForm").onsubmit = async e => {
    e.preventDefault();
    const name = $("#devNameIn").value.trim();
    try { await api("/api/rename", { key, name }); d.name = name || null; toast(name ? `Saved as "${name}"` : "Name removed"); dlg.close(); render(); } catch (err) { toast(err.message, "bad"); }
  };
  const wb = $("#wolBtn"); if (wb) wb.onclick = async () => { try { await api("/api/wol", { mac: d.mac }); toast("Wake-up packet sent"); } catch (err) { toast(err.message, "bad"); } };
}

const ROUTER_CHECKS = [
  ["admin-pass", "Change the router's admin password", "Factory passwords like admin/admin are public. Use a long unique one."],
  ["firmware", "Update the router firmware", "Look for 'Firmware update' in the admin page, or turn on automatic updates."],
  ["wps", "Turn off WPS", "The WPS PIN can be guessed in hours on many routers."],
  ["wpa3", "Use WPA3 or WPA2-AES (no TKIP/WEP)", "Pick 'WPA2/WPA3' if older devices need to connect."],
  ["remote", "Turn off remote administration", "The admin page should not be reachable from the internet."],
  ["upnp", "Turn off UPnP if nothing needs it", "Stops devices from opening ports to the internet on their own."],
  ["guest", "Put smart devices on a guest network", "Keeps a hacked camera or plug away from your computers."],
  ["ssid", "Rename the default network name", "Default names reveal the router model and make attacks easier."],
  ["eol", "Check the router still gets updates", "Routers older than ~5 years often stop getting security fixes. Replace it then."],
  ["dns", "Check the router's DNS settings", "Make sure DNS points at your ISP or a provider you chose."],
];
function pRouter() {
  const L = S.last, r = L.router, up = r.upnp || {}, web = r.web || {}, mdl = r.model || {};
  const exposure = (r.ports || []).map(p => { const [n, risk] = PORT_INFO[p] || [String(p), "info"]; return [p, n, risk]; });
  return head("Router", "Your router guards every device. This is what it exposes on the inside.", r.ip ? `<a class="btn" href="http://${esc(r.ip)}" target="_blank" rel="noopener noreferrer">${icon("external")} Open admin page</a>` : "") + `
  <div class="grid g-3">
    <section class="card"><div class="card-h"><h2>${icon("router")} Identity</h2></div><div class="card-b"><dl class="kv">
      <dt>Address</dt><dd class="mono">${esc(r.ip)}</dd>
      <dt>Hardware address</dt><dd class="mono">${sens(r.mac || "–")}</dd>
      <dt>Maker</dt><dd>${esc(mdl.maker || r.vendor || "–")}</dd>
      <dt>Model</dt><dd>${esc([mdl.model, mdl.model_number].filter(Boolean).join(" ") || "Not announced")}</dd>
      <dt>Web server</dt><dd class="mono" style="font-size:12px">${esc(Object.values(web).map(w => w.server).filter(Boolean)[0] || "–")}</dd>
      <dt>Internet address</dt><dd class="mono">${r.wan_ip ? sens(r.wan_ip) : "Not shared"}</dd></dl>
      ${r.double_nat ? `<div class="notice" style="margin-top:var(--s3)">${icon("info")}<span>${esc(r.double_nat)}</span></div>` : ""}</div></section>
    <section class="card"><div class="card-h"><h2>${icon("lock")} Admin page</h2></div><div class="card-b">${Object.keys(web).length ? Object.entries(web).map(([p, w]) => `<dl class="kv" style="margin-bottom:var(--s3)">
      <dt>Port ${esc(p)}</dt><dd>${w.tls ? '<span class="badge good">HTTPS</span>' : `<span class="badge medium">${icon("medium")}HTTP, not encrypted</span>`}</dd>
      <dt>Login</dt><dd>${w.login_form ? "Login form" : w.basic_auth ? "Browser pop-up (basic)" : w.redirect ? `Redirects to ${esc(w.redirect)}` : "–"}</dd>
      ${w.title ? `<dt>Page title</dt><dd>${esc(w.title)}</dd>` : ""}
      ${w.cert ? `<dt>Certificate</dt><dd>${w.cert.self_signed ? '<span class="badge plain">self-signed</span>' : esc(w.cert.issuer)}${w.cert.days_left != null ? ` · ${w.cert.days_left < 0 ? `<span class="badge high">expired</span>` : `${w.cert.days_left} days left`}` : ""}</dd>` : ""}</dl>`).join("") : `<p style="color:var(--muted)">No admin web page found on common ports.</p>`}</div></section>
    <section class="card"><div class="card-h"><h2>${icon("unlock")} Automatic port opening</h2></div><div class="card-b"><dl class="kv">
      <dt>UPnP (IGD)</dt><dd>${up.igd ? `<span class="badge medium">${icon("medium")}On</span>` : '<span class="badge good">Off or hidden</span>'}</dd>
      <dt>NAT-PMP / PCP</dt><dd>${r.natpmp && r.natpmp.enabled ? '<span class="badge low">On</span>' : '<span class="badge good">Off</span>'}</dd>
      <dt>Forwarded ports</dt><dd>${up.igd ? (up.mappings || []).length : "–"}</dd></dl>
      <p style="color:var(--muted);font-size:13px;margin-top:var(--s3)">UPnP and NAT-PMP let apps and devices open holes to the internet without asking you.</p></div></section>
  </div>
  <div class="grid g-2" style="margin-top:var(--s4)">
    <section class="card"><div class="card-h"><h2>Open ports on the router</h2><span class="sub">reachable from inside your network</span></div><div class="card-b flush"><div class="table-wrap"><table><thead><tr><th scope="col">Port</th><th scope="col">Service</th><th scope="col">Risk</th></tr></thead><tbody>${exposure.map(([p, n, risk]) => `<tr><td class="mono">${p}</td><td>${esc(n)}</td><td>${sevBadge(risk)}</td></tr>`).join("") || `<tr><td colspan="3"><div class="empty"><p>No common ports open.</p></div></td></tr>`}</tbody></table></div>
      ${up.igd && (up.mappings || []).length ? `<div class="divider"></div><h3 style="padding:0 var(--s5) var(--s2)">Ports forwarded to the internet (UPnP)</h3><div class="table-wrap"><table><thead><tr><th scope="col">Outside port</th><th scope="col">Goes to</th><th scope="col">Opened by</th></tr></thead><tbody>${up.mappings.map(m => `<tr><td class="mono">${esc(m.external)}/${esc(m.protocol)}</td><td class="mono">${esc(m.internal_ip)}:${esc(m.internal_port)}</td><td>${esc(m.description || "–")}</td></tr>`).join("")}</tbody></table></div>` : ""}</div></section>
    <section class="card"><div class="card-h"><h2>${icon("checks")} Router checklist</h2><span class="sub">things only you can check in the admin page</span></div><div class="checklist">${ROUTER_CHECKS.map(([k, t, d]) => `<label class="check ${S.checklist[k] ? "done" : ""}"><input type="checkbox" data-check="${k}" ${S.checklist[k] ? "checked" : ""}><span><b>${esc(t)}</b><p>${esc(d)}</p></span></label>`).join("")}</div></section>
  </div>
  <section class="card" style="margin-top:var(--s4)"><div class="card-h"><h2>Findings</h2></div><div class="card-b flush">${findingsList(L.findings.filter(f => f.area === "router"))}</div></section>`;
}

function pNearby() {
  const L = S.last, nb = L.nearby || {}, nets = nb.networks || [], my = (L.wifi.bssid || "").toLowerCase(), adv = nb.advice || {};
  const so = S.sort.near || { k: "signal", d: -1 };
  const key = { ssid: n => (n.ssid || "").toLowerCase(), signal: n => n.signal ?? 0, channel: n => n.channel ?? 0, auth: n => n.auth || "", stations: n => n.stations ?? -1 }[so.k];
  const rows = [...nets].sort((a, b) => (key(a) > key(b) ? 1 : key(a) < key(b) ? -1 : 0) * so.d);
  const th = (k, label, cls = "") => `<th scope="col" class="${cls}" aria-sort="${so.k === k ? (so.d > 0 ? "ascending" : "descending") : "none"}"><button type="button" data-nsort="${k}">${label}</button></th>`;
  const secCls = a => /open/i.test(a) ? "high" : /WEP/i.test(a) ? "high" : /WPA3/.test(a) ? "good" : /WPA2/.test(a) ? "plain" : "medium";
  const open = nets.filter(n => /open/i.test(n.auth || "")).length, onMine = nets.filter(n => n.channel === L.wifi.channel && n.bssid !== my).length;
  return head("Nearby wifi", "Other networks your wifi card can hear, and which channel is the least crowded.", `<button class="btn" id="nearBtn" type="button">${icon("refresh")} Rescan</button>`) + `
  ${nb.error ? `<div class="notice warn" style="margin-bottom:var(--s4)">${icon("medium")}<span>${esc(nb.error)} <a href="ms-settings:privacy-location">Open location settings</a></span></div>` : ""}
  <div class="grid g-4">
    <div class="card stat"><span class="label">${icon("radar")}Networks heard</span><span class="value">${nets.length}</span><span class="note">${new Set(nets.map(n => n.ssid)).size} names</span></div>
    <div class="card stat"><span class="label">${icon("unlock")}Open networks</span><span class="value">${open}</span><span class="note">no password</span></div>
    <div class="card stat"><span class="label">${icon("signal")}On your channel</span><span class="value">${onMine}</span><span class="note">channel ${esc(L.wifi.channel)}</span></div>
    <div class="card stat"><span class="label">${icon("good")}Best channel</span><span class="value">${esc((adv[L.wifi.band] || {}).best ?? "–")}</span><span class="note">for ${esc(L.wifi.band)}</span></div>
  </div>
  <div class="grid g-${Math.min(3, Math.max(1, Object.keys(adv).length))}" style="margin-top:var(--s4)">${Object.entries(adv).map(([band, a]) => { const mx = Math.max(.5, ...Object.values(a.loads)); return `<section class="card"><div class="card-h"><h2>${esc(band)} channels</h2><span class="sub">crowding, weighted by signal</span></div><div class="card-b"><div class="bars">${Object.entries(a.loads).map(([ch, v]) => `<div class="bar-row"><span>Ch ${esc(ch)} ${+ch === a.best ? '<span class="badge good">best</span>' : ""}${+ch === L.wifi.channel && band === L.wifi.band ? ' <span class="badge plain">yours</span>' : ""}</span><div class="track"><div class="fill ${+ch === a.best ? "best" : +ch === L.wifi.channel && band === L.wifi.band ? "mine" : ""}" style="width:${Math.max(2, v / mx * 100)}%"></div></div><span class="num" style="text-align:right">${fmt(v, 2)}</span></div>`).join("")}</div>
    ${dataTable(["Channel", "Crowding"], Object.entries(a.loads).map(([c, v]) => [c, v]))}</div></section>`; }).join("")}</div>
  <section class="card" style="margin-top:var(--s4)"><div class="card-h"><h2>All networks</h2></div><div class="card-b flush"><div class="table-wrap"><table><thead><tr>${th("ssid", "Name")}${th("signal", "Signal")}${th("channel", "Channel")}${th("auth", "Security")}<th scope="col">Standard</th>${th("stations", "Clients", "num")}<th scope="col">Access point</th></tr></thead>
  <tbody>${rows.map(n => `<tr><td>${n.ssid ? sens(n.ssid) : '<span style="color:var(--muted)">(hidden)</span>'} ${n.bssid === my ? '<span class="badge good">Connected</span>' : n.ssid === L.wifi.ssid ? '<span class="badge plain">Same name</span>' : ""}</td><td>${bars(n.signal || 0)} <span class="num">${fmt(n.signal)}%</span></td><td>${esc(n.channel)} <span style="color:var(--muted);font-size:12px">${esc(n.band || "")}</span></td><td><span class="badge ${secCls(n.auth)}">${esc(n.auth)}</span></td><td>${esc(wifiGen(n.radio))}</td><td class="num">${n.stations ?? "–"}</td><td class="mono">${sens(n.bssid)}</td></tr>`).join("") || `<tr><td colspan="7"><div class="empty"><p>No networks heard yet. Press Rescan.</p></div></td></tr>`}</tbody></table></div></div></section>
  <section class="card" style="margin-top:var(--s4)"><div class="card-h"><h2>Findings</h2></div><div class="card-b flush">${findingsList(L.findings.filter(f => f.area === "nearby"))}</div></section>`;
}

function pInternet() {
  const L = S.last, I = L.internet, running = S.job && S.job.state === "running";
  if (!I) return head("Internet", "Speed, latency, DNS and safety checks of your internet connection.") + `
    <section class="card" style="max-width:760px"><div class="card-b" style="display:grid;gap:var(--s4)">
      <div style="display:flex;gap:var(--s3);align-items:center"><span class="dev-ico">${icon("globe")}</span><h2>These tests talk to services outside your network</h2></div>
      <p style="color:var(--fg-2)">They show your public address, provider, speed, DNS safety and the route your traffic takes. Your public IP is visible to these services, as it is to every website you visit:</p>
      <ul style="margin:0;padding-left:20px;color:var(--fg-2);display:grid;gap:4px">${S.services.map(([s, why]) => `<li><b>${esc(s)}</b>: ${esc(why)}</li>`).join("")}</ul>
      <div style="display:flex;gap:var(--s3);align-items:center;flex-wrap:wrap"><button class="btn primary" id="inetBtn" type="button" ${running ? "disabled" : ""}>${icon("play")} Run internet tests</button><span style="color:var(--muted);font-size:13px">Takes about 40 seconds.</span></div>
    </div></section>`;
  const id = I.identity || {}, lat = I.latency || {}, d = I.dns || {}, sp = I.speed || {};
  const res = (d.resolvers || []).filter(r => r.ms != null), mx = Math.max(1, ...res.map(r => r.ms)), fast = res.reduce((a, b) => (!a || b.ms < a.ms ? b : a), null);
  const ok = (good, label, yes, no, badSev = "high") => `<tr><td>${esc(label)}</td><td>${good == null ? '<span class="badge plain">Unknown</span>' : good ? `<span class="badge good">${icon("good")}${esc(yes)}</span>` : `<span class="badge ${badSev}">${icon(badSev === "plain" ? "info" : badSev)}${esc(no)}</span>`}</td></tr>`;
  const latRow = (lbl, s) => s ? `<tr><td>${lbl}</td><td class="num">${fmt(s.avg, 1)} ms</td><td class="num">${fmt(s.min, 1)} / ${fmt(s.max, 1)}</td><td class="num">${fmt(s.jitter, 1)} ms</td><td class="num">${s.loss}%</td></tr>` : "";
  return head("Internet", `Tested ${esc(when(L.time))}.`, `<button class="btn" id="inetBtn" type="button" ${running ? "disabled" : ""}>${icon("refresh")} Run again</button>`) + `
  <div class="grid g-3">
    <section class="card"><div class="card-h"><h2>${icon("zap")} Speed</h2><span class="sub">Cloudflare</span></div><div class="card-b"><div class="speed">
      <div><div class="stat label" style="padding:0">Download</div><div class="big">${fmt(sp.down_mbps)}<small>Mbit/s</small></div></div>
      <div><div class="stat label" style="padding:0">Upload</div><div class="big">${fmt(sp.up_mbps)}<small>Mbit/s</small></div></div></div>
      ${sp.down_error ? `<p style="color:var(--bad)">${esc(sp.down_error)}</p>` : ""}<p style="color:var(--muted);font-size:13px;margin-top:var(--s3)">${sp.down_mbps >= 100 ? "Plenty for 4K streaming and big downloads." : sp.down_mbps >= 25 ? "Enough for HD streaming on a few devices." : "May struggle with several video streams."}</p></div></section>
    <section class="card"><div class="card-h"><h2>${icon("globe")} Your internet identity</h2></div><div class="card-b"><dl class="kv">
      <dt>Public IP</dt><dd class="mono">${sens(id.ip || "–")}</dd>
      <dt>Provider</dt><dd>${sens(id.isp || "–")}</dd>
      <dt>Location (approx.)</dt><dd>${sens([id.city, id.region, id.country].filter(Boolean).join(", ") || "–")}</dd>
      <dt>IPv6 internet</dt><dd>${I.ipv6 ? '<span class="badge good">Works</span>' : '<span class="badge plain">No</span>'}</dd>
      <dt>Encryption to web</dt><dd>${esc(id.tls || "–")} · ${esc(id.http || "")}</dd>
      <dt>Packet size (MTU)</dt><dd class="num">${esc(I.mtu || "–")}${I.mtu && I.mtu < 1500 ? ` <span class="badge plain">${I.mtu === 1492 ? "PPPoE / fibre, normal" : "below 1500"}</span>` : ""}</dd></dl></div></section>
    <section class="card"><div class="card-h"><h2>${icon("shield")} Safety checks</h2></div><div class="card-b flush"><table><tbody>
      ${ok(I.captive && I.captive.ok, "Web traffic untouched", "Yes", "Redirected")}
      ${ok((I.https || []).every(h => h.trusted !== false), "HTTPS not intercepted", "Yes", "Intercepted?")}
      ${ok(d.nxdomain_hijack == null ? null : !d.nxdomain_hijack, "DNS tells the truth about missing sites", "Yes", "Redirects them")}
      ${ok(d.tampered == null ? null : !d.tampered, "DNS answers are genuine", "Yes", "Tampered")}
      ${ok(d.dnssec, "DNS checks signatures (DNSSEC)", "Yes", "No", "plain")}
      <tr><td>Traffic encrypted by Cloudflare WARP</td><td>${id.warp === "on" ? `<span class="badge good">${icon("good")}Yes</span>` : '<span class="badge plain">No</span>'}</td></tr></tbody></table></div></section>
  </div>
  <div class="grid g-2" style="margin-top:var(--s4)">
    <section class="card"><div class="card-h"><h2>Latency and packet loss</h2></div><div class="card-b flush"><div class="table-wrap"><table><thead><tr><th scope="col">To</th><th scope="col" class="num">Average</th><th scope="col" class="num">Best / worst</th><th scope="col" class="num">Jitter</th><th scope="col" class="num">Loss</th></tr></thead><tbody>${latRow("Your router", lat.gateway)}${latRow("Internet (Cloudflare)", lat.internet)}</tbody></table></div>
      <p style="color:var(--muted);font-size:13px;padding:var(--s3) var(--s5) 0">Under 30 ms is great for games and calls. Jitter over 30 ms causes choppy calls.</p></div></section>
    <section class="card"><div class="card-h"><h2>${icon("dns")} DNS speed</h2><span class="sub">how fast names turn into addresses</span></div><div class="card-b"><div class="bars">${res.map(r => `<div class="bar-row"><span>${esc(r.name)}${r === fast ? ' <span class="badge good">fastest</span>' : ""}</span><div class="track"><div class="fill ${r === fast ? "best" : r.system ? "mine" : ""}" style="width:${r.ms / mx * 100}%"></div></div><span class="num" style="text-align:right">${fmt(r.ms, 1)} ms</span></div>`).join("")}</div>
      ${fast && !fast.system && res.find(r => r.system) && res.find(r => r.system).ms > fast.ms * 1.5 ? `<div class="notice" style="margin-top:var(--s4)">${icon("info")}<span>${esc(fast.name)} answers faster than your network's DNS. You can set it in the router.</span></div>` : ""}
      ${dataTable(["Resolver", "Server", "ms"], res.map(r => [r.name, r.server, r.ms]))}</div></section>
  </div>
  <section class="card" style="margin-top:var(--s4)"><div class="card-h"><h2>${icon("route")} Route to the internet</h2><span class="sub">each stop your traffic makes</span></div><div class="card-b flush"><div class="hops">${(I.route || []).map(h => `<div class="hop"><span class="n">${h.hop}</span><span class="mono ${h.kind === "public" ? "sens" : ""}">${esc(h.ip || "no reply")}</span><span>${h.kind ? `<span class="badge ${h.kind === "public" ? "plain" : h.kind === "cgnat" ? "low" : "info"}">${esc({ private: "your network", cgnat: "ISP shared (CGNAT)", public: "internet" }[h.kind])}</span>` : ""}</span><span class="num">${h.ms.length ? `${fmt(Math.min(...h.ms))} ms` : "–"}</span></div>`).join("")}</div></div></section>
  <section class="card" style="margin-top:var(--s4)"><div class="card-h"><h2>Findings</h2></div><div class="card-b flush">${findingsList(L.findings.filter(f => f.area === "internet"))}</div></section>`;
}

function pPC() {
  const L = S.last, p = L.pc || {}, cat = L.net.category, fw = (p.firewall || []).find(f => f.name === cat) || {};
  const exposed = (p.listen || []).filter(l => l.addr === "0.0.0.0" || l.addr === "::");
  const so = S.sort.pc || { k: "port", d: 1 };
  const rows = [...(p.listen || [])].sort((a, b) => (so.k === "port" ? a.port - b.port : String(a.proc).localeCompare(String(b.proc))) * so.d);
  const av = (p.antivirus || []).filter(Boolean);
  return head("This PC", "How exposed this computer is to other devices on the network.") + `
  <div class="grid g-4">
    <div class="card stat"><span class="label">${icon("shield")}Firewall</span><span class="value" style="font-size:20px">${fw.enabled ? "On" : fw.name ? "Off" : "–"}</span><span class="note">${fw.enabled ? `<span class="badge good">${icon("good")}Protected</span>` : `<span class="badge high">${icon("high")}Exposed</span>`}</span></div>
    <div class="card stat"><span class="label">${icon("lock")}Antivirus</span><span class="value" style="font-size:20px">${esc(av[0] || "None found")}</span><span class="note">${p.defender ? (p.defender.realtime ? "Real-time protection on" : "Real-time protection off") : ""}</span></div>
    <div class="card stat"><span class="label">${icon("globe")}Network type</span><span class="value" style="font-size:20px">${esc(cat)}</span><span class="note">${cat === "Public" ? "PC hidden from others" : "PC visible to others"}</span></div>
    <div class="card stat"><span class="label">${icon("route")}VPN</span><span class="value" style="font-size:20px">${(p.vpn || []).length ? "Connected" : "None"}</span><span class="note">${esc((p.vpn || [])[0] || "Traffic goes straight out")}</span></div>
  </div>
  <div class="grid g-2" style="margin-top:var(--s4)">
    <section class="card"><div class="card-h"><h2>${icon("laptop")} Settings</h2></div><div class="card-b"><dl class="kv">
      <dt>Windows</dt><dd>${esc((p.os || {}).name)} <span class="mono" style="color:var(--muted)">${esc((p.os || {}).version)}</span></dd>
      <dt>Last update installed</dt><dd>${esc(p.lastUpdate || "–")}</dd>
      <dt>Firewall per profile</dt><dd>${(p.firewall || []).map(f => `<span class="badge ${f.enabled ? "good" : "high"}">${esc(f.name)}: ${f.enabled ? "on" : "off"}</span>`).join(" ")}</dd>
      <dt>Network discovery</dt><dd>${(p.discovery || []).length ? esc(p.discovery.join(", ")) : "Off"}</dd>
      <dt>File & printer sharing</dt><dd>${(p.sharing || []).length ? esc(p.sharing.join(", ")) : "Off"}</dd>
      <dt>Shared folders</dt><dd>${(p.shares || []).length ? esc(p.shares.map(s => s.name).join(", ")) : "None"}</dd>
      <dt>SMBv1</dt><dd>${p.smb1 == null ? "Unknown (needs admin)" : p.smb1 ? '<span class="badge high">On</span>' : '<span class="badge good">Off</span>'}</dd>
      <dt>Web proxy</dt><dd>${p.proxy && (p.proxy.enabled || p.proxy.pac) ? `<span class="badge medium">${esc(p.proxy.server || p.proxy.pac)}</span>` : "None"}</dd>
      <dt>Hosts file</dt><dd>${p.hosts ? `${p.hosts} custom entries` : "Default"}</dd></dl></div></section>
    <section class="card"><div class="card-h"><h2>Programs listening for connections</h2><span class="sub">${exposed.length} reachable from the network (if the firewall allows)</span></div><div class="card-b flush"><div class="table-wrap" style="max-height:420px"><table>
      <thead><tr><th scope="col" aria-sort="${so.k === "port" ? (so.d > 0 ? "ascending" : "descending") : "none"}"><button type="button" data-psort="port">Port</button></th><th scope="col">Listens on</th><th scope="col" aria-sort="${so.k === "proc" ? (so.d > 0 ? "ascending" : "descending") : "none"}"><button type="button" data-psort="proc">Program</button></th><th scope="col">Service</th></tr></thead>
      <tbody>${rows.map(l => `<tr><td class="mono">${l.port}</td><td>${l.addr === "0.0.0.0" || l.addr === "::" ? '<span class="badge low">all networks</span>' : /^(127\.|::1)/.test(l.addr) ? '<span class="badge plain">this PC only</span>' : `<span class="mono">${esc(l.addr)}</span>`}</td><td>${esc(l.proc || "–")}</td><td>${PORT_INFO[l.port] ? portChip(l.port) : ""}</td></tr>`).join("")}</tbody></table></div></div></section>
  </div>
  <section class="card" style="margin-top:var(--s4)"><div class="card-h"><h2>Findings</h2></div><div class="card-b flush">${findingsList(L.findings.filter(f => f.area === "pc"))}</div></section>`;
}

function pHistory() {
  const H = S.history;
  if (!H.length) return head("History", "Every scan is remembered on this PC.") + `<div class="card"><div class="empty">${icon("history")}<h3>No scans yet</h3><p>Run a scan and it will show up here.</p></div></div>`;
  const sp = H.filter(h => h.down != null);
  return head("History", `${H.length} scans saved on this PC.`, `<button class="btn" id="clearHist" type="button">${icon("trash")} Clear history</button>`) + `
  <div class="grid ${sp.length > 1 ? "g-2" : ""}">
    <section class="card"><div class="card-h"><h2>Score</h2></div><div class="card-b">${lineChart({ series: [{ label: "Score", values: H.map(h => h.score), color: "var(--chart-1)", area: true }], yMax: 100, h: 200 })}</div></section>
    ${sp.length > 1 ? `<section class="card"><div class="card-h"><h2>Internet speed</h2></div><div class="card-b">${lineChart({ series: [{ label: "Download Mbit/s", values: sp.map(h => h.down), color: "var(--chart-3)" }], h: 200, unit: " Mbit/s" })}</div></section>` : ""}
  </div>
  <section class="card" style="margin-top:var(--s4)"><div class="card-b flush"><div class="table-wrap"><table><thead><tr><th scope="col">When</th><th scope="col">Network</th><th scope="col" class="num">Score</th><th scope="col" class="num">Devices</th><th scope="col" class="num">High</th><th scope="col" class="num">Medium</th><th scope="col" class="num">Download</th></tr></thead>
  <tbody>${[...H].reverse().map(h => `<tr><td>${esc(when(h.time))}</td><td>${sens(h.ssid)}</td><td class="num"><span class="grade ${h.grade}" style="width:26px;height:26px;font-size:13px;margin-right:6px">${h.grade}</span>${h.score}</td><td class="num">${h.devices}</td><td class="num">${h.high}</td><td class="num">${h.medium}</td><td class="num">${h.down == null ? "–" : fmt(h.down) + " Mbit/s"}</td></tr>`).join("")}</tbody></table></div></div></section>`;
}

// ---------- page behaviour ----------
const bind = {
  overview() {
    $$("[data-sev]").forEach(b => b.onclick = () => { S.filter.sev = b.dataset.sev; render(); });
    $("#printBtn").onclick = () => { $$("details.finding").forEach(d => d.open = true); window.print(); };
    $("#jsonBtn").onclick = () => download(`wifi-scan-${S.last.time.slice(0, 10)}.json`, JSON.stringify(S.last, null, 2), "application/json");
    requestAnimationFrame(() => $$(".ring .val").forEach(c => c.style.strokeDashoffset = c.dataset.off));
  },
  connection() { $("#liveBtn").onclick = () => { S.livePaused = !S.livePaused; render(); }; },
  devices() {
    const q = $("#devQ");
    q.oninput = () => { S.filter.q = q.value; const pos = q.selectionStart; render(); const n = $("#devQ"); n.focus(); n.setSelectionRange(pos, pos); };
    $$("[data-dev-f]").forEach(b => b.onclick = () => { S.filter.dev = b.dataset.devF; render(); });
    $$("[data-sort]").forEach(b => b.onclick = () => { const k = b.dataset.sort, s = S.sort.dev || {}; S.sort.dev = { k, d: s.k === k ? -s.d : 1 }; render(); });
    $("#csvBtn").onclick = () => download("devices.csv", toCSV(S.last.devices.map(d => ({ name: devName(d), ip: d.ip, mac: d.mac, vendor: d.vendor, type: d.type_label, ports: (d.ports || []).join(" "), first_seen: d.first_seen }))), "text/csv");
    const ob = $("#ouiBtn"); if (ob) ob.onclick = async () => {
      ob.disabled = true; ob.innerHTML = '<span class="spin"></span> Downloading';
      try { const { job } = await api("/api/oui", {}); await follow(job, r => { S.oui = true; toast(`Got ${fmt(r.count)} makers. Scan again to see them.`); }); } catch (e) { toast(e.message, "bad"); render(); }
    };
  },
  router() {
    $$("[data-check]").forEach(c => c.onchange = () => { S.checklist[c.dataset.check] = c.checked; c.closest(".check").classList.toggle("done", c.checked); api("/api/checklist", { key: c.dataset.check, done: c.checked }).catch(e => toast(e.message, "bad")); });
  },
  nearby() {
    $$("[data-nsort]").forEach(b => b.onclick = () => { const k = b.dataset.nsort, s = S.sort.near || {}; S.sort.near = { k, d: s.k === k ? -s.d : (k === "ssid" || k === "channel" ? 1 : -1) }; render(); });
    $("#nearBtn").onclick = async e => {
      const b = e.currentTarget; b.disabled = true; b.innerHTML = '<span class="spin"></span> Listening';
      try { S.last.nearby = await api("/api/nearby", {}); toast(`${S.last.nearby.networks.length} networks heard`); } catch (err) { toast(err.message, "bad"); }
      render();
    };
  },
  internet() {
    const b = $("#inetBtn"); if (b) b.onclick = async () => {
      saveSetting("internet", true);
      try { const { job } = await api("/api/internet", {}); await follow(job, r => { S.last = r; toast("Internet tests finished"); }, true); } catch (e) { toast(e.message, "bad"); }
    };
  },
  pc() { $$("[data-psort]").forEach(b => b.onclick = () => { const k = b.dataset.psort, s = S.sort.pc || {}; S.sort.pc = { k, d: s.k === k ? -s.d : 1 }; render(); }); },
  history() {
    const b = $("#clearHist"); if (b) b.onclick = () => confirmBox("Clear scan history?", "This deletes the saved list of past scans on this PC. Device names are kept. This can't be undone.", "Clear history", async () => { await api("/api/clear-history", {}); S.history = []; toast("History cleared"); render(); });
  },
};
function bindCommon(entering) {
  const m = $("#netMap"); if (m) mapRO.observe(m);
  mountCharts(document, entering);
  if (entering && !REDUCED.matches) {
    $$("#main .page-head, #main .card, #main .notice").slice(0, 16).forEach((el, i) => { el.style.setProperty("--i", i); el.classList.add("rise"); });
    countUp();
  }
}
// ---------- motion (ui-ux-pro-max: transform/opacity only, 30-50ms stagger, decelerate in, honour reduced motion) ----------
let countTok = 0;
function countUp() {
  const tok = ++countTok;  // a newer page cancels older count-ups
  $$("#main .stat .value, #main .tally b, #main .ring .center b").forEach(el => {
    const tn = [...el.childNodes].find(n => n.nodeType === 3 && n.textContent.trim()); if (!tn) return;
    const raw = tn.textContent.trim(); if (!/^(\d{1,3}(,\d{3})+|\d+)(\.\d+)?$/.test(raw)) return;
    const target = parseFloat(raw.replace(/,/g, "")), dec = (raw.split(".")[1] || "").length, t0 = performance.now(), D = 750;
    const show = v => raw.includes(",") ? Math.round(v).toLocaleString("en-US") : v.toFixed(dec);
    const step = now => {
      if (tok !== countTok || !tn.isConnected) { tn.textContent = raw; return; }
      const k = Math.min(1, (now - t0) / D);
      tn.textContent = k < 1 ? show(target * (1 - Math.pow(1 - k, 3))) : raw;
      if (k < 1) requestAnimationFrame(step);
    };
    tn.textContent = show(0); requestAnimationFrame(step);
  });
}
// one delegated listener, so redrawn content (the map) keeps working
$("#main").addEventListener("click", e => { const el = e.target.closest("[data-dev]"); if (el) openDevice(el.dataset.dev); });
$("#main").addEventListener("keydown", e => { const el = e.target.closest("[data-dev]"); if (el && (e.key === "Enter" || e.key === " ")) { e.preventDefault(); openDevice(el.dataset.dev); } });
function confirmBox(title, text, okLabel, onOk) {
  const dlg = $("#dlg");
  dlg.innerHTML = `<div class="dlg-h"><h2 id="dlgTitle">${esc(title)}</h2></div><div class="dlg-b"><p>${esc(text)}</p><div style="display:flex;gap:var(--s2);justify-content:flex-end"><button class="btn" type="button" data-close>Cancel</button><button class="btn primary" type="button" id="okBtn" style="background:var(--bad)">${esc(okLabel)}</button></div></div>`;
  dlg.showModal();
  $("[data-close]", dlg).onclick = () => dlg.close();
  $("#okBtn").onclick = async () => { dlg.close(); try { await onOk(); } catch (e) { toast(e.message, "bad"); } };
}
function download(name, text, type) {
  const a = document.createElement("a");
  a.href = URL.createObjectURL(new Blob([text], { type }));
  a.download = name; a.click(); setTimeout(() => URL.revokeObjectURL(a.href), 1000);
}
function toCSV(rows) {
  if (!rows.length) return "";
  const cell = v => { const s = String(v ?? ""); return /[",\n]|^[=+\-@]/.test(s) ? `"${s.replace(/^([=+\-@])/, "'$1").replace(/"/g, '""')}"` : s; };  // also defuses spreadsheet formulas
  return [Object.keys(rows[0]).join(","), ...rows.map(r => Object.values(r).map(cell).join(","))].join("\n");
}

// ---------- live signal ----------
async function liveTick() {
  if (!S.last || S.livePaused || document.hidden) return;
  try {
    const { live, t } = await api("/api/live");
    if (!live) return;
    S.live.push({ ...live, t });
    if (S.live.length > 150) S.live.shift();
    Object.assign(S.last.wifi, { signal: live.signal, rssi: live.rssi, rx_mbps: live.rx_mbps, tx_mbps: live.tx_mbps });
    const sig = $("#sigChart"), gw = $("#gwChart");
    if (sig && gw && !sig.querySelector("details[open]") && !gw.querySelector("details[open]")) { const c = liveCharts(); sig.innerHTML = c.sig; gw.innerHTML = c.gw; mountCharts(sig); mountCharts(gw); }
    if (!(S.job && S.job.state === "running")) renderTop();
  } catch { /* server gone; the next tick retries */ }
}

// ---------- theme, privacy, palette ----------
function applyTheme() {
  const t = S.settings.theme || "dark";
  document.documentElement.dataset.theme = t;
  $("#themeBtn").innerHTML = `${icon(t === "dark" ? "sun" : "moon")} ${t === "dark" ? "Light" : "Dark"} theme`;
  const on = S.settings.sound !== false, sb = $("#soundBtn");
  sb.innerHTML = `${icon(on ? "volume" : "volume-x")} Sound ${on ? "on" : "off"}`; sb.setAttribute("aria-pressed", on);
  document.body.classList.toggle("hide-sensitive", !!S.settings.hide);
  $("#hideToggle").checked = !!S.settings.hide;
}
const ACTIONS = () => [
  ...PAGES.map(([id, label, ic]) => ({ label: `Go to ${label}`, icon: ic, run: () => location.hash = `#/${id}` })),
  { label: "Start a scan", icon: "refresh", key: "S", run: () => startScan() },
  { label: "Scan with internet tests", icon: "globe", run: () => startScan(true) },
  { label: "Toggle light / dark theme", icon: "sun", run: () => { saveSetting("theme", (S.settings.theme || "dark") === "dark" ? "light" : "dark"); applyTheme(); } },
  { label: "Turn sound on / off", icon: "volume", run: toggleSound },
  { label: "Hide / show private details", icon: "eye-off", run: () => { saveSetting("hide", !S.settings.hide); applyTheme(); } },
  { label: "Print report", icon: "printer", run: () => { location.hash = "#/overview"; setTimeout(() => { $$("details.finding").forEach(d => d.open = true); window.print(); }, 200); } },
];
function openPalette() {
  const pal = $("#pal"); let sel = 0, list = ACTIONS();
  pal.innerHTML = `<label class="sr-only" for="palIn">Type a command</label><input class="input" id="palIn" placeholder="Type a command…" autocomplete="off" role="combobox" aria-controls="palList" aria-expanded="true"><ul id="palList" role="listbox"></ul>`;
  const draw = () => { const q = $("#palIn").value.toLowerCase(); list = ACTIONS().filter(a => a.label.toLowerCase().includes(q)); sel = Math.min(sel, Math.max(0, list.length - 1)); $("#palList").innerHTML = list.map((a, i) => `<li role="option" id="po${i}" aria-selected="${i === sel}" data-i="${i}">${icon(a.icon)}${esc(a.label)}${a.key ? `<kbd>${a.key}</kbd>` : ""}</li>`).join(""); $("#palIn").setAttribute("aria-activedescendant", `po${sel}`); };
  const go = i => { const a = list[i]; pal.close(); a && a.run(); };
  pal.showModal(); draw();
  $("#palIn").oninput = () => { sel = 0; draw(); };
  $("#palIn").onkeydown = e => { if (e.key === "ArrowDown") { sel = Math.min(sel + 1, list.length - 1); draw(); e.preventDefault(); } else if (e.key === "ArrowUp") { sel = Math.max(sel - 1, 0); draw(); e.preventDefault(); } else if (e.key === "Enter") { go(sel); } };
  $("#palList").onclick = e => { const li = e.target.closest("li"); li && go(+li.dataset.i); };
  pal.onclick = e => { if (e.target === pal) pal.close(); };
}
document.addEventListener("keydown", e => {
  const typing = /INPUT|TEXTAREA|SELECT/.test(document.activeElement.tagName);
  if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "k") { e.preventDefault(); openPalette(); return; }
  if (typing || $("#dlg").open || $("#pal").open || e.ctrlKey || e.metaKey || e.altKey) return;
  if (e.key === "s") startScan();
  else if (e.key === "/" && route() === "devices") { e.preventDefault(); $("#devQ").focus(); }
  else if (e.key === "?") openPalette();
});
const toggleSound = () => { saveSetting("sound", S.settings.sound === false); applyTheme(); sfx("tap"); };
$("#soundBtn").onclick = toggleSound;
$("#themeBtn").onclick = () => { saveSetting("theme", (S.settings.theme || "dark") === "dark" ? "light" : "dark"); applyTheme(); };
$("#hideToggle").onchange = e => { saveSetting("hide", e.target.checked); applyTheme(); };
$("#palBtn").onclick = openPalette;
$("#quitBtn").onclick = async () => {
  try { await api("/api/quit", {}); } catch { /* already gone */ }
  document.body.innerHTML = `<div class="hero"><h1>wifi-scan has closed</h1><p>You can close this tab.</p></div>`;
};
$("#dlg").addEventListener("click", e => { if (e.target === $("#dlg")) $("#dlg").close(); });

// ---------- start ----------
(async () => {
  if (!token) { $("#main").innerHTML = `<div class="empty">${icon("lock")}<h3>Open wifi-scan from the app</h3><p>Start it with <span class="mono">python app.py</span>; it opens this page with a private key.</p></div>`; return; }
  try { await refreshState(); } catch (e) { $("#main").innerHTML = `<div class="empty">${icon("high")}<h3>Can't reach wifi-scan</h3><p>${esc(e.message)}. Start it again with python app.py.</p></div>`; return; }
  applyTheme();
  if (!location.hash.startsWith("#/")) history.replaceState(null, "", "#/overview");
  render();
  setInterval(liveTick, 2000);
})();
