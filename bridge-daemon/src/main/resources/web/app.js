/* Android-Bridger-Wifi dashboard — vanilla JS, no build step. */
"use strict";

const $ = (id) => document.getElementById(id);
let MODE = "live";
let TOKEN = sessionStorage.getItem("bridge_token") || "";
let lastScan = null;
let rttSamples = [];
let sse = null;

/* ---------------- API ---------------- */

async function api(path, opts = {}) {
  const headers = Object.assign({ "Content-Type": "application/json" }, opts.headers || {});
  if (TOKEN) headers["Authorization"] = "Bearer " + TOKEN;
  const t0 = performance.now();
  const res = await fetch("/api/" + path, Object.assign({}, opts, { headers }));
  const rtt = performance.now() - t0;
  if (res.status === 401) {
    const entered = prompt("This bridge requires an API token (printed by the daemon at startup):");
    if (entered) {
      TOKEN = entered.trim();
      sessionStorage.setItem("bridge_token", TOKEN);
      return api(path, opts);
    }
    throw new Error("unauthorized");
  }
  const body = await res.json();
  if (!body.ok) {
    const err = new Error(body.message || body.error || "request failed");
    err.code = body.error;
    throw err;
  }
  return { result: body.result, rtt };
}

function toast(msg, kind = "") {
  const el = $("toast");
  el.textContent = msg;
  el.className = "show " + kind;
  clearTimeout(el._t);
  el._t = setTimeout(() => (el.className = ""), 3800);
}

/* ---------------- rendering helpers ---------------- */

function securityChip(sec) {
  const map = {
    OPEN: ["open", "Open"], OWE: ["owe", "OWE"], WEP: ["wep", "WEP"],
    WPA_PSK: ["wpa", "WPA"], WPA2_PSK: ["wpa2", "WPA2"], WPA3_SAE: ["wpa3", "WPA3"],
    WPA_EAP: ["eap", "WPA-EAP"], WPA2_EAP: ["eap", "WPA2-EAP"], WPA3_EAP: ["eap", "WPA3-EAP"],
    UNKNOWN: ["open", "?"],
  };
  const [cls, label] = map[sec] || ["open", sec];
  return `<span class="chip ${cls}">${label}</span>`;
}

function barsHtml(pct) {
  const level = pct == null ? 0 : Math.max(1, Math.ceil(pct / 20));
  return `<span class="bars" data-level="${level}"><i></i><i></i><i></i><i></i><i></i></span>`;
}

function esc(s) {
  return String(s == null ? "" : s).replace(/[&<>"']/g, (c) =>
    ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
}

function fmtTime(ms) {
  return new Date(ms).toLocaleTimeString([], { hour12: false });
}

/* ---------------- health / status ---------------- */

async function loadHealth() {
  try {
    const { result, rtt } = await api("health");
    MODE = result.mode;
    $("mode-text").textContent = MODE === "demo" ? "DEMO · simulated" : "LIVE";
    $("mode-badge").className = "badge " + (MODE === "demo" ? "demo" : "live");
    $("platform-badge").textContent = result.platform;
    $("version-badge").textContent = "v" + result.version;
    pushRtt(rtt);
    if (result.linkEnabled) loadLink();
  } catch (e) { /* daemon unreachable */ }
}

async function loadStatus() {
  try {
    const { result } = await api("status");
    const info = result || {};
    const connected = !!info.connected;
    $("conn-ssid").textContent = connected ? info.ssid || "(hidden)" : "Not connected";
    $("conn-dot").style.background = connected ? "var(--green)" : "#3a4a68";
    $("conn-bssid").textContent = connected ? (info.bssid || "") + (info.interfaceName ? " · " + info.interfaceName : "") : "no association";
    const sig = info.signal || {};
    const pct = sig.qualityPercent;
    $("signal-pct").textContent = pct != null ? pct + "%" : "—";
    $("conn-bars").dataset.level = pct == null ? 0 : Math.max(1, Math.ceil(pct / 20));
    $("signal-rssi").textContent = sig.rssiDbm != null ? sig.rssiDbm + " dBm" : "no link";
    $("net-ip").textContent = info.ipv4 || "—";
    $("net-detail").textContent = info.gateway ? "gw " + info.gateway : (connected ? "no address" : "—");
    $("link-speed").textContent = sig.linkSpeedMbps != null ? sig.linkSpeedMbps + " Mbps" : "—";
    $("link-band").textContent = info.frequencyMhz
      ? `${info.frequencyMhz} MHz · ch ${info.channel ?? "?"} · ${bandOf(info.frequencyMhz)}`
      : "no association";
    loadRadio();
  } catch (e) { /* ignore */ }
}

function bandOf(freq) {
  if (freq >= 5925) return "6 GHz";
  if (freq >= 5150) return "5 GHz";
  return "2.4 GHz";
}

async function loadRadio() {
  try {
    const { result } = await api("radio");
    $("radio-toggle").checked = result.state === "ENABLED";
  } catch (e) { /* unsupported */ }
}

/* ---------------- tools ---------------- */

async function loadTools() {
  try {
    const { result } = await api("tools");
    const tools = result || [];
    $("tool-count").textContent = tools.filter((t) => t.available).length + "/" + tools.length + " available";
    $("tools-body").innerHTML = tools.map((t) => `
      <div class="tool" title="${esc(t.reason || t.notes || "")}">
        <span class="state ${t.available ? "on" : "off"}"></span>
        <div>
          <div class="name">${esc(t.displayName)}</div>
          <div class="family">${esc(t.family)}${t.version ? ' · <span class="ver">' + esc(t.version) + "</span>" : ""}</div>
        </div>
        <div class="caps">${(t.capabilities || []).map((c) => `<span class="cap">${c.replace("_", " ")}</span>`).join("")}</div>
      </div>`).join("") || '<div class="empty">no tools registered</div>';
  } catch (e) {
    $("tools-body").innerHTML = `<div class="empty">${esc(e.message)}</div>`;
  }
}

/* ---------------- scan ---------------- */

async function doScan() {
  const btn = $("btn-scan");
  btn.disabled = true;
  btn.innerHTML = '<span class="spinner"></span>&nbsp; Scanning…';
  $("scan-meta").textContent = "scanning…";
  try {
    const { result } = await api("scan");
    lastScan = result;
    renderNetworks(result);
    $("scan-meta").textContent = `${result.networks.length} networks · ${result.durationMs} ms`;
    $("scan-sources").textContent = "via " + (result.sourceTools || []).join(" + ");
    toast(`Scan complete — ${result.networks.length} networks`, "ok");
  } catch (e) {
    $("scan-meta").textContent = "scan failed";
    toast("Scan failed: " + e.message, "err");
  } finally {
    btn.disabled = false;
    btn.innerHTML = "⟳&nbsp; Scan networks";
  }
}

function renderNetworks(outcome) {
  const nets = outcome.networks || [];
  $("net-count").textContent = nets.length + " found";
  if (!nets.length) {
    $("networks-body").innerHTML = '<div class="empty">No networks found. Check the radio and permissions.</div>';
    return;
  }
  $("networks-body").innerHTML = `
    <table>
      <thead><tr><th>SSID</th><th>Security</th><th>Band</th><th>Signal</th><th>BSSID</th><th>Tool</th><th></th></tr></thead>
      <tbody>${nets.map((n) => {
        const pct = n.signal ? n.signal.qualityPercent : null;
        return `<tr>
          <td class="ssid">${esc(n.ssid) || "<hidden>"}${n.inUse ? '<span class="inuse">● connected</span>' : ""}</td>
          <td>${securityChip(n.security)}</td>
          <td class="mono">${n.channel ? "ch " + n.channel : "—"}<br>${n.band || ""}</td>
          <td>${barsHtml(pct)} <span class="mono">${pct != null ? pct + "%" : ""}${n.signal && n.signal.rssiDbm != null ? " · " + n.signal.rssiDbm + " dBm" : ""}</span></td>
          <td class="mono">${esc(n.bssid || "—")}</td>
          <td class="mono">${esc(n.sourceTool || "")}</td>
          <td>${n.inUse ? "" : `<button class="small" data-connect="${esc(n.ssid)}" data-security="${esc(n.security)}">Connect</button>`}</td>
        </tr>`;
      }).join("")}</tbody>
    </table>`;
}

/* ---------------- connect ---------------- */

let connectTarget = null;

function openConnect(ssid, security) {
  connectTarget = { ssid, security };
  $("modal-ssid").textContent = ssid;
  const open = security === "OPEN" || security === "OWE";
  $("modal-security").textContent = open ? "Open network — no passphrase needed." : "Secured network (" + security.replace(/_/g, " ") + ").";
  $("passphrase-field").style.display = open ? "none" : "block";
  $("passphrase").value = "";
  $("connect-modal").classList.add("open");
  if (!open) setTimeout(() => $("passphrase").focus(), 60);
}

function closeConnect() {
  $("connect-modal").classList.remove("open");
  connectTarget = null;
}

async function doConnect() {
  if (!connectTarget) return;
  const btn = $("modal-connect");
  btn.disabled = true;
  btn.innerHTML = '<span class="spinner"></span>&nbsp; Connecting…';
  try {
    const payload = { ssid: connectTarget.ssid };
    const pass = $("passphrase").value;
    if (pass) payload.passphrase = pass;
    const { result } = await api("connect", { method: "POST", body: JSON.stringify(payload) });
    closeConnect();
    toast(result.connected ? "Connected to " + result.ssid : "Association requested — " + result.ssid, "ok");
    loadStatus();
    loadSaved();
    if (lastScan) doScan();
  } catch (e) {
    toast("Connect failed: " + e.message, "err");
  } finally {
    btn.disabled = false;
    btn.textContent = "Connect";
  }
}

async function doDisconnect() {
  try {
    await api("disconnect", { method: "POST", body: "{}" });
    toast("Disconnected", "ok");
    loadStatus();
  } catch (e) {
    toast("Disconnect: " + e.message, "err");
  }
}

/* ---------------- saved ---------------- */

async function loadSaved() {
  try {
    const { result } = await api("saved");
    const saved = result || [];
    $("saved-count").textContent = String(saved.length);
    $("saved-body").innerHTML = saved.map((s) => `
      <div class="saved-item">
        <span class="grow">${esc(s.ssid)}</span>
        ${securityChip(s.security)}
        <button class="small danger" data-forget="${esc(s.ssid)}">Forget</button>
      </div>`).join("") || '<div class="empty">No saved networks.</div>';
  } catch (e) {
    $("saved-body").innerHTML = `<div class="empty">${esc(e.message)}</div>`;
  }
}

async function forgetNet(ssid) {
  try {
    await api("forget", { method: "POST", body: JSON.stringify({ ssid }) });
    toast("Forgot " + ssid, "ok");
    loadSaved();
  } catch (e) {
    toast("Forget failed: " + e.message, "err");
  }
}

/* ---------------- radio ---------------- */

async function toggleRadio(enabled) {
  try {
    const { result } = await api("radio", { method: "POST", body: JSON.stringify({ enabled }) });
    toast("Radio " + result.state.toLowerCase(), "ok");
    loadStatus();
  } catch (e) {
    toast("Radio: " + e.message, "err");
    loadRadio();
  }
}

/* ---------------- events (SSE) ---------------- */

function connectSse() {
  const url = "/api/events" + (TOKEN ? "?token=" + encodeURIComponent(TOKEN) : "");
  sse = new EventSource(url);
  sse.onopen = () => {
    $("sse-dot").classList.add("pulse");
    $("sse-dot").style.background = "var(--green)";
    $("sse-text").textContent = "events live";
  };
  sse.onerror = () => {
    $("sse-dot").classList.remove("pulse");
    $("sse-dot").style.background = "var(--red)";
    $("sse-text").textContent = "reconnecting…";
  };
  sse.addEventListener("wifi.event", (ev) => {
    try { addEvent(JSON.parse(ev.data)); } catch (e) { /* ignore */ }
  });
  sse.addEventListener("hello", (ev) => {
    try {
      const d = JSON.parse(ev.data);
      addEvent({ type: "hello", timestampMs: Date.now(), source: "daemon", message: "stream connected (" + d.mode + ")" });
    } catch (e) { /* ignore */ }
  });
}

function addEvent(e) {
  const body = $("events-body");
  const div = document.createElement("div");
  const type = e.type || "event";
  div.className = "event " + type;
  let msg = "";
  switch (type) {
    case "scanCompleted": msg = `${e.networkCount} networks in ${e.durationMs} ms`; break;
    case "connectionChanged": msg = e.connected ? "associated → " + (e.ssid || "?") : "disassociated"; break;
    case "signalChanged": msg = (e.signal && e.signal.rssiDbm != null ? e.signal.rssiDbm + " dBm" : "signal update"); break;
    case "radioChanged": msg = "radio " + e.state; break;
    case "interfaceChanged": msg = e.interfaceName + " → " + e.state; break;
    case "toolStatusChanged": msg = e.toolId + (e.available ? " available" : " unavailable"); break;
    case "linkLatency": msg = e.peer + " RTT " + (e.rttMicros / 1000).toFixed(2) + " ms"; break;
    case "error": msg = e.code + ": " + e.message; break;
    default: msg = e.message || JSON.stringify(e);
  }
  div.innerHTML = `<span class="t">${fmtTime(e.timestampMs || Date.now())}</span><span class="k">${esc(type)}</span><span class="m">${esc(msg)}</span>`;
  body.prepend(div);
  while (body.children.length > 120) body.removeChild(body.lastChild);
  if (type === "connectionChanged" || type === "scanCompleted") loadStatus();
}

/* ---------------- latency sparkline ---------------- */

function pushRtt(ms) {
  rttSamples.push(ms);
  if (rttSamples.length > 60) rttSamples.shift();
  drawLatency();
  $("latency-val").textContent = ms.toFixed(1) + " ms";
  const avg = rttSamples.reduce((a, b) => a + b, 0) / rttSamples.length;
  $("latency-meta").textContent = "avg " + avg.toFixed(1) + " ms · " + rttSamples.length + " samples";
}

function drawLatency() {
  const canvas = $("latency-canvas");
  const ctx = canvas.getContext("2d");
  const w = canvas.width, h = canvas.height;
  ctx.clearRect(0, 0, w, h);
  if (rttSamples.length < 2) return;
  const max = Math.max(...rttSamples, 1);
  ctx.beginPath();
  rttSamples.forEach((v, i) => {
    const x = (i / (rttSamples.length - 1)) * (w - 8) + 4;
    const y = h - 5 - (v / max) * (h - 12);
    i === 0 ? ctx.moveTo(x, y) : ctx.lineTo(x, y);
  });
  ctx.strokeStyle = "#38bdf8";
  ctx.lineWidth = 2;
  ctx.stroke();
  ctx.lineTo(w - 4, h - 2);
  ctx.lineTo(4, h - 2);
  ctx.closePath();
  const grad = ctx.createLinearGradient(0, 0, 0, h);
  grad.addColorStop(0, "#38bdf833");
  grad.addColorStop(1, "#38bdf800");
  ctx.fillStyle = grad;
  ctx.fill();
}

async function loadLink() {
  try {
    const { result } = await api("link");
    if (result.enabled && result.stats && result.stats.lastRttMicros >= 0) {
      $("latency-meta").textContent =
        `secure link · ${result.connections} module(s) · avg ${(result.stats.averageRttMicros / 1000).toFixed(2)} ms`;
    }
  } catch (e) { /* ignore */ }
}

/* ---------------- wiring ---------------- */

$("btn-scan").addEventListener("click", doScan);
$("btn-disconnect").addEventListener("click", doDisconnect);
$("btn-refresh-tools").addEventListener("click", async () => {
  try {
    await api("refresh-tools", { method: "POST", body: "{}" });
    toast("Tools re-probed", "ok");
    loadTools();
  } catch (e) { toast(e.message, "err"); }
});
$("radio-toggle").addEventListener("change", (e) => toggleRadio(e.target.checked));
$("modal-cancel").addEventListener("click", closeConnect);
$("modal-connect").addEventListener("click", doConnect);
$("connect-modal").addEventListener("click", (e) => { if (e.target === $("connect-modal")) closeConnect(); });
$("passphrase").addEventListener("keydown", (e) => { if (e.key === "Enter") doConnect(); });
document.addEventListener("keydown", (e) => { if (e.key === "Escape") closeConnect(); });

// Delegated actions — safe for arbitrary SSIDs (no inline JS injection).
document.addEventListener("click", (e) => {
  const connectBtn = e.target.closest("[data-connect]");
  if (connectBtn) openConnect(connectBtn.dataset.connect, connectBtn.dataset.security);
  const forgetBtn = e.target.closest("[data-forget]");
  if (forgetBtn) forgetNet(forgetBtn.dataset.forget);
});

/* ---------------- boot ---------------- */

(async function boot() {
  await loadHealth();
  loadTools();
  loadStatus();
  loadSaved();
  connectSse();
  doScan();
  setInterval(loadHealth, 4000);   // also feeds the latency sparkline
  setInterval(loadStatus, 8000);
})();
