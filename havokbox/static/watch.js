// havok-box Watch screen. Box data is untrusted: the DOM is built with textContent only.
"use strict";

const POLL_MS = 5000;
const $ = (s) => document.querySelector(s);
const SVG = "http://www.w3.org/2000/svg";
const RADIO = { ble: "Bluetooth", wifi: "Wi-Fi", ism: "Sensor", tpms: "Tire sensor", lora: "LoRa node" };
const KIND = { weather: "Weather sensor", security: "Alarm sensor", doorbell: "Doorbell", smoke: "Smoke alarm",
  meter: "Utility meter", keyfob: "Key fob", sensor: "Radio sensor", tpms: "Tire sensor", mesh: "LoRa node",
  ap: "Wi-Fi network", client: "Wi-Fi device", findmy_separated: "AirTag away from owner",
  google_dult: "Google tracker", tile: "Tile tracker", smarttag: "SmartTag", chipolo: "Chipolo" };
const RING = { close: "close", near: "nearby", far: "far" };

let token = "";   // PIN session lives in an HttpOnly cookie; nothing stored here
localStorage.removeItem("hb_token");
let timer = null, busy = false, last = null;

function el(tag, attrs = {}, ...kids) {
  const n = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs)) {
    if (v === null || v === undefined || v === false) continue;
    if (k === "class") n.className = v;
    else if (k.startsWith("on")) n.addEventListener(k.slice(2), v);
    else n.setAttribute(k, v === true ? "" : v);
  }
  for (const c of kids.flat(Infinity)) if (c !== null && c !== undefined) n.append(c instanceof Node ? c : String(c));
  return n;
}
function svg(tag, attrs = {}, text) {
  const n = document.createElementNS(SVG, tag);
  for (const [k, v] of Object.entries(attrs)) n.setAttribute(k, v);
  if (text !== undefined) n.textContent = text;
  return n;
}

async function api(method, path, body) {
  const ctl = new AbortController();
  const t = setTimeout(() => ctl.abort(), 8000);
  let r;
  try {
    r = await fetch(path, { method, cache: "no-store", signal: ctl.signal,
      headers: { "Content-Type": "application/json" },
      body: body ? JSON.stringify(body) : undefined });
  } finally { clearTimeout(t); }
  if (r.status === 401) { lock(""); throw new Error("unauthorized"); }
  const j = await r.json().catch(() => ({}));
  if (!r.ok) throw new Error(j.reason || j.status || ("HTTP " + r.status));
  return j;
}

async function pinLogin(pin) {
  const r = await fetch("/api/login", { method: "POST", headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ pin }) });
  const j = await r.json().catch(() => ({}));
  if (!r.ok) throw new Error(j.reason || "Wrong PIN.");
}
function lock(why) {
  clearInterval(timer); timer = null;
  $("#main").hidden = true; $("#token-form").hidden = false;
  $("#token-err").textContent = why || ""; $("#token").focus();
}
$("#token-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  const pin = $("#token").value.trim(); $("#token").value = "";
  if (!pin) return;
  try { await pinLogin(pin); start(); }
  catch (err) { $("#token-err").textContent = err.message; }
});

function ago(s) {
  if (s < 60) return "just now";
  if (s < 3600) return Math.round(s / 60) + " min ago";
  return Math.round(s / 3600) + " h ago";
}
function label(r) {
  return r.name || KIND[r.kind] || RADIO[r.radio] || "Device";
}
function hash(s) { let h = 2166136261; for (const c of s) { h ^= c.charCodeAt(0); h = Math.imul(h, 16777619); } return h >>> 0; }

function drawRadar(rows) {
  const g = $("#radar");
  g.replaceChildren();
  for (const [r, name] of [[100, "far"], [66, "nearby"], [33, "close"]]) {
    g.append(svg("circle", { cx: 0, cy: 0, r, class: "ring" }));
    g.append(svg("text", { x: 2, y: -r + 8, class: "ring-label" }, name));
  }
  g.append(svg("rect", { x: -4, y: -4, width: 8, height: 8, rx: 2, class: "box" }));
  for (const r of rows) {
    const h = hash(r.key + r.radio);
    const ang = (h % 3600) / 3600 * Math.PI * 2;
    const band = r.ring === "close" ? [8, 30] : r.ring === "near" ? [36, 63] : [69, 97];
    const rssi = typeof r.rssi === "number" ? r.rssi : -95;
    // within a ring, stronger = nearer the middle
    const lo = r.ring === "close" ? -30 : r.ring === "near" ? -60 : -75;
    const hi = r.ring === "close" ? -60 : r.ring === "near" ? -75 : -100;
    const f = Math.min(1, Math.max(0, (lo - rssi) / (lo - hi)));
    const rad = band[0] + f * (band[1] - band[0]);
    const c = svg("circle", { cx: (Math.cos(ang) * rad).toFixed(1), cy: (Math.sin(ang) * rad).toFixed(1),
      r: r.ring === "close" ? 4 : 3, class: "d " + (r.radio in RADIO ? r.radio : "ism") + (r.new ? " new" : "") });
    c.append(svg("title", {}, `${label(r)}${typeof r.rssi === "number" ? ", " + r.rssi + " dBm" : ""}`));
    g.append(c);
  }
}

function drawList(rows) {
  const ul = $("#list");
  const top = rows.slice(0, 25);
  if (!top.length) { ul.replaceChildren(el("li", { class: "empty" }, "Nothing heard yet.")); return; }
  ul.replaceChildren(...top.map((r) => el("li", {},
    el("span", { class: "dot " + (r.radio in RADIO ? r.radio : "ism") }),
    el("span", { class: "name" }, label(r), r.new ? el("span", { class: "tag" }, "new here") : null),
    el("span", { class: "sig" }, typeof r.rssi === "number" ? r.rssi + " dBm" : ""),
    el("span", { class: "sub" }, [KIND[r.kind] && r.name ? KIND[r.kind] : RADIO[r.radio] || "",
      RING[r.ring], r.extra, ago(r.age_s)].filter(Boolean).join(" · ")))));
}

function drawBands(bands) {
  const ul = $("#bands");
  if (!bands || !bands.length) { ul.replaceChildren(el("li", { class: "empty" }, "Starts when watching.")); return; }
  ul.replaceChildren(...bands.map((b) => {
    let text, cls;
    if (b.jamming) { text = `Jamming? ${b.now_db} dB vs normal ${b.baseline_db} dB`; cls = "state bad"; }
    else if (b.learning) { text = "Learning what's normal…"; cls = "state"; }
    else { text = `Normal (${b.now_db ?? "–"} dB, usual ${b.baseline_db} dB)`; cls = "state ok"; }
    return el("li", {}, el("span", { class: "what" }, b.band + " MHz"), el("span", { class: cls }, text));
  }));
}

function drawAlerts(alerts) {
  const ul = $("#alerts");
  if (!alerts || !alerts.length) { ul.replaceChildren(el("li", { class: "empty" }, "No alerts.")); return; }
  ul.replaceChildren(...alerts.map((a) => el("li", { class: `${a.severity}${a.acked ? " acked" : ""}` },
    el("span", { class: "phrase" }, a.phrase),
    el("span", { class: "detail" }, (a.name ? a.name + ": " : "") + (a.detail || "")),
    el("span", { class: "time" }, new Date(a.ts * 1000).toLocaleTimeString()),
    a.acked ? null : el("button", { class: "btn", type: "button", onclick: async (e) => {
      e.target.disabled = true;
      try { await api("POST", "/api/watch/ack", { kind: "alert", id: a.id }); } catch (err) { $("#msg").textContent = err.message; }
      refresh();
    } }, "Got it"))));
}

const RADIO_LONG = { ble: "Bluetooth", wifi: "Wi-Fi", ism: "radio sensors", tpms: "tire sensors",
  lora: "LoRa nodes", host: "network devices", subghz: "sub-GHz remotes" };
function drawArea(a) {
  a = a || { remembered: {}, new: [] };
  const parts = Object.entries(a.remembered || {}).map(([r, n]) => `${n} ${RADIO_LONG[r] || r}`);
  $("#area-sum").textContent = parts.length
    ? "Remembered here: " + parts.join(", ") + ". Anything not on this list shows up below the first time it's heard."
    : "Nothing remembered yet. The first watch (30 min) or first scan of each radio learns what's normal here.";
  const ul = $("#newlist");
  if (!a.new || !a.new.length) { ul.replaceChildren(el("li", { class: "empty" }, "Nothing new since the box learned this area.")); return; }
  ul.replaceChildren(...a.new.map((n) => el("li", { class: n.acked ? "acked" : "medium" },
    el("span", { class: "phrase" }, n.label || n.what),
    el("span", { class: "detail" }, [n.what, n.detail, n.source === "watch" ? "heard while watching" : "found by a scan"].filter(Boolean).join(" · ")),
    el("span", { class: "time" }, new Date(n.ts * 1000).toLocaleString()),
    n.acked ? null : el("button", { class: "btn", type: "button", onclick: async (e) => {
      e.target.disabled = true;
      try { await api("POST", "/api/watch/ack", { kind: "new", id: n.id }); } catch (err) { $("#msg").textContent = err.message; }
      refresh();
    } }, "Got it"))));
}

let forgetArmed = null;
$("#forget").addEventListener("click", async () => {
  const b = $("#forget");
  if (!forgetArmed) {
    b.textContent = "Tap again: the box relearns this area from scratch";
    forgetArmed = setTimeout(() => { forgetArmed = null; b.textContent = "Forget what's normal here"; }, 5000);
    return;
  }
  clearTimeout(forgetArmed); forgetArmed = null; b.textContent = "Forget what's normal here";
  try { await api("POST", "/api/area/forget", { confirm: "forget" }); } catch (err) { $("#msg").textContent = err.message; }
  refresh();
});

function render(s) {
  last = s;
  const t = $("#toggle");
  t.disabled = !s.available || !!s.other_mode;
  t.textContent = s.running ? "Stop watching" : "Start watching";
  t.className = "btn " + (s.running ? "stop" : "primary");
  const st = $("#status");
  if (!s.available) { st.textContent = "Watch isn't available on this box."; st.className = "status"; }
  else if (s.other_mode) { st.textContent = `The radios are busy with a ${s.other_mode} session. Stop it on the dashboard first.`; st.className = "status"; }
  else if (s.running) {
    const m = Math.floor(s.started_s / 60);
    st.textContent = `Watching for ${m < 60 ? m + " min" : Math.floor(m / 60) + " h " + (m % 60) + " min"}` +
      (s.learning ? " · learning what's normal (first 30 min)" : "");
    st.className = "status on";
  } else { st.textContent = "Not watching. Radios are free for scans."; st.className = "status"; }
  const rows = s.radar || [];
  drawRadar(rows); drawList(rows); drawBands(s.bands); drawAlerts(s.alerts); drawArea(s.area);
}

async function refresh() {
  if (busy || !$("#token-form").hidden) return;
  busy = true;
  try { render(await api("GET", "/api/watch")); $("#msg").textContent = ""; }
  catch (e) { if (e.message !== "unauthorized") $("#msg").textContent = "Can't reach the box: " + e.message; }
  finally { busy = false; }
}

$("#toggle").addEventListener("click", async () => {
  const on = !(last && last.running);
  $("#toggle").disabled = true;
  try { await api("POST", "/api/watch", { on }); }
  catch (e) { $("#msg").textContent = e.message; }
  setTimeout(refresh, on ? 300 : 1500);
});

function start() {
  $("#token-form").hidden = true; $("#main").hidden = false;
  refresh();
  clearInterval(timer); timer = setInterval(refresh, POLL_MS);
}
start();   // on the box itself no token is needed; elsewhere a 401 brings up the token box
