// Uses the dashboard's authenticated call and safe DOM helpers. No radio jobs.
"use strict";
(() => {
  const panel = $("#tab-privacy");
  const steps = [
    "Check the room from each seating, sleeping or changing area for unexpected objects facing you.",
    "Look for unusual openings or lens reflections on visible surfaces from several angles.",
    "Review nearby clocks, chargers and other electronics for unfamiliar audio or video features.",
    "Compare visible equipment with the room inventory or ask the owner about unfamiliar items.",
    "Inspect visible cables, fixtures and wall plates for unexpected additions without opening them.",
    "Record inaccessible areas and unresolved concerns. Leave suspected devices in place."
  ];
  const limit = "Manual inspection only. Optical sensor unavailable. Silent, wired, intermittent and offline recorders may be missed. No result certifies a room is clear.";
  const button = (text, onclick) => el("button", { type: "button", class: "btn", text, onclick });
  const hint = text => el("p", { class: "hint", text });
  const card = (text, ...kids) => el("article", { class: "card" }, el("h3", { text }), ...kids);
  const stamp = () => new Date().toISOString();
  let session, generation = 0, stale, baseline = "Waiting for dashboard data";
  const context = el("p", { role: "status" });
  const boards = el("div", { "aria-live": "polite" });
  const work = el("div");
  const check = button("Check hardware", async () => {
    const current = generation;
    check.disabled = true;
    boards.textContent = "Checking boards… Allow about 20 seconds.";
    try {
      const { rows } = await call("GET", "/api/hardware");
      if (current !== generation) return;
      const radios = rows.filter(r => /^(Alfa|RTL-SDR|ZigBee|Yard Stick|Flipper|CC1101|USB)/.test(r.board));
      boards.replaceChildren(hint("Checked " + stamp()), ...radios.map(r =>
        el("div", { class: "hw-row hw-" + r.status, text: r.board + " · " + r.status + " · " + r.detail })));
      if (!radios.length) boards.textContent = "No radio status reported.";
    } catch {
      if (current === generation) boards.textContent = "Hardware check unavailable. Retry when connected.";
    } finally {
      if (current === generation) check.disabled = false;
    }
  });
  function update(value) {
    baseline = value;
    context.textContent = value;
    if (session && session.last !== value) {
      session.last = value;
      session.changes.push({ at: stamp(), summary: value });
      if (session.changes.length > 100) session.changes.shift();
      session.notice.textContent = "Dashboard context changed · " + new Date().toLocaleTimeString();
    }
  }
  document.addEventListener("privacy-state", event => {
    const d = event.detail;
    update(d?.learned && Array.isArray(d.items)
      ? "Lab baseline differences · " + d.items.length : "Lab baseline unavailable");
    clearTimeout(stale);
    stale = setTimeout(() => update("Dashboard data stale"), 15000);
  });
  function reset() {
    generation++;
    session = null;
    check.disabled = false;
    boards.textContent = "Hardware unchecked";
    work.replaceChildren(el("div", { class: "actions" },
      button("Quick sweep", () => begin("Quick", 3)), button("Full sweep", () => begin("Full", steps.length))));
  }
  document.addEventListener("privacy-reset", () => {
    clearTimeout(stale);
    reset();
    update("Waiting for dashboard data");
  });
  function begin(mode, count) {
    const area = el("input", { class: "text", maxlength: 100, autocomplete: "off", placeholder: "Optional room label" });
    const notes = el("textarea", { class: "text", rows: 4, maxlength: 4000, autocomplete: "off",
      placeholder: "Location, observation and next step" });
    const progress = el("progress", { max: count, value: 0, "aria-label": "Inspection progress" });
    const summary = el("p", { role: "status" });
    const notice = el("p", { role: "status" });
    const checks = steps.slice(0, count).map(text => el("label", { class: "check" },
      el("input", { type: "checkbox", onchange: refreshProgress }), text));
    function refreshProgress() {
      progress.value = checks.filter(row => $("input", row).checked).length;
      summary.textContent = progress.value + " of " + count + " steps reviewed";
    }
    session = { started: stamp(), last: baseline, changes: [], notice };
    function download() {
      const report = {
        mode, area: area.value, started: session.started, exported: stamp(), limitations: limit,
        steps: checks.map(row => ({ step: row.textContent, reviewed: $("input", row).checked })),
        notes: notes.value, hardware: Array.from(boards.childNodes, n => n.textContent),
        context: baseline, recentContextChanges: session.changes,
        scope: "Dashboard-wide counts from existing findings. No room-specific radio sampling."
      };
      const url = URL.createObjectURL(new Blob([JSON.stringify(report, null, 2)], { type: "application/json" }));
      el("a", { href: url, download: "privacy-sweep-" + Date.now() + ".json" }).click();
      setTimeout(() => URL.revokeObjectURL(url), 30000);
    }
    work.replaceChildren(card(mode + " sweep", el("label", {}, "Area", area), summary, progress,
      ...checks, el("label", {}, "Findings and follow-up", notes), notice,
      hint("Notes stay in memory until reset, dashboard lock or reload. Downloads remain on this device."),
      el("div", { class: "actions" }, button("Download report", download),
        button("End and erase", () => { if (confirm("Erase this inspection from memory?")) reset(); }))));
    refreshProgress();
  }
  panel.replaceChildren(el("h2", { text: "Privacy Sweep" }), hint(limit), work,
    card("Dashboard context", context, hint("Tracks changes in the existing lab-wide difference count while this page is open. These may predate your visit. No new scans run.")),
    card("Radio hardware", check, hint("Read-only board status. This does not check for recording activity."), boards));
  reset();
})();
