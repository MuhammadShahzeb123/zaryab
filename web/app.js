/* Zaryab operator console — vanilla JS, polls the operator service every 3 s. */
"use strict";

const $ = (s) => document.querySelector(s);
const el = (tag, cls, text) => {
  const n = document.createElement(tag);
  if (cls) n.className = cls;
  if (text !== undefined) n.textContent = text;
  return n;
};
const esc = (s) => String(s ?? "");

async function api(path, opts) {
  const r = await fetch(path, opts);
  if (!r.ok) {
    // the service answers errors as plain text (not JSON) - read the body as the message
    let msg = r.status + " " + r.statusText;
    try { msg = (await r.text()) || msg; } catch (e) { /* keep default */ }
    throw new Error(msg);
  }
  return r.headers.get("content-type")?.includes("json") ? r.json() : r.text();
}

let ALL_RECORDS = [];

/* ---------- health ---------- */
async function refreshHealth() {
  try {
    const h = await api("/api/health");
    const chips = $("#health");
    chips.innerHTML = "";
    const chip = (cls, label, val) => {
      const c = el("span", "chip " + cls);
      c.append(el("b", null, label + " "), document.createTextNode(val));
      chips.append(c);
    };
    chip("ok", "v", h.version);
    chip(h.browser_fetched ? "ok" : "bad", "browser", h.browser_fetched ? "fetched" : "NOT fetched");
    chip(h.proxies_configured ? "ok" : "bad", "proxies", h.proxies_configured ? "configured" : "none");
    chip("", "solvers", h.solvers.join(", "));
    chip("", "in flight", String(h.runs_in_flight));
  } catch (e) { /* service restarting */ }
}

/* ---------- config / accounts / solvers ---------- */
async function refreshAccounts() {
  try {
    const { files } = await api("/api/accounts");
    const sel = $("#rf-accounts");
    const prev = sel.value;
    sel.innerHTML = "";
    for (const f of files) {
      const o = el("option", null, `${f.name}  (${f.accounts})`);
      o.value = f.path;
      sel.append(o);
    }
    if ([...sel.options].some(o => o.value === prev)) sel.value = prev;
    const recSel = $("#rec-run");
    // keep the records dropdown in sync with known labels (runs added below)
  } catch (e) { /* ignore */ }
}

async function refreshSolvers() {
  try {
    const h = await api("/api/health");
    const sel = $("#rf-solver");
    const prev = sel.value;
    sel.innerHTML = "";
    for (const s of h.solvers) {
      const o = el("option", null, s);
      o.value = s;
      sel.append(o);
    }
    if ([...sel.options].some(o => o.value === prev)) sel.value = prev;
    toggleMock();
  } catch (e) { /* ignore */ }
}

function toggleMock() {
  const isMock = $("#rf-solver").value === "mock";
  $("#rf-mockwrap").classList.toggle("hidden", !isMock);
}

/* ---------- runs ---------- */
function fmtTime(iso) {
  if (!iso) return "—";
  return iso.replace("T", " ").replace(/\.\d+Z?$/, "");
}

async function refreshRuns() {
  let runs = [];
  try {
    ({ runs } = await api("/api/runs"));
  } catch (e) { return; }
  const tb = $("#runs-table tbody");
  tb.innerHTML = "";
  $("#runs-empty").classList.toggle("hidden", runs.length > 0);

  const recSel = $("#rec-run");
  const prevRec = recSel.value;
  const known = new Set([...recSel.options].map(o => o.value));
  for (const r of runs) {
    if (!known.has(r.label)) {
      const o = el("option", null, r.label);
      o.value = r.label;
      recSel.append(o);
    }
  }
  if (prevRec && [...recSel.options].some(o => o.value === prevRec)) recSel.value = prevRec;

  for (const r of runs) {
    const tr = el("tr");
    const st = r.progress || {};
    const prog = (r.dry_run) ? "dry-run" :
      st.total_this_run != null ?
      `${st.done}/${st.total_this_run} · ok ${st.ok ?? 0} · fail ${st.failed ?? 0}` :
      (r.state === "finished" || r.state === "failed" ? "see records" : "…");
    const rate = st.rate_per_min != null ?
      `${st.rate_per_min}/min · ETA ${Math.floor((st.eta_seconds || 0) / 60)}m` : "";
    const fails = st.failure_reasons ? JSON.stringify(st.failure_reasons) : "";
    tr.append(
      el("td", null, r.label),
      el("td", null, dotState(r.state) + " " + r.state),
      el("td", null, r.solver + (r.mock_verdict ? ` (${r.mock_verdict})` : "")),
      el("td", null, prog),
      el("td", null, rate),
      el("td", null, fails),
      el("td", null, fmtTime(r.started_at))
    );
    const acts = el("td");
    const live = ["running", "starting", "paused", "stopping"].includes(r.state);
    if (live && r.state !== "paused") acts.append(btn("Pause", () => control(r.label, "pause")));
    if (live && r.state === "paused") acts.append(btn("Resume", () => control(r.label, "run")));
    if (live && r.state !== "stopping") acts.append(btn("Stop", () => control(r.label, "stop")));
    acts.append(btn("Records", () => { recSel.value = r.label; loadRecords(); }));
    acts.append(btn("Log", () => showLog(r.label)));
    acts.append(btn("Files", () => showFiles(r.label)));
    tr.append(acts);
    tb.append(tr);
  }
}

function dotState(s) { return `<span class="dot ${s}"></span>`; }

function btn(label, fn) {
  const b = el("button", "small", label);
  b.onclick = fn;
  return b;
}

async function control(label, word) {
  try {
    await api(`/api/runs/${label}/${word}`, { method: "POST" });
    setTimeout(refreshRuns, 400);
  } catch (e) { flash("#run-msg", e.message, true); }
}

async function startRun(ev) {
  ev.preventDefault();
  const body = {
    accounts: $("#rf-accounts").value,
    label: $("#rf-label").value.trim(),
    solver: $("#rf-solver").value,
  };
  if ($("#rf-conc").value) body.concurrency = +$("#rf-conc").value;
  if ($("#rf-limit").value) body.limit = +$("#rf-limit").value;
  if ($("#rf-noresume").checked) body.no_resume = true;
  if ($("#rf-dry").checked) body.dry_run = true;
  if (body.solver === "mock") body.mock_verdict = $("#rf-mockverdict").value;
  try {
    await api("/api/runs", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify(body),
    });
    flash("#run-msg", `run '${body.label}' started`);
    setTimeout(refreshRuns, 500);
  } catch (e) { flash("#run-msg", e.message, true); }
}

function flash(sel, text, isErr) {
  const n = $(sel);
  n.textContent = text;
  n.className = "msg" + (isErr ? " err" : "");
  clearTimeout(flash._t);
  flash._t = setTimeout(() => { n.textContent = ""; }, 6000);
}

/* ---------- records ---------- */
async function loadRecords() {
  const label = $("#rec-run").value;
  const tb = $("#records-table tbody");
  tb.innerHTML = "";
  if (!label) {
    $("#rec-empty").classList.remove("hidden");
    $("#rec-count").textContent = "";
    ALL_RECORDS = [];
    return;
  }
  try {
    const d = await api(`/api/runs/${label}/records?limit=5000`);
    ALL_RECORDS = d.records;
    renderRecords();
    $("#rec-count").textContent = `${d.total} records · ok ${d.ok}`;
  } catch (e) {
    $("#rec-empty").classList.remove("hidden");
    $("#rec-empty").textContent = "no records for this run yet (" + e.message + ")";
  }
}

function renderRecords() {
  const q = $("#rec-search").value.trim().toLowerCase();
  const tb = $("#records-table tbody");
  tb.innerHTML = "";
  let shown = 0;
  for (const r of ALL_RECORDS) {
    if (q) {
      const hay = [r.email, r.name, r.card, r.memberId, r.failure, r.pcid]
        .map(x => String(x ?? "").toLowerCase()).join(" ");
      if (!hay.includes(q)) continue;
    }
    shown++;
    if (shown > 500) break;
    const tr = el("tr");
    tr.append(
      el("td", null, r.name ?? "—"),
      el("td", null, r.email),
      el("td", null, r.memberId ?? "—"),
      el("td", null, r.card ?? "—"),
      el("td", null, r.points != null ? String(r.points) : "—"),
      el("td", null, r.dollars != null ? "$" + r.dollars : "—"),
      el("td", null, r.status ?? "—"),
      el("td", null, r.pcid ? r.pcid.slice(0, 8) + "…" : "—"),
      el("td", r.ok ? null : "muted", r.ok ? "" : (r.failure ?? ""))
    );
    tb.append(tr);
  }
  $("#rec-empty").classList.toggle("hidden", shown > 0);
}

/* ---------- probes ---------- */
async function refreshProbes() {
  let probes = [];
  try { ({ probes } = await api("/api/probes?limit=50")); } catch (e) { return; }
  const tb = $("#probes-table tbody");
  tb.innerHTML = "";
  $("#probes-empty").classList.toggle("hidden", probes.length > 0);
  for (const p of probes) {
    const tr = el("tr");
    tr.append(
      el("td", null, fmtTime(p.started_at)),
      el("td", null, p.mode),
      el("td", null, p.state === "running" ? "⏳ running" : p.state),
      el("td", null, p.verdict ?? "—"),
      p.bucket != null ? el("td", null, `<span class="badge ${p.bucket}">${p.bucket}</span>`) : el("td", null, "—"),
      el("td", null, p.login_status != null ? String(p.login_status) : "—"),
      el("td", null, p.httponly != null ? String(p.httponly) : "—"),
      el("td", null, p.waited != null ? String(p.waited) : "—")
    );
    tb.append(tr);
  }
  $("#probe-current").disabled = probes.some(p => p.mode === "current" && p.state === "running");
  $("#probe-behavioral").disabled = probes.some(p => p.mode === "behavioral" && p.state === "running");
}

async function fireProbe(mode) {
  try {
    await api("/api/probes", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ mode }),
    });
    flash("#probe-msg", `probe '${mode}' started (fresh dummy creds, fresh exit)`);
    setTimeout(refreshProbes, 600);
  } catch (e) { flash("#probe-msg", e.message, true); }
}

/* ---------- watch ---------- */
async function refreshWatch() {
  let w;
  try { w = await api("/api/watch"); } catch (e) { return; }
  $("#watch-status").textContent = w.running
    ? `running · pid ${w.pid ?? "?"} · started ${w.started_at}` :
    (w.started_at ? `finished · exit ${w.exit_code} · ${w.finished_at}` : "idle");
  $("#watch-start").disabled = !!w.running;
  const log = $("#watch-log");
  if (w.log_tail) { log.textContent = w.log_tail; log.classList.remove("hidden"); }
}

async function startWatch() {
  try {
    await api("/api/watch", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({
        interval_s: +$("#w-interval").value || 1500,
        max_rounds: +$("#w-rounds").value || 20,
        per_mode: +$("#w-permode").value || 2,
      }),
    });
    flash("#probe-msg", "baseline watch started");
  } catch (e) { flash("#probe-msg", e.message, true); }
}

/* ---------- modals ---------- */
async function showLog(label) {
  try {
    const text = await api(`/api/runs/${label}/log?lines=300`);
    openModal(`run '${label}' — log (last 300 lines)`, text);
  } catch (e) { openModal("log", "error: " + e.message); }
}

async function showFiles(label) {
  try {
    const { files } = await api(`/api/runs/${label}/files`);
    if (!files.length) { openModal("files", "no output files for this label yet"); return; }
    let html = "<table style='width:100%;font-size:12.5px'><tr><th>file</th><th>size</th><th>modified (UTC)</th><th></th></tr>";
    for (const f of files) {
      const kb = (f.size / 1024).toFixed(1);
      html += `<tr><td><code>${f.name}</code></td><td>${kb} KB</td><td>${fmtTime(f.mtime)}</td>
        <td><a href="/api/runs/${label}/download/${encodeURIComponent(f.name)}" target="_blank">download</a></td></tr>`;
    }
    html += "</table>";
    const m = $("#modal"), b = $("#modal-body");
    openModal(`run '${label}' — output files`, "");
    b.innerHTML = html;
  } catch (e) { openModal("files", "error: " + e.message); }
}

function openModal(title, text) {
  $("#modal-title").textContent = title;
  const b = $("#modal-body");
  b.textContent = text;
  b.style.whiteSpace = "pre-wrap";
  b.style.fontFamily = "inherit";
  $("#modal").classList.remove("hidden");
}
function closeModal() {
  $("#modal").classList.add("hidden");
  const b = $("#modal-body");
  b.style.whiteSpace = "";
  b.style.fontFamily = "";
}

/* ---------- boot ---------- */
$("#run-form").addEventListener("submit", startRun);
$("#rf-solver").addEventListener("change", toggleMock);
$("#rec-run").addEventListener("change", loadRecords);
$("#rec-search").addEventListener("input", renderRecords);
$("#probe-current").addEventListener("click", () => fireProbe("current"));
$("#probe-behavioral").addEventListener("click", () => fireProbe("behavioral"));
$("#watch-start").addEventListener("click", startWatch);
$("#modal-close").addEventListener("click", closeModal);
$("#modal").addEventListener("click", (e) => { if (e.target === $("#modal")) closeModal(); });

async function tick() {
  await Promise.all([
    refreshHealth(), refreshRuns(), refreshProbes(), refreshWatch(),
    (() => { if ($("#rec-run").value) loadRecords(); })(),
  ]);
}

refreshAccounts();
refreshSolvers();
tick();
setInterval(tick, 3000);
