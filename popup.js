// RASTRO IP — controlador del popup.
import { extractIp, isIPv4, ipClass } from "./lib/ip.js";
import { collect, SOURCE_KEYS } from "./lib/sources.js";
import { buildModel, buildText } from "./lib/model.js";
import { buildPivots } from "./lib/pivots.js";
import { renderCapture, canvasToBlob } from "./lib/capture.js";
import { renderCard, pngWithPhysicalWidth } from "./lib/card.js";
import { canvasToPdf } from "./lib/pdf.js";
import { VERSION, esc, richHtml, sha256Hex, fmtUtc, fmtLocal, localTz, fileStamp, safeName, download, joinDefined } from "./lib/util.js";

const $ = (id) => document.getElementById(id);
const HISTORY_KEY = "history";
const HISTORY_LIMIT = 200;

const state = { ip: "", type: "", cls: null, time: "", caseRef: "", eventTime: "", eventTz: "", data: {}, sources: {}, model: null, text: "", hash: "", histId: "" };
let controller = null;
let captureCache = { key: "", canvas: null, url: "" };

document.addEventListener("DOMContentLoaded", async () => {
  $("versionTag").textContent = `v${VERSION}`;
  $("tzLabel").textContent = `(${localTz()})`;
  bindEvents();
  const saved = await chrome.storage.local.get(["lastIp", "lastCaseRef", "pendingQuery"]);
  if (saved.lastCaseRef) $("caseRefInput").value = saved.lastCaseRef;
  if (saved.pendingQuery) {
    await chrome.storage.local.remove("pendingQuery");
    chrome.action?.setBadgeText?.({ text: "" });
    $("ipInput").value = saved.pendingQuery;
    analyze(saved.pendingQuery);
    return;
  }
  if (saved.lastIp) $("ipInput").value = saved.lastIp;
  $("ipInput").select();
  renderRecent();
});

function bindEvents() {
  $("searchForm").addEventListener("submit", (e) => { e.preventDefault(); analyze($("ipInput").value); });
  $("pasteBtn").addEventListener("click", async () => {
    try {
      const text = await navigator.clipboard.readText();
      $("ipInput").value = text.trim().slice(0, 500);
      analyze(text);
    } catch { showError("No se pudo leer el portapapeles. Pega la IP con Ctrl+V."); }
  });
  $("cancelBtn").addEventListener("click", () => { controller?.abort(); $("loading").hidden = true; });
  document.querySelectorAll(".tab").forEach((b) => b.addEventListener("click", () => openTab(b.dataset.tab)));
  $("newBtn").addEventListener("click", reset);
  $("copyBtn").addEventListener("click", copyText);
  $("txtBtn").addEventListener("click", () => exportFile("txt"));
  $("htmlBtn").addEventListener("click", () => exportFile("html"));
  $("jsonBtn").addEventListener("click", () => exportFile("json"));
  $("clearHistoryBtn").addEventListener("click", clearHistory);
  $("csvHistoryBtn").addEventListener("click", exportHistoryCsv);
  $("retryBtn").addEventListener("click", retryFailed);
  $("recentAllBtn").addEventListener("click", showHistoryOnly);
  $("pivotGroups").addEventListener("click", onPivotClick);
  for (const id of ["historyList", "recentList"]) $(id).addEventListener("click", onHistoryClick);
  // Captura
  $("captureBtn").addEventListener("click", openCapture);
  $("closeModalBtn").addEventListener("click", closeCapture);
  $("captureModal").addEventListener("click", (e) => { if (e.target.id === "captureModal") closeCapture(); });
  document.addEventListener("keydown", (e) => { if (e.key === "Escape" && !$("captureModal").hidden) closeCapture(); });
  document.querySelectorAll('input[name="capFormat"], input[name="capWidth"], #capAssessment, #capSources, #capAbuse').forEach((el) => el.addEventListener("change", refreshPreview));
  $("copyImgBtn").addEventListener("click", copyImage);
  $("pngBtn").addEventListener("click", () => exportCapture("png"));
  $("pdfBtn").addEventListener("click", () => exportCapture("pdf"));
}

// ---------------------------------------------------------------- análisis
async function analyze(raw) {
  const ip = extractIp(raw);
  hideError();
  if (!ip) return showError("No se ha detectado una dirección IPv4 o IPv6 válida.");
  controller?.abort();
  controller = new AbortController();
  const { signal } = controller;

  Object.assign(state, {
    ip, type: isIPv4(ip) ? "IPv4" : "IPv6", cls: ipClass(ip), time: new Date().toISOString(),
    caseRef: $("caseRefInput").value.trim(), data: {}, sources: {}, model: null, hash: "", histId: crypto.randomUUID()
  });
  const ev = $("eventInput").value;
  state.eventTime = ev ? new Date(ev).toISOString() : "";
  state.eventTz = ev ? localTz() : "";
  invalidateCapture();

  $("ipInput").value = ip;
  chrome.storage.local.set({ lastIp: ip, lastCaseRef: state.caseRef });
  $("results").hidden = true;
  $("recent").hidden = true;
  $("loading").hidden = false;
  setProgress(0, SOURCE_KEYS.length, "");

  const skipReason = state.cls.routable ? "" : "rango no público: no se envía a fuentes externas";
  const res = await collect(ip, { signal, skipReason, onProgress: setProgress });
  if (signal.aborted) return;
  state.data = res.data;
  state.sources = res.sources;
  await finalize(true);
}

function setProgress(done, total, key) {
  $("progressBar").style.width = `${Math.round((done / total) * 100)}%`;
  $("loadingText").textContent = done ? `${done} de ${total} fuentes completadas${key ? ` · última: ${key}` : ""}` : `Lanzando ${total} consultas simultáneas…`;
}

async function finalize(isNew) {
  state.model = buildModel(state);
  state.text = buildText(state.model);
  state.hash = await sha256Hex(state.text);
  await saveHistory(isNew);
  $("loading").hidden = true;
  render();
}

async function retryFailed() {
  const keys = Object.values(state.sources).filter((s) => !s.ok && !s.skipped).map((s) => s.key);
  if (!keys.length || !state.ip) return flash($("retryBtn"), "SIN FALLOS");
  if (keys.includes("dns") && !keys.includes("fcrdns")) keys.push("fcrdns");
  controller?.abort();
  controller = new AbortController();
  $("retryBtn").disabled = true;
  $("loading").hidden = false;
  setProgress(0, keys.length, "");
  const res = await collect(state.ip, { keys, signal: controller.signal, onProgress: setProgress, prevDns: state.data.dns });
  $("retryBtn").disabled = false;
  if (controller.signal.aborted) return;
  Object.assign(state.data, res.data);
  Object.assign(state.sources, res.sources);
  invalidateCapture();
  await finalize(false);
}

// ---------------------------------------------------------------- render
function render() {
  const m = state.model;
  for (const el of [document.querySelector(".casebar"), $("flags"), document.querySelector(".tabs"), document.querySelector(".actions")]) el.hidden = false;
  $("caseIp").textContent = m.ip;
  $("caseIp").title = m.ip;
  $("caseType").textContent = `${m.type} · ${m.cls.label}`;
  $("caseTime").textContent = fmtUtc(m.time);
  $("sourceCount").textContent = `${m.okCount}/${m.sources.length}`;

  $("flags").innerHTML = m.flags.map((f) => `<div class="flag ${f.level}"><b>${f.level.toUpperCase()}</b><span>${esc(f.text)}</span></div>`).join("");

  $("mLocation").textContent = m.location || "No disponible";
  $("mCoords").textContent = m.coords ? `${m.coords} · aproximadas` : "Coordenadas no disponibles";
  $("mIsp").textContent = m.isp || m.org || "No disponible";
  $("mDomain").textContent = m.domain || "Dominio no informado";
  $("mAsn").textContent = m.asns.length ? m.asns.map((a) => `AS${a.asn}${a.holder ? ` · ${a.holder}` : ""}`).join(" | ") : "No disponible";
  $("mPrefix").textContent = m.prefix || m.rdap.range || "Prefijo no disponible";
  $("mPtr").textContent = m.ptr.join(", ") || "Sin registro PTR";
  $("mFcrdns").textContent = m.fcrdns !== "—" ? `FCrDNS: ${m.fcrdns}` : "—";
  for (const id of ["mLocation", "mIsp", "mAsn", "mPtr"]) $(id).title = $(id).textContent;

  $("assessment").innerHTML = `<ul>${m.items.map((t) => `<li>${richHtml(t)}</li>`).join("")}</ul>`;
  const sec = Object.fromEntries(m.sections.map((s) => [s.id, s.rows]));
  fillFacts($("mainFacts"), [...sec.id, ...sec.geo]);
  fillFacts($("networkFacts"), sec.net.filter(([k]) => !/^(Titular|Dirección titular|Observaciones|Alta)/.test(k)));
  fillFacts($("dnsFacts"), sec.dns);
  fillFacts($("anonFacts"), sec.anon);
  fillFacts($("rdapFacts"), sec.net.filter(([k]) => /^(Nombre|Handle|Rango|CIDR|Titular|Dirección|País|Tipo|Alta|Observaciones)/.test(k)));

  $("abuseContacts").innerHTML = m.abuse.length
    ? m.abuse.map((c) => `<div class="contact"><a href="mailto:${esc(c.email)}">${esc(c.email)}</a><small>${esc(c.from)}</small></div>`).join("")
    : '<div class="contact">No se ha localizado un contacto específico.</div>';
  $("abuseBadge").textContent = m.abuse.length ? `${m.abuse.length} CONTACTO${m.abuse.length > 1 ? "S" : ""}` : "NO DISPONIBLE";
  $("abuseBadge").className = `badge ${m.abuse.length ? "good" : "warn"}`;

  $("rdapRaw").href = m.rdap.url || "#";
  $("rdapRaw").hidden = !m.rdap.url;
  $("entities").innerHTML = m.entities.length ? m.entities.map(entityHtml).join("") : '<div class="entity"><strong>Sin entidades legibles</strong><span>Consulta la respuesta RDAP original.</span></div>';

  renderGeoTable(m);
  $("torPanel").hidden = !m.tor.listed;
  $("torRelays").innerHTML = m.tor.relays.map((r) => `<div class="entity"><strong>${esc(r.nickname || "Relé sin nombre")} ${r.running ? "· ACTIVO" : "· inactivo"}</strong><span>Huella: ${esc(r.fingerprint || "—")}</span><span>Flags: ${esc((r.flags || []).join(", ") || "—")} · visto ${esc(String(r.first_seen || "").slice(0, 10))} → ${esc(String(r.last_seen || "").slice(0, 10))}${r.as_name ? ` · ${esc(r.as_name)}` : ""}</span></div>`).join("");

  renderPivots(m);
  renderSources(m);
  renderHistory();
  $("results").hidden = false;
  openTab("summary");
}

function fillFacts(node, rows) {
  const mono = /^(IP|Prefijo|ASN|CIDR|Rango|Handle|PTR|Contraste)/;
  node.innerHTML = rows.length
    ? rows.map(([k, v]) => `<dt>${esc(k)}</dt><dd${mono.test(k) ? ' class="mono"' : ""}>${esc(String(v))}</dd>`).join("")
    : "<dt>Resultado</dt><dd>No disponible</dd>";
}

function entityHtml(e) {
  const title = e.names[0] || e.handle || "Entidad sin nombre";
  const meta = [e.roles.join(", "), e.handle].filter(Boolean).join(" · ");
  const mails = e.emails.map((x) => `<a href="mailto:${esc(x)}">${esc(x)}</a>`).join(" · ");
  return `<div class="entity"><strong>${esc(title)}</strong><span>${esc(meta || "Rol no indicado")}</span>${e.addresses[0] ? `<span>${esc(e.addresses[0])}</span>` : ""}${e.phones[0] ? `<span>Tel.: ${esc(e.phones.join(", "))}</span>` : ""}${mails ? `<span>${mails}</span>` : ""}</div>`;
}

function renderGeoTable(m) {
  const rows = m.geoSources;
  const ccSet = new Set(rows.map((r) => String(r.cc || "").toUpperCase()).filter(Boolean));
  $("geoBadge").textContent = rows.length < 2 ? `${rows.length} FUENTE` : m.geoAgree.country ? (m.geoAgree.city ? "COINCIDEN" : "PAÍS COINCIDE") : "DISCREPAN";
  $("geoBadge").className = `badge ${rows.length < 2 ? "neutral" : m.geoAgree.country ? "good" : "warn"}`;
  $("geoTable").innerHTML = rows.length
    ? `<tr><th>FUENTE</th><th>PAÍS</th><th>REGIÓN</th><th>CIUDAD</th><th>OPERADOR</th></tr>${rows.map((r) => `<tr><td><strong>${esc(r.name)}</strong></td><td class="${ccSet.size > 1 ? "diff" : ""}">${esc(r.cc || "—")}</td><td>${esc(r.region || "—")}</td><td class="${!m.geoAgree.city ? "diff" : ""}">${esc(r.city || "—")}</td><td>${esc(r.org || "—")}</td></tr>`).join("")}`
    : "<tr><td>Sin datos de geolocalización.</td></tr>";
}

function renderPivots(m) {
  state.pivots = buildPivots(m);
  $("pivotGroups").innerHTML = state.pivots.map((g, gi) => `
    <article class="pivot-group">
      <div class="panel-title"><h2>${esc(g.title)}</h2>${g.items.length > 1 ? `<button class="btn ghost small" type="button" data-group="${gi}">ABRIR GRUPO (${g.items.length})</button>` : ""}</div>
      <div class="pivot-grid">${g.items.map((p, pi) => `<button class="pivot" type="button" data-g="${gi}" data-p="${pi}" title="${esc(p.url)}"><strong>${esc(p.name)} ↗${p.manual ? "<em>PEGAR IP</em>" : ""}</strong><span>${esc(p.desc)}</span></button>`).join("")}</div>
    </article>`).join("");
}

// chrome.tabs.create en segundo plano: el popup no se cierra al abrir pivotes.
function onPivotClick(e) {
  const btn = e.target.closest("button");
  if (!btn) return;
  if (btn.dataset.group !== undefined) {
    state.pivots[btn.dataset.group].items.forEach((p) => chrome.tabs.create({ url: p.url, active: false }));
    return flash(btn, "ABIERTOS");
  }
  if (btn.dataset.g !== undefined) {
    const p = state.pivots[btn.dataset.g].items[btn.dataset.p];
    if (p.manual) navigator.clipboard.writeText(state.ip).catch(() => {});
    chrome.tabs.create({ url: p.url, active: !e.ctrlKey && !e.metaKey && e.button === 0 });
  }
}

function renderSources(m) {
  $("sourceList").innerHTML = m.sources.map((s) => {
    const cls = s.skipped ? "skip" : s.ok ? "ok" : "fail";
    const label = s.skipped ? "OMITIDA" : s.ok ? "OBTENIDA" : "FALLO";
    return `<div class="source"><strong>${esc(s.name)}</strong><span>${esc(s.desc)}${s.via ? ` · vía ${esc(s.via)}` : ""}${s.ms ? ` · ${s.ms} ms` : ""}${s.error && !s.ok ? ` · ${esc(s.error)}` : ""}</span><em class="${cls}">${label}</em></div>`;
  }).join("");
  $("reportHash").textContent = state.hash ? `SHA-256 del informe: ${state.hash}` : "SHA-256: no disponible";
  $("retryBtn").hidden = !m.sources.some((s) => !s.ok && !s.skipped);
}

function openTab(name) {
  document.querySelectorAll(".tab").forEach((x) => x.classList.toggle("active", x.dataset.tab === name));
  document.querySelectorAll(".tab-panel").forEach((x) => x.classList.toggle("active", x.id === `tab-${name}`));
}

// ---------------------------------------------------------------- historial
async function getHistory() { return (await chrome.storage.local.get(HISTORY_KEY))[HISTORY_KEY] || []; }

async function saveHistory(isNew) {
  const history = await getHistory();
  const m = state.model;
  const entry = {
    id: state.histId, ip: m.ip, type: m.type, time: m.time, caseRef: m.caseRef, eventTime: m.eventTime,
    hash: state.hash, ok: m.okCount, total: m.sources.length, isp: m.isp || m.org || "",
    tags: m.flags.filter((f) => f.level === "alta").map((f) => (/Tor/.test(f.text) ? "TOR" : /VPN/.test(f.text) ? "VPN" : /proxy/i.test(f.text) ? "PROXY" : /CGNAT/.test(f.text) ? "CGNAT" : "ALERTA")),
    exports: []
  };
  const idx = history.findIndex((h) => h.id === entry.id);
  if (idx >= 0) history[idx] = { ...history[idx], ...entry, exports: history[idx].exports || [] };
  else if (isNew) history.unshift(entry);
  await chrome.storage.local.set({ [HISTORY_KEY]: history.slice(0, HISTORY_LIMIT) });
}

async function addExportToHistory(kind, hash) {
  const history = await getHistory();
  const h = history.find((x) => x.id === state.histId);
  if (!h) return;
  (h.exports ||= []).push({ kind, sha256: hash, time: new Date().toISOString() });
  await chrome.storage.local.set({ [HISTORY_KEY]: history });
}

function historyRow(h, i) {
  const tags = (h.tags || []).map((t) => `<b>${esc(t)}</b>`).join("");
  return `<button class="history-row" type="button" data-i="${i}"><strong>${esc(h.ip)}</strong><span class="tags">${tags}${esc([h.caseRef && `Exp. ${h.caseRef}`, h.isp].filter(Boolean).join(" · ") || h.type)}</span><em>${esc(fmtUtc(h.time))}${h.exports?.length ? ` · ${h.exports.length} export.` : ""}</em></button>`;
}

async function renderHistory() {
  const history = await getHistory();
  state.historyCache = history;
  $("historyList").innerHTML = history.length ? history.map(historyRow).join("") : '<div class="history-empty">Sin consultas registradas en este navegador.</div>';
}

async function renderRecent() {
  const history = await getHistory();
  state.historyCache = history;
  $("recent").hidden = !history.length;
  $("recentList").innerHTML = history.slice(0, 5).map(historyRow).join("");
}

function onHistoryClick(e) {
  const row = e.target.closest(".history-row");
  if (!row) return;
  const h = state.historyCache?.[row.dataset.i];
  if (!h) return;
  $("caseRefInput").value = h.caseRef || "";
  $("eventInput").value = h.eventTime ? toLocalInput(h.eventTime) : "";
  $("ipInput").value = h.ip;
  analyze(h.ip);
}

function toLocalInput(iso) {
  const d = new Date(iso);
  const p = (n) => String(n).padStart(2, "0");
  return `${d.getFullYear()}-${p(d.getMonth() + 1)}-${p(d.getDate())}T${p(d.getHours())}:${p(d.getMinutes())}:${p(d.getSeconds())}`;
}

async function showHistoryOnly() {
  // Permite consultar el historial antes de lanzar ninguna búsqueda.
  await renderHistory();
  $("recent").hidden = true;
  $("results").hidden = false;
  document.querySelector(".casebar").hidden = !state.model;
  $("flags").hidden = !state.model;
  document.querySelector(".tabs").hidden = !state.model;
  document.querySelector(".actions").hidden = !state.model;
  openTab("history");
}

async function clearHistory() {
  if ($("clearHistoryBtn").dataset.confirm !== "1") {
    $("clearHistoryBtn").dataset.confirm = "1";
    $("clearHistoryBtn").textContent = "¿CONFIRMAR BORRADO?";
    setTimeout(() => { $("clearHistoryBtn").dataset.confirm = ""; $("clearHistoryBtn").textContent = "BORRAR"; }, 3000);
    return;
  }
  $("clearHistoryBtn").dataset.confirm = "";
  $("clearHistoryBtn").textContent = "BORRAR";
  await chrome.storage.local.set({ [HISTORY_KEY]: [] });
  renderHistory();
}

async function exportHistoryCsv() {
  const history = await getHistory();
  const q = (v) => `"${String(v ?? "").replace(/"/g, '""')}"`;
  const lines = [["consulta_utc", "ip", "tipo", "expediente", "fecha_hecho_utc", "operador", "alertas", "fuentes_ok", "sha256_informe", "exportaciones"].join(";")];
  for (const h of history) {
    lines.push([h.time, h.ip, h.type, h.caseRef, h.eventTime, h.isp, (h.tags || []).join(" "), `${h.ok ?? ""}/${h.total ?? ""}`, h.hash, (h.exports || []).map((x) => `${x.kind}:${x.sha256}`).join(" ")].map(q).join(";"));
  }
  download(new Blob(["﻿" + lines.join("\r\n")], { type: "text/csv;charset=utf-8" }), `RASTRO-IP_historial_${fileStamp(new Date().toISOString())}.csv`);
}

// ---------------------------------------------------------------- exportación texto
function baseName(ext, suffix = "") {
  const ref = state.caseRef ? `_${safeName(state.caseRef)}` : "";
  return `RASTRO-IP_${safeName(state.ip.replace(/:/g, "-"))}${ref}_${fileStamp(state.time)}${suffix}.${ext}`;
}

async function copyText() {
  try {
    await navigator.clipboard.writeText(`${state.text}\n\nSHA-256 del informe: ${state.hash}`);
    flash($("copyBtn"), "COPIADO");
  } catch { showError("No se pudo copiar el texto."); }
}

async function exportFile(kind) {
  if (!state.model) return;
  let blob;
  if (kind === "txt") blob = new Blob([`${state.text}\n\nSHA-256 del informe (integridad): ${state.hash}\n`], { type: "text/plain;charset=utf-8" });
  if (kind === "json") {
    const payload = {
      herramienta: "RASTRO IP", version: VERSION, ip: state.ip, tipo: state.type, clasificacion: state.cls,
      expediente: state.caseRef || null, fecha_hecho_utc: state.eventTime || null, fecha_hecho_zona: state.eventTz || null,
      consulta_utc: state.time, zona_navegador: localTz(), sha256_informe: state.hash,
      fuentes: state.model.sources, respuestas_originales: state.data, informe_texto: state.text
    };
    blob = new Blob([JSON.stringify(payload, null, 2)], { type: "application/json" });
  }
  if (kind === "html") blob = new Blob([buildHtmlReport()], { type: "text/html;charset=utf-8" });
  download(blob, baseName(kind));
  const h = await sha256Hex(new Uint8Array(await blob.arrayBuffer()));
  addExportToHistory(kind.toUpperCase(), h);
  flash($(`${kind}Btn`), "GUARDADO");
}

function buildHtmlReport() {
  const m = state.model;
  const sec = m.sections.map((s) => `<h2>${esc(s.title)}</h2><table>${s.rows.map(([k, v]) => `<tr><th>${esc(k)}</th><td>${esc(String(v))}</td></tr>`).join("")}</table>`).join("");
  const flags = m.flags.length ? `<h2>ALERTAS</h2>${m.flags.map((f) => `<p class="f ${f.level}"><b>${f.level.toUpperCase()}</b> ${esc(f.text)}</p>`).join("")}` : "";
  const src = `<h2>FUENTES CONSULTADAS</h2><table>${m.sources.map((s) => `<tr><th>${esc(s.name)}</th><td>${esc(s.desc)} · ${s.skipped ? "omitida" : s.ok ? "obtenida" : "fallo"}${s.ms ? ` · ${s.ms} ms` : ""}${s.error ? ` · ${esc(s.error)}` : ""}<br><small>${esc(s.url || "")}</small></td></tr>`).join("")}</table>`;
  return `<!doctype html><html lang="es"><head><meta charset="utf-8"><title>RASTRO IP · ${esc(m.ip)}</title><style>
body{font:14px/1.5 "Segoe UI",Arial,sans-serif;max-width:860px;margin:30px auto;color:#172033;padding:0 18px}
header{background:#010d4f;color:#fff;padding:18px 22px;border-bottom:5px solid #18e0f0}
header h1{margin:0;font-size:26px;letter-spacing:1px}header h1 b{color:#22e04a}header p{margin:4px 0 0;color:#18e0f0;font-size:11px;letter-spacing:1.2px;font-weight:700}
h2{font-size:13px;letter-spacing:1px;color:#010d4f;border-left:4px solid #0097b2;padding-left:9px;margin:26px 0 8px}
table{width:100%;border-collapse:collapse}th,td{text-align:left;vertical-align:top;padding:6px 9px;border-bottom:1px solid #e3e8ef}
th{width:28%;font-size:11px;text-transform:uppercase;color:#5b6678;background:#f6f8fb}td{overflow-wrap:anywhere}
.f{padding:7px 10px;border-left:4px solid;margin:5px 0}.alta{background:#fdecea;border-color:#b42318}.media{background:#fff3dc;border-color:#8a5300}.info{background:#e8f1fb;border-color:#0b5394}
li{margin:4px 0}.hash{font-family:Consolas,monospace;font-size:12px;background:#f0f4fb;padding:10px;word-break:break-all}small{color:#5b6678}
</style></head><body><header><h1>RASTRO <b>IP</b></h1><p>INFORME DE APOYO A LA INVESTIGACIÓN · v${esc(m.version)}</p></header>
${sec}${flags}<h2>VALORACIÓN OPERATIVA (ORIENTATIVA)</h2><ul>${m.items.map((t) => `<li>${richHtml(t)}</li>`).join("")}</ul>${src}
<h2>INTEGRIDAD</h2><p class="hash">SHA-256 del informe: ${esc(state.hash)}</p>
<p><small>La geolocalización por IP es aproximada y una IP no identifica por sí sola a una persona. Generado con RASTRO IP el ${esc(fmtLocal(new Date().toISOString()))}. Creado por S3GAD3.</small></p></body></html>`;
}

// ---------------------------------------------------------------- captura atestado
function captureOpts() {
  return {
    format: document.querySelector('input[name="capFormat"]:checked')?.value || "ficha",
    width: document.querySelector('input[name="capWidth"]:checked')?.value || "completo",
    assessment: $("capAssessment").checked, sources: $("capSources").checked, abuse: $("capAbuse").checked
  };
}

function invalidateCapture() {
  if (captureCache.url) URL.revokeObjectURL(captureCache.url);
  captureCache = { key: "", canvas: null, url: "" };
}

async function getCapture() {
  const opts = captureOpts();
  const key = JSON.stringify(opts) + state.hash;
  if (captureCache.key === key && captureCache.canvas) return captureCache.canvas;
  const canvas = opts.format === "ficha" ? await renderCard(cardSpec()) : await renderCapture(state.model, state.hash, opts);
  invalidateCapture();
  captureCache = { key, canvas, url: "" };
  return canvas;
}

async function openCapture() {
  if (!state.model) return;
  $("captureModal").hidden = false;
  await refreshPreview();
}
function closeCapture() { $("captureModal").hidden = true; }

async function refreshPreview() {
  try {
    $("longOpts").hidden = captureOpts().format === "ficha";
    const canvas = await getCapture();
    if (!captureCache.url) captureCache.url = URL.createObjectURL(await canvasToBlob(canvas));
    $("capturePreview").src = captureCache.url;
    const w = canvas.dataset.logicalWidth, h = canvas.dataset.logicalHeight;
    setCaptureStatus(canvas.dataset.cmWidth
      ? `Ficha resumen de ${canvas.dataset.cmWidth} × ${(canvas.dataset.cmWidth * h / w).toFixed(1).replace(".", ",")} cm (menos de ¼ de folio A4). El PNG descargado se inserta directamente a ese tamaño.`
      : `Informe completo de ${canvas.width}×${canvas.height} px (proporción 1:${(h / w).toFixed(1)}). Pégalo a ancho de página.`);
  } catch (err) { setCaptureStatus(`No se pudo generar la captura: ${err.message}`, "err"); }
}

function setCaptureStatus(html, cls = "") {
  $("captureStatus").className = `capture-status ${cls}`;
  $("captureStatus").innerHTML = html;
}

async function copyImage() {
  try {
    // Se pasa una promesa para no perder el gesto del usuario mientras se genera.
    const blobPromise = getCapture().then((c) => canvasToBlob(c));
    await navigator.clipboard.write([new ClipboardItem({ "image/png": blobPromise })]);
    const hash = await sha256Hex(new Uint8Array(await (await blobPromise).arrayBuffer()));
    addExportToHistory("PNG (portapapeles)", hash);
    setCaptureStatus(`Imagen copiada. Pégala con Ctrl+V en el informe. SHA-256 de la imagen: <code>${hash}</code>`, "ok");
    flash($("copyImgBtn"), "COPIADA");
  } catch (err) {
    setCaptureStatus(`El navegador no permitió copiar la imagen (${esc(err.message)}). Usa «Descargar PNG».`, "err");
  }
}

async function exportCapture(kind) {
  const btn = $(`${kind}Btn`);
  btn.disabled = true;
  try {
    const canvas = await getCapture();
    const card = !!canvas.dataset.cmWidth;
    const blob = kind === "png"
      ? (card ? await pngWithPhysicalWidth(await canvasToBlob(canvas), canvas.width, Number(canvas.dataset.cmWidth)) : await canvasToBlob(canvas))
      : await canvasToPdf(canvas, {
        pageWidthPt: card ? Number(canvas.dataset.cmWidth) / 2.54 * 72 : undefined,
        logicalWidth: Number(canvas.dataset.logicalWidth),
        title: `RASTRO IP · ${state.ip}${state.caseRef ? ` · ${state.caseRef}` : ""}`,
        subject: `Informe IP ${state.ip} · consulta ${fmtUtc(state.time)} · SHA-256 informe ${state.hash}`,
        keywords: [state.ip, state.caseRef, "RASTRO IP"].filter(Boolean).join(", "),
        text: `${state.text}\n\nSHA-256 del informe: ${state.hash}`
      });
    const narrow = captureOpts().width === "estrecho";
    download(blob, baseName(kind, card ? "_ficha" : narrow ? "_estrecho" : ""));
    const hash = await sha256Hex(new Uint8Array(await blob.arrayBuffer()));
    addExportToHistory(kind.toUpperCase(), hash);
    setCaptureStatus(`${kind.toUpperCase()} guardado (${Math.round(blob.size / 1024)} KB). SHA-256 del archivo: <code>${hash}</code> — anótalo en la documentación del caso si necesitas acreditar su integridad.`, "ok");
  } catch (err) {
    setCaptureStatus(`No se pudo generar el ${kind.toUpperCase()}: ${esc(err.message)}`, "err");
  } finally { btn.disabled = false; }
}

// Ficha resumen: solo lo esencial para incorporar al atestado.
function cardSpec() {
  const m = state.model;
  const a = m.anon, t = m.tor;
  const yes = (v) => (v ? "alta" : "ok");
  const vpn = !a.checked ? ["VPN / proxy", "No comprobado"] : a.vpn ? ["VPN / proxy", `VPN${a.vpnService ? ` · ${a.vpnService}` : ""}`, "alta"] : a.proxy ? ["VPN / proxy", "Proxy", "alta"] : ["VPN / proxy", "No", "ok"];
  const tor = t.checked ? ["Tor", t.listed ? `Sí · ${t.exit ? "nodo de salida" : "relé"}` : "No", yes(t.listed)] : a.checked ? ["Tor", a.tor ? "Sí" : "No", yes(a.tor)] : ["Tor", "No comprobado"];
  const asn = m.asns[0];
  const fields = [
    ["ISP / operador", m.isp || m.org || "No disponible"],
    ["ASN", asn ? `AS${asn.asn}${asn.holder ? ` · ${asn.holder}` : ""}` : ""],
    ["Tipo de conexión", m.connType || (a.checked ? "No determinado" : "No comprobado"), /Hosting/.test(m.connType) ? "media" : ""],
    vpn, tor,
    ["Ubicación aprox.", joinDefined([m.geoSources[0]?.city, m.geoSources[0]?.country], ", ") || m.location],
    ["Prefijo / rango", m.prefix || m.rdap.range],
    ["Registro (RIR)", joinDefined([m.rir && m.rir.toUpperCase(), m.rdap.name], " · ")],
    ["DNS inverso", m.ptr[0] || (m.sources.find((s) => s.key === "dns")?.ok ? "Sin PTR" : "")]
  ];
  const TAGS = [[/Tor DE SALIDA/, "Tor (salida)", "alta"], [/Nodo Tor|nodo Tor/, "Tor", "alta"], [/VPN/, "VPN", "alta"], [/proxy/i, "Proxy", "alta"],
    [/^Rango CGNAT|CGNAT/, "CGNAT · pedir puerto", "alta"], [/^Rango/, "Rango no público", "media"], [/Red móvil/, "Red móvil · pedir puerto", "media"],
    [/Centro de datos/, "Centro de datos", "media"], [/historial de abuso/, "Historial de abuso", "media"], [/no coinciden en el país/, "Geolocalización discrepante", "media"],
    [/anycast/, "Anycast", "info"], [/satélite/, "Satélite", "info"], [/IPv4 mapeada/, "IPv4 mapeada", "info"]];
  const tags = [];
  for (const f of m.flags) {
    const hit = TAGS.find(([re]) => re.test(f.text));
    if (hit && !tags.some(([x]) => x === hit[1])) tags.push([hit[1], hit[2]]);
  }
  const names = [];
  for (const s of m.sources.filter((x) => x.ok)) {
    const n = s.key === "rdap" ? `RDAP ${m.rir ? m.rir.toUpperCase() : ""}`.trim() : s.via ? `DoH ${s.via}` : s.name;
    if (!names.includes(n)) names.push(n);
  }
  return {
    product: "IP", accent: "#22e04a", navy: "#010d4f", version: m.version,
    targetLabel: "IP INVESTIGADA", target: m.ip, targetSub: `${m.type} ${m.cls.label}`,
    caseRef: m.caseRef, eventTime: m.eventTime, eventTz: m.eventTz, time: m.time,
    fields, tags, sources: names.join(", ") || "Ninguna fuente respondió", okCount: m.okCount, total: m.sources.length, hash: state.hash
  };
}

// ---------------------------------------------------------------- utilidades UI
function reset() {
  controller?.abort();
  $("results").hidden = true; $("loading").hidden = true; $("ipInput").value = ""; hideError();
  $("ipInput").focus();
  renderRecent();
}
function showError(message) { $("errorBox").textContent = message; $("errorBox").hidden = false; }
function hideError() { $("errorBox").hidden = true; $("errorBox").textContent = ""; }
function flash(button, text) {
  const before = button.dataset.label || button.textContent;
  button.dataset.label = before;
  button.textContent = text;
  clearTimeout(button._t);
  button._t = setTimeout(() => { button.textContent = before; }, 1300);
}
