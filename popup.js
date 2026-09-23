"use strict";

const $ = (id) => document.getElementById(id);
const state = { ip: "", type: "", time: "", caseRef: "", data: {}, sources: [], warnings: [], hash: "" };

const SOURCE_LABELS = {
  geo: ["IPWhois", "Geolocalización y operador"],
  network: ["RIPEstat", "Prefijo y ASN observados"],
  abuse: ["RIPEstat", "Contactos de abuso"],
  dns: ["Google DoH", "Registro PTR y DNSSEC"],
  rdap: ["RDAP", "Registro de recursos de Internet"]
};

// Palabras clave orientativas para detectar nube pública / VPN / proxy / CDN.
// Es una heurística sobre texto de ISP, organización y dominio: nunca es
// prueba de nada por sí sola, solo evita que el analista dé por hecho que
// una IP corresponde a la residencia de un usuario final.
const INFRA_KEYWORDS = [
  "amazon", "aws", "google cloud", "google llc", "microsoft azure", "microsoft corporation",
  "digitalocean", "linode", "akamai", "ovh", "hetzner", "vultr", "scaleway", "contabo",
  "cloudflare", "fastly", "oracle cloud", "alibaba", "tencent", "leaseweb", "m247",
  "vpn", "proxy", "tor exit", "hosting", "datacenter", "data center", "colocation", "server"
];

const HISTORY_KEY = "history";
const HISTORY_LIMIT = 50;

document.addEventListener("DOMContentLoaded", async () => {
  bindEvents();
  const saved = await chrome.storage.local.get(["lastIp", "lastCaseRef", "pendingQuery"]);
  if (saved.lastCaseRef) $("caseRefInput").value = saved.lastCaseRef;

  if (saved.pendingQuery) {
    // Llega desde el menú contextual (clic derecho → "Analizar en RASTRO IP").
    await chrome.storage.local.remove("pendingQuery");
    chrome.action?.setBadgeText?.({ text: "" });
    $("ipInput").value = saved.pendingQuery;
    analyze(saved.pendingQuery);
    return;
  }
  if (saved.lastIp) $("ipInput").value = saved.lastIp;
  $("ipInput").focus();
  renderHistory();
});

function bindEvents() {
  $("searchForm").addEventListener("submit", (e) => { e.preventDefault(); analyze($("ipInput").value); });
  $("pasteBtn").addEventListener("click", async () => {
    try {
      const text = await navigator.clipboard.readText();
      $("ipInput").value = text.trim();
      analyze(text);
    } catch { showError("No se pudo leer el portapapeles. Pega la IP manualmente con Ctrl+V."); }
  });
  document.querySelectorAll(".tab").forEach((button) => button.addEventListener("click", () => openTab(button.dataset.tab)));
  $("newBtn").addEventListener("click", reset);
  $("copyBtn").addEventListener("click", copySummary);
  $("txtBtn").addEventListener("click", () => downloadReport("txt"));
  $("htmlBtn").addEventListener("click", () => downloadReport("html"));
  $("pdfBtn").addEventListener("click", openPrintableReport);
  $("clearHistoryBtn").addEventListener("click", clearHistory);
  $("openAllPivotsBtn").addEventListener("click", openAllPivots);
  $("retryBtn").addEventListener("click", retryFailedSources);
}

function extractIp(raw) {
  const original = String(raw || "").trim();
  try {
    if (/^https?:\/\//i.test(original)) {
      const host = new URL(original).hostname.replace(/^\[|\]$/g, "");
      if (isIPv4(host) || isIPv6(host)) return host;
    }
  } catch { /* Continúa con extracción tolerante. */ }
  const bracketed = original.match(/^\[([0-9a-fA-F:.]+)\](?::\d+)?$/);
  if (bracketed && isIPv6(bracketed[1])) return bracketed[1];
  let value = original.replace(/^https?:\/\//i, "");
  value = value.replace(/^\[|\]$/g, "").split(/[\s/?#]/)[0];
  if (/^\d{1,3}(?:\.\d{1,3}){3}:\d+$/.test(value)) value = value.split(":")[0];
  if (isIPv4(value) || isIPv6(value)) return value;
  const v4 = String(raw || "").match(/(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])/);
  if (v4 && isIPv4(v4[0])) return v4[0];
  const tokens = String(raw || "").match(/[0-9a-fA-F:]{2,}/g) || [];
  return tokens.find(isIPv6) || "";
}

function isIPv4(ip) {
  const p = ip.split(".");
  return p.length === 4 && p.every((x) => /^\d{1,3}$/.test(x) && Number(x) >= 0 && Number(x) <= 255 && String(Number(x)) === x);
}

function isIPv6(ip) {
  if (!ip.includes(":") || /[^0-9a-fA-F:.]/.test(ip)) return false;
  if ((ip.match(/::/g) || []).length > 1) return false;
  const sides = ip.split("::");
  const count = (s) => s ? s.split(":").reduce((n, part) => n + (part.includes(".") && isIPv4(part) ? 2 : /^[0-9a-fA-F]{1,4}$/.test(part) ? 1 : 99), 0) : 0;
  const total = count(sides[0]) + count(sides[1] || "");
  return sides.length === 2 ? total < 8 : total === 8;
}

function ipClass(ip) {
  if (isIPv4(ip)) {
    const [a, b] = ip.split(".").map(Number);
    if (a === 10 || a === 127 || (a === 192 && b === 168) || (a === 172 && b >= 16 && b <= 31)) return "privada/local";
    if (a === 0 || a >= 224 || (a === 169 && b === 254) || (a === 100 && b >= 64 && b <= 127) || (a === 192 && b === 0)) return "especial/no enrutable";
    return "pública";
  }
  const x = ip.toLowerCase();
  if (x === "::1" || x === "::") return "privada/local";
  if (/^f[cd]/.test(x) || /^fe[89ab]/.test(x)) return "privada/local";
  if (/^ff/.test(x) || /^2001:db8/.test(x)) return "especial/no enrutable";
  return "pública";
}

async function analyze(raw) {
  const ip = extractIp(raw);
  hideError();
  if (!ip) return showError("No se ha detectado una dirección IPv4 o IPv6 válida.");
  state.ip = ip;
  state.type = isIPv4(ip) ? "IPv4" : "IPv6";
  state.time = new Date().toISOString();
  state.caseRef = $("caseRefInput").value.trim();
  state.data = {};
  state.sources = [];
  state.warnings = [];
  state.hash = "";
  $("ipInput").value = ip;
  await chrome.storage.local.set({ lastIp: ip, lastCaseRef: state.caseRef });
  $("results").hidden = true;
  $("loading").hidden = false;
  $("loadingText").textContent = "Consultando cinco evidencias técnicas en paralelo…";

  if (ipClass(ip) !== "pública") {
    state.warnings.push(`La dirección pertenece a un rango ${ipClass(ip)}. Las fuentes públicas pueden no devolver información útil.`);
  }

  const calls = [
    fetchJson(`https://ipwho.is/${encodeURIComponent(ip)}?lang=es`, "geo"),
    fetchJson(`https://stat.ripe.net/data/network-info/data.json?resource=${encodeURIComponent(ip)}`, "network"),
    fetchJson(`https://stat.ripe.net/data/abuse-contact-finder/data.json?resource=${encodeURIComponent(ip)}`, "abuse"),
    fetchJson(`https://dns.google/resolve?name=${encodeURIComponent(reverseName(ip))}&type=PTR&do=1`, "dns")
  ];
  const settled = await Promise.all(calls);
  for (const item of settled) {
    state.sources.push(item.source);
    if (item.ok) state.data[item.key] = item.value;
  }
  $("loadingText").textContent = "Localizando el registro RDAP autoritativo…";
  const rir = state.data.abuse?.data?.authoritative_rir;
  const rdap = await fetchJson(rdapUrl(ip, rir), "rdap");
  state.sources.push(rdap.source);
  if (rdap.ok) state.data.rdap = rdap.value;

  state.hash = await sha256Hex(buildText());
  await pushHistory();

  $("loading").hidden = true;
  render();
}

function rdapUrl(ip, rir) {
  const endpoints = {
    arin: "https://rdap.arin.net/registry/ip/",
    ripe: "https://rdap.db.ripe.net/ip/",
    apnic: "https://rdap.apnic.net/ip/",
    lacnic: "https://rdap.lacnic.net/rdap/ip/",
    afrinic: "https://rdap.afrinic.net/rdap/ip/"
  };
  const key = String(rir || "").toLowerCase().replace(/[^a-z]/g, "");
  return `${endpoints[key] || endpoints.arin}${encodeURIComponent(ip)}`;
}

async function fetchJson(url, key) {
  const started = performance.now();
  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), 12000);
  try {
    const response = await fetch(url, { signal: controller.signal, headers: { "Accept": "application/json" } });
    if (!response.ok) throw new Error(`HTTP ${response.status}`);
    const value = await response.json();
    if (key === "geo" && value.success === false) throw new Error(value.message || "respuesta no disponible");
    return { key, ok: true, value, source: { key, ok: true, ms: Math.round(performance.now() - started), url } };
  } catch (error) {
    return { key, ok: false, source: { key, ok: false, ms: Math.round(performance.now() - started), url, error: error.name === "AbortError" ? "tiempo de espera agotado" : error.message } };
  } finally { clearTimeout(timeout); }
}

function reverseName(ip) {
  if (isIPv4(ip)) return `${ip.split(".").reverse().join(".")}.in-addr.arpa`;
  const expanded = expandIPv6(ip).replace(/:/g, "");
  return `${expanded.split("").reverse().join(".")}.ip6.arpa`;
}

// Expande una IPv6 (incluida la forma con IPv4 final, p. ej. "::ffff:1.2.3.4")
// a sus 8 grupos hexadecimales completos.
function expandIPv6(ip) {
  const sides = ip.split("::");
  const expandSide = (side) => {
    if (!side) return [];
    return side.split(":").flatMap((part) => {
      if (part.includes(".") && isIPv4(part)) {
        const bytes = part.split(".").map(Number);
        const hex1 = ((bytes[0] << 8) | bytes[1]).toString(16);
        const hex2 = ((bytes[2] << 8) | bytes[3]).toString(16);
        return [hex1, hex2];
      }
      return [part];
    });
  };
  const left = expandSide(sides[0]);
  const right = expandSide(sides[1]);
  const missing = 8 - left.length - right.length;
  return [...left, ...Array(Math.max(0, missing)).fill("0"), ...right].map((x) => x.padStart(4, "0")).join(":");
}

async function sha256Hex(text) {
  try {
    const buffer = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(text));
    return [...new Uint8Array(buffer)].map((b) => b.toString(16).padStart(2, "0")).join("");
  } catch {
    return "";
  }
}

// Heurística orientativa: nube pública / VPN / proxy / hosting / CDN conocidos.
function detectInfraFlag(g, r) {
  const haystack = [g.connection?.isp, g.connection?.org, g.connection?.domain, r.name]
    .filter(Boolean).join(" ").toLowerCase();
  if (!haystack) return null;
  return INFRA_KEYWORDS.find((word) => haystack.includes(word)) || null;
}

async function pushHistory() {
  const { history = [] } = await chrome.storage.local.get(HISTORY_KEY);
  history.unshift({ ip: state.ip, type: state.type, time: state.time, caseRef: state.caseRef, hash: state.hash });
  await chrome.storage.local.set({ history: history.slice(0, HISTORY_LIMIT) });
}

async function clearHistory() {
  await chrome.storage.local.set({ history: [] });
  renderHistory();
}

async function renderHistory() {
  const { history = [] } = await chrome.storage.local.get(HISTORY_KEY);
  const list = $("historyList");
  if (!list) return;
  list.innerHTML = history.length
    ? history.map((h) => `<div class="history-row"><strong>${esc(h.ip)}</strong><span>${esc(h.type)}${h.caseRef ? ` · Exp. ${esc(h.caseRef)}` : ""}</span><em>${esc(String(h.time).replace("T", " ").replace(".000Z", "Z"))}</em></div>`).join("")
    : '<div class="history-row"><span>Sin consultas registradas en este navegador todavía.</span></div>';
}

function render() {
  const g = state.data.geo || {};
  const n = state.data.network?.data || {};
  const a = state.data.abuse?.data || {};
  const d = state.data.dns || {};
  const r = state.data.rdap || {};
  const conn = g.connection || {};
  const ptr = (d.Answer || []).filter((x) => x.type === 12).map((x) => String(x.data).replace(/\.$/, ""));
  const asns = n.asns || [];
  const entities = parseEntities(r.entities || []);
  const infraFlag = detectInfraFlag(g, r);

  $("caseIp").textContent = state.ip;
  $("caseType").textContent = state.type;
  $("caseTime").textContent = state.time.replace("T", " ").replace(".000Z", "Z");
  $("sourceCount").textContent = `${state.sources.filter((x) => x.ok).length}/${state.sources.length}`;
  $("mLocation").textContent = joinDefined([g.country, g.region, g.city], " · ") || "No disponible";
  $("mCoords").textContent = isFinite(g.latitude) && isFinite(g.longitude) ? `${g.latitude}, ${g.longitude} · aproximadas` : "Coordenadas no disponibles";
  $("mIsp").textContent = conn.isp || conn.org || "No disponible";
  $("mDomain").textContent = conn.domain || "Dominio no informado";
  $("mAsn").textContent = asns.length ? asns.map((x) => `AS${x}`).join(", ") : conn.asn ? `AS${conn.asn}` : "No disponible";
  $("mPrefix").textContent = n.prefix || rangeText(r) || "Prefijo no disponible";
  $("mPtr").textContent = ptr.join(", ") || "Sin registro PTR";
  $("mDnssec").textContent = d.AD ? "Respuesta validada con DNSSEC" : "DNSSEC no validado / no aplicable";

  const infraBox = $("infraFlag");
  if (infraFlag) {
    infraBox.hidden = false;
    infraBox.textContent = `Posible infraestructura de alojamiento, VPN, proxy o CDN (coincidencia heurística: "${infraFlag}"). No atribuir a un usuario final sin más contraste.`;
  } else {
    infraBox.hidden = true;
  }

  const main = [
    ["IP", state.ip], ["Clasificación", `${state.type} ${ipClass(state.ip)}`],
    ["Ubicación estimada", joinDefined([g.city, g.region, g.country], ", ")],
    ["Coordenadas estimadas", isFinite(g.latitude) && isFinite(g.longitude) ? `${g.latitude}, ${g.longitude}` : ""],
    ["Zona horaria", g.timezone?.id], ["ISP", conn.isp], ["Organización", conn.org], ["Dominio del operador", conn.domain],
    ["ASN", asns.length ? asns.map((x) => `AS${x}`).join(", ") : conn.asn ? `AS${conn.asn}` : ""], ["PTR", ptr.join(", ")]
  ];
  fillFacts($("mainFacts"), main);
  fillFacts($("networkFacts"), [
    ["Prefijo anunciado", n.prefix], ["ASN de origen", asns.map((x) => `AS${x}`).join(", ")],
    ["RIR autoritativo", a.authoritative_rir], ["Nombre de red", r.name], ["Handle", r.handle],
    ["Rango RDAP", rangeText(r)], ["País del registro", r.country], ["Tipo RDAP", r.type],
    ["Versión IP", r.ipVersion], ["Estado", (r.status || []).join(", ")]
  ]);
  const contacts = [...new Set(a.abuse_contacts || [])];
  $("abuseContacts").innerHTML = contacts.length ? contacts.map((email) => `<div class="contact"><a href="mailto:${escAttr(email)}">${esc(email)}</a></div>`).join("") : '<div class="contact">No se ha localizado un contacto específico.</div>';
  $("abuseBadge").textContent = contacts.length ? `${contacts.length} CONTACTO${contacts.length > 1 ? "S" : ""}` : "NO DISPONIBLE";
  $("abuseBadge").className = `badge ${contacts.length ? "good" : "warn"}`;

  const events = (r.events || []).map((x) => `${x.eventAction || "evento"}: ${x.eventDate || "—"}`).join(" · ");
  fillFacts($("rdapFacts"), [
    ["Nombre", r.name], ["Handle", r.handle], ["Rango", rangeText(r)], ["País", r.country],
    ["Tipo", r.type], ["Estado", (r.status || []).join(", ")], ["Port 43", r.port43], ["Eventos", events],
    ["Avisos", (r.notices || []).map((x) => x.title).filter(Boolean).join(" · ")]
  ]);
  $("rdapRaw").href = state.sources.find((x) => x.key === "rdap")?.url || rdapUrl(state.ip, a.authoritative_rir);
  $("entities").innerHTML = entities.length ? entities.map(entityHtml).join("") : '<div class="entity"><strong>Sin entidades legibles</strong><span>Consulta la respuesta RDAP completa.</span></div>';

  renderAssessment({ g, n, r, ptr, contacts, infraFlag });
  renderPivots();
  renderSources();
  renderWarnings();
  renderHistory();
  $("results").hidden = false;
  openTab("summary");
}

function parseEntities(list, depth = 0) {
  if (depth > 3) return [];
  return list.flatMap((entity) => {
    const card = entity.vcardArray?.[1] || [];
    const values = (name) => card.filter((x) => x[0] === name).map((x) => Array.isArray(x[3]) ? x[3].filter(Boolean).join(", ") : x[3]).filter(Boolean);
    const own = { handle: entity.handle || "", roles: entity.roles || [], names: values("fn"), emails: values("email"), addresses: values("adr") };
    return [own, ...parseEntities(entity.entities || [], depth + 1)];
  });
}

function entityHtml(e) {
  const title = e.names[0] || e.handle || "Entidad sin nombre";
  const meta = [e.roles.join(", "), e.handle, e.addresses.join(" · ")].filter(Boolean).join(" · ");
  const mails = e.emails.map((x) => `<a href="mailto:${escAttr(x)}">${esc(x)}</a>`).join(" · ");
  return `<div class="entity"><strong>${esc(title)}</strong><span>${esc(meta || "Rol no indicado")}</span>${mails ? `<span>${mails}</span>` : ""}</div>`;
}

function renderAssessment({ g, n, r, ptr, contacts, infraFlag }) {
  const items = [];
  const location = joinDefined([g.city, g.region, g.country], ", ");
  if (location) items.push(`La geolocalización comercial sitúa la IP aproximadamente en <strong>${esc(location)}</strong>; no equivale a la ubicación del usuario.`);
  if (n.prefix) items.push(`RIPE RIS observa la IP dentro del prefijo <strong>${esc(n.prefix)}</strong>${n.asns?.length ? `, anunciado por <strong>${n.asns.map((x) => `AS${x}`).join(", ")}</strong>` : ""}.`);
  if (r.name || r.handle) items.push(`El registro RDAP asocia el rango a <strong>${esc(r.name || r.handle)}</strong>. Debe distinguirse el titular del bloque del abonado que usó la IP.`);
  items.push(ptr.length ? `Existe DNS inverso: <strong>${esc(ptr.join(", "))}</strong>. Puede aportar contexto sobre proveedor o función del host.` : "No se ha observado registro PTR; su ausencia no implica actividad maliciosa.");
  if (contacts.length) items.push(`Se han obtenido ${contacts.length} contacto(s) de abuso para comunicaciones técnicas o preservación, previa verificación.`);
  if (infraFlag) items.push(`Coincidencia heurística con infraestructura de alojamiento/VPN/proxy/CDN ("${esc(infraFlag)}"). Refuerza la necesidad de solicitar logs de conexión al proveedor antes de cualquier atribución.`);
  items.push("Para atribución, solicita al proveedor los datos de asignación aportando IP, fecha, hora exacta, zona horaria y, cuando proceda, puerto de origen.");
  $("assessment").innerHTML = `<ul><li>${items.join("</li><li>")}</li></ul>`;
}

function renderPivots() {
  const ip = encodeURIComponent(state.ip);
  const pivots = [
    ["VirusTotal", "Detecciones y relaciones", `https://www.virustotal.com/gui/ip-address/${ip}`],
    ["AbuseIPDB", "Reportes comunitarios", `https://www.abuseipdb.com/check/${ip}`],
    ["Shodan", "Servicios expuestos", `https://www.shodan.io/host/${ip}`],
    ["Censys", "Hosts y certificados", `https://search.censys.io/hosts/${ip}`],
    ["GreyNoise", "Ruido de Internet", `https://viz.greynoise.io/ip/${ip}`],
    ["Cisco Talos", "Reputación de red", `https://talosintelligence.com/reputation_center/lookup?search=${ip}`],
    ["RIPEstat", "Rutas y registros", `https://stat.ripe.net/${ip}`],
    ["BGP Toolkit", "Prefijos y ASN", `https://bgp.he.net/ip/${ip}`],
    ["IPinfo", "Contraste de geolocalización", `https://ipinfo.io/${ip}`],
    ["URLScan", "Búsqueda histórica", `https://urlscan.io/search/#ip:${ip}`],
    ["Spamhaus", "Listas de bloqueo (spam/malware)", `https://check.spamhaus.org/results/?query=${ip}`],
    ["IPQualityScore", "Score de fraude/proxy/VPN", `https://www.ipqualityscore.com/free-ip-lookup-proxy-vpn-test/lookup/${ip}`],
    ["Team Cymru IP-ASN", "Origen y ruta del ASN", `https://asn.cymru.com/cgi-bin/whois.cgi?asn=${ip}`],
    ["Shadowserver", "Reporte para fuerzas de seguridad", "https://www.shadowserver.org/what-we-do/network-reporting/get-reports/"],
    ["IPcost", "Contraste de geolocalización, ISP y detección VPN/proxy/hosting", "https://ipcost.com/ip-lookup"]
  ];
  state.pivotUrls = pivots.map(([, , url]) => url);
  $("pivotGrid").innerHTML = pivots.map(([name, desc, url]) => `<a class="pivot" href="${url}" target="_blank" rel="noreferrer"><strong>${esc(name)} ↗</strong><span>${esc(desc)}</span></a>`).join("");
}

// Reintenta únicamente las fuentes que fallaron (fallo de red puntual, timeout,
// límite de peticiones...) sin repetir toda la consulta ni tocar el historial.
async function retryFailedSources() {
  const failed = state.sources.filter((s) => !s.ok);
  if (!failed.length || !state.ip) return;
  $("loading").hidden = false;
  $("loadingText").textContent = "Reintentando fuentes fallidas…";
  for (const s of failed) {
    const result = await fetchJson(s.url, s.key);
    const idx = state.sources.findIndex((x) => x === s);
    if (idx !== -1) state.sources[idx] = result.source;
    if (result.ok) state.data[result.key] = result.value;
  }
  state.hash = await sha256Hex(buildText());
  $("loading").hidden = true;
  render();
}

function openAllPivots() {
  if (!state.pivotUrls?.length) return;
  state.pivotUrls.forEach((url) => window.open(url, "_blank", "noopener"));
}

function renderSources() {
  $("sourceList").innerHTML = state.sources.map((s) => {
    const label = SOURCE_LABELS[s.key] || [s.key, ""];
    return `<div class="source"><strong>${esc(label[0])}</strong><span>${esc(label[1])} · ${s.ms} ms${s.error ? ` · ${esc(s.error)}` : ""}</span><em class="${s.ok ? "ok" : "fail"}">${s.ok ? "OBTENIDA" : "FALLO"}</em></div>`;
  }).join("");
  $("reportHash").textContent = state.hash ? `SHA-256: ${state.hash}` : "SHA-256: no disponible";
}

function renderWarnings() {
  const failed = state.sources.filter((x) => !x.ok);
  const messages = [...state.warnings];
  if (failed.length) messages.push(`${failed.length} fuente(s) no respondieron. El informe conserva los datos obtenidos y señala cada fallo en “Fuentes”.`);
  $("warnings").innerHTML = messages.map((x) => `<div class="warning">${esc(x)}</div>`).join("");
}

function fillFacts(node, rows) {
  const filtered = rows.filter(([, value]) => value !== undefined && value !== null && String(value).trim() !== "");
  node.innerHTML = filtered.length ? filtered.map(([k, v]) => `<dt>${esc(k)}</dt><dd>${esc(String(v))}</dd>`).join("") : "<dt>Resultado</dt><dd>No disponible</dd>";
}

function openTab(name) {
  document.querySelectorAll(".tab").forEach((x) => x.classList.toggle("active", x.dataset.tab === name));
  document.querySelectorAll(".tab-panel").forEach((x) => x.classList.toggle("active", x.id === `tab-${name}`));
}

function buildText() {
  const g = state.data.geo || {}, n = state.data.network?.data || {}, a = state.data.abuse?.data || {}, r = state.data.rdap || {}, d = state.data.dns || {};
  const ptr = (d.Answer || []).filter((x) => x.type === 12).map((x) => String(x.data).replace(/\.$/, ""));
  const lines = [
    "RASTRO · IP — INFORME DE APOYO A LA INVESTIGACIÓN", "=",
    `Expediente/referencia: ${state.caseRef || "No indicado"}`,
    `Objetivo: ${state.ip}`, `Tipo: ${state.type} (${ipClass(state.ip)})`, `Consulta UTC: ${state.time}`, "",
    "RESUMEN", `Ubicación aproximada: ${joinDefined([g.city, g.region, g.country], ", ") || "No disponible"}`, `Coordenadas aproximadas: ${isFinite(g.latitude) && isFinite(g.longitude) ? `${g.latitude}, ${g.longitude}` : "No disponibles"}`,
    `ISP: ${g.connection?.isp || "No disponible"}`, `Organización: ${g.connection?.org || r.name || "No disponible"}`, `ASN: ${(n.asns || []).map((x) => `AS${x}`).join(", ") || g.connection?.asn || "No disponible"}`, `Prefijo: ${n.prefix || "No disponible"}`, `PTR: ${ptr.join(", ") || "No disponible"}`,
    `Rango RDAP: ${rangeText(r) || "No disponible"}`, `Contactos de abuso: ${(a.abuse_contacts || []).join(", ") || "No disponibles"}`, "",
    "FUENTES", ...state.sources.map((s) => `- ${SOURCE_LABELS[s.key]?.[0] || s.key}: ${s.ok ? "obtenida" : "fallo"}${s.error ? ` (${s.error})` : ""}`), "",
    "LÍMITES", "La geolocalización es aproximada. Una IP no identifica por sí sola a una persona ni un dispositivo. Para atribución deben solicitarse los registros del proveedor con IP, fecha, hora, zona horaria y, si procede, puerto de origen.", "", "Creado por S3GAD3"
  ];
  return lines.join("\n");
}

async function copySummary() {
  try { await navigator.clipboard.writeText(buildText()); flashButton($("copyBtn"), "COPIADO"); }
  catch { showError("No se pudo copiar el resumen."); }
}

function downloadReport(type) {
  const stamp = state.time.replace(/[:.]/g, "-");
  let content, mime, ext;
  const hashLine = state.hash ? `\n<p style="color:#657687;font-size:11px">SHA-256 del informe (integridad): ${esc(state.hash)}</p>` : "";
  if (type === "html") {
    content = `<!doctype html><html lang="es"><meta charset="utf-8"><title>RASTRO-IP ${esc(state.ip)}</title><style>body{font:14px Segoe UI,Arial;max-width:900px;margin:40px auto;color:#182532}h1{color:#071a33;border-bottom:4px solid #1976c5;padding-bottom:8px}pre{white-space:pre-wrap;background:#f2f5f7;border:1px solid #ccd6df;padding:18px;line-height:1.5}</style><h1>RASTRO · IP</h1><pre>${esc(buildText())}</pre>${hashLine}</html>`;
    mime = "text/html;charset=utf-8"; ext = "html";
  } else { content = buildText() + (state.hash ? `\n\nSHA-256 del informe (integridad): ${state.hash}` : ""); mime = "text/plain;charset=utf-8"; ext = "txt"; }
  const url = URL.createObjectURL(new Blob([content], { type: mime }));
  const a = document.createElement("a"); a.href = url; a.download = `rastro-ip-${state.ip.replace(/:/g, "_")}-${stamp}.${ext}`; a.click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

// No se genera un PDF binario dentro del propio popup (evita añadir
// dependencias externas a una herramienta de seguridad). En su lugar se abre
// una pestaña con el informe formateado para imprimir / "Guardar como PDF".
function openPrintableReport() {
  if (!state.ip) return;
  const html = `<!doctype html><html lang="es"><head><meta charset="utf-8"><title>RASTRO-IP ${esc(state.ip)}</title>
  <style>
    body{font:14px/1.5 "Segoe UI",Arial,sans-serif;max-width:820px;margin:32px auto;color:#182532;padding:0 20px}
    h1{color:#071a33;border-bottom:4px solid #1976c5;padding-bottom:8px}
    pre{white-space:pre-wrap;background:#f6f8fa;border:1px solid #ccd6df;padding:16px;line-height:1.55;font-size:13px}
    .hash{color:#657687;font-size:11px;word-break:break-all;margin-top:10px}
    .printbar{margin:14px 0}
    button{background:#1976c5;color:#fff;border:0;border-radius:3px;padding:9px 16px;font-weight:700;cursor:pointer}
    @media print{.printbar{display:none}}
  </style></head><body>
  <h1>RASTRO · IP — Informe de apoyo a la investigación</h1>
  <div class="printbar"><button onclick="window.print()">IMPRIMIR / GUARDAR COMO PDF</button></div>
  <pre>${esc(buildText())}</pre>
  <p class="hash">SHA-256 del informe (integridad): ${esc(state.hash || "no disponible")}</p>
  </body></html>`;
  const url = URL.createObjectURL(new Blob([html], { type: "text/html;charset=utf-8" }));
  window.open(url, "_blank", "noopener");
  setTimeout(() => URL.revokeObjectURL(url), 30000);
}

function reset() {
  $("results").hidden = true; $("loading").hidden = true; $("ipInput").value = ""; hideError(); $("ipInput").focus();
}

function rangeText(r) { return r.startAddress && r.endAddress ? `${r.startAddress} – ${r.endAddress}` : ""; }
function joinDefined(values, sep) { return values.filter((x) => x !== undefined && x !== null && String(x).trim()).join(sep); }
function esc(value) { return String(value ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[c]); }
function escAttr(value) { return esc(value); }
function showError(message) { $("errorBox").textContent = message; $("errorBox").hidden = false; }
function hideError() { $("errorBox").hidden = true; $("errorBox").textContent = ""; }
function flashButton(button, text) { const before = button.textContent; button.textContent = text; setTimeout(() => button.textContent = before, 1200); }
