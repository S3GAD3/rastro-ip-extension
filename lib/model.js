// Normaliza las respuestas brutas de todas las fuentes en un único modelo.
// La interfaz, el TXT/HTML, la captura PNG/PDF y el hash salen de aquí, de
// modo que todos los formatos dicen exactamente lo mismo.

import { sameIp, stripPort, embeddedIPv4 } from "./ip.js";
import { SOURCE_KEYS } from "./sources.js";
import { joinDefined, fmtUtc, fmtLocal, plain, VERSION } from "./util.js";

// Heurística de respaldo (si ipapi.is no responde). Coincidencia por palabra
// completa para evitar falsos positivos como "observer" → "server".
const INFRA_KEYWORDS = [
  "amazon", "aws", "google cloud", "microsoft azure", "azure", "digitalocean", "linode", "akamai", "ovh", "hetzner",
  "vultr", "scaleway", "contabo", "cloudflare", "fastly", "oracle cloud", "alibaba", "tencent", "leaseweb", "m247",
  "choopa", "datacamp", "hostinger", "ionos", "strato", "vpn", "proxy", "tor exit", "hosting", "datacenter",
  "data center", "colocation", "servers", "cdn77", "zenlayer", "packethub", "clouvider", "frantech", "buyvm"
];

const yesNo = (b) => (b === true ? "Sí" : b === false ? "No" : "—");
const norm = (s) => String(s || "").normalize("NFD").replace(/[̀-ͯ]/g, "").toLowerCase().trim();
const asnStr = (a) => (a ? `AS${String(a).replace(/^AS/i, "")}` : "");
const fmtDate = (s) => (s ? String(s).slice(0, 10) : "");

function parseEntities(list, depth = 0) {
  if (!Array.isArray(list) || depth > 3) return [];
  return list.flatMap((e) => {
    const card = e.vcardArray?.[1] || [];
    const values = (name) => card.filter((x) => x[0] === name).map((x) => {
      if (name === "adr" && x[1]?.label) return String(x[1].label).replace(/\s*\n\s*/g, ", ");
      return Array.isArray(x[3]) ? x[3].flat().filter(Boolean).join(", ") : x[3];
    }).filter(Boolean);
    const own = { handle: e.handle || "", roles: e.roles || [], names: values("fn"), emails: values("email"), addresses: values("adr"), phones: values("tel") };
    return [own, ...parseEntities(e.entities, depth + 1)];
  });
}

function rdapCidr(r) {
  return (r.cidr0_cidrs || []).map((c) => `${c.v4prefix || c.v6prefix}/${c.length}`).join(", ");
}

export function buildModel(state) {
  const { ip, time, caseRef, eventTime, eventTz, cls } = state;
  const D = state.data || {};
  const g = D.geo || {};
  const x = D.ipapi || {};
  const io = D.ipinfo || {};
  const n = D.network?.data || {};
  const p = D.prefix?.data || {};
  const a = D.abuse?.data || {};
  const d = D.dns || {};
  const r = D.rdap || {};
  const conn = g.connection || {};
  const loc = x.location || {};

  const sources = SOURCE_KEYS.map((k) => state.sources?.[k]).filter(Boolean);
  const okCount = sources.filter((s) => s.ok).length;

  // --- Geolocalización y contraste entre proveedores
  const geoSources = [];
  if (D.geo) geoSources.push({ name: "IPWhois", cc: g.country_code, country: g.country, region: g.region, city: g.city, lat: g.latitude, lon: g.longitude, org: conn.isp || conn.org });
  if (D.ipapi) geoSources.push({ name: "ipapi.is", cc: loc.country_code, country: loc.country, region: loc.state, city: loc.city, lat: loc.latitude, lon: loc.longitude, org: x.company?.name || x.asn?.org });
  if (D.ipinfo && !io.bogon) {
    const [lat, lon] = String(io.loc || "").split(",").map(Number);
    geoSources.push({ name: "IPinfo", cc: io.country, country: io.country, region: io.region, city: io.city, lat, lon, org: String(io.org || "").replace(/^AS\d+\s*/, "") });
  }
  const ccs = [...new Set(geoSources.map((s) => norm(s.cc)).filter(Boolean))];
  const cities = [...new Set(geoSources.map((s) => norm(s.city)).filter(Boolean))];
  const geoAgree = { country: ccs.length <= 1, city: cities.length <= 1, n: geoSources.length };
  const primary = geoSources[0] || {};
  const coords = Number.isFinite(primary.lat) && Number.isFinite(primary.lon) ? `${primary.lat}, ${primary.lon}` : "";
  const location = joinDefined([primary.city, primary.region, primary.country], ", ");

  // --- Red / ASN
  const holders = Object.fromEntries((p.asns || []).map((h) => [String(h.asn), h.holder]));
  let asnList = (n.asns || []).map(String);
  if (!asnList.length && x.asn?.asn) asnList = [String(x.asn.asn)];
  if (!asnList.length && conn.asn) asnList = [String(conn.asn)];
  if (!holders[asnList[0]] && x.asn?.org && String(x.asn.asn) === asnList[0]) holders[asnList[0]] = x.asn.org;
  const asns = asnList.map((asn) => ({ asn, holder: holders[asn] || "" }));
  const asnText = asns.map((o) => (o.holder ? `${asnStr(o.asn)} · ${o.holder}` : asnStr(o.asn))).join(" | ");
  const prefix = n.prefix || x.asn?.route || "";
  const announced = D.prefix ? p.announced : undefined;
  const rir = a.authoritative_rir || x.rir || "";
  const isp = conn.isp || x.company?.name || String(io.org || "").replace(/^AS\d+\s*/, "") || "";
  const org = conn.org || x.asn?.org || r.name || "";
  const domain = conn.domain || x.company?.domain || x.asn?.domain || "";

  // --- RDAP
  const entities = parseEntities(r.entities);
  const registrant = entities.find((e) => e.roles.includes("registrant")) || entities.find((e) => e.roles.includes("administrative")) || null;
  const rdapRange = r.startAddress && r.endAddress ? `${r.startAddress} – ${r.endAddress}` : "";
  const remarks = (r.remarks || []).flatMap((m) => m.description || []).filter(Boolean).join(" ").slice(0, 240);
  const events = Object.fromEntries((r.events || []).map((e) => [e.eventAction, fmtDate(e.eventDate)]));

  // --- DNS
  const ptr = (d.Answer || []).filter((y) => y.type === 12).map((y) => String(y.data).replace(/\.$/, ""));
  const fc = D.fcrdns;
  let fcrdns = "—";
  if (!ptr.length) fcrdns = D.dns ? "No aplicable (sin PTR)" : "—";
  else if (fc) {
    const target = embeddedIPv4(ip) || ip;
    const hit = (fc.checks || []).find((c) => c.addrs.some((ad) => sameIp(ad, target)));
    fcrdns = hit ? `Confirmado: ${hit.name} resuelve a la IP` : "No confirmado: el nombre PTR no resuelve de vuelta a la IP";
  }
  const dnsVia = state.sources?.dns?.via || "";

  // --- Tor (coincidencia exacta; la búsqueda de Onionoo es por prefijo)
  const target = embeddedIPv4(ip) || ip;
  const relays = (D.tor?.relays || []).filter((rl) =>
    (rl.or_addresses || []).some((ad) => sameIp(stripPort(ad), target)) || (rl.exit_addresses || []).some((ad) => sameIp(ad, target)));
  const torExit = relays.some((rl) => (rl.flags || []).includes("Exit") || (rl.exit_addresses || []).some((ad) => sameIp(ad, target)));
  const tor = { checked: !!D.tor, listed: relays.length > 0, exit: torExit, relays };

  // --- Anonimización / infraestructura
  const hay = norm([conn.isp, conn.org, conn.domain, r.name, io.org].filter(Boolean).join(" "));
  const keyword = INFRA_KEYWORDS.find((w) => new RegExp(`(^|[^a-z])${w.replace(/ /g, "\\s")}([^a-z]|$)`).test(hay)) || "";
  const anon = {
    checked: !!D.ipapi,
    vpn: x.is_vpn, proxy: x.is_proxy, tor: x.is_tor || tor.listed, datacenter: x.is_datacenter,
    mobile: x.is_mobile, abuser: x.is_abuser, crawler: x.is_crawler, satellite: x.is_satellite, bogon: x.is_bogon,
    vpnService: x.vpn?.service || "", datacenterName: x.datacenter?.datacenter || "",
    companyType: x.company?.type || "", asnType: x.asn?.type || "",
    abuserScore: x.company?.abuser_score || x.asn?.abuser_score || "",
    anycast: io.anycast === true, keyword
  };

  // --- Tipo de conexión (ipapi.is: company.type / asn.type / is_mobile)
  const TYPE_ES = { isp: "Residencial / ISP", hosting: "Hosting / centro de datos", business: "Empresa (business)", education: "Educación", government: "Administración pública", banking: "Banca" };
  let connType = "";
  if (anon.mobile) connType = "Móvil (wireless)";
  else if (anon.satellite) connType = "Satélite";
  else if (TYPE_ES[anon.companyType]) connType = TYPE_ES[anon.companyType];
  else if (TYPE_ES[anon.asnType]) connType = TYPE_ES[anon.asnType];
  else if (anon.datacenter) connType = TYPE_ES.hosting;
  else if (anon.companyType) connType = anon.companyType;

  // --- Contactos de abuso (RIPEstat + RDAP + ipapi.is), sin duplicados
  const abuseSet = new Map();
  const addMail = (m, src) => { const k = String(m || "").trim().toLowerCase(); if (k && k.includes("@")) abuseSet.set(k, abuseSet.get(k) ? `${abuseSet.get(k)}, ${src}` : src); };
  (a.abuse_contacts || []).forEach((m) => addMail(m, "RIPEstat"));
  entities.filter((e) => e.roles.includes("abuse")).forEach((e) => e.emails.forEach((m) => addMail(m, "RDAP")));
  addMail(x.abuse?.email, "ipapi.is");
  const abuse = [...abuseSet].map(([email, from]) => ({ email, from }));

  // --- Alertas (ordenadas por relevancia operativa)
  const flags = [];
  const add = (level, text) => flags.push({ level, text });
  if (cls.code !== "publica") add(cls.code === "cgnat" ? "alta" : "media", `Rango ${cls.label}: ${cls.note}.${cls.routable ? "" : " No se ha enviado a fuentes externas."}`);
  if (embeddedIPv4(ip)) add("info", `IPv6 con IPv4 mapeada: se ha consultado la IPv4 ${embeddedIPv4(ip)}.`);
  if (tor.listed) add("alta", `Nodo Tor ${tor.exit ? "DE SALIDA" : "(relé)"} visto en los últimos 7 días (${relays.map((rl) => rl.nickname).filter(Boolean).slice(0, 3).join(", ") || "sin nombre"}).`);
  else if (anon.tor) add("alta", "ipapi.is marca la IP como nodo Tor.");
  if (anon.vpn) add("alta", `Salida de VPN${anon.vpnService ? `: ${anon.vpnService}` : ""}.`);
  if (anon.proxy) add("alta", "Marcada como proxy.");
  if (anon.datacenter) add("media", `Centro de datos / alojamiento${anon.datacenterName ? `: ${anon.datacenterName}` : ""}.`);
  if (anon.abuser) add("media", "Con historial de abuso según ipapi.is.");
  if (anon.mobile) add("media", "Red móvil: probable CGNAT, será imprescindible el puerto de origen.");
  if (anon.satellite) add("info", "Conexión por satélite.");
  if (anon.anycast) add("info", "Dirección anycast: la geolocalización no es significativa.");
  if (anon.crawler) add("info", "Rastreador (crawler) conocido.");
  if (geoAgree.n > 1 && !geoAgree.country) add("media", `Las fuentes no coinciden en el país (${geoSources.map((s) => `${s.name}: ${s.cc || "—"}`).join(" · ")}).`);
  else if (geoAgree.n > 1 && !geoAgree.city) add("info", "Las fuentes coinciden en el país pero no en la ciudad.");
  if (!anon.checked && keyword) add("media", `Posible alojamiento/VPN/CDN (coincidencia heurística: «${keyword}»).`);

  // --- Valoración operativa
  const items = [];
  if (location) items.push(`La geolocalización comercial sitúa la IP aproximadamente en **${location}**${geoAgree.n > 1 ? (geoAgree.country ? ` (${geoAgree.n} fuentes coinciden en el país)` : " (las fuentes discrepan)") : ""}; no equivale a la ubicación del usuario.`);
  if (prefix) items.push(`RIPE RIS observa la IP en el prefijo **${prefix}**${asns.length ? `, anunciado por **${asnText}**` : ""}.`);
  else if (announced === false) items.push("El prefijo **no se observa anunciado** en la tabla global de rutas en este momento.");
  if (r.name || registrant) items.push(`El registro RDAP asigna el bloque a **${registrant?.names[0] || r.name}**${r.handle ? ` (${r.handle})` : ""}. El titular del bloque no es necesariamente el abonado que usó la IP.`);
  items.push(ptr.length ? `DNS inverso: **${ptr.join(", ")}**. ${fcrdns.startsWith("Confirmado") ? "Confirmado en sentido directo (FCrDNS)." : "No confirmado en sentido directo."}` : "No existe registro PTR; su ausencia no implica actividad ilícita.");
  if (tor.exit) items.push("La IP es **salida de la red Tor**: la actividad observada no procede del operador de la IP. Verifica con **ExoneraTor** la fecha concreta del hecho.");
  else if (anon.vpn || anon.proxy) items.push("Indicadores de **anonimización (VPN/proxy)**: el titular de la IP es el proveedor del servicio, no el usuario final.");
  else if (anon.datacenter) items.push("La IP pertenece a **infraestructura de alojamiento**: requerir al proveedor el cliente que tenía contratado el recurso en la fecha del hecho.");
  if (abuse.length) items.push(`Contacto de abuso para comunicaciones técnicas o preservación: **${abuse.map((m) => m.email).join(", ")}** (verificar antes de remitir).`);
  const eventTxt = eventTime ? `${fmtLocal(eventTime, eventTz)} / ${fmtUtc(eventTime)}` : "la fecha y hora exacta del hecho (con zona horaria)";
  if (tor.exit) items.push(`El operador de una salida Tor no conserva datos del usuario de origen: orientar la atribución a otros vestigios (cuentas, pagos, metadatos, correlación temporal) usando la fecha del hecho${eventTime ? ` (${fmtUtc(eventTime)})` : ""}.`);
  else items.push(`Para atribución, requerir a **${isp || org || "el operador"}** los datos de asignación aportando IP, ${eventTxt}${anon.mobile || cls.code === "cgnat" ? " y, **imprescindible, el puerto de origen**" : " y, cuando proceda, el puerto de origen"}.`);

  // --- Secciones comunes a todos los formatos
  const sections = [
    { id: "id", title: "IDENTIFICACIÓN DE LA CONSULTA", rows: [
      ["Expediente / ref.", caseRef || "No indicado"],
      ["IP investigada", ip],
      ["Clasificación", `${state.type} ${cls.label} — ${cls.note}`],
      ["Fecha del hecho", eventTime ? `${fmtLocal(eventTime, eventTz)} · ${fmtUtc(eventTime)}` : "No indicada"],
      ["Consulta (UTC)", fmtUtc(time)],
      ["Consulta (local)", fmtLocal(time)],
      ["Fuentes", `${okCount}/${sources.length} obtenidas`]
    ] },
    { id: "geo", title: "GEOLOCALIZACIÓN Y OPERADOR (APROXIMADA)", rows: [
      ["Ubicación estimada", location],
      ["Coordenadas", coords ? `${coords} (aproximadas)` : ""],
      ["Zona horaria", g.timezone?.id || loc.timezone || io.timezone],
      ["ISP", isp], ["Organización", org], ["Dominio operador", domain],
      ["Tipo de conexión", connType],
      ["Contraste", geoSources.length > 1 ? geoSources.map((s) => `${s.name}: ${joinDefined([s.city, s.cc], ", ") || "—"}`).join(" | ") : ""]
    ] },
    { id: "net", title: "RED, ASN Y REGISTRO", rows: [
      ["Prefijo anunciado", prefix ? `${prefix}${announced === false ? " (no anunciado)" : ""}` : (announced === false ? "No anunciado" : "")],
      ["ASN de origen", asnText],
      ["RIR autoritativo", rir ? rir.toUpperCase() : ""],
      ["Nombre de red", r.name], ["Handle", r.handle],
      ["Rango RDAP", rdapRange], ["CIDR RDAP", rdapCidr(r)],
      ["Titular registro", registrant ? joinDefined([registrant.names[0], registrant.handle], " · ") : ""],
      ["Dirección titular", registrant?.addresses[0]],
      ["País del registro", r.country], ["Tipo / estado", joinDefined([r.type, (r.status || []).join(", ")], " · ")],
      ["Alta / modificación", joinDefined([events.registration && `alta ${events.registration}`, events["last changed"] && `modif. ${events["last changed"]}`], " · ")],
      ["Observaciones", remarks]
    ] },
    { id: "dns", title: "DNS", rows: [
      ["PTR", ptr.join(", ") || (D.dns ? "Sin registro PTR" : "")],
      ["FCrDNS", fcrdns === "—" ? "" : fcrdns],
      ["DNSSEC", D.dns ? (d.AD ? "Respuesta validada (AD)" : "No validado / no aplicable") : ""],
      ["Resolutor", dnsVia ? `${dnsVia} DNS-over-HTTPS` : ""]
    ] },
    { id: "anon", title: "ANONIMIZACIÓN E INFRAESTRUCTURA", rows: anon.checked || tor.checked ? [
      ["VPN", anon.checked ? `${yesNo(anon.vpn)}${anon.vpnService ? ` · ${anon.vpnService}` : ""}` : ""],
      ["Proxy", anon.checked ? yesNo(anon.proxy) : ""],
      ["Tor", tor.checked ? (tor.listed ? `Sí · ${tor.exit ? "salida" : "relé"} · ${relays.map((rl) => `${rl.nickname || "?"} (visto ${fmtDate(rl.last_seen)})`).join(", ")}` : "No figura en los últimos 7 días") : (anon.checked ? yesNo(anon.tor) : "")],
      ["Centro de datos", anon.checked ? `${yesNo(anon.datacenter)}${anon.datacenterName ? ` · ${anon.datacenterName}` : ""}` : ""],
      ["Red móvil", anon.checked ? yesNo(anon.mobile) : ""],
      ["Historial de abuso", anon.checked ? `${yesNo(anon.abuser)}${anon.abuserScore ? ` · puntuación ${anon.abuserScore}` : ""}` : ""],
      ["Anycast", D.ipinfo ? yesNo(anon.anycast) : ""]
    ] : [["Resultado", "Fuentes de anonimización no disponibles"]] },
    { id: "abuse", title: "CONTACTOS DE ABUSO", rows: abuse.length ? abuse.map((m, i) => [`Contacto ${i + 1}`, `${m.email} (${m.from})`]) : [["Resultado", "No se ha localizado un contacto específico"]] }
  ].map((s) => ({ ...s, rows: s.rows.filter(([, v]) => v !== undefined && v !== null && String(v).trim() !== "") }));

  return {
    version: VERSION, ip, type: state.type, cls, time, caseRef, eventTime, eventTz,
    location, coords, isp, org, domain, asns, asnText, prefix, announced, rir,
    rdap: { name: r.name, handle: r.handle, range: rdapRange, country: r.country, url: state.sources?.rdap?.url || "", events, remarks },
    entities, registrant, ptr, fcrdns, dnssec: !!d.AD, tor, anon, connType, abuse, geoSources, geoAgree,
    flags, items, sections, sources, okCount
  };
}

// Texto canónico del informe. Su SHA-256 es el hash de integridad.
export function buildText(m) {
  const L = [];
  L.push(`RASTRO IP v${m.version} — INFORME DE APOYO A LA INVESTIGACIÓN`, "=".repeat(60));
  for (const s of m.sections) {
    L.push("", s.title, "-".repeat(s.title.length));
    for (const [k, v] of s.rows) L.push(`${k}: ${v}`);
  }
  if (m.flags.length) { L.push("", "ALERTAS", "-------"); m.flags.forEach((f) => L.push(`[${f.level.toUpperCase()}] ${f.text}`)); }
  L.push("", "VALORACIÓN OPERATIVA (ORIENTATIVA)", "---------------------------------");
  m.items.forEach((t) => L.push(`- ${plain(t)}`));
  L.push("", "FUENTES CONSULTADAS", "-------------------");
  m.sources.forEach((s) => L.push(`- ${s.name} (${s.desc}): ${s.skipped ? "omitida" : s.ok ? "obtenida" : "fallo"}${s.ms ? ` · ${s.ms} ms` : ""}${s.error ? ` · ${s.error}` : ""}${s.url ? ` · ${s.url}` : ""}`));
  L.push("", "LÍMITES", "-------",
    "La geolocalización por IP es aproximada. Una IP no identifica por sí sola a una persona, un domicilio ni un dispositivo. Puede corresponder a VPN, proxy, CDN, CGNAT, alojamiento, red móvil o infraestructura compartida. Para atribución deben solicitarse al operador los registros de asignación con IP, fecha, hora exacta, zona horaria y, cuando proceda, puerto de origen.",
    "", "Generado con RASTRO IP · Creado por S3GAD3");
  return L.join("\n");
}
