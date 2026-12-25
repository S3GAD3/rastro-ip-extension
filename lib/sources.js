// Fuentes OSINT consultadas automáticamente. Todas sin clave API.
// Todas las peticiones salen en paralelo; solo FCrDNS espera al PTR (y
// arranca en cuanto este llega, sin bloquear al resto).

import { isIPv4, reverseName, cidrContains, embeddedIPv4 } from "./ip.js";

export const SOURCES = {
  geo:     { name: "IPWhois",        desc: "Geolocalización y operador" },
  ipapi:   { name: "ipapi.is",       desc: "VPN / proxy / Tor / centro de datos, ASN y abuso" },
  ipinfo:  { name: "IPinfo",         desc: "Contraste de geolocalización y hostname" },
  network: { name: "RIPEstat",       desc: "Prefijo y ASN observados en RIS" },
  prefix:  { name: "RIPEstat",       desc: "Titular del ASN y estado de anuncio" },
  abuse:   { name: "RIPEstat",       desc: "Contacto de abuso y RIR autoritativo" },
  dns:     { name: "DNS-over-HTTPS", desc: "Registro PTR y DNSSEC" },
  fcrdns:  { name: "DNS-over-HTTPS", desc: "Confirmación directa del PTR (FCrDNS)" },
  tor:     { name: "Tor Onionoo",    desc: "Relé o salida Tor (últimos 7 días)" },
  rdap:    { name: "RDAP",           desc: "Registro del RIR autoritativo (WHOIS estructurado)" }
};
export const SOURCE_KEYS = Object.keys(SOURCES);

const TIMEOUT_MS = 10000;
const BOOTSTRAP_TTL = 7 * 24 * 3600 * 1000;
const enc = encodeURIComponent;
const store = () => globalThis.chrome?.storage?.local;

export async function fetchJson(url, { signal, accept = "application/json", validate, fetchImpl = fetch } = {}) {
  const started = performance.now();
  const ctrl = new AbortController();
  const onAbort = () => ctrl.abort();
  signal?.addEventListener("abort", onAbort, { once: true });
  const timer = setTimeout(() => ctrl.abort("timeout"), TIMEOUT_MS);
  const ms = () => Math.round(performance.now() - started);
  try {
    const res = await fetchImpl(url, { signal: ctrl.signal, headers: { Accept: accept }, credentials: "omit", cache: "no-store" });
    if (res.status === 429) throw new Error("límite de consultas alcanzado (HTTP 429)");
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    const value = await res.json();
    const problem = validate?.(value);
    if (problem) throw new Error(problem);
    return { ok: true, value, ms: ms(), url: res.url || url };
  } catch (err) {
    const aborted = err?.name === "AbortError" || ctrl.signal.aborted;
    const error = signal?.aborted ? "cancelada" : aborted ? "tiempo de espera agotado" : (err?.message || String(err));
    return { ok: false, error, ms: ms(), url };
  } finally {
    clearTimeout(timer);
    signal?.removeEventListener("abort", onAbort);
  }
}

// DoH con conmutación: Google y, si falla, Cloudflare.
const DOH = [
  ["Google", (n, t) => `https://dns.google/resolve?name=${enc(n)}&type=${t}&do=1`],
  ["Cloudflare", (n, t) => `https://cloudflare-dns.com/dns-query?name=${enc(n)}&type=${t}&do=1`]
];
const dohValidate = (v) => (v.Status === 0 || v.Status === 3 ? null : `DNS rcode ${v.Status}`);

async function doh(name, type, opts) {
  let last;
  for (const [provider, url] of DOH) {
    last = await fetchJson(url(name, type), { ...opts, accept: "application/dns-json", validate: dohValidate });
    if (last.ok) { last.via = provider; return last; }
    if (opts.signal?.aborted) break;
  }
  return last;
}

// Bootstrap RDAP de IANA (RFC 9224), cacheado 7 días. Permite ir directo
// al RIR correcto sin esperar a otra fuente.
export async function rdapBase(ip, { signal, fetchImpl = fetch } = {}) {
  const v = isIPv4(ip) ? 4 : 6;
  const key = `rdapBootstrap${v}`;
  let cache = (await store()?.get(key))?.[key];
  if (!cache || Date.now() - cache.ts > BOOTSTRAP_TTL) {
    const r = await fetchJson(`https://data.iana.org/rdap/ipv${v}.json`, { signal, fetchImpl });
    if (r.ok && Array.isArray(r.value?.services)) {
      cache = { ts: Date.now(), services: r.value.services };
      await store()?.set({ [key]: cache });
    }
  }
  if (!cache) return "";
  let best = null, bestLen = -1;
  for (const [cidrs, urls] of cache.services) {
    for (const c of cidrs) {
      const len = Number(c.split("/")[1]);
      if (len > bestLen && cidrContains(c, ip)) { best = urls; bestLen = len; }
    }
  }
  return best ? (best.find((u) => u.startsWith("https://")) || best[0]) : "";
}

async function rdapUrl(ip, opts) {
  const base = await rdapBase(ip, opts);
  return base ? `${base.replace(/\/?$/, "/")}ip/${enc(ip)}` : `https://rdap.org/ip/${enc(ip)}`;
}

function taskTable(q, opts) {
  const ripe = (endpoint) => `https://stat.ripe.net/data/${endpoint}/data.json?resource=${enc(q)}&sourceapp=rastro-ip`;
  return {
    geo: () => fetchJson(`https://ipwho.is/${enc(q)}?lang=es`, { ...opts, validate: (v) => (v.success === false ? v.message || "respuesta no disponible" : null) }),
    ipapi: () => fetchJson(`https://api.ipapi.is/?q=${enc(q)}`, { ...opts, validate: (v) => (v.error ? String(v.error) : null) }),
    ipinfo: () => fetchJson(`https://ipinfo.io/${enc(q)}/json`, { ...opts, validate: (v) => (v.error ? v.error.message || v.error.title || "error" : null) }),
    network: () => fetchJson(ripe("network-info"), opts),
    prefix: () => fetchJson(ripe("prefix-overview"), opts),
    abuse: () => fetchJson(ripe("abuse-contact-finder"), opts),
    dns: () => doh(reverseName(q), "PTR", opts),
    tor: () => fetchJson(`https://onionoo.torproject.org/details?search=${enc(q)}&fields=nickname,fingerprint,or_addresses,exit_addresses,flags,running,first_seen,last_seen,country,as,as_name`, opts),
    rdap: async () => fetchJson(await rdapUrl(q, opts), { ...opts, accept: "application/rdap+json, application/json" })
  };
}

function ptrNames(dnsValue) {
  return (dnsValue?.Answer || []).filter((x) => x.type === 12).map((x) => String(x.data).replace(/\.$/, ""));
}

async function fcrdns(q, dnsValue, opts) {
  const names = ptrNames(dnsValue).slice(0, 3);
  const started = performance.now();
  if (!names.length) return { ok: true, value: { checks: [], note: "sin PTR que confirmar" }, ms: 0, url: "" };
  const type = isIPv4(q) ? "A" : "AAAA";
  const results = await Promise.all(names.map((n) => doh(n, type, opts)));
  const want = type === "A" ? 1 : 28;
  const checks = names.map((name, i) => ({
    name,
    addrs: results[i].ok ? (results[i].value.Answer || []).filter((x) => x.type === want).map((x) => x.data) : [],
    error: results[i].ok ? "" : results[i].error
  }));
  const anyOk = results.some((r) => r.ok);
  return { ok: anyOk, value: { checks, type }, error: anyOk ? "" : results[0].error, ms: Math.round(performance.now() - started), url: results[0].url, via: results.find((r) => r.ok)?.via };
}

// Ejecuta las fuentes indicadas. Devuelve { data, sources } con una entrada
// de trazabilidad por fuente (incluidas las omitidas y las fallidas).
export async function collect(ip, { keys = SOURCE_KEYS, skipReason = "", signal, onProgress, fetchImpl, prevDns } = {}) {
  const q = embeddedIPv4(ip) || ip;
  const opts = { signal, fetchImpl };
  const data = {}, sources = {};
  let done = 0;
  const total = keys.length;
  const tick = (key) => onProgress?.(++done, total, key);
  const record = (key, r) => {
    sources[key] = { key, ...SOURCES[key], ok: r.ok, ms: r.ms, url: r.url, error: r.error || "", via: r.via || "", skipped: !!r.skipped };
    if (r.ok) data[key] = r.value;
    tick(key);
  };

  if (skipReason) {
    keys.forEach((k) => record(k, { ok: false, skipped: true, error: skipReason, ms: 0, url: "" }));
    return { data, sources };
  }

  const tasks = taskTable(q, opts);
  const pending = keys.filter((k) => k !== "fcrdns").map(async (k) => {
    const r = await tasks[k]();
    record(k, r);
    return [k, r];
  });

  if (keys.includes("fcrdns")) {
    const dnsPromise = keys.includes("dns")
      ? pending[keys.filter((k) => k !== "fcrdns").indexOf("dns")].then(([, r]) => r)
      : Promise.resolve(prevDns ? { ok: true, value: prevDns } : { ok: false, error: "PTR no disponible" });
    pending.push(dnsPromise.then(async (dnsRes) => {
      const r = dnsRes.ok ? await fcrdns(q, dnsRes.value, opts) : { ok: false, error: "depende del PTR, que falló", ms: 0, url: "" };
      record("fcrdns", r);
    }));
  }
  await Promise.all(pending);
  return { data, sources };
}
