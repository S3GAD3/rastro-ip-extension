// Utilidades de direcciones IP: validación, extracción tolerante, clasificación
// de rangos (RFC 6890 y relacionados), forma inversa y pertenencia a CIDR.
// Sin dependencias y sin acceso a red: se puede probar con Node.

export function isIPv4(ip) {
  const p = String(ip).split(".");
  return p.length === 4 && p.every((x) => /^\d{1,3}$/.test(x) && Number(x) <= 255 && String(Number(x)) === x);
}

export function isIPv6(ip) {
  ip = String(ip);
  if (!ip.includes(":") || /[^0-9a-fA-F:.]/.test(ip)) return false;
  if ((ip.match(/::/g) || []).length > 1) return false;
  if (/:::/.test(ip)) return false;
  const sides = ip.split("::");
  const count = (s) => {
    if (!s) return 0;
    const parts = s.split(":");
    return parts.reduce((n, part, i) => {
      if (part.includes(".")) return n + (i === parts.length - 1 && isIPv4(part) ? 2 : 99);
      return n + (/^[0-9a-fA-F]{1,4}$/.test(part) ? 1 : 99);
    }, 0);
  };
  // La IPv4 embebida solo puede ir al final de la dirección.
  if (sides.length === 2 && sides[0].includes(".")) return false;
  const total = count(sides[0]) + count(sides[1] || "");
  return sides.length === 2 ? total <= 7 : total === 8;
}

// Deshace la "desactivación" habitual en informes de amenazas:
// 1[.]2[.]3[.]4, 1(.)2(.)3(.)4, 1[dot]2..., hxxp://, [:] en IPv6.
export function refang(text) {
  return String(text || "")
    .replace(/h[xX]{2}p(s?):\/\//g, "http$1://")
    .replace(/\[\.\]|\(\.\)|\{\.\}|\[dot\]|\(dot\)/gi, ".")
    .replace(/\[:\]/g, ":");
}

export function extractIp(raw) {
  const text = refang(raw).trim();
  if (!text) return "";
  try {
    if (/^https?:\/\//i.test(text)) {
      const host = new URL(text).hostname.replace(/^\[|\]$/g, "");
      if (isIPv4(host) || isIPv6(host)) return normalize(host);
    }
  } catch { /* sigue con la extracción tolerante */ }
  const bracketed = text.match(/^\[([0-9a-fA-F:.]+)\](?::\d+)?$/);
  if (bracketed && isIPv6(bracketed[1])) return normalize(bracketed[1]);
  let value = text.replace(/^https?:\/\//i, "").replace(/^\[|\]$/g, "").split(/[\s/?#,;]/)[0];
  if (/^\d{1,3}(?:\.\d{1,3}){3}:\d+$/.test(value)) value = value.split(":")[0];
  value = value.replace(/%[\w.-]+$/, ""); // zona IPv6 (fe80::1%eth0)
  if (isIPv4(value) || isIPv6(value)) return normalize(value);
  const v4 = text.match(/(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])/);
  if (v4 && isIPv4(v4[0])) return v4[0];
  const tokens = text.match(/[0-9a-fA-F:.]{3,}/g) || [];
  const hit = tokens.map((t) => t.replace(/^[.:]+(?!:)|\.+$/g, "")).find(isIPv6);
  return hit ? normalize(hit) : "";
}

function normalize(ip) {
  if (!isIPv6(ip)) return ip;
  const v4 = embeddedIPv4(ip);
  return v4 ? `::ffff:${v4}` : compressIPv6(expandIPv6(ip));
}

// Expande una IPv6 (incluida la forma con IPv4 final, "::ffff:1.2.3.4")
// a sus 8 grupos hexadecimales de 4 dígitos.
export function expandIPv6(ip) {
  const sides = String(ip).toLowerCase().split("::");
  const expandSide = (side) => !side ? [] : side.split(":").flatMap((part) => {
    if (part.includes(".")) {
      const b = part.split(".").map(Number);
      return [((b[0] << 8) | b[1]).toString(16), ((b[2] << 8) | b[3]).toString(16)];
    }
    return [part];
  });
  const left = expandSide(sides[0]);
  const right = expandSide(sides[1]);
  const fill = sides.length === 2 ? Array(Math.max(0, 8 - left.length - right.length)).fill("0") : [];
  return [...left, ...fill, ...right].map((x) => x.padStart(4, "0")).join(":");
}

// Forma canónica RFC 5952 (minúsculas, sin ceros a la izquierda, "::" en el
// tramo de ceros más largo). Es la que usan Onionoo y la mayoría de fuentes.
export function compressIPv6(full) {
  const groups = full.split(":").map((g) => g.replace(/^0+(?=.)/, ""));
  let best = [-1, 0];
  for (let i = 0; i < 8;) {
    if (groups[i] !== "0") { i++; continue; }
    let j = i;
    while (j < 8 && groups[j] === "0") j++;
    if (j - i > best[1] && j - i > 1) best = [i, j - i];
    i = j;
  }
  if (best[0] < 0) return groups.join(":");
  const left = groups.slice(0, best[0]).join(":");
  const right = groups.slice(best[0] + best[1]).join(":");
  return `${left}::${right}`;
}

export function ipToBigInt(ip) {
  if (isIPv4(ip)) return ip.split(".").reduce((n, x) => (n << 8n) + BigInt(Number(x)), 0n);
  return expandIPv6(ip).split(":").reduce((n, g) => (n << 16n) + BigInt(parseInt(g, 16)), 0n);
}

export function cidrContains(cidr, ip) {
  const [base, lenStr] = String(cidr).split("/");
  const v4 = isIPv4(ip);
  if (v4 !== isIPv4(base)) return false;
  const bits = v4 ? 32n : 128n;
  const len = BigInt(lenStr ?? bits);
  const shift = bits - len;
  return (ipToBigInt(base) >> shift) === (ipToBigInt(ip) >> shift);
}

// Rangos especiales. "cgnat" se separa porque obliga a pedir el puerto de
// origen al operador para identificar al abonado.
const SPECIAL_V4 = [
  ["0.0.0.0/8", "especial", "Red «esta red» (RFC 791)"],
  ["10.0.0.0/8", "privada", "Red privada (RFC 1918)"],
  ["100.64.0.0/10", "cgnat", "Espacio compartido CGNAT (RFC 6598)"],
  ["127.0.0.0/8", "privada", "Loopback"],
  ["169.254.0.0/16", "privada", "Enlace local (APIPA)"],
  ["172.16.0.0/12", "privada", "Red privada (RFC 1918)"],
  ["192.0.0.0/24", "especial", "Asignaciones de protocolo IETF"],
  ["192.0.2.0/24", "especial", "Documentación TEST-NET-1"],
  ["192.88.99.0/24", "especial", "Relé 6to4 (obsoleto)"],
  ["192.168.0.0/16", "privada", "Red privada (RFC 1918)"],
  ["198.18.0.0/15", "especial", "Pruebas de rendimiento (RFC 2544)"],
  ["198.51.100.0/24", "especial", "Documentación TEST-NET-2"],
  ["203.0.113.0/24", "especial", "Documentación TEST-NET-3"],
  ["224.0.0.0/4", "especial", "Multidifusión"],
  ["240.0.0.0/4", "especial", "Reservada"]
];
const SPECIAL_V6 = [
  ["::/128", "especial", "Dirección no especificada"],
  ["::1/128", "privada", "Loopback"],
  ["::ffff:0:0/96", "mapeada", "IPv4 mapeada en IPv6"],
  ["64:ff9b::/96", "traduccion", "Traducción NAT64"],
  ["100::/64", "especial", "Descarte (RFC 6666)"],
  ["2001::/32", "traduccion", "Teredo (túnel)"],
  ["2001:db8::/32", "especial", "Documentación"],
  ["2002::/16", "traduccion", "6to4 (túnel)"],
  ["fc00::/7", "privada", "Dirección local única (ULA)"],
  ["fe80::/10", "privada", "Enlace local"],
  ["ff00::/8", "especial", "Multidifusión"]
];

export function ipClass(ip) {
  const table = isIPv4(ip) ? SPECIAL_V4 : SPECIAL_V6;
  const hit = table.find(([cidr]) => cidrContains(cidr, ip));
  if (hit) {
    const [, code, note] = hit;
    const label = { privada: "privada/local", especial: "especial/no enrutable", cgnat: "CGNAT (compartida)", mapeada: "IPv4 mapeada", traduccion: "de traducción/túnel" }[code];
    return { code, label, note, routable: code === "mapeada" || code === "traduccion" };
  }
  return { code: "publica", label: "pública", note: "Espacio público enrutable", routable: true };
}

// Si es ::ffff:a.b.c.d, devuelve la IPv4 real (útil para fuentes que solo
// entienden IPv4 y para no consultar una forma que nadie anuncia).
export function embeddedIPv4(ip) {
  if (!isIPv6(ip) || !cidrContains("::ffff:0:0/96", ip)) return "";
  const g = expandIPv6(ip).split(":");
  const a = parseInt(g[6], 16), b = parseInt(g[7], 16);
  return [a >> 8, a & 255, b >> 8, b & 255].join(".");
}

export function reverseName(ip) {
  if (isIPv4(ip)) return `${ip.split(".").reverse().join(".")}.in-addr.arpa`;
  return `${expandIPv6(ip).replace(/:/g, "").split("").reverse().join(".")}.ip6.arpa`;
}

export function sameIp(a, b) {
  if (!a || !b) return false;
  a = stripPort(a); b = stripPort(b);
  if (isIPv4(a) && isIPv4(b)) return a === b;
  if (isIPv6(a) && isIPv6(b)) return expandIPv6(a) === expandIPv6(b);
  return false;
}

// Normaliza una dirección de Onionoo ("1.2.3.4:9001" o "[2001:db8::1]:443").
export function stripPort(addr) {
  const s = String(addr || "");
  const v6 = s.match(/^\[([^\]]+)\](?::\d+)?$/);
  if (v6) return v6[1];
  const v4 = s.match(/^(\d{1,3}(?:\.\d{1,3}){3})(?::\d+)?$/);
  return v4 ? v4[1] : s;
}
