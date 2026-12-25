export const VERSION = "0.4.2";

export function esc(value) {
  return String(value ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[c]);
}

// Texto con **negritas** → HTML seguro.
export function richHtml(text) {
  return esc(text).replace(/\*\*(.+?)\*\*/g, "<strong>$1</strong>");
}
export function plain(text) { return String(text ?? "").replace(/\*\*/g, ""); }

export function joinDefined(values, sep) {
  return values.filter((x) => x !== undefined && x !== null && String(x).trim()).join(sep);
}

export async function sha256Hex(data) {
  try {
    const bytes = typeof data === "string" ? new TextEncoder().encode(data) : data;
    const buf = await crypto.subtle.digest("SHA-256", bytes);
    return [...new Uint8Array(buf)].map((b) => b.toString(16).padStart(2, "0")).join("");
  } catch { return ""; }
}

export const localTz = () => Intl.DateTimeFormat().resolvedOptions().timeZone || "local";

// "2026-12-10 21:34:05 UTC"
export function fmtUtc(iso) {
  return iso ? `${iso.slice(0, 19).replace("T", " ")} UTC` : "";
}

// Fecha/hora en la zona del navegador con su desfase, p. ej.
// "10/12/2026 22:34:05 (Europe/Madrid, UTC+01:00)".
export function fmtLocal(iso, tz = localTz()) {
  if (!iso) return "";
  const d = new Date(iso);
  const s = new Intl.DateTimeFormat("es-ES", { timeZone: tz, year: "numeric", month: "2-digit", day: "2-digit", hour: "2-digit", minute: "2-digit", second: "2-digit", hour12: false }).format(d);
  return `${s.replace(",", "")} (${tz}, ${utcOffset(d, tz)})`;
}

export function utcOffset(date, tz = localTz()) {
  const parts = new Intl.DateTimeFormat("en-US", { timeZone: tz, timeZoneName: "longOffset" }).formatToParts(date);
  const name = parts.find((p) => p.type === "timeZoneName")?.value || "GMT";
  return name === "GMT" ? "UTC+00:00" : name.replace("GMT", "UTC");
}

export function fileStamp(iso) { return String(iso).slice(0, 19).replace(/[:T]/g, "-"); }

export function safeName(text) { return String(text).replace(/[^\w.-]+/g, "_").replace(/_+/g, "_").slice(0, 60); }

export function download(blob, filename) {
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url; a.download = filename; document.body.appendChild(a); a.click(); a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 4000);
}
