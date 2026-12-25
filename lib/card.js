// Ficha resumen para atestado: tarjeta apaisada de tamaño fijo que, insertada a
// 16 cm de ancho, ocupa unos 6,5 cm de alto (menos de un cuarto de folio A4).
// Contiene solo lo esencial: objetivo, 9 datos clave, indicadores, fuentes y hash.
//
// spec = {
//   product, accent, navy,            marca ("IP"/"DOMAIN" y colores)
//   targetLabel, target, targetSub,   objetivo investigado
//   caseRef, eventTime, time,         expediente, fecha del hecho y consulta (ISO)
//   fields: [[etiqueta, valor, nivel?]] x9 (nivel: "alta" | "media" | "ok")
//   tags:   [[texto, nivel]]          indicadores (nivel: alta | media | info | ok)
//   sources: "IPWhois, RIPEstat…",  okCount, total, hash, version
// }

import { fmtUtc, fmtLocal } from "./util.js";

export const CARD_W = 720;          // px lógicos
export const CARD_CM = 16;          // ancho de inserción en el documento
const SCALE = 2.5;                  // 1800 px reales → ~286 ppp a 16 cm

const C = {
  ink: "#172033", muted: "#5b6678", line: "#d6dce5", zebra: "#f4f6f9", soft: "#f0f4fb", cyan: "#18e0f0", white: "#fff",
  alta: ["#b42318", "#fdecea"], media: ["#8a5300", "#fff3dc"], info: ["#0b5394", "#e8f1fb"], ok: ["#1d6b3a", "#e0f2e7"]
};
const F = {
  brand: (s) => `800 ${s}px Montserrat, "Segoe UI", Arial, sans-serif`,
  head: (s) => `700 ${s}px Montserrat, "Segoe UI", Arial, sans-serif`,
  body: (s, w = 400) => `${w} ${s}px Inter, "Segoe UI", Arial, sans-serif`,
  mono: (s, w = 400) => `${w} ${s}px "JetBrains Mono", Consolas, monospace`
};

let emblemPromise;
function loadEmblem() {
  emblemPromise ||= new Promise((resolve) => {
    const img = new Image();
    img.onload = () => resolve(img);
    img.onerror = () => resolve(null);
    img.src = "assets/rastro-emblem.png";
  });
  return emblemPromise;
}

async function ensureFonts() {
  if (!document.fonts?.load) return;
  await Promise.all([F.brand(18), F.head(10), F.body(12), F.body(12, 600), F.body(12, 700), F.mono(12), F.mono(12, 700)]
    .map((f) => document.fonts.load(f, "RASTRO áéíóúñ 0123")));
}

function fit(ctx, text, font, maxW) {
  ctx.font = font;
  text = String(text ?? "");
  if (ctx.measureText(text).width <= maxW) return text;
  let t = text;
  while (t.length > 1 && ctx.measureText(`${t}…`).width > maxW) t = t.slice(0, -1);
  return `${t}…`;
}

function txt(ctx, t, x, y, font, color, { align = "left", spacing = 0 } = {}) {
  ctx.font = font;
  if ("letterSpacing" in ctx) ctx.letterSpacing = `${spacing}px`;
  ctx.fillStyle = color; ctx.textAlign = align; ctx.textBaseline = "alphabetic";
  ctx.fillText(t, x, y);
  const w = ctx.measureText(t).width;
  ctx.textAlign = "left";
  if ("letterSpacing" in ctx) ctx.letterSpacing = "0px";
  return w;
}

function round(ctx, x, y, w, h, r, fill, stroke) {
  ctx.beginPath(); ctx.roundRect(x, y, w, h, r);
  if (fill) { ctx.fillStyle = fill; ctx.fill(); }
  if (stroke) { ctx.strokeStyle = stroke; ctx.lineWidth = 1; ctx.stroke(); }
}

export async function renderCard(spec) {
  await ensureFonts();
  const emblem = await loadEmblem();
  const W = CARD_W, P = 16;
  const H = 276; // altura fija: 16 cm × 6,1 cm al insertarla
  const canvas = document.createElement("canvas");
  canvas.width = Math.round(W * SCALE);
  canvas.height = Math.round(H * SCALE);
  const ctx = canvas.getContext("2d");
  ctx.scale(SCALE, SCALE);
  ctx.fillStyle = C.white; ctx.fillRect(0, 0, W, H);

  // Cabecera
  const HH = 42;
  ctx.fillStyle = spec.navy; ctx.fillRect(0, 0, W, HH);
  if (emblem) ctx.drawImage(emblem, P - 6, 4, HH - 8, HH - 8);
  const bx = P - 6 + HH - 8 + 8;
  const w1 = txt(ctx, "RASTRO", bx, 27, F.brand(19), C.white, { spacing: 0.6 });
  const w2 = txt(ctx, spec.product, bx + w1 + 6, 27, F.brand(19), spec.accent, { spacing: 0.6 });
  txt(ctx, "FICHA RESUMEN · APOYO A LA INVESTIGACIÓN", bx + w1 + w2 + 18, 26, F.head(8.5), C.cyan, { spacing: 1 });
  txt(ctx, `Consulta ${fmtUtc(spec.time)}`, W - P, 18, F.body(9, 600), "#c8d3ee", { align: "right" });
  txt(ctx, `RASTRO ${spec.product} v${spec.version}`, W - P, 31, F.body(8.5), "#9fb0d8", { align: "right" });
  ctx.fillStyle = C.cyan; ctx.fillRect(0, HH, W, 3);

  // Objetivo + expediente
  let y = HH + 3 + 9;
  const boxH = 46;
  round(ctx, P, y, W - 2 * P, boxH, 4, C.soft, C.line);
  ctx.fillStyle = spec.navy; ctx.fillRect(P, y, 4, boxH);
  const split = P + (W - 2 * P) * 0.56;
  txt(ctx, spec.targetLabel, P + 13, y + 14, F.body(8, 700), C.muted, { spacing: 0.8 });
  let ts = 20;
  ctx.font = F.mono(ts, 700);
  while (ctx.measureText(spec.target).width > split - P - 26 && ts > 11) { ts--; ctx.font = F.mono(ts, 700); }
  txt(ctx, fit(ctx, spec.target, F.mono(ts, 700), split - P - 26), P + 13, y + 36, F.mono(ts, 700), spec.navy);
  ctx.fillStyle = C.line; ctx.fillRect(split, y + 8, 1, boxH - 16);
  const rw = W - P - split - 24;
  txt(ctx, "EXPEDIENTE", split + 12, y + 14, F.body(8, 700), C.muted, { spacing: 0.8 });
  txt(ctx, fit(ctx, spec.caseRef || "No indicado", F.body(11.5, 700), rw), split + 12, y + 28, F.body(11.5, 700), C.ink);
  const ev = spec.eventTime ? `Hecho: ${fmtLocal(spec.eventTime, spec.eventTz || undefined).replace(/\((?:[^,]+), /, "(")}` : spec.targetSub || "";
  txt(ctx, fit(ctx, ev, F.body(9, 600), rw), split + 12, y + 40, F.body(9, 600), C.muted);
  y += boxH + 8;

  // Rejilla 3×3 de datos clave
  const cols = 3, rows = 3, gw = (W - 2 * P) / cols, gh = 34;
  spec.fields.slice(0, 9).forEach(([label, value, level], i) => {
    const cx = P + (i % cols) * gw, cy = y + Math.floor(i / cols) * gh;
    if (Math.floor(i / cols) % 2 === 0) { ctx.fillStyle = C.zebra; ctx.fillRect(cx, cy, gw, gh); }
    if (i % cols) { ctx.fillStyle = "#e3e8ef"; ctx.fillRect(cx, cy + 5, 1, gh - 10); }
    txt(ctx, label.toUpperCase(), cx + 9, cy + 12, F.body(7.8, 700), C.muted, { spacing: 0.6 });
    const color = level === "alta" ? C.alta[0] : level === "media" ? C.media[0] : level === "ok" ? C.ok[0] : C.ink;
    const font = F.body(11.5, level === "alta" || level === "media" ? 700 : 600);
    txt(ctx, fit(ctx, value || "—", font, gw - 18), cx + 9, cy + 27, font, color);
  });
  y += rows * gh;
  ctx.fillStyle = C.line; ctx.fillRect(P, y, W - 2 * P, 1);
  y += 7;

  // Indicadores
  txt(ctx, "INDICADORES", P, y + 13, F.body(7.8, 700), C.muted, { spacing: 0.6 });
  let x = P + 70;
  const tags = spec.tags.length ? spec.tags : [["Sin indicadores de anonimización o riesgo", "ok"]];
  for (const [t, level] of tags) {
    const [fg, bg] = C[level] || C.info;
    ctx.font = F.body(8.5, 700);
    const label = t.toUpperCase();
    const tw = ctx.measureText(label).width + 12;
    if (x + tw > W - P) break;
    round(ctx, x, y + 3, tw, 15, 3, bg);
    txt(ctx, label, x + 6, y + 13.5, F.body(8.5, 700), fg, { spacing: 0.3 });
    x += tw + 5;
  }
  y += 24;

  // Pie: fuentes + integridad
  const FH = H - y;
  ctx.fillStyle = C.soft; ctx.fillRect(0, y, W, FH);
  ctx.fillStyle = C.line; ctx.fillRect(0, y, W, 1);
  txt(ctx, `FUENTES (${spec.okCount}/${spec.total})`, P, y + 13, F.body(7.8, 700), C.muted, { spacing: 0.6 });
  txt(ctx, fit(ctx, spec.sources, F.body(9), W - 2 * P - 92), P + 92, y + 13, F.body(9), C.ink);
  txt(ctx, "SHA-256", P, y + 26, F.body(7.8, 700), C.muted, { spacing: 0.6 });
  txt(ctx, fit(ctx, spec.hash || "no disponible", F.mono(8.4), W - 2 * P - 92), P + 92, y + 26, F.mono(8.4), spec.navy);
  ctx.fillStyle = spec.navy; ctx.fillRect(0, H - 3, W, 3);

  canvas.dataset.logicalWidth = W;
  canvas.dataset.logicalHeight = H;
  canvas.dataset.cmWidth = CARD_CM;
  return canvas;
}

// ---- PNG con resolución física (chunk pHYs): al insertarla en Word/Writer
// desde archivo aparece directamente a 16 cm de ancho.
const CRC_TABLE = (() => {
  const t = new Uint32Array(256);
  for (let n = 0; n < 256; n++) { let c = n; for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1; t[n] = c >>> 0; }
  return t;
})();
function crc32(bytes) {
  let c = 0xffffffff;
  for (const b of bytes) c = CRC_TABLE[(c ^ b) & 0xff] ^ (c >>> 8);
  return (c ^ 0xffffffff) >>> 0;
}

export async function pngWithPhysicalWidth(blob, pxWidth, cmWidth) {
  const src = new Uint8Array(await blob.arrayBuffer());
  const ppm = Math.round(pxWidth / (cmWidth / 100));
  const chunk = new Uint8Array(21);
  const dv = new DataView(chunk.buffer);
  dv.setUint32(0, 9);
  chunk.set([0x70, 0x48, 0x59, 0x73], 4); // "pHYs"
  dv.setUint32(8, ppm); dv.setUint32(12, ppm); chunk[16] = 1; // unidad: metro
  dv.setUint32(17, crc32(chunk.subarray(4, 17)));
  // Inserta tras IHDR (8 bytes de firma + 25 de IHDR).
  const out = new Uint8Array(src.length + chunk.length);
  out.set(src.subarray(0, 33), 0);
  out.set(chunk, 33);
  out.set(src.subarray(33), 33 + chunk.length);
  return new Blob([out], { type: "image/png" });
}
