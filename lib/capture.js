// Ficha alargada para atestado: se dibuja en <canvas> sin dependencias.
// Una sola columna de ancho fijo y alto variable, pensada para pegarse a
// ancho de página en un documento (Word/Writer) o imprimirse.

import { fmtLocal, fmtUtc } from "./util.js";

export const WIDTHS = { completo: 760, estrecho: 560 };

const C = {
  navy: "#010d4f", navy2: "#0a1f6e", ink: "#172033", muted: "#5b6678", line: "#d6dce5", zebra: "#f4f6f9",
  cyan: "#18e0f0", cyanDark: "#0097b2", green: "#22e04a", white: "#ffffff",
  alta: ["#b42318", "#fdecea"], media: ["#8a5300", "#fff3dc"], info: ["#0b5394", "#e8f1fb"],
  ok: ["#1d6b3a", "#e0f2e7"], fail: ["#a12828", "#f9e3e3"], skip: ["#5b6678", "#eceff3"]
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

export async function ensureFonts() {
  if (!document.fonts?.load) return;
  await Promise.all([F.brand(20), F.head(12), F.body(13), F.body(13, 600), F.body(13, 700), F.mono(13), F.mono(13, 700)]
    .map((f) => document.fonts.load(f, "RASTRO IP áéíóúñ 0123")));
}

// Divide texto con **negritas** en líneas que caben en maxW.
function wrapRich(ctx, text, maxW, size, mono = false) {
  const fontOf = (bold) => (mono ? F.mono(size, bold ? 700 : 400) : F.body(size, bold ? 700 : 400));
  const runs = String(text ?? "").split(/(\*\*.+?\*\*)/g).filter(Boolean)
    .map((t) => (t.startsWith("**") ? { t: t.slice(2, -2), b: true } : { t, b: false }));
  const words = [];
  for (const r of runs) for (const w of r.t.split(/(\s+)/).filter((s) => s !== "")) words.push({ t: w, b: r.b });
  const lines = [[]];
  let x = 0;
  const push = (t, b) => {
    ctx.font = fontOf(b);
    const w = ctx.measureText(t).width;
    lines[lines.length - 1].push({ t, b, w, x });
    x += w;
  };
  for (const { t, b } of words) {
    ctx.font = fontOf(b);
    const space = /^\s+$/.test(t);
    const w = ctx.measureText(t).width;
    if (space) { if (x > 0) push(" ", b); continue; }
    if (x + w <= maxW) { push(t, b); continue; }
    if (w <= maxW) { trimLine(lines); lines.push([]); x = 0; push(t, b); continue; }
    // Palabra más larga que la línea (hash, URL, IPv6): corte por caracteres.
    let chunk = "";
    for (const ch of t) {
      const cw = ctx.measureText(chunk + ch).width;
      if (x + cw > maxW && chunk) { push(chunk, b); trimLine(lines); lines.push([]); x = 0; chunk = ch; }
      else chunk += ch;
    }
    if (chunk) push(chunk, b);
  }
  trimLine(lines);
  return { lines: lines.filter((l, i) => l.length || i === 0), fontOf };
}
function trimLine(lines) {
  const l = lines[lines.length - 1];
  while (l.length && l[l.length - 1].t === " ") l.pop();
}

class Painter {
  constructor(ctx, W, paint) { this.ctx = ctx; this.W = W; this.paint = paint; this.y = 0; this.pad = W < 640 ? 22 : 30; }
  rect(x, y, w, h, color) { if (!this.paint) return; this.ctx.fillStyle = color; this.ctx.fillRect(x, y, w, h); }
  round(x, y, w, h, r, color, stroke) {
    if (!this.paint) return;
    const c = this.ctx; c.beginPath(); c.roundRect(x, y, w, h, r);
    if (color) { c.fillStyle = color; c.fill(); }
    if (stroke) { c.strokeStyle = stroke; c.lineWidth = 1; c.stroke(); }
  }
  text(t, x, y, font, color, { align = "left", spacing = 0 } = {}) {
    const c = this.ctx; c.font = font;
    if ("letterSpacing" in c) c.letterSpacing = `${spacing}px`;
    const w = c.measureText(t).width;
    if (this.paint) { c.fillStyle = color; c.textAlign = align; c.textBaseline = "alphabetic"; c.fillText(t, x, y); c.textAlign = "left"; }
    if ("letterSpacing" in c) c.letterSpacing = "0px";
    return w;
  }
  // Párrafo con negritas; devuelve la altura usada.
  rich(text, x, y, maxW, size, color, { lh = 1.45, mono = false, boldColor } = {}) {
    const { lines, fontOf } = wrapRich(this.ctx, text, maxW, size, mono);
    const step = Math.round(size * lh);
    lines.forEach((line, i) => {
      for (const seg of line) this.text(seg.t, x + seg.x, y + size + i * step - Math.round(size * 0.12), fontOf(seg.b), seg.b && boldColor ? boldColor : color);
    });
    return lines.length * step;
  }
  measureRich(text, maxW, size, opts = {}) { const p = this.paint; this.paint = false; const h = this.rich(text, 0, 0, maxW, size, "#000", opts); this.paint = p; return h; }
}

function drawHeader(P, m, emblem) {
  const { W, pad } = P;
  const H = W < 640 ? 96 : 108;
  P.rect(0, 0, W, H, C.navy);
  const es = H - 22;
  if (emblem && P.paint) P.ctx.drawImage(emblem, pad - 6, 11, es, es);
  const tx = pad - 6 + es + 14;
  const big = W < 640 ? 28 : 34;
  const w1 = P.text("RASTRO", tx, 11 + big + 6, F.brand(big), C.white, { spacing: 1 });
  P.text("IP", tx + w1 + 10, 11 + big + 6, F.brand(big), C.green, { spacing: 1 });
  P.text("INFORME DE APOYO A LA INVESTIGACIÓN", tx, 11 + big + 28, F.head(W < 640 ? 9.5 : 11), C.cyan, { spacing: 1.2 });
  P.text(`ANÁLISIS DE DIRECCIÓN IP · v${m.version}`, tx, 11 + big + 44, F.body(W < 640 ? 9 : 10, 600), "#9fb0d8", { spacing: 0.8 });
  P.rect(0, H, W, 5, C.cyan);
  P.y = H + 5;
}

function drawTarget(P, m) {
  const { W, pad } = P;
  const y0 = P.y + 18;
  const inner = W - pad * 2;
  const narrow = W < 640;
  const boxH = narrow ? 112 : 78;
  P.round(pad, y0, inner, boxH, 6, "#f0f4fb", C.line);
  P.rect(pad, y0, 5, boxH, C.navy);
  P.text("IP INVESTIGADA", pad + 18, y0 + 22, F.body(10, 700), C.muted, { spacing: 1 });
  let ipSize = 26;
  P.ctx.font = F.mono(ipSize, 700);
  const maxIpW = narrow ? inner - 36 : inner * 0.58;
  while (P.ctx.measureText(m.ip).width > maxIpW && ipSize > 13) { ipSize--; P.ctx.font = F.mono(ipSize, 700); }
  P.text(m.ip, pad + 18, y0 + 54, F.mono(ipSize, 700), C.navy);
  const rx = narrow ? pad + 18 : pad + inner * 0.64;
  const ry = narrow ? y0 + 80 : y0 + 22;
  P.text("EXPEDIENTE / REFERENCIA", rx, ry, F.body(10, 700), C.muted, { spacing: 1 });
  P.text(fit(P, m.caseRef || "No indicado", F.body(15, 700), inner - (rx - pad) - 16), rx, ry + 22, F.body(15, 700), C.ink);
  if (!narrow) P.text(`${m.type} · ${m.cls.label}`, rx, ry + 42, F.body(11, 600), C.muted);
  P.y = y0 + boxH;
}

function fit(P, text, font, maxW) {
  P.ctx.font = font;
  if (P.ctx.measureText(text).width <= maxW) return text;
  let t = text;
  while (t.length > 1 && P.ctx.measureText(`${t}…`).width > maxW) t = t.slice(0, -1);
  return `${t}…`;
}

function sectionTitle(P, title, badge) {
  const { W, pad } = P;
  P.y += 22;
  P.rect(pad, P.y, 4, 16, C.cyanDark);
  P.text(title, pad + 12, P.y + 13, F.head(12), C.navy, { spacing: 1 });
  if (badge) {
    P.ctx.font = F.body(9, 700);
    const bw = P.ctx.measureText(badge).width + 14;
    P.round(W - pad - bw, P.y, bw, 17, 3, "#e6ebf3");
    P.text(badge, W - pad - bw / 2, P.y + 12, F.body(9, 700), C.muted, { align: "center", spacing: 0.5 });
  }
  P.y += 24;
  P.rect(pad, P.y, W - pad * 2, 1, C.line);
}

function drawRows(P, rows) {
  const { W, pad } = P;
  const inner = W - pad * 2;
  const kw = Math.round(inner * (W < 640 ? 0.33 : 0.27));
  const vx = pad + kw + 12, vw = inner - kw - 22;
  rows.forEach(([k, v], i) => {
    const monoVal = /^(IP investigada|Prefijo|CIDR|Rango|Handle|PTR)/.test(k);
    const kh = P.measureRich(k.toUpperCase(), kw - 18, 10.5, { lh: 1.35 });
    const vh = P.measureRich(String(v), vw, 13, { mono: monoVal, lh: 1.42 });
    const h = Math.max(kh, vh) + 14;
    if (i % 2 === 0) P.rect(pad, P.y, inner, h, C.zebra);
    P.rich(k.toUpperCase(), pad + 10, P.y + 8, kw - 18, 10.5, C.muted, { lh: 1.35 });
    P.rich(String(v), vx, P.y + 6, vw, 13, C.ink, { mono: monoVal, lh: 1.42 });
    P.y += h;
    P.rect(pad, P.y - 1, inner, 1, "#e6eaf0");
  });
}

function drawFlags(P, flags) {
  if (!flags.length) return;
  const { W, pad } = P;
  const inner = W - pad * 2;
  sectionTitle(P, "ALERTAS", `${flags.length}`);
  P.y += 8;
  for (const f of flags) {
    const [fg, bg] = C[f.level] || C.info;
    const tag = f.level.toUpperCase();
    P.ctx.font = F.body(9.5, 700);
    const tw = P.ctx.measureText(tag).width + 14;
    const h = P.measureRich(f.text, inner - tw - 34, 12.5) + 14;
    P.round(pad, P.y, inner, h, 4, bg);
    P.rect(pad, P.y, 4, h, fg);
    P.round(pad + 12, P.y + 8, tw, 17, 3, fg);
    P.text(tag, pad + 12 + tw / 2, P.y + 20, F.body(9.5, 700), C.white, { align: "center", spacing: 0.6 });
    P.rich(f.text, pad + tw + 22, P.y + 6, inner - tw - 34, 12.5, fg);
    P.y += h + 6;
  }
}

function drawAssessment(P, items) {
  const { W, pad } = P;
  sectionTitle(P, "VALORACIÓN OPERATIVA", "ORIENTATIVA");
  P.y += 8;
  const inner = W - pad * 2;
  for (const t of items) {
    if (P.paint) { P.ctx.fillStyle = C.cyanDark; P.ctx.beginPath(); P.ctx.arc(pad + 7, P.y + 10, 3, 0, Math.PI * 2); P.ctx.fill(); }
    P.y += P.rich(t, pad + 20, P.y, inner - 24, 13, C.ink, { boldColor: C.navy }) + 7;
  }
}

function drawSources(P, sources) {
  const { W, pad } = P;
  const inner = W - pad * 2;
  sectionTitle(P, "FUENTES CONSULTADAS", `${sources.filter((s) => s.ok).length}/${sources.length}`);
  sources.forEach((s, i) => {
    const status = s.skipped ? "OMITIDA" : s.ok ? "OBTENIDA" : "FALLO";
    const [fg, bg] = s.skipped ? C.skip : s.ok ? C.ok : C.fail;
    const detail = `${s.desc}${s.via ? ` · vía ${s.via}` : ""}${s.ms ? ` · ${s.ms} ms` : ""}${s.error && !s.ok ? ` · ${s.error}` : ""}`;
    const nameW = W < 640 ? 110 : 130;
    const h = P.measureRich(detail, inner - nameW - 100, 11) + 12;
    if (i % 2 === 0) P.rect(pad, P.y, inner, h, C.zebra);
    P.text(s.name, pad + 10, P.y + 18, F.body(11.5, 700), C.ink);
    P.rich(detail, pad + nameW, P.y + 5, inner - nameW - 100, 11, C.muted);
    P.ctx.font = F.body(9, 700);
    const bw = P.ctx.measureText(status).width + 14;
    P.round(W - pad - bw - 8, P.y + 6, bw, 17, 3, bg);
    P.text(status, W - pad - bw / 2 - 8, P.y + 18, F.body(9, 700), fg, { align: "center", spacing: 0.5 });
    P.y += h;
  });
}

function drawFooter(P, m, hash) {
  const { W, pad } = P;
  const inner = W - pad * 2;
  P.y += 22;
  const hh = P.measureRich(hash || "no disponible", inner - 32, 11.5, { mono: true }) + 40;
  P.round(pad, P.y, inner, hh, 5, "#f0f4fb", C.line);
  P.text("SHA-256 DEL INFORME (INTEGRIDAD DEL CONTENIDO TEXTUAL)", pad + 16, P.y + 20, F.body(9.5, 700), C.muted, { spacing: 0.8 });
  P.rich(hash || "no disponible", pad + 16, P.y + 26, inner - 32, 11.5, C.navy, { mono: true });
  P.y += hh + 14;
  const limits = "La geolocalización por IP es aproximada. Una IP no identifica por sí sola a una persona, un domicilio ni un dispositivo y puede corresponder a VPN, proxy, CDN, CGNAT, alojamiento o red móvil. Para atribución, requerir al operador los registros de asignación con IP, fecha, hora exacta, zona horaria y puerto de origen.";
  P.y += P.rich(limits, pad, P.y, inner, 10.5, C.muted, { lh: 1.45 });
  P.y += 16;
  const H = 46;
  P.rect(0, P.y, W, 3, C.cyan);
  P.rect(0, P.y + 3, W, H, C.navy);
  P.text(`Generado ${fmtLocal(new Date().toISOString())}`, pad, P.y + 22, F.body(10, 600), "#c8d3ee");
  P.text(`Consulta ${fmtUtc(m.time)}`, pad, P.y + 38, F.body(10, 400), "#9fb0d8");
  P.text("RASTRO IP · Creado por S3GAD3", W - pad, P.y + 30, F.head(10.5), C.white, { align: "right", spacing: 0.6 });
  P.y += H + 3;
}

function drawAll(P, m, hash, opts, emblem) {
  drawHeader(P, m, emblem);
  drawTarget(P, m);
  drawFlags(P, m.flags);
  for (const s of m.sections) {
    if (s.id === "abuse" && !opts.abuse) continue;
    sectionTitle(P, s.title);
    drawRows(P, s.id === "id" ? s.rows.filter(([k]) => !/^(IP investigada|Expediente)/.test(k)) : s.rows);
  }
  if (opts.assessment) drawAssessment(P, m.items);
  if (opts.sources) drawSources(P, m.sources);
  drawFooter(P, m, hash);
}

// Devuelve un <canvas> con la ficha completa.
export async function renderCapture(m, hash, { width = "completo", scale = 2.5, assessment = true, sources = true, abuse = true } = {}) {
  await ensureFonts();
  const emblem = await loadEmblem();
  const W = WIDTHS[width] || WIDTHS.completo;
  const opts = { assessment, sources, abuse };
  // 1.ª pasada: medir altura. 2.ª pasada: pintar a resolución final.
  const probe = document.createElement("canvas").getContext("2d");
  const M = new Painter(probe, W, false);
  drawAll(M, m, hash, opts, emblem);
  const H = Math.ceil(M.y);
  const maxScale = Math.min(scale, 32000 / H); // límite de alto de canvas en Chromium
  const canvas = document.createElement("canvas");
  canvas.width = Math.round(W * maxScale);
  canvas.height = Math.round(H * maxScale);
  const ctx = canvas.getContext("2d");
  ctx.scale(maxScale, maxScale);
  ctx.fillStyle = C.white; ctx.fillRect(0, 0, W, H);
  drawAll(new Painter(ctx, W, true), m, hash, opts, emblem);
  canvas.dataset.logicalWidth = W;
  canvas.dataset.logicalHeight = H;
  return canvas;
}

export function canvasToBlob(canvas, type = "image/png", quality) {
  return new Promise((resolve, reject) => canvas.toBlob((b) => (b ? resolve(b) : reject(new Error("no se pudo generar la imagen"))), type, quality));
}

