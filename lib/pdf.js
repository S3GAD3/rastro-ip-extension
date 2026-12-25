// Generador PDF mínimo y sin dependencias: una única página "alargada" con la
// ficha como imagen sin pérdida (FlateDecode) y una capa de texto invisible
// para poder buscar/copiar dentro del PDF (Ctrl+F con la IP, el expediente...).

const enc = new TextEncoder();

// Cadena PDF en UTF-16BE (para metadatos con tildes).
function utf16hex(s) {
  let hex = "FEFF";
  for (const ch of String(s)) {
    const cp = ch.codePointAt(0);
    if (cp > 0xffff) {
      const v = cp - 0x10000;
      hex += (0xd800 + (v >> 10)).toString(16).padStart(4, "0") + (0xdc00 + (v & 0x3ff)).toString(16).padStart(4, "0");
    } else hex += cp.toString(16).padStart(4, "0");
  }
  return `<${hex.toUpperCase()}>`;
}

// Texto para Helvetica/WinAnsiEncoding (Latin-1 + algunos signos tipográficos).
const WIN = { "–": 0x96, "—": 0x97, "…": 0x85, "‘": 0x91, "’": 0x92, "“": 0x93, "”": 0x94, "•": 0x95, "€": 0x80 };
function winAnsiLiteral(s) {
  const bytes = [];
  for (const ch of String(s)) {
    let c = WIN[ch] ?? ch.codePointAt(0);
    if (c > 255) c = 0x3f; // "?"
    if (c === 0x28 || c === 0x29 || c === 0x5c) bytes.push(0x5c);
    bytes.push(c);
  }
  return bytes;
}

async function deflate(bytes) {
  if (typeof CompressionStream === "undefined") return null;
  const stream = new Blob([bytes]).stream().pipeThrough(new CompressionStream("deflate"));
  return new Uint8Array(await new Response(stream).arrayBuffer());
}

function pdfDate(d = new Date()) {
  const p = (n) => String(n).padStart(2, "0");
  return `D:${d.getUTCFullYear()}${p(d.getUTCMonth() + 1)}${p(d.getUTCDate())}${p(d.getUTCHours())}${p(d.getUTCMinutes())}${p(d.getUTCSeconds())}Z`;
}

/**
 * @param {HTMLCanvasElement} canvas  Ficha ya renderizada.
 * @param {object} o  { logicalWidth, title, subject, keywords, text }
 * @returns {Promise<Blob>}
 */
export async function canvasToPdf(canvas, o = {}) {
  const pxW = canvas.width, pxH = canvas.height;
  // Ancho de página: A4 (595,28 pt) para la ficha completa (760 px lógicos).
  let pageW = o.pageWidthPt || 595.28 * ((o.logicalWidth || 760) / 760);
  let pageH = pageW * (pxH / pxW);
  if (pageH > 14400) { pageW *= 14400 / pageH; pageH = 14400; } // límite de página PDF

  // Imagen: RGB sin pérdida + Flate; si no hay CompressionStream, JPEG.
  let imgDict, imgData;
  const rgba = canvas.getContext("2d").getImageData(0, 0, pxW, pxH).data;
  const rgb = new Uint8Array(pxW * pxH * 3);
  for (let i = 0, j = 0; i < rgba.length; i += 4) { rgb[j++] = rgba[i]; rgb[j++] = rgba[i + 1]; rgb[j++] = rgba[i + 2]; }
  const z = await deflate(rgb);
  if (z) {
    imgData = z;
    imgDict = `<< /Type /XObject /Subtype /Image /Width ${pxW} /Height ${pxH} /ColorSpace /DeviceRGB /BitsPerComponent 8 /Filter /FlateDecode /Length ${z.length} >>`;
  } else {
    const blob = await new Promise((r) => canvas.toBlob(r, "image/jpeg", 0.95));
    imgData = new Uint8Array(await blob.arrayBuffer());
    imgDict = `<< /Type /XObject /Subtype /Image /Width ${pxW} /Height ${pxH} /ColorSpace /DeviceRGB /BitsPerComponent 8 /Filter /DCTDecode /Length ${imgData.length} >>`;
  }

  // Contenido: imagen a página completa + texto invisible (modo 3).
  const f = (n) => n.toFixed(2);
  const head = enc.encode(`q ${f(pageW)} 0 0 ${f(pageH)} 0 0 cm /Im1 Do Q\nBT /F1 4 Tf 3 Tr 5 TL 6 ${f(pageH - 8)} Td\n`);
  const textBytes = [];
  for (const line of String(o.text || "").split("\n")) {
    textBytes.push(0x28, ...winAnsiLiteral(line), 0x29, ...enc.encode(" Tj T*\n"));
  }
  const tail = enc.encode("ET\n");
  const content = new Uint8Array(head.length + textBytes.length + tail.length);
  content.set(head, 0); content.set(textBytes, head.length); content.set(tail, head.length + textBytes.length);

  const info = `<< /Title ${utf16hex(o.title || "RASTRO IP")} /Author ${utf16hex("RASTRO IP")} /Subject ${utf16hex(o.subject || "")} /Keywords ${utf16hex(o.keywords || "")} /Creator ${utf16hex("RASTRO IP (extensión de navegador)")} /Producer ${utf16hex("RASTRO IP pdf.js mínimo")} /CreationDate (${pdfDate()}) >>`;

  const objects = [
    "<< /Type /Catalog /Pages 2 0 R /ViewerPreferences << /DisplayDocTitle true >> >>",
    "<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
    `<< /Type /Page /Parent 2 0 R /MediaBox [0 0 ${f(pageW)} ${f(pageH)}] /Resources << /XObject << /Im1 4 0 R >> /Font << /F1 6 0 R >> >> /Contents 5 0 R >>`,
    [imgDict, imgData],
    [`<< /Length ${content.length} >>`, content],
    "<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>",
    info
  ];

  const chunks = [];
  let offset = 0;
  const offsets = [];
  const push = (b) => { const u = typeof b === "string" ? enc.encode(b) : b; chunks.push(u); offset += u.length; };
  push(new Uint8Array([...enc.encode("%PDF-1.4\n"), 0x25, 0xe2, 0xe3, 0xcf, 0xd3, 0x0a])); // cabecera binaria
  objects.forEach((obj, i) => {
    offsets.push(offset);
    push(`${i + 1} 0 obj\n`);
    if (Array.isArray(obj)) { push(`${obj[0]}\nstream\n`); push(obj[1]); push("\nendstream"); }
    else push(obj);
    push("\nendobj\n");
  });
  const xref = offset;
  push(`xref\n0 ${objects.length + 1}\n0000000000 65535 f \n`);
  offsets.forEach((o2) => push(`${String(o2).padStart(10, "0")} 00000 n \n`));
  push(`trailer\n<< /Size ${objects.length + 1} /Root 1 0 R /Info 7 0 R >>\nstartxref\n${xref}\n%%EOF\n`);
  return new Blob(chunks, { type: "application/pdf" });
}
