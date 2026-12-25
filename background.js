// Service worker MV3.
// - Menú contextual «RASTRO IP: analizar» sobre texto seleccionado.
// - Precarga semanal del bootstrap RDAP de IANA, para que la primera consulta
//   vaya directa al RIR correcto y todas las fuentes salgan en paralelo.
// No envía ninguna IP investigada: el análisis ocurre siempre en el popup.

import { rdapBase } from "./lib/sources.js";

const MENU_ID = "rastro-ip-analyze";

chrome.runtime.onInstalled.addListener(() => {
  chrome.contextMenus.create({ id: MENU_ID, title: 'RASTRO IP: analizar "%s"', contexts: ["selection"] });
  warmBootstrap();
});
chrome.runtime.onStartup.addListener(warmBootstrap);

// Con una IP cualquiera de cada familia basta para descargar/cachear el fichero.
function warmBootstrap() {
  rdapBase("192.0.2.1").catch(() => {});
  rdapBase("2001:db8::1").catch(() => {});
}

chrome.contextMenus.onClicked.addListener(async (info) => {
  if (info.menuItemId !== MENU_ID) return;
  const selection = String(info.selectionText || "").trim().slice(0, 500);
  if (!selection) return;
  await chrome.storage.local.set({ pendingQuery: selection });
  if (chrome.action?.openPopup) {
    try { await chrome.action.openPopup(); return; } catch { /* sin permiso para abrirlo automáticamente */ }
  }
  chrome.action.setBadgeText({ text: "1" });
  chrome.action.setBadgeBackgroundColor({ color: "#0097b2" });
});
