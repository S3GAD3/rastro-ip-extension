"use strict";

// Service worker MV3. Crea un menú contextual para lanzar RASTRO IP
// sobre cualquier texto seleccionado en una página (IP suelta, log, etc.).
// No hace peticiones de red: solo guarda la selección y abre el popup.
// El análisis real ocurre siempre en popup.js, con el usuario viéndolo.

const MENU_ID = "rastro-ip-analyze";

chrome.runtime.onInstalled.addListener(() => {
  chrome.contextMenus.create({
    id: MENU_ID,
    title: 'RASTRO IP: analizar "%s"',
    contexts: ["selection"]
  });
});

chrome.contextMenus.onClicked.addListener(async (info) => {
  if (info.menuItemId !== MENU_ID) return;
  const selection = String(info.selectionText || "").trim();
  if (!selection) return;

  await chrome.storage.local.set({ pendingQuery: selection });

  // Disponible desde Chrome 116 y navegadores basados en Chromium recientes.
  // Si no existe, el usuario abre el popup manualmente y pendingQuery se
  // recoge igualmente al cargar (ver popup.js).
  if (chrome.action?.openPopup) {
    try {
      await chrome.action.openPopup();
      return;
    } catch {
      /* El navegador no permitió abrir el popup automáticamente. */
    }
  }
  chrome.action.setBadgeText({ text: "1" });
  chrome.action.setBadgeBackgroundColor({ color: "#1976c5" });
});
