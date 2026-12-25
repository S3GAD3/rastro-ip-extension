# Changelog

Formato basado en [Keep a Changelog](https://keepachangelog.com/es-ES/1.1.0/).

## [0.4.2]

- Textos de interfaz e informes con lenguaje neutro de investigación en fuentes abiertas.

## [0.4.1]

### Añadido
- **Ficha resumen para atestado** (formato por defecto de «Captura para atestado»): tarjeta apaisada de 16 × 6,1 cm, menos de un cuarto de folio A4, con IP, expediente, fecha del hecho, ISP, ASN, **tipo de conexión** (residencial/ISP, móvil/wireless, empresa/business, hosting, educación, administración), VPN/proxy, Tor, ubicación, prefijo, registro, DNS inverso, indicadores, fuentes y SHA-256.
- El PNG de la ficha lleva resolución física: al insertarlo desde archivo en Word/Writer aparece directamente a 16 cm de ancho. El PDF de la ficha tiene ese mismo tamaño de página.
- Campo «Tipo de conexión» también en el informe.

### Cambiado
- El informe completo alargado pasa a ser una opción secundaria del mismo diálogo.

## [0.4.0]

### Añadido
- **Captura para atestado**: ficha alargada de una sola columna (logo, expediente, IP, fecha del hecho, alertas, datos, valoración, fuentes y SHA-256) exportable como **PNG**, **PDF** (página única alargada, imagen sin pérdida y capa de texto buscable) o **copiada directamente al portapapeles** para pegarla en el atestado. Dos anchos: página completa y columna estrecha. Generada en el navegador, sin librerías externas.
- SHA-256 de cada archivo exportado (PNG, PDF, TXT, HTML, JSON), mostrado al exportar y guardado en el historial.
- Campo **fecha y hora del hecho** (zona horaria del navegador, convertida a UTC): se incluye en el informe, en la recomendación de requerimiento al operador y en el pivote de ExoneraTor.
- Nuevas fuentes automáticas: **ipapi.is** (VPN, proxy, Tor, centro de datos, red móvil, historial de abuso), **IPinfo** (contraste de geolocalización), **Tor Onionoo** (relés y salidas Tor de los últimos 7 días, con coincidencia exacta), **RIPEstat prefix-overview** (titular del ASN y estado de anuncio), **FCrDNS** (confirmación directa del PTR) y **Cloudflare DoH** como respaldo de Google.
- Pestaña **Anonimización** con tabla de contraste de geolocalización entre proveedores y alertas por niveles (ALTA / MEDIA / INFO).
- Pivotes reorganizados por categoría con «abrir grupo»: AlienVault OTX, ThreatFox, Spur, ExoneraTor (con fecha), Tor Relay Search, FOFA, Criminal IP, ViewDNS Reverse IP, BGP HE y PeeringDB del ASN, DB-IP.
- Exportación **JSON** con las respuestas originales de cada fuente, y exportación del historial a **CSV**.
- Reconocimiento de IP desactivadas (`1[.]2[.]3[.]4`, `hxxp://`), zonas IPv6 (`fe80::1%eth0`) y normalización RFC 5952.
- Clasificación completa de rangos especiales (CGNAT 100.64/10, TEST-NET, 198.18/15, Teredo, 6to4, NAT64, ULA...). Las IP privadas, CGNAT y especiales **no se envían a ninguna fuente externa**.
- Logotipo RASTRO IP integrado en cabecera, iconos e informes; tipografías Montserrat, Inter y JetBrains Mono embebidas (sin CDN).

### Cambiado
- **Todas las consultas en paralelo**: el RDAP ya no espera a RIPEstat; se resuelve con el bootstrap oficial de IANA (RFC 9224), cacheado 7 días y precargado por el service worker. Barra de progreso y botón cancelar.
- Reintento de fallos en paralelo y sin duplicar el historial.
- Los pivotes se abren en pestañas en segundo plano (el popup no se cierra).
- Peticiones sin cookies (`credentials: omit`) y sin caché.
- Código dividido en módulos ES (`lib/`): IP, fuentes, modelo, pivotes, captura y PDF. Un único modelo de datos alimenta la interfaz y todos los formatos de exportación.
- Heurística de infraestructura por palabra completa (evita falsos positivos) y solo como respaldo si ipapi.is no responde.
- CSP más estricta.

### Corregido
- La impresión a PDF anterior no funcionaba: el botón usaba un `onclick` en línea bloqueado por la CSP de la extensión.
- Pivote de Team Cymru (pasaba la IP como ASN) sustituido; Censys actualizado a Censys Platform.
- La cuadrícula de datos ya no se desborda con nombres largos.

## [0.3.0]

### Añadido
- Pivote a IPcost (ipcost.com) para contraste de geolocalización, ISP y detección VPN/proxy/hosting.
- Botón "ABRIR TODOS" en la pestaña Pivotes OSINT para abrir de una vez todas las fuentes externas.
- Botón "REINTENTAR FALLOS" en la pestaña Fuentes: reintenta solo las peticiones que fallaron, sin repetir toda la consulta ni duplicar el historial.
- Atajo de teclado configurable (`Alt+Shift+R` por defecto) para abrir la extensión.
- CHANGELOG.md.

## [0.2.0]

### Añadido
- Campo de expediente/referencia adjunto a cada consulta y a los informes exportados.
- Historial local de consultas (IP, tipo, expediente, hora UTC), consultable desde una nueva pestaña "Historial".
- Hash SHA-256 del informe, calculado en el navegador, como prueba de integridad al exportar.
- Menú contextual ("clic derecho → Analizar") sobre cualquier texto seleccionado en una página.
- Aviso heurístico cuando el ISP/organización coincide con nube pública, VPN, proxy, hosting o CDN conocidos.
- Pivotes adicionales: Spamhaus, IPQualityScore, Team Cymru IP-ASN, Shadowserver.
- Exportación a PDF vía pestaña imprimible.
- Content-Security-Policy explícita en el manifiesto.

### Corregido
- `expandIPv6` no resolvía correctamente direcciones IPv6 con IPv4 embebida (p. ej. `::ffff:1.2.3.4`), lo que rompía la resolución de PTR inverso para ese formato.

### Cambiado
- Limpieza de código: eliminada duplicación entre `esc`/`escAttr`, comentarios explicativos en las funciones más sensibles (expansión IPv6, heurística de infraestructura, hash de integridad).

## [0.1.0]

- Versión inicial: geolocalización, red/ASN vía RIPEstat, RDAP/WHOIS estructurado, DNS inverso vía DoH, contactos de abuso, pivotes OSINT básicos, exportación TXT/HTML.
