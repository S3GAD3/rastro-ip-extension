# RASTRO IP



Extensión de navegador del **Kit RASTRO** para obtener, en una sola consulta, información técnica, indicadores de anonimización y pivotes OSINT sobre una dirección IPv4 o IPv6, y generar una **captura alargada lista para pegar en un informe de investigación**.

## Funciones

**Entrada**
- IPv4/IPv6 suelta, dentro de un texto, log o URL, o desactivada (`1[.]2[.]3[.]4`, `hxxp://`).
- Clic derecho → «RASTRO IP: analizar» sobre cualquier selección. Atajo `Alt+Shift+R`.
- Referencia del caso y **fecha y hora de referencia** de los hechos investigados (zona horaria del navegador, convertida a UTC).

**Fuentes automáticas (sin claves API, todas en paralelo)**

| Fuente | Aporta |
|---|---|
| IPWhois | Geolocalización, ISP, organización, dominio |
| ipapi.is | VPN, proxy, Tor, centro de datos, red móvil, historial de abuso, ASN, abuso |
| IPinfo | Contraste de geolocalización, hostname, anycast |
| RIPEstat (×3) | Prefijo y ASN en RIS, titular del ASN, estado de anuncio, contacto de abuso, RIR |
| DNS-over-HTTPS (Google, respaldo Cloudflare) | PTR, DNSSEC y confirmación directa FCrDNS |
| Tor Onionoo | Relés y salidas Tor activos en los últimos 7 días (coincidencia exacta) |
| RDAP del RIR (bootstrap IANA) | Titular, rango, CIDR, estado, eventos, entidades |

Las IP privadas, CGNAT (100.64/10) y especiales se clasifican localmente y **no se envían a terceros**.

**Análisis**
- Alertas por niveles (Tor de salida, VPN, proxy, centro de datos, red móvil/CGNAT, discrepancia de país entre proveedores, anycast...).
- Orientación sobre qué datos solicitar al operador, con la fecha de referencia y, cuando procede, la necesidad del puerto de origen.
- Pivotes agrupados (reputación, anonimización, exposición, red/ASN, recursos para autoridades) con «abrir grupo». ExoneraTor se abre con la fecha de referencia.

**Exportación**
- **Ficha resumen para el informe de investigación** (por defecto): tarjeta apaisada de 16 × 6,1 cm (menos de ¼ de folio A4) con IP, referencia del caso, fecha de referencia, ISP, ASN, tipo de conexión (residencial, móvil/wireless, business, hosting…), VPN/proxy, Tor, ubicación, prefijo, registro, DNS inverso, indicadores, fuentes y SHA-256. Copiar imagen, PNG (se inserta directamente a 16 cm) o PDF.
- **Informe completo** (opcional): ficha vertical de una sola columna con el logo, IP, referencia del caso, fecha de referencia, alertas, datos, valoración, fuentes y SHA-256. Se puede **copiar al portapapeles** (Ctrl+V en Word/Writer), **descargar en PNG** o en **PDF** de página única alargada (imagen sin pérdida y texto buscable). Ancho de página completa o columna estrecha.
- TXT, HTML, JSON (respuestas originales de cada fuente) y copia de texto.
- SHA-256 del informe y de **cada archivo exportado**, registrado en el historial local (exportable a CSV).

## Instalación en Chrome o Edge

1. Descomprime el ZIP.
2. Abre `chrome://extensions` o `edge://extensions` y activa **Modo de desarrollador**.
3. Pulsa **Cargar descomprimida** y selecciona la carpeta `RASTRO-IP-v0.4.1`.
4. Fija **RASTRO IP** en la barra. Requiere Chrome/Edge 116 o superior.

Si actualizas desde la 0.3.0, elimina la versión anterior o pulsa «Actualizar» en la tarjeta de la extensión: el manifiesto pide permisos nuevos para las fuentes añadidas.

**Actualizar.** Exporta antes el trabajo pendiente. Descarga el ZIP nuevo desde [Releases](https://github.com/S3GAD3/rastro-ip-extension/releases), sustituye el contenido de la misma carpeta por los archivos nuevos y pulsa **Recargar** (↻) en la tarjeta de la extensión, en `chrome://extensions` o `edge://extensions`. Si cargas la versión nueva desde otra carpeta, el navegador la trata como una extensión distinta y no verá los datos guardados por la anterior.

**Desinstalar.** En `chrome://extensions` o `edge://extensions`, pulsa **Quitar** en la tarjeta de la extensión. Al quitarla se borran también los datos que guarda en el navegador, así que exporta antes lo que necesites conservar.

## Uso para un informe de investigación

1. Introduce la IP, la referencia del caso y la fecha y hora de referencia. Pulsa **ANALIZAR**.
2. Revisa alertas y pestañas. Si alguna fuente falló, **Fuentes → Reintentar fallos**.
3. Pulsa **CAPTURA PARA ATESTADO** (así se llama hoy el botón), elige el ancho y qué bloques incluir, y **COPIAR IMAGEN** (pegar directamente) o **DESCARGAR PNG/PDF**.
4. Anota en tu informe el SHA-256 del archivo que aparece al exportar, si necesitas acreditar su integridad.

## Permisos

| Permiso | Motivo |
|---|---|
| `storage` | Última IP, referencia del caso, historial local y caché del bootstrap RDAP. |
| `clipboardRead` / `clipboardWrite` | Botón «Pegar» y copia de la captura/texto al portapapeles. |
| `contextMenus` | Menú «Analizar» sobre texto seleccionado. |
| `host_permissions` | Limitado a las fuentes de la tabla anterior, el bootstrap de IANA y los cinco RDAP regionales (más rdap.org como respaldo). |

## Advertencias operativas

La geolocalización por IP es aproximada. Una IP no identifica por sí sola a una persona, un domicilio ni un dispositivo, y puede corresponder a VPN, proxy, CDN, CGNAT, alojamiento, red móvil o infraestructura compartida. Los indicadores de anonimización proceden de terceros y son orientativos. Para atribución deben solicitarse al operador los registros de asignación con IP, fecha, hora exacta, zona horaria y, cuando sea necesario, puerto de origen. Onionoo solo cubre los últimos 7 días: para fechas anteriores usa ExoneraTor.

Los contactos de abuso y datos registrales pueden estar desactualizados. El historial y los hashes son una ayuda de continuidad, no sustituyen la cadena de custodia formal exigida por el procedimiento. Respeta las condiciones de uso de cada fuente (ipapi.is permite unas 1.000 consultas diarias anónimas; IPinfo y otras aplican sus propios límites).

## Privacidad

No hay servidor propio ni telemetría. La IP consultada se envía directamente a las fuentes indicadas, sin cookies. Historial y preferencias se guardan en `chrome.storage.local` y pueden borrarse desde la pestaña Historial.

## Estructura

```
manifest.json  background.js  popup.html  popup.css  popup.js
lib/ip.js        validación, extracción, clasificación de rangos
lib/sources.js   consultas paralelas, DoH con respaldo, bootstrap RDAP
lib/model.js     modelo normalizado, alertas, valoración y texto canónico
lib/pivots.js    pivotes externos
lib/capture.js   ficha alargada en canvas
lib/pdf.js       PDF mínimo sin dependencias
assets/ icons/ fonts/
```

JavaScript plano, sin build ni dependencias. Tipografías bajo SIL OFL 1.1 (`fonts/OFL-LICENSE.txt`).

## Licencia

MIT. Consulta [LICENSE](LICENSE).

---

Creado por **S3GAD3**. Ver [CHANGELOG.md](CHANGELOG.md).
