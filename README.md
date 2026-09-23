# RASTRO IP

Extensión de navegador del **Kit RASTRO** para obtener, en una única consulta, información técnica y pivotes OSINT sobre una dirección IPv4 o IPv6.

## Funciones

- valida IPv4 e IPv6 y reconoce una dirección incluida dentro de texto copiado;
- **clic derecho → "RASTRO IP: analizar" sobre cualquier texto seleccionado en una página** (IP suelta dentro de un log, un correo, una web) para lanzar el análisis sin copiar/pegar;
- geolocalización aproximada, ISP, organización y dominio del operador;
- prefijo anunciado y ASN observados por RIPE RIS;
- registro RDAP/WHOIS estructurado, rango, estado y entidades;
- resolución DNS inversa (PTR) mediante DNS-over-HTTPS, incluida la forma IPv6 con IPv4 embebida (`::ffff:a.b.c.d`);
- contacto de abuso publicado para el recurso;
- **aviso heurístico** cuando el ISP/organización coincide con nube pública, VPN, proxy, hosting o CDN conocidos — para no atribuir la IP a un usuario final sin más contraste;
- **campo de expediente/referencia** que se adjunta a cada informe y consulta;
- **historial local de consultas** (IP, tipo, expediente, hora UTC) para dar continuidad al trabajo entre sesiones;
- **hash SHA-256 del informe**, calculado en el propio navegador, para poder acreditar que un informe exportado no se ha alterado;
- pivotes a VirusTotal, AbuseIPDB, Shodan, Censys, GreyNoise, Cisco Talos, RIPEstat, BGP Toolkit, IPinfo, URLScan, Spamhaus, IPQualityScore, Team Cymru, IPcost y el canal de reporte de Shadowserver para fuerzas de seguridad, con un botón para abrirlos todos de una vez;
- trazabilidad individual de las fuentes consultadas, con tiempos de respuesta y **botón para reintentar solo las que fallaron** sin repetir toda la consulta;
- atajo de teclado configurable (por defecto `Alt+Shift+R`) para abrir la extensión sin usar el ratón;
- copia del resumen y exportación del informe en TXT, HTML o impresión/PDF.

No requiere claves API. La extensión consulta únicamente la IP introducida en IPWhois, RIPEstat, Google Public DNS y el servidor RDAP del registro regional autoritativo (ARIN, RIPE NCC, APNIC, LACNIC o AFRINIC). Los pivotes externos solo se abren cuando el investigador pulsa sobre ellos.

## Instalación en Chrome o Edge

1. Descomprime el archivo ZIP.
2. Abre `chrome://extensions` en Chrome o `edge://extensions` en Edge.
3. Activa **Modo de desarrollador**.
4. Pulsa **Cargar descomprimida**.
5. Selecciona la carpeta `RASTRO-IP-v0.3.0`.
6. Fija **RASTRO IP** en la barra del navegador.

## Uso

1. Abre la extensión, o selecciona una IP en cualquier página y usa el menú contextual.
2. Introduce la IPv4 o IPv6 (o pulsa **Pegar**), y opcionalmente el expediente/referencia del caso.
3. Revisa las pestañas Resumen, Red y ASN, Registro, Pivotes OSINT, Fuentes e Historial.
4. Exporta el resultado (TXT, HTML o PDF vía impresión) si necesitas incorporarlo a una nota de investigación. El hash SHA-256 permite acreditar posteriormente que el archivo no se modificó.

## Permisos y por qué se piden

| Permiso | Motivo |
|---|---|
| `storage` | Guardar la última IP, el expediente y el historial local. Nada sale del navegador salvo hacia las fuentes OSINT consultadas. |
| `clipboardRead` | Botón "Pegar" para analizar una IP copiada de otra herramienta. |
| `contextMenus` | Menú "Analizar" al seleccionar texto en cualquier página. |
| `host_permissions` | Limitado a las 8 fuentes OSINT usadas (IPWhois, RIPEstat, Google DoH y los 5 RDAP regionales). Ninguna otra red recibe la IP investigada. |

## Advertencias operativas

La geolocalización por IP es aproximada. Una IP no identifica por sí sola a una persona, un domicilio ni un dispositivo. Puede corresponder a VPN, proxy, CDN, CGNAT, alojamiento, red móvil o infraestructura compartida — la extensión marca heurísticamente los casos más evidentes, pero esa marca tampoco es prueba. Para atribución deben solicitarse al proveedor los registros de asignación con IP, fecha, hora exacta, zona horaria y, cuando sea necesario, puerto de origen.

Los contactos de abuso y datos registrales pueden estar desactualizados. Deben verificarse antes de una comunicación formal. Respeta las condiciones de uso de cada fuente externa. El historial y el hash del informe son una ayuda de continuidad operativa, no sustituyen la cadena de custodia formal exigida por el procedimiento correspondiente.

## Privacidad

No existe servidor propio de RASTRO IP ni telemetría. La IP consultada se transmite directamente a las fuentes indicadas para obtener el resultado. La última IP, el expediente y el historial se conservan localmente en el navegador (`chrome.storage.local`) para facilitar la continuidad del trabajo, y pueden borrarse en cualquier momento desde la pestaña Historial o desinstalando la extensión.

## Licencia

MIT. Consulta [LICENSE](LICENSE).

## Desarrollo y contribuciones

Este repositorio está pensado para publicarse en GitHub tal cual: `manifest.json`, `background.js`, `popup.html/css/js`, `assets/`, `icons/`, `README.md`, `LICENSE` y `CHANGELOG.md` en la raíz. No requiere paso de build ni dependencias (`npm install`, bundlers, etc.): es JavaScript plano cargable directamente como extensión descomprimida. Los issues y pull requests son bienvenidos; conserva el estilo sin dependencias externas y el idioma español de la interfaz.

---

Creado por **S3GAD3**. Ver [CHANGELOG.md](CHANGELOG.md) para el historial de versiones.
