# Changelog

Formato basado en [Keep a Changelog](https://keepachangelog.com/es-ES/1.1.0/).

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
