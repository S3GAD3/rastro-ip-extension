// Pivotes a fuentes externas. Solo se abren cuando el investigador lo decide.
// manual: true → la plataforma no admite la IP en la URL (hay que pegarla).

export function buildPivots(m) {
  const ip = encodeURIComponent(m.ip);
  const raw = m.ip;
  const day = (m.eventTime || m.time || "").slice(0, 10);
  const fofa = btoa(`ip="${raw}"`);
  const asn = m.asns[0]?.asn;
  const groups = [
    { title: "REPUTACIÓN Y AMENAZAS", items: [
      ["VirusTotal", "Detecciones, relaciones y pasivo DNS", `https://www.virustotal.com/gui/ip-address/${ip}`],
      ["AbuseIPDB", "Denuncias comunitarias de abuso", `https://www.abuseipdb.com/check/${ip}`],
      ["AlienVault OTX", "Pulsos e indicadores asociados", `https://otx.alienvault.com/indicator/ip/${ip}`],
      ["ThreatFox", "IOC de malware (abuse.ch)", `https://threatfox.abuse.ch/browse.php?search=ioc%3A${ip}`],
      ["GreyNoise", "Escaneo masivo / ruido de Internet", `https://viz.greynoise.io/ip/${ip}`],
      ["Cisco Talos", "Reputación de correo y web", `https://talosintelligence.com/reputation_center/lookup?search=${ip}`],
      ["Spamhaus", "Listas de bloqueo", `https://check.spamhaus.org/results/?query=${ip}`]
    ] },
    { title: "ANONIMIZACIÓN (VPN / PROXY / TOR)", items: [
      ["Spur", "Contexto VPN / proxy residencial", `https://spur.us/context/${ip}`],
      ["ExoneraTor", day ? `¿Era relé Tor el ${day}?` : "¿Era relé Tor en una fecha?", `https://metrics.torproject.org/exonerator.html?ip=${ip}${day ? `&timestamp=${day}` : ""}`],
      ["Tor Relay Search", "Relés Tor actuales con esa IP", `https://metrics.torproject.org/rs.html#search/${ip}`],
      ["IPQualityScore", "Puntuación de fraude / proxy / VPN", `https://www.ipqualityscore.com/free-ip-lookup-proxy-vpn-test/lookup/${ip}`],
      ["IPcost", "Geolocalización, ISP y VPN/proxy", "https://ipcost.com/ip-lookup", true]
    ] },
    { title: "EXPOSICIÓN, SERVICIOS Y DOMINIOS", items: [
      ["Shodan", "Puertos y servicios expuestos", `https://www.shodan.io/host/${ip}`],
      ["Censys", "Hosts, servicios y certificados", `https://platform.censys.io/hosts/${ip}`],
      ["FOFA", "Activos y banners", `https://en.fofa.info/result?qbase64=${encodeURIComponent(fofa)}`],
      ["Criminal IP", "Informe de activo", `https://www.criminalip.io/asset/report/${ip}`],
      ["URLScan", "Webs analizadas en esa IP", `https://urlscan.io/search/#ip:%22${ip}%22`],
      ["ViewDNS Reverse IP", "Dominios alojados en la IP", `https://viewdns.info/reverseip/?host=${ip}&t=1`]
    ] },
    { title: "RED, ASN Y GEOLOCALIZACIÓN", items: [
      ["RIPEstat", "Rutas, historial y registros", `https://stat.ripe.net/${ip}`],
      ["BGP HE", "Prefijos, ASN y peers", `https://bgp.he.net/ip/${ip}`],
      ...(asn ? [
        [`AS${asn} en BGP HE`, "Ficha completa del ASN", `https://bgp.he.net/AS${asn}`],
        [`AS${asn} en PeeringDB`, "Contactos y presencia del operador", `https://www.peeringdb.com/asn/${asn}`]
      ] : []),
      ["IPinfo", "Contraste de geolocalización", `https://ipinfo.io/${ip}`],
      ["DB-IP", "Contraste de geolocalización", `https://db-ip.com/${ip}`]
    ] },
    { title: "FUERZAS DE SEGURIDAD", items: [
      ["Shadowserver", "Canal de informes para LEA/CERT", "https://www.shadowserver.org/what-we-do/network-reporting/get-reports/", true]
    ] }
  ];
  return groups.map((gr) => ({ ...gr, items: gr.items.map(([name, desc, url, manual]) => ({ name, desc, url, manual: !!manual })) }));
}
