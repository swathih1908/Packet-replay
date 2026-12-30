const PROTOCOLS = ['DNS', 'TCP', 'TLS', 'HTTP', 'ICMP'];

function extractDstPort(info = '') {
  const match = String(info).match(/→\s*(\d+)/);
  return match ? Number(match[1]) : null;
}

function annotatePackets(packets = []) {
  const bySrc = new Map();
  const burstIds = new Set();
  const scanIds = new Set();

  for (const pkt of packets) {
    const src = pkt.src || 'unknown-src';
    const list = bySrc.get(src) || [];
    list.push(pkt);
    bySrc.set(src, list);
  }

  for (const [, list] of bySrc.entries()) {
    const sorted = [...list].sort((a, b) => (a.timestamp || 0) - (b.timestamp || 0));

    for (let i = 0; i < sorted.length; i++) {
      let count = 1;
      const ports = new Set();
      const firstPort = extractDstPort(sorted[i].info);
      if (firstPort) ports.add(firstPort);

      for (let j = i + 1; j < sorted.length; j++) {
        const dt = (sorted[j].timestamp || 0) - (sorted[i].timestamp || 0);
        if (dt <= 0.5) {
          count++;
          const port = extractDstPort(sorted[j].info);
          if (port) ports.add(port);
        } else {
          break;
        }
      }

      if (count > 5) {
        for (let k = i; k < i + count; k++) burstIds.add(sorted[k].id);
      }
      if (ports.size >= 5) {
        for (let k = i; k < i + count; k++) scanIds.add(sorted[k].id);
      }
    }
  }

  return packets.map((pkt) => {
    const reasons = [];
    const flags = Array.isArray(pkt.flags) ? pkt.flags : [];
    const length = Number(pkt.length) || 0;
    const protocol = String(pkt.protocol || 'TCP').toUpperCase();
    const info = String(pkt.info || '');

    if (flags.includes('RST')) reasons.push('TCP RST');
    if (burstIds.has(pkt.id)) reasons.push('Burst >5/0.5s');
    if (scanIds.has(pkt.id)) reasons.push('Port Scan');
    if (protocol === 'DNS' && length > 250) reasons.push('DNS Tunneling?');
    if (protocol === 'ICMP' && length > 300) reasons.push('ICMP Oversized');
    if (flags.includes('SYN') && /scan/i.test(info) && !reasons.includes('Port Scan')) {
      reasons.push('SYN Scan Indicator');
    }

    return {
      ...pkt,
      reasons,
      isAnomaly: reasons.length > 0,
    };
  });
}

function summarizeCapture(name, packets = []) {
  const annotated = annotatePackets(packets);
  const hosts = new Set();
  const bytesBySrc = new Map();
  const protocolCounts = Object.fromEntries(PROTOCOLS.map((p) => [p, 0]));

  let totalBytes = 0;
  let anomalyCount = 0;
  const reasonCounts = {};

  for (const pkt of annotated) {
    if (pkt.src) hosts.add(pkt.src);
    if (pkt.dst) hosts.add(pkt.dst);

    const len = Number(pkt.length) || 0;
    totalBytes += len;
    bytesBySrc.set(pkt.src, (bytesBySrc.get(pkt.src) || 0) + len);

    const proto = String(pkt.protocol || 'TCP').toUpperCase();
    protocolCounts[proto] = (protocolCounts[proto] || 0) + 1;

    if (pkt.isAnomaly) {
      anomalyCount++;
      for (const r of pkt.reasons || []) {
        reasonCounts[r] = (reasonCounts[r] || 0) + 1;
      }
    }
  }

  const topTalkers = [...bytesBySrc.entries()]
    .sort((a, b) => b[1] - a[1])
    .slice(0, 6)
    .map(([ip, bytes]) => ({ ip, bytes }));

  return {
    name,
    packetCount: annotated.length,
    hostCount: hosts.size,
    totalBytes,
    anomalyCount,
    protocolCounts,
    reasonCounts,
    topTalkers,
  };
}

function buildMarkdownReport(record) {
  const summary = summarizeCapture(record.name, record.packets || []);
  const flagged = annotatePackets(record.packets || []).filter((p) => p.isAnomaly);

  return [
    `# Packet Replay Triage Report`,
    `- Capture ID: ${record.id}`,
    `- File: ${record.name}`,
    `- Created: ${record.createdAt}`,
    `- Packets: ${summary.packetCount} | Hosts: ${summary.hostCount} | Volume: ${summary.totalBytes} B | Anomalies: ${summary.anomalyCount}`,
    ``,
    `## Top Talkers`,
    ...(summary.topTalkers.length
      ? summary.topTalkers.map((t) => `- ${t.ip}: ${t.bytes} B`)
      : ['- None']),
    ``,
    `## Flagged Findings`,
    ...(flagged.length
      ? flagged.map(
          (p) =>
            `- #${p.id} [${p.reasons.join(', ')}] ${p.src} -> ${p.dst} (${p.protocol}, ${p.length} B): ${p.info}`
        )
      : ['- None detected']),
  ].join('\n');
}

module.exports = {
  annotatePackets,
  summarizeCapture,
  buildMarkdownReport,
};