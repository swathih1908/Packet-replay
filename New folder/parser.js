const { execFile } = require('child_process');
const fs = require('fs');
const path = require('path');

const PROTOCOLS = ['ALL', 'DNS', 'TCP', 'TLS', 'HTTP', 'ICMP'];

function inferProtocol(layers, frame) {
  const rawList = (frame['frame.protocols'] || '')
    .split(':')
    .map((p) => p.trim().toUpperCase())
    .filter(Boolean);

  for (let i = rawList.length - 1; i >= 0; i--) {
    const proto = rawList[i];
    if (proto === 'DNS' || proto === 'MDNS' || proto === 'LLMNR') return 'DNS';
    if (proto === 'TLS' || proto === 'SSL' || proto === 'QUIC') return 'TLS';
    if (proto === 'HTTP' || proto === 'HTTP2' || proto === 'HTTP3') return 'HTTP';
    if (proto === 'ICMP' || proto === 'ICMPV6') return 'ICMP';
    if (proto === 'TCP') return 'TCP';
  }

  if (layers.dns) return 'DNS';
  if (layers.tls || layers.ssl) return 'TLS';
  if (layers.http) return 'HTTP';
  if (layers.icmp || layers.icmpv6) return 'ICMP';
  if (layers.tcp) return 'TCP';
  return 'TCP';
}

function extractFlags(layers) {
  const flags = [];
  const tcpFlags = layers.tcp?.['tcp.flags_tree'];

  if (tcpFlags && typeof tcpFlags === 'object') {
    if (tcpFlags['tcp.flags.syn'] === '1') flags.push('SYN');
    if (tcpFlags['tcp.flags.ack'] === '1') flags.push('ACK');
    if (tcpFlags['tcp.flags.reset'] === '1') flags.push('RST');
    if (tcpFlags['tcp.flags.fin'] === '1') flags.push('FIN');
    if (tcpFlags['tcp.flags.push'] === '1') flags.push('PSH');
  }

  return flags;
}

function buildInfo(layers, frame, protocol) {
  const srcPort = layers.tcp?.['tcp.srcport'] || layers.udp?.['udp.srcport'];
  const dstPort = layers.tcp?.['tcp.dstport'] || layers.udp?.['udp.dstport'];
  const flags = extractFlags(layers);

  if (srcPort && dstPort) {
    const flagPart = flags.length ? ` [${flags.join(', ')}]` : '';
    return `${srcPort} → ${dstPort}${flagPart}`;
  }

  if (protocol === 'DNS') {
    const query =
      layers.dns?.Queries?.['dns.qry.name'] ||
      layers.dns?.['dns.qry.name'] ||
      'DNS query/response';
    return String(query);
  }

  return frame['frame.protocols'] || 'Captured frame';
}

function normalizePackets(raw) {
  if (!Array.isArray(raw)) return [];

  return raw.map((item, idx) => {
    if (item && item.src && item.dst && item.protocol) {
      const proto = String(item.protocol).toUpperCase();
      return {
        ...item,
        id: item.id ?? idx + 1,
        timestamp: Number(item.timestamp) || idx,
        protocol: PROTOCOLS.includes(proto) ? proto : 'TCP',
        length: Number(item.length) || 0,
        flags: Array.isArray(item.flags) ? item.flags : [],
        info: item.info || 'Captured frame',
      };
    }

    const layers = item?._source?.layers || {};
    const frame = layers.frame || {};
    const ip = layers.ip || layers.ipv6 || {};
    const protocol = inferProtocol(layers, frame);

    return {
      id: Number(frame['frame.number']) || idx + 1,
      timestamp: Number(frame['frame.time_epoch']) || idx,
      src: ip['ip.src'] || ip['ipv6.src'] || 'unknown-src',
      dst: ip['ip.dst'] || ip['ipv6.dst'] || 'unknown-dst',
      protocol,
      length: Number(frame['frame.len']) || 0,
      info: buildInfo(layers, frame, protocol),
      flags: extractFlags(layers),
    };
  });
}

function parsePcapWithTshark(filePath) {
  return new Promise((resolve, reject) => {
    execFile(
      'tshark',
      ['-r', filePath, '-T', 'json'],
      { maxBuffer: 50 * 1024 * 1024 },
      (err, stdout, stderr) => {
        if (err) {
          const detail = stderr ? `: ${stderr.trim()}` : '';
          return reject(
            new Error(
              `tshark failed or is not on PATH${detail}. Add Wireshark's install folder to PATH or upload a .json export.`
            )
          );
        }

        try {
          const parsed = JSON.parse(stdout);
          resolve(normalizePackets(parsed));
        } catch (parseErr) {
          reject(new Error(`Could not parse tshark JSON output: ${parseErr.message}`));
        }
      }
    );
  });
}

async function parseUploadedFile(filePath, originalName) {
  const ext = path.extname(originalName).toLowerCase();

  if (ext === '.pcap' || ext === '.pcapng') {
    return parsePcapWithTshark(filePath);
  }

  const content = await fs.promises.readFile(filePath, 'utf8');
  const parsed = JSON.parse(content);
  return normalizePackets(parsed);
}

module.exports = {
  normalizePackets,
  parsePcapWithTshark,
  parseUploadedFile,
};