import cors from 'cors';
import express from 'express';
import fs from 'fs/promises';
import http from 'http';
import multer from 'multer';
import path from 'path';
import { fileURLToPath } from 'url';
import { createLiveStreamManager, listCaptureInterfaces } from './liveStream.js';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const PORT = Number(process.env.PORT || 4000);
const DATA_DIR = path.join(__dirname, 'data');
const UPLOADS_DIR = path.join(__dirname, 'uploads');
const STORE_FILE = path.join(DATA_DIR, 'captures.json');

const PROTOCOLS = ['DNS', 'TCP', 'TLS', 'HTTP', 'ICMP'];

const app = express();
app.use(cors());
app.use(express.json({ limit: '15mb' }));

const upload = multer({
  dest: UPLOADS_DIR,
  limits: { fileSize: 25 * 1024 * 1024 },
});

async function ensureStore() {
  await fs.mkdir(DATA_DIR, { recursive: true });
  await fs.mkdir(UPLOADS_DIR, { recursive: true });
  try {
    await fs.access(STORE_FILE);
  } catch {
    await fs.writeFile(STORE_FILE, JSON.stringify({ captures: [] }, null, 2), 'utf8');
  }
}

async function readStore() {
  await ensureStore();
  try {
    const raw = await fs.readFile(STORE_FILE, 'utf8');
    const parsed = JSON.parse(raw);
    return Array.isArray(parsed.captures) ? parsed : { captures: [] };
  } catch {
    return { captures: [] };
  }
}

async function writeStore(store) {
  await ensureStore();
  await fs.writeFile(STORE_FILE, JSON.stringify(store, null, 2), 'utf8');
}

function extractDstPort(info = '') {
  const m = String(info).match(/→\s*(\d+)/);
  return m ? Number(m[1]) : null;
}

function normalizePackets(raw) {
  const list = Array.isArray(raw) ? raw : Array.isArray(raw?.packets) ? raw.packets : [];
  return list.map((item, idx) => {
    if (item && item.src && item.dst && item.protocol) {
      return {
        id: item.id ?? idx + 1,
        timestamp: Number(item.timestamp ?? idx),
        src: String(item.src),
        dst: String(item.dst),
        protocol: PROTOCOLS.includes(String(item.protocol).toUpperCase())
          ? String(item.protocol).toUpperCase()
          : 'TCP',
        length: Number(item.length) || 0,
        info: String(item.info || 'Captured frame'),
        flags: Array.isArray(item.flags) ? item.flags : [],
      };
    }

    const layers = item?._source?.layers || {};
    const frame = layers.frame || {};
    const ip = layers.ip || layers.ipv6 || {};
    const protocols = String(frame['frame.protocols'] || '').split(':');
    const topProto = (protocols[protocols.length - 1] || 'TCP').toUpperCase();
    const tcpFlags = layers.tcp?.['tcp.flags_tree'] || {};
    const flags = [];
    if (tcpFlags['tcp.flags.syn'] === '1') flags.push('SYN');
    if (tcpFlags['tcp.flags.ack'] === '1') flags.push('ACK');
    if (tcpFlags['tcp.flags.reset'] === '1') flags.push('RST');

    return {
      id: Number(frame['frame.number']) || idx + 1,
      timestamp: Number(frame['frame.time_epoch']) || idx,
      src: ip['ip.src'] || ip['ipv6.src'] || 'unknown-src',
      dst: ip['ip.dst'] || ip['ipv6.dst'] || 'unknown-dst',
      protocol: PROTOCOLS.includes(topProto) ? topProto : 'TCP',
      length: Number(frame['frame.len']) || 0,
      info: String(frame['frame.protocols'] || 'Captured frame'),
      flags,
    };
  });
}

function annotatePackets(packets) {
  const bySrc = new Map();
  const burstIds = new Set();
  const scanIds = new Set();

  for (const p of packets) {
    const arr = bySrc.get(p.src) || [];
    arr.push(p);
    bySrc.set(p.src, arr);
  }

  for (const [, list] of bySrc.entries()) {
    for (let i = 0; i < list.length; i++) {
      let count = 1;
      const ports = new Set();
      const p0 = extractDstPort(list[i].info);
      if (p0) ports.add(p0);
      for (let j = i + 1; j < list.length; j++) {
        if (list[j].timestamp - list[i].timestamp <= 0.5) {
          count++;
          const pj = extractDstPort(list[j].info);
          if (pj) ports.add(pj);
        } else {
          break;
        }
      }
      if (count > 5) {
        for (let k = i; k < i + count; k++) burstIds.add(list[k].id);
      }
      if (ports.size >= 5) {
        for (let k = i; k < i + count; k++) scanIds.add(list[k].id);
      }
    }
  }

  return packets.map((p) => {
    const reasons = [];
    if (p.flags?.includes('RST')) reasons.push('TCP RST');
    if (burstIds.has(p.id)) reasons.push('Burst >5/0.5s');
    if (scanIds.has(p.id)) reasons.push('Port Scan');
    if (p.protocol === 'DNS' && p.length > 250) reasons.push('DNS Tunneling?');
    if (p.protocol === 'ICMP' && p.length > 300) reasons.push('ICMP Oversized');
    return { ...p, reasons, isAnomaly: reasons.length > 0 };
  });
}

function buildSummary(packets) {
  const hosts = new Set();
  let totalBytes = 0;
  let anomalyCount = 0;
  for (const p of packets) {
    if (p.src) hosts.add(p.src);
    if (p.dst) hosts.add(p.dst);
    totalBytes += Number(p.length) || 0;
    if (p.isAnomaly) anomalyCount++;
  }
  return {
    packetCount: packets.length,
    hostCount: hosts.size,
    totalBytes,
    anomalyCount,
  };
}

async function saveCapture(name, rawPackets) {
  const normalized = annotatePackets(normalizePackets(rawPackets));
  const summary = buildSummary(normalized);
  const record = {
    id: `cap-${Date.now()}-${Math.random().toString(36).slice(2, 7)}`,
    name,
    createdAt: new Date().toISOString(),
    summary,
    packets: normalized,
  };

  const store = await readStore();
  store.captures.unshift(record);
  await writeStore(store);
  return record;
}

function buildReportMarkdown(record) {
  const flagged = (record.packets || []).filter((p) => p.isAnomaly);
  return [
    `# Packet Replay Triage Report`,
    `- Capture: ${record.name}`,
    `- ID: ${record.id}`,
    `- Created: ${record.createdAt}`,
    `- Packets: ${record.summary?.packetCount ?? 0} | Hosts: ${record.summary?.hostCount ?? 0} | Bytes: ${record.summary?.totalBytes ?? 0} | Anomalies: ${record.summary?.anomalyCount ?? 0}`,
    ``,
    `## Flagged Packets`,
    ...(flagged.length
      ? flagged.map(
          (p) =>
            `- #${p.id} [${(p.reasons || []).join(', ')}] ${p.src} -> ${p.dst} (${p.protocol}, ${p.length}B): ${p.info}`
        )
      : ['- None detected']),
  ].join('\n');
}

app.get('/api/health', (_req, res) => {
  res.json({ ok: true, live: liveStream.getStatus() });
});

app.get('/api/interfaces', async (_req, res) => {
  const info = await listCaptureInterfaces();
  res.json(info);
});

app.get('/api/captures', async (_req, res) => {
  const store = await readStore();
  const captures = store.captures.map(({ id, name, createdAt, summary }) => ({
    id,
    name,
    createdAt,
    summary,
  }));
  res.json({ captures });
});

app.get('/api/captures/:id', async (req, res) => {
  const store = await readStore();
  const record = store.captures.find((c) => c.id === req.params.id);
  if (!record) {
    return res.status(404).json({ error: 'Capture not found' });
  }
  res.json(record);
});

app.get('/api/captures/:id/report.md', async (req, res) => {
  const store = await readStore();
  const record = store.captures.find((c) => c.id === req.params.id);
  if (!record) {
    return res.status(404).send('Capture not found');
  }
  res.setHeader('Content-Type', 'text/markdown; charset=utf-8');
  res.setHeader('Content-Disposition', `attachment; filename="${record.id}-report.md"`);
  res.send(buildReportMarkdown(record));
});

app.post('/api/captures/upload', upload.single('capture'), async (req, res) => {
  const file = req.file;
  if (!file) {
    return res.status(400).json({ error: 'No capture file uploaded (expected field: capture).' });
  }

  try {
    const ext = path.extname(file.originalname || '').toLowerCase();
    if (ext === '.pcap' || ext === '.pcapng') {
      return res.status(400).json({
        error: 'Raw PCAP upload requires tshark conversion; upload normalized/Wireshark .json or use Live Capture.',
      });
    }

    const rawText = await fs.readFile(file.path, 'utf8');
    const parsed = JSON.parse(rawText);
    const packets = normalizePackets(parsed);
    if (!packets.length) {
      return res.status(400).json({ error: 'No valid packets found in JSON file.' });
    }

    const record = await saveCapture(file.originalname || 'uploaded-capture.json', packets);
    res.status(201).json(record);
  } catch (err) {
    res.status(400).json({ error: err.message || 'Failed to parse capture file.' });
  } finally {
    await fs.unlink(file.path).catch(() => {});
  }
});

app.post('/api/captures/snapshot', async (req, res) => {
  const packets =
    Array.isArray(req.body?.packets) && req.body.packets.length
      ? req.body.packets
      : liveStream.getBuffer();

  if (!packets.length) {
    return res.status(400).json({ error: 'No packets available to snapshot.' });
  }

  const name = String(req.body?.name || `live-snapshot-${Date.now()}`);
  const record = await saveCapture(name, packets);
  res.status(201).json(record);
});

app.delete('/api/captures/:id', async (req, res) => {
  const store = await readStore();
  const next = store.captures.filter((c) => c.id !== req.params.id);
  if (next.length === store.captures.length) {
    return res.status(404).json({ error: 'Capture not found' });
  }
  store.captures = next;
  await writeStore(store);
  res.json({ deleted: true, id: req.params.id });
});

const server = http.createServer(app);
const liveStream = createLiveStreamManager(server, { maxBuffer: 1000 });

server.listen(PORT, () => {
  console.log(`Packet Replay API listening on http://localhost:${PORT}`);
});