import { useEffect, useMemo, useRef, useState } from 'react';
import {
  Play,
  Pause,
  RotateCcw,
  AlertTriangle,
  Activity,
  Upload,
  Search,
  ShieldAlert,
  Cpu,
  HardDrive,
  Radio,
  Server,
  Download,
  Trash2,
} from 'lucide-react';
import sampleData from './data/samplecapture.json';
import { apiUrl } from './lib/api';
import './App.css';

const PROTOCOLS = ['ALL', 'DNS', 'TCP', 'TLS', 'HTTP', 'ICMP'];

const SCENARIOS = {
  default: { label: 'Default Capture', data: sampleData },
  sshScan: {
    label: 'SSH SYN/RST Scan',
    data: [
      { id: 1, timestamp: 100.0, src: '192.168.1.99', dst: '192.168.1.10', protocol: 'TCP', length: 60, info: '40001 → 22 [SYN]', flags: ['SYN'] },
      { id: 2, timestamp: 100.05, src: '192.168.1.99', dst: '192.168.1.10', protocol: 'TCP', length: 60, info: '40002 → 23 [SYN]', flags: ['SYN'] },
      { id: 3, timestamp: 100.1, src: '192.168.1.99', dst: '192.168.1.10', protocol: 'TCP', length: 60, info: '40003 → 80 [SYN]', flags: ['SYN'] },
      { id: 4, timestamp: 100.15, src: '192.168.1.99', dst: '192.168.1.10', protocol: 'TCP', length: 60, info: '40004 → 443 [SYN]', flags: ['SYN'] },
      { id: 5, timestamp: 100.2, src: '192.168.1.99', dst: '192.168.1.10', protocol: 'TCP', length: 60, info: '40005 → 445 [SYN]', flags: ['SYN'] },
      { id: 6, timestamp: 100.25, src: '192.168.1.99', dst: '192.168.1.10', protocol: 'TCP', length: 60, info: '40006 → 3389 [SYN]', flags: ['SYN'] },
      { id: 7, timestamp: 100.26, src: '192.168.1.10', dst: '192.168.1.99', protocol: 'TCP', length: 54, info: '3389 → 40006 [RST, ACK]', flags: ['RST', 'ACK'] },
    ],
  },
  dnsBurst: {
    label: 'DNS Burst & Tunneling',
    data: Array.from({ length: 8 }, (_, i) => ({
      id: i + 1,
      timestamp: 200 + i * 0.04,
      src: '192.168.1.12',
      dst: '8.8.8.8',
      protocol: 'DNS',
      length: i === 6 ? 410 : 82,
      info: i === 6 ? 'TXT exfil-test.tunnel.example' : `Standard query A sub${i}.example.com`,
      flags: [],
    })),
  },
};

const TSHARK_CMD = 'tshark -r capture.pcap -T json > capture.json';

function getNodeRole(ip) {
  if (ip === '8.8.8.8' || ip === '1.1.1.1') return { tag: 'DNS', color: '#2dd4bf' };
  if (ip.endsWith('.1')) return { tag: 'GW', color: '#facc15' };
  if (ip.startsWith('192.168.') || ip.startsWith('10.')) return { tag: 'HOST', color: '#38bdf8' };
  return { tag: 'EXT', color: '#a78bfa' };
}

function extractDstPort(info = '') {
  const m = info.match(/→\s*(\d+)/);
  return m ? Number(m[1]) : null;
}

function normalizePackets(raw) {
  if (!Array.isArray(raw)) return [];
  return raw.map((item, idx) => {
    if (item.src && item.dst && item.protocol) return { ...item, id: item.id ?? idx + 1 };
    const layers = item?._source?.layers || {};
    const frame = layers.frame || {};
    const ip = layers.ip || layers.ipv6 || {};
    const protocols = (frame['frame.protocols'] || '').split(':');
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
      info: frame['frame.protocols'] || 'Captured frame',
      flags,
    };
  });
}

function annotateAnomalies(packets) {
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
        } else break;
      }
      if (count > 5) for (let k = i; k < i + count; k++) burstIds.add(list[k].id);
      if (ports.size >= 5) for (let k = i; k < i + count; k++) scanIds.add(list[k].id);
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

function curvedPath(a, b, bend = 38) {
  const mx = (a.x + b.x) / 2;
  const my = (a.y + b.y) / 2;
  const dx = b.x - a.x;
  const dy = b.y - a.y;
  const len = Math.hypot(dx, dy) || 1;
  const cx = mx + (-dy / len) * bend;
  const cy = my + (dx / len) * bend;
  return `M${a.x},${a.y} Q${cx},${cy} ${b.x},${b.y}`;
}

function formatBytes(bytes) {
  return bytes < 1024 ? `${bytes} B` : `${(bytes / 1024).toFixed(1)} KB`;
}

export default function App() {
  const [rawPackets, setRawPackets] = useState(sampleData);
  const [scenario, setScenario] = useState('default');
  const [fileName, setFileName] = useState('samplecapture.json');
  const [uploadError, setUploadError] = useState('');
  const [copiedCmd, setCopiedCmd] = useState(false);
  const [isDragging, setIsDragging] = useState(false);
  const [filter, setFilter] = useState('ALL');
  const [search, setSearch] = useState('');
  const [onlyAnomalies, setOnlyAnomalies] = useState(false);
  const [autoScroll, setAutoScroll] = useState(true);
  const [inspectorTab, setInspectorTab] = useState('decoded');
  const [currentIndex, setCurrentIndex] = useState(0);
  const [isPlaying, setIsPlaying] = useState(true);
  const [speed, setSpeed] = useState(1);

  // Backend integration state
  const [savedCaptures, setSavedCaptures] = useState([]);
  const [activeCaptureId, setActiveCaptureId] = useState('');

  const fileInputRef = useRef(null);
  const rowRefs = useRef([]);

  const packets = useMemo(() => annotateAnomalies(rawPackets), [rawPackets]);

  const filtered = useMemo(() => {
    const q = search.trim().toLowerCase();
    return packets.filter((p) => {
      if (filter !== 'ALL' && p.protocol !== filter) return false;
      if (onlyAnomalies && !p.isAnomaly) return false;
      if (q && !`${p.src} ${p.dst} ${p.protocol} ${p.info}`.toLowerCase().includes(q)) return false;
      return true;
    });
  }, [packets, filter, search, onlyAnomalies]);

  const activePacket = filtered[currentIndex] || filtered[0];

  const nodeCounts = useMemo(() => {
    const map = {};
    for (const p of filtered.slice(0, currentIndex + 1)) {
      map[p.src] = (map[p.src] || 0) + 1;
      map[p.dst] = (map[p.dst] || 0) + 1;
    }
    return map;
  }, [filtered, currentIndex]);

  const talkers = useMemo(() => {
    const bytesByIp = {};
    for (const p of packets) bytesByIp[p.src] = (bytesByIp[p.src] || 0) + (p.length || 0);
    const entries = Object.entries(bytesByIp).sort((a, b) => b[1] - a[1]);
    const max = entries[0]?.[1] || 1;
    return entries.slice(0, 6).map(([ip, bytes]) => ({ ip, bytes, pct: Math.round((bytes / max) * 100) }));
  }, [packets]);

  const stats = useMemo(() => {
    const uniqueIps = new Set(packets.flatMap((p) => [p.src, p.dst]));
    const totalBytes = packets.reduce((sum, p) => sum + (p.length || 0), 0);
    const anomalies = packets.filter((p) => p.isAnomaly).length;
    return { total: packets.length, hosts: uniqueIps.size, bytes: totalBytes, anomalies };
  }, [packets]);

  const baseTimestamp = packets[0]?.timestamp || 0;

  const nodes = useMemo(() => {
    const ips = [...new Set(packets.flatMap((p) => [p.src, p.dst]))].slice(0, 12);
    return ips.map((ip, i) => {
      const angle = (2 * Math.PI * i) / Math.max(ips.length, 1) - Math.PI / 2;
      return { ip, role: getNodeRole(ip), x: 320 + 215 * Math.cos(angle), y: 185 + 122 * Math.sin(angle) };
    });
  }, [packets]);

  const nodeMap = useMemo(() => Object.fromEntries(nodes.map((n) => [n.ip, n])), [nodes]);

  const refreshCaptures = async () => {
    try {
      const res = await fetch(apiUrl('/api/captures'));
      if (!res.ok) return;
      const data = await res.json();
      setSavedCaptures(Array.isArray(data.captures) ? data.captures : []);
    } catch {
      // Stay quiet if the backend isn't running yet
    }
  };

  useEffect(() => {
    refreshCaptures();
  }, []);

  useEffect(() => {
    if (!isPlaying || filtered.length === 0) return;
    const timer = setInterval(() => setCurrentIndex((prev) => (prev + 1) % filtered.length), 1000 / speed);
    return () => clearInterval(timer);
  }, [isPlaying, speed, filtered.length]);

  useEffect(() => {
    const onKeyDown = (e) => {
      if (['INPUT', 'SELECT', 'TEXTAREA'].includes(document.activeElement?.tagName)) return;
      if (e.code === 'Space') {
        e.preventDefault();
        setIsPlaying((p) => !p);
      } else if (e.key === 'ArrowRight' && filtered.length) {
        setIsPlaying(false);
        setCurrentIndex((i) => (i + 1) % filtered.length);
      } else if (e.key === 'ArrowLeft' && filtered.length) {
        setIsPlaying(false);
        setCurrentIndex((i) => (i - 1 + filtered.length) % filtered.length);
      }
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [filtered.length]);

  useEffect(() => {
    if (autoScroll && rowRefs.current[currentIndex]) {
      rowRefs.current[currentIndex].scrollIntoView({ block: 'nearest', behavior: 'smooth' });
    }
  }, [currentIndex, autoScroll]);

  const handleSelectSavedCapture = async (id) => {
    setActiveCaptureId(id);
    setUploadError('');
    if (!id) {
      setRawPackets(SCENARIOS[scenario].data);
      setFileName(`${scenario}.json`);
      setCurrentIndex(0);
      setIsPlaying(true);
      return;
    }
    try {
      const res = await fetch(apiUrl(`/api/captures/${encodeURIComponent(id)}`));
      if (!res.ok) throw new Error('Could not load saved capture.');
      const record = await res.json();
      setRawPackets(normalizePackets(record.packets || []));
      setFileName(record.name || id);
      setFilter('ALL');
      setSearch('');
      setOnlyAnomalies(false);
      setCurrentIndex(0);
      setIsPlaying(true);
    } catch (err) {
      setUploadError(err.message);
    }
  };

  const handleDeleteCapture = async () => {
    if (!activeCaptureId) return;
    setUploadError('');
    try {
      const res = await fetch(apiUrl(`/api/captures/${encodeURIComponent(activeCaptureId)}`), {
        method: 'DELETE',
      });
      if (!res.ok) throw new Error('Could not delete capture.');
      setActiveCaptureId('');
      setRawPackets(SCENARIOS.default.data);
      setScenario('default');
      setFileName('samplecapture.json');
      setCurrentIndex(0);
      await refreshCaptures();
    } catch (err) {
      setUploadError(err.message);
    }
  };

  const loadCaptureFile = async (file) => {
    if (!file) return;
    setUploadError('');

    // Try uploading to the backend first (.json, .pcap, .pcapng)
    try {
      const formData = new FormData();
      formData.append('capture', file);
      const res = await fetch(apiUrl('/api/captures/upload'), {
        method: 'POST',
        body: formData,
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || 'Upload failed.');
      setRawPackets(normalizePackets(data.packets || []));
      setFileName(data.name || file.name);
      setActiveCaptureId(data.id || '');
      setFilter('ALL');
      setSearch('');
      setOnlyAnomalies(false);
      setCurrentIndex(0);
      setIsPlaying(true);
      await refreshCaptures();
      return;
    } catch {
      // Fallback: parse .json locally if backend is unreachable
      if (!file.name.toLowerCase().endsWith('.json')) {
        setUploadError('Backend is offline. Start node index.js in /server to parse PCAP files.');
        return;
      }
    }

    const reader = new FileReader();
    reader.onload = (event) => {
      try {
        const normalized = normalizePackets(JSON.parse(event.target.result));
        if (!normalized.length) return setUploadError('No valid packets found in that JSON file.');
        setRawPackets(normalized);
        setActiveCaptureId('');
        setFileName(file.name);
        setFilter('ALL');
        setSearch('');
        setOnlyAnomalies(false);
        setCurrentIndex(0);
        setIsPlaying(true);
      } catch {
        setUploadError('Could not parse JSON. Check the file format.');
      }
    };
    reader.readAsText(file);
  };

  const downloadReport = () => {
    if (activeCaptureId) {
      const a = document.createElement('a');
      a.href = apiUrl(`/api/captures/${encodeURIComponent(activeCaptureId)}/report.md`);
      a.download = `${fileName.replace(/\.(json|pcap|pcapng)$/i, '')}-triage-report.md`;
      a.click();
      return;
    }
    const flagged = packets.filter((p) => p.isAnomaly);
    const md = [
      `# Packet Replay Triage Report`,
      `- File: ${fileName}`,
      `- Total Packets: ${stats.total} | Nodes: ${stats.hosts} | Volume: ${formatBytes(stats.bytes)} | Anomalies: ${stats.anomalies}`,
      ``,
      `## Top Talkers`,
      ...talkers.map((t) => `- ${t.ip}: ${formatBytes(t.bytes)}`),
      ``,
      `## Flagged Findings`,
      ...(flagged.length
        ? flagged.map((p) => `- #${p.id} [${p.reasons.join(', ')}] ${p.src} -> ${p.dst} (${p.protocol}, ${p.length}B): ${p.info}`)
        : ['- None detected']),
    ].join('\n');
    const blob = new Blob([md], { type: 'text/markdown' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `${fileName.replace(/\.json$/i, '')}-triage-report.md`;
    a.click();
    URL.revokeObjectURL(url);
  };

  const activePath =
    activePacket && nodeMap[activePacket.src] && nodeMap[activePacket.dst]
      ? curvedPath(nodeMap[activePacket.src], nodeMap[activePacket.dst], 38)
      : null;

  const recentTrails = useMemo(() => {
    const start = Math.max(0, currentIndex - 3);
    return filtered.slice(start, currentIndex).map((p, i) => {
      const a = nodeMap[p.src];
      const b = nodeMap[p.dst];
      if (!a || !b) return null;
      return { key: `${p.id}-${start + i}`, d: curvedPath(a, b, 38), opacity: 0.16 + i * 0.12, color: p.isAnomaly ? '#f43f5e' : '#38bdf8' };
    }).filter(Boolean);
  }, [filtered, currentIndex, nodeMap]);

  return (
    <div
      className={`app ${isDragging ? 'drag-active' : ''}`}
      onDragOver={(e) => { e.preventDefault(); setIsDragging(true); }}
      onDragLeave={() => setIsDragging(false)}
      onDrop={(e) => { e.preventDefault(); setIsDragging(false); loadCaptureFile(e.dataTransfer.files?.[0]); }}
    >
      {isDragging && <div className="drop-overlay">Drop PCAP / Wireshark JSON to Replay</div>}

      <header className="topbar">
        <div className="brand">
          <div className="brand-icon"><Activity size={18} /></div>
          <div>
            <h1>Packet Replay Visualizer</h1>
            <div className="brand-sub">
              <span className="live-dot" />
              <span>Space: play • ←/→: step</span>
              <span className="dot-sep">•</span>
              <span className="file-badge">{fileName}</span>
            </div>
          </div>
        </div>

        <div className="topbar-actions">
          <select
            className="scenario-select"
            value={scenario}
            onChange={(e) => {
              const key = e.target.value;
              setScenario(key);
              setActiveCaptureId('');
              setRawPackets(SCENARIOS[key].data);
              setFileName(`${key}.json`);
              setCurrentIndex(0);
              setIsPlaying(true);
            }}
          >
            {Object.entries(SCENARIOS).map(([k, v]) => <option key={k} value={k}>{v.label}</option>)}
          </select>

          <select
            className="scenario-select"
            value={activeCaptureId}
            onChange={(e) => handleSelectSavedCapture(e.target.value)}
            aria-label="Saved Captures"
          >
            <option value="">Saved Captures ({savedCaptures.length})</option>
            {savedCaptures.map((cap) => (
              <option key={cap.id} value={cap.id}>
                {cap.name}
              </option>
            ))}
          </select>

          <button
            className="chip"
            type="button"
            onClick={() => { navigator.clipboard?.writeText(TSHARK_CMD); setCopiedCmd(true); setTimeout(() => setCopiedCmd(false), 1500); }}
            title={TSHARK_CMD}
          >
            {copiedCmd ? 'Copied!' : 'tshark cmd'}
          </button>

          <button className="upload-btn" onClick={() => fileInputRef.current?.click()}><Upload size={14} /> Upload</button>
          <button className="chip" type="button" onClick={downloadReport}><Download size={13} /> Report</button>
          {activeCaptureId && (
            <button className="chip" type="button" onClick={handleDeleteCapture} title="Delete saved capture">
              <Trash2 size={13} /> Delete
            </button>
          )}
          <input
            ref={fileInputRef}
            type="file"
            accept=".json,.pcap,.pcapng,application/json"
            onChange={(e) => { loadCaptureFile(e.target.files?.[0]); e.target.value = ''; }}
            hidden
          />

          <div className="filters">
            {PROTOCOLS.map((proto) => (
              <button key={proto} className={`chip ${filter === proto ? 'active' : ''}`} onClick={() => { setFilter(proto); setCurrentIndex(0); }}>{proto}</button>
            ))}
          </div>
        </div>
      </header>

      {uploadError && <div className="error-banner">{uploadError}</div>}

      <section className="stats-grid">
        <div className="stat-card"><div className="stat-icon blue"><Radio size={16} /></div><div><span className="stat-label">Total Packets</span><strong className="stat-value">{stats.total}</strong></div></div>
        <div className="stat-card"><div className="stat-icon teal"><Server size={16} /></div><div><span className="stat-label">Active Nodes</span><strong className="stat-value">{stats.hosts}</strong></div></div>
        <div className="stat-card"><div className="stat-icon purple"><HardDrive size={16} /></div><div><span className="stat-label">Captured Volume</span><strong className="stat-value">{formatBytes(stats.bytes)}</strong></div></div>
        <div className={`stat-card ${stats.anomalies > 0 ? 'stat-danger' : ''}`}><div className="stat-icon red"><ShieldAlert size={16} /></div><div><span className="stat-label">Flagged Anomalies</span><strong className="stat-value">{stats.anomalies}</strong></div></div>
      </section>

      <section className="analytics-strip">
        <div className="analytics-block">
          <div className="analytics-head"><span>Protocol Distribution</span><span className="muted-note">{packets.length} total</span></div>
          <div className="proto-bar-track">
            {['DNS', 'TCP', 'TLS', 'HTTP', 'ICMP'].map((proto) => {
              const count = packets.filter((p) => p.protocol === proto).length;
              if (!count) return null;
              return <div key={proto} className={`proto-segment ${proto.toLowerCase()}`} style={{ width: `${(count / packets.length) * 100}%` }} />;
            })}
          </div>
          <div className="proto-legend">
            {['DNS', 'TCP', 'TLS', 'HTTP', 'ICMP'].map((proto) => {
              const count = packets.filter((p) => p.protocol === proto).length;
              if (!count) return null;
              return (
                <button key={proto} className={`legend-item ${proto.toLowerCase()}`} onClick={() => { setFilter(filter === proto ? 'ALL' : proto); setCurrentIndex(0); }}>
                  <span className="legend-dot" />{proto} <strong>{count}</strong>
                </button>
              );
            })}
          </div>
        </div>

        <div className="analytics-block">
          <div className="analytics-head"><span>Anomaly Sparkline Timeline</span><span className="muted-note">{stats.anomalies} flagged • click tick</span></div>
          <div className="sparkline-track">
            {filtered.map((pkt, idx) => (
              <button
                key={`${pkt.id}-${idx}`}
                className={`spark-tick ${pkt.isAnomaly ? 'anomaly' : ''} ${idx === currentIndex ? 'active' : ''}`}
                style={{ height: `${Math.max(24, Math.min(100, (pkt.length / 550) * 100))}%` }}
                onClick={() => { setCurrentIndex(idx); setIsPlaying(false); }}
              />
            ))}
          </div>
        </div>
      </section>

      <main className="layout">
        <section className="canvas-card">
          <div className="card-head">
            <h2><Cpu size={15} /> Directed Flow Topology</h2>
            {activePacket && <span className={`live-proto-pill ${activePacket.protocol.toLowerCase()}`}>{activePacket.protocol} • {activePacket.src} → {activePacket.dst}</span>}
          </div>
          <div className="topology-wrap">
            <svg viewBox="0 0 640 370" className="topology">
              <defs>
                <filter id="glow" x="-60%" y="-60%" width="220%" height="220%"><feGaussianBlur stdDeviation="4" result="blur" /><feMerge><feMergeNode in="blur" /><feMergeNode in="SourceGraphic" /></feMerge></filter>
                <marker id="arrow" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse"><path d="M 0 1 L 10 5 L 0 9 z" fill="#38bdf8" /></marker>
                <marker id="arrow-danger" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse"><path d="M 0 1 L 10 5 L 0 9 z" fill="#f43f5e" /></marker>
              </defs>
              {recentTrails.map((t) => <path key={t.key} d={t.d} fill="none" stroke={t.color} strokeWidth="1.5" strokeDasharray="4 5" opacity={t.opacity} />)}
              {activePath && <path d={activePath} fill="none" stroke={activePacket.isAnomaly ? '#f43f5e' : '#38bdf8'} strokeWidth="2.4" markerEnd={activePacket.isAnomaly ? 'url(#arrow-danger)' : 'url(#arrow)'} />}
              {activePath && (
                <circle key={`${activePacket.id}-${currentIndex}`} r="6.5" filter="url(#glow)" className={`packet-dot ${activePacket.protocol.toLowerCase()} ${activePacket.isAnomaly ? 'anomaly' : ''}`}>
                  <animateMotion dur={`${0.85 / speed}s`} repeatCount="1" fill="freeze" path={activePath} />
                </circle>
              )}
              {nodes.map((node) => {
                const highlighted = activePacket?.src === node.ip || activePacket?.dst === node.ip;
                return (
                  <g key={node.ip} className="node-group">
                    {highlighted && <circle cx={node.x} cy={node.y} r="30" className={`node-halo ${activePacket?.isAnomaly ? 'halo-danger' : ''}`} />}
                    <circle cx={node.x} cy={node.y} r="22" className={`node-circle ${highlighted ? 'node-active' : ''}`} style={{ stroke: activePacket?.isAnomaly && highlighted ? '#f43f5e' : node.role.color }} />
                    <text x={node.x} y={node.y + 4} textAnchor="middle" className="node-role" style={{ fill: node.role.color }}>{node.role.tag}</text>
                    <circle cx={node.x + 19} cy={node.y - 16} r="10" fill="#0f172a" stroke="#33486e" strokeWidth="1" />
                    <text x={node.x + 19} y={node.y - 13} textAnchor="middle" fill="#e2e8f0" fontSize="9" fontWeight="700">{nodeCounts[node.ip] || 0}</text>
                    <rect x={node.x - 48} y={node.y + 28} width="96" height="20" rx="6" className="node-label-bg" />
                    <text x={node.x} y={node.y + 41} textAnchor="middle" className="node-label">{node.ip}</text>
                  </g>
                );
              })}
            </svg>
          </div>
          <div className="controls">
            <button className="ctrl-primary" onClick={() => setIsPlaying((p) => !p)}>{isPlaying ? <Pause size={15} /> : <Play size={15} />}</button>
            <button onClick={() => setCurrentIndex(0)}><RotateCcw size={15} /></button>
            <span className="frame-counter">{filtered.length ? currentIndex + 1 : 0} / {filtered.length}</span>
            <input type="range" min="0" max={Math.max(filtered.length - 1, 0)} value={currentIndex} onChange={(e) => setCurrentIndex(Number(e.target.value))} />
            <select value={speed} onChange={(e) => setSpeed(Number(e.target.value))}>
              <option value={0.5}>0.5x</option><option value={1}>1x</option><option value={2}>2x</option><option value={4}>4x</option>
            </select>
          </div>
        </section>

        <aside className="inspector-card">
          <div className="card-head">
            <div className="subtabs">
              {['decoded', 'raw', 'talkers'].map((tab) => (
                <button key={tab} className={`subtab ${inspectorTab === tab ? 'active' : ''}`} onClick={() => setInspectorTab(tab)}>
                  {tab === 'decoded' ? 'Decoded' : tab === 'raw' ? 'Raw JSON' : 'Talkers'}
                </button>
              ))}
            </div>
            {activePacket && <span className="packet-id-pill">#{activePacket.id}</span>}
          </div>

          {inspectorTab === 'talkers' ? (
            <div className="talkers-list">
              {talkers.map((t) => (
                <div key={t.ip} className="talker-row">
                  <div className="talker-meta"><span className="mono">{t.ip}</span><span className="mono">{formatBytes(t.bytes)}</span></div>
                  <div className="bar-track"><div className="bar-fill" style={{ width: `${t.pct}%` }} /></div>
                </div>
              ))}
            </div>
          ) : !activePacket ? (
            <div className="empty-state">No packets match your current filter.</div>
          ) : inspectorTab === 'raw' ? (
            <pre className="raw-json">{JSON.stringify(activePacket, null, 2)}</pre>
          ) : (
            <div className="detail-box">
              <div className={`status-banner ${activePacket.isAnomaly ? 'danger' : 'ok'}`}>
                {activePacket.isAnomaly ? <><AlertTriangle size={14} /> {activePacket.reasons.join(' • ')}</> : <><span className="ok-dot" /> Normal traffic frame</>}
              </div>
              <div className="kv-grid">
                <div className="kv-item"><span>Protocol</span><strong className={`proto-text ${activePacket.protocol.toLowerCase()}`}>{activePacket.protocol}</strong></div>
                <div className="kv-item"><span>Length</span><strong>{activePacket.length} bytes</strong></div>
                <div className="kv-item full"><span>Source IP</span><strong className="mono">{activePacket.src}</strong></div>
                <div className="kv-item full"><span>Destination IP</span><strong className="mono">{activePacket.dst}</strong></div>
                <div className="kv-item"><span>Offset</span><strong className="mono">+{(activePacket.timestamp - baseTimestamp).toFixed(2)}s</strong></div>
                <div className="kv-item">
                  <span>Flags</span>
                  <div className="flags-row">
                    {activePacket.flags?.length ? activePacket.flags.map((f) => <span key={f} className={`flag-pill ${f === 'RST' ? 'flag-rst' : ''}`}>{f}</span>) : <span className="muted-dash">NONE</span>}
                  </div>
                </div>
                <div className="kv-item full"><span>Decoded Info</span><p className="info-box">{activePacket.info}</p></div>
              </div>
            </div>
          )}
        </aside>
      </main>

      <section className="table-card">
        <div className="table-header">
          <div><h2>Capture Timeline ({filtered.length} packets)</h2><span className="muted-note">Click any row to inspect & replay</span></div>
          <div className="table-tools">
            <div className="search-wrap"><Search size={14} /><input type="text" placeholder="Search IP, protocol, info..." value={search} onChange={(e) => { setSearch(e.target.value); setCurrentIndex(0); }} /></div>
            <label className="chip"><input type="checkbox" checked={autoScroll} onChange={(e) => setAutoScroll(e.target.checked)} /> Auto-scroll</label>
            <button className={`anomaly-toggle ${onlyAnomalies ? 'active' : ''}`} onClick={() => { setOnlyAnomalies((v) => !v); setCurrentIndex(0); }}><AlertTriangle size={13} /> Anomalies Only</button>
          </div>
        </div>
        <div className="table-scroll">
          <table className="packet-table">
            <thead><tr><th>#</th><th>Time</th><th>Source</th><th>Destination</th><th>Protocol</th><th>Len</th><th>Info</th></tr></thead>
            <tbody>
              {filtered.map((pkt, idx) => (
                <tr key={`${pkt.id}-${idx}`} ref={(el) => { rowRefs.current[idx] = el; }} className={`${idx === currentIndex ? 'selected' : ''} ${pkt.isAnomaly ? 'row-anomaly' : ''}`} onClick={() => { setCurrentIndex(idx); setIsPlaying(false); }}>
                  <td className="mono">{pkt.id}</td>
                  <td className="mono muted-time">+{(pkt.timestamp - baseTimestamp).toFixed(2)}s</td>
                  <td className="mono">{pkt.src}</td>
                  <td className="mono">{pkt.dst}</td>
                  <td><span className={`proto-tag ${pkt.protocol.toLowerCase()}`}>{pkt.protocol}</span></td>
                  <td className="mono">{pkt.length}</td>
                  <td className="info-cell">{pkt.info}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>
    </div>
  );
}