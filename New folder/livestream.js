import fs from 'fs';

const TSHARK_BIN = fs.existsSync('C:\\Program Files\\Wireshark\\tshark.exe')
  ? 'C:\\Program Files\\Wireshark\\tshark.exe'
  : 'tshark';
import { execFile, spawn } from 'child_process';
import { WebSocketServer } from 'ws';

const PROTOCOLS = ['DNS', 'TCP', 'TLS', 'HTTP', 'ICMP'];

function classifyProtocol(proto = '') {
  const upper = String(proto).toUpperCase();
  if (upper.includes('DNS')) return 'DNS';
  if (upper.includes('TLS') || upper.includes('SSL') || upper.includes('QUIC')) return 'TLS';
  if (upper.includes('HTTP')) return 'HTTP';
  if (upper.includes('ICMP')) return 'ICMP';
  return 'TCP';
}

export function listCaptureInterfaces() {
  return new Promise((resolve) => {
    execFile(TSHARK_BIN, ['-D'], { timeout: 4000 }, (err, stdout) => {
      if (err || !stdout) {
        return resolve({ tsharkAvailable: false, interfaces: [] });
      }
      const interfaces = stdout
        .split(/\r?\n/)
        .map((line) => line.trim())
        .filter(Boolean)
        .map((line) => {
          const match = line.match(/^(\d+)\.\s+([^\s(]+)(?:\s+\((.+)\))?/);
          if (!match) return { id: line, name: line, label: line };
          return {
            id: match[1],
            name: match[2],
            label: match[3] ? `${match[2]} (${match[3]})` : match[2],
          };
        });
      resolve({ tsharkAvailable: true, interfaces });
    });
  });
}

export function createLiveStreamManager(httpServer, { maxBuffer = 1000 } = {}) {
  const wss = new WebSocketServer({ server: httpServer, path: '/ws/live' });

  let running = false;
  let mode = 'demo'; // 'demo' | 'tshark'
  let interfaceName = '';
  let seq = 1;
  let buffer = [];
  let pendingBatch = [];
  let tsharkProc = null;
  let demoTimer = null;

  const broadcast = (payload) => {
    const raw = JSON.stringify(payload);
    for (const client of wss.clients) {
      if (client.readyState === 1) {
        client.send(raw);
      }
    }
  };

  const pushPacket = (pkt) => {
    const normalized = {
      id: pkt.id ?? seq++,
      timestamp: Number(pkt.timestamp ?? Date.now() / 1000),
      src: pkt.src || '192.168.1.10',
      dst: pkt.dst || '8.8.8.8',
      protocol: PROTOCOLS.includes(pkt.protocol) ? pkt.protocol : 'TCP',
      length: Number(pkt.length) || 64,
      info: pkt.info || 'Live packet',
      flags: Array.isArray(pkt.flags) ? pkt.flags : [],
    };
    buffer.push(normalized);
    if (buffer.length > maxBuffer) {
      buffer = buffer.slice(-maxBuffer);
    }
    pendingBatch.push(normalized);
  };

  const flushTimer = setInterval(() => {
    if (!pendingBatch.length) return;
    const batch = pendingBatch;
    pendingBatch = [];
    broadcast({ type: 'packets', packets: batch, totalBuffered: buffer.length });
  }, 250);

  const stopCapture = () => {
    running = false;
    if (demoTimer) {
      clearInterval(demoTimer);
      demoTimer = null;
    }
    if (tsharkProc) {
      tsharkProc.kill();
      tsharkProc = null;
    }
    broadcast({ type: 'status', running: false, mode, interfaceName });
  };

  const startDemoStream = () => {
    const sampleHosts = [
      '192.168.1.10',
      '192.168.1.24',
      '192.168.1.1',
      '8.8.8.8',
      '1.1.1.1',
      '142.250.190.78',
    ];

    demoTimer = setInterval(() => {
      if (!running) return;
      const tick = seq;
      const isBurst = tick % 25 === 0;
      const count = isBurst ? 6 : 1;

      for (let i = 0; i < count; i++) {
        const src = isBurst ? '192.168.1.99' : sampleHosts[tick % sampleHosts.length];
        const dst = isBurst ? '192.168.1.10' : sampleHosts[(tick + 2) % sampleHosts.length];
        const proto = isBurst ? 'TCP' : PROTOCOLS[1 + (tick % (PROTOCOLS.length - 1))];
        const isDnsTunnel = proto === 'DNS' && tick % 11 === 0;
        const isRst = isBurst && i === count - 1;

        pushPacket({
          id: seq++,
          timestamp: Number((Date.now() / 1000).toFixed(3)),
          src,
          dst,
          protocol: isDnsTunnel ? 'DNS' : proto,
          length: isDnsTunnel ? 420 : proto === 'TCP' ? 66 : 148,
          flags: isRst ? ['RST', 'ACK'] : proto === 'TCP' ? ['SYN', 'ACK'] : [],
          info: isBurst
            ? `${50000 + i} → ${22 + i} [${isRst ? 'RST, ACK' : 'SYN'}]`
            : isDnsTunnel
              ? 'TXT exfil-probe.live.example'
              : `${proto} live telemetry frame`,
        });
      }
    }, 450);
  };

  const startTsharkStream = (iface) => {
    const args = [
      '-i',
      iface || '1',
      '-l',
      '-T',
      'fields',
      '-e',
      'frame.number',
      '-e',
      'frame.time_epoch',
      '-e',
      'ip.src',
      '-e',
      'ip.dst',
      '-e',
      '_ws.col.Protocol',
      '-e',
      'frame.len',
      '-e',
      '_ws.col.Info',
    ];

    tsharkProc = spawn('tshark', args, { windowsHide: true });
    let leftover = '';

    tsharkProc.stdout.on('data', (chunk) => {
      leftover += chunk.toString('utf8');
      const lines = leftover.split(/\r?\n/);
      leftover = lines.pop() || '';

      for (const line of lines) {
        if (!line.trim()) continue;
        const [num, epoch, src, dst, proto, len, ...infoParts] = line.split('\t');
        const info = infoParts.join('\t');
        const flags = [];
        if (/SYN/i.test(info)) flags.push('SYN');
        if (/ACK/i.test(info)) flags.push('ACK');
        if (/RST/i.test(info)) flags.push('RST');

        pushPacket({
          id: Number(num) || seq++,
          timestamp: Number(epoch) || Date.now() / 1000,
          src: src || 'unknown-src',
          dst: dst || 'unknown-dst',
          protocol: classifyProtocol(proto),
          length: Number(len) || 0,
          info: info || 'tshark frame',
          flags,
        });
      }
    });

    tsharkProc.stderr.on('data', (errChunk) => {
      broadcast({ type: 'error', message: errChunk.toString('utf8').trim() });
    });

    tsharkProc.on('exit', () => {
      if (running && mode === 'tshark') {
        stopCapture();
      }
    });
  };

  const startCapture = ({ mode: nextMode = 'demo', interfaceName: nextIface = '' } = {}) => {
    stopCapture();
    mode = nextMode === 'tshark' ? 'tshark' : 'demo';
    interfaceName = nextIface;
    running = true;
    broadcast({ type: 'status', running: true, mode, interfaceName });

    if (mode === 'tshark') {
      startTsharkStream(interfaceName);
    } else {
      startDemoStream();
    }
  };

  wss.on('connection', (ws) => {
    ws.send(
      JSON.stringify({
        type: 'snapshot',
        running,
        mode,
        interfaceName,
        packets: buffer.slice(-200),
      })
    );

    ws.on('message', (raw) => {
      try {
        const msg = JSON.parse(raw.toString('utf8'));
        if (msg.type === 'start') {
          startCapture({ mode: msg.mode, interfaceName: msg.interfaceName });
        } else if (msg.type === 'stop') {
          stopCapture();
        } else if (msg.type === 'clear') {
          buffer = [];
          pendingBatch = [];
          broadcast({ type: 'cleared' });
        }
      } catch {
        ws.send(JSON.stringify({ type: 'error', message: 'Invalid WebSocket message' }));
      }
    });
  });

  return {
    getBuffer: () => [...buffer],
    getStatus: () => ({ running, mode, interfaceName, buffered: buffer.length }),
    clearBuffer: () => {
      buffer = [];
    },
    close: () => {
      clearInterval(flushTimer);
      stopCapture();
      wss.close();
    },
  };
}