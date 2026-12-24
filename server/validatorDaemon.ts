import http from 'node:http';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { WebSocket, WebSocketServer } from 'ws';
import { generateNodeKeypair, signEd25519, verifyEd25519, type Ed25519Keypair } from './crypto.ts';
import { generateBlsKeypair, verifyBlsPop, type BlsKeypair } from './bls.ts';

/**
 * Standalone Vektor Multi-Host Validator Daemon.
 * Run one instance per physical host/VM/container to operate Vektor over real
 * internet TLS/WebSocket (wss://) or HTTP/3 QUIC front proxies (Caddy / Envoy).
 *
 * Example (bound to loopback behind Caddy TLS/QUIC proxy):
 *   node dist/validatorDaemon.js --id val-helix --host 127.0.0.1 --port 4101 \
 *     --data-dir /var/lib/vektor/val-helix \
 *     --peers val-nordic=wss://nordic.vektor.example/p2p,val-aether=wss://aether.vektor.example/p2p
 */
function parseArg(flag: string, fallback: string): string {
  const idx = process.argv.indexOf(flag);
  return idx >= 0 && process.argv[idx + 1] ? process.argv[idx + 1] : fallback;
}

const nodeId = parseArg('--id', process.env['VEKTOR_NODE_ID'] || 'val-standalone');
const host = parseArg('--host', process.env['VEKTOR_NODE_HOST'] || '0.0.0.0');
const port = Number(parseArg('--port', process.env['VEKTOR_NODE_PORT'] || '4101'));
const dataDir = path.resolve(parseArg('--data-dir', process.env['VEKTOR_DATA_DIR'] || `./data/${nodeId}`));
const peersCsv = parseArg('--peers', process.env['VEKTOR_PEER_URLS'] || '');

if (!Number.isInteger(port) || port < 1 || port > 65535) {
  throw new Error(`Invalid validator port: ${port}`);
}

fs.mkdirSync(path.join(dataDir, 'keys'), { recursive: true });

function loadOrCreateJson<T>(filePath: string, factory: () => T): T {
  if (fs.existsSync(filePath)) {
    return JSON.parse(fs.readFileSync(filePath, 'utf8')) as T;
  }
  const value = factory();
  fs.writeFileSync(`${filePath}.tmp`, JSON.stringify(value, null, 2), { mode: 0o600 });
  fs.renameSync(`${filePath}.tmp`, filePath);
  return value;
}

const ed25519Key = loadOrCreateJson<Ed25519Keypair>(path.join(dataDir, 'keys', 'ed25519.json'), generateNodeKeypair);
const blsKey = loadOrCreateJson<BlsKeypair>(path.join(dataDir, 'keys', 'bls12-381.json'), generateBlsKeypair);
const blsPopVerified = verifyBlsPop(blsKey.publicKeyHex, blsKey.popSignatureHex);

interface OutboundPeerState {
  url: string;
  connected: boolean;
  lastAuthedAt: number | null;
  ws: WebSocket | null;
  retryTimer: ReturnType<typeof setTimeout> | null;
}

const peerRegistry = new Map<string, OutboundPeerState>();
for (const entry of peersCsv.split(',').map((s) => s.trim()).filter(Boolean)) {
  const eqIdx = entry.indexOf('=');
  if (eqIdx <= 0) continue;
  const id = entry.slice(0, eqIdx).trim();
  const url = entry.slice(eqIdx + 1).trim();
  if (id && id !== nodeId && (url.startsWith('ws://') || url.startsWith('wss://'))) {
    peerRegistry.set(id, { url, connected: false, lastAuthedAt: null, ws: null, retryTimer: null });
  }
}

const inboundPeers = new Map<string, { authenticatedAt: number; publicKeyHex: string }>();

const server = http.createServer((req, res) => {
  if (req.url === '/healthz') {
    const outboundAuthenticated = Array.from(peerRegistry.entries())
      .filter(([, p]) => p.connected)
      .map(([id, p]) => ({ id, url: p.url, lastAuthedAt: p.lastAuthedAt }));

    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(
      JSON.stringify({
        ok: true,
        nodeId,
        listen: `${host}:${port}`,
        peerId: ed25519Key.peerId,
        ed25519PublicKeyHex: ed25519Key.publicKeyHex,
        blsPublicKeyHex: blsKey.publicKeyHex,
        blsPopSignatureHex: blsKey.popSignatureHex,
        blsPopVerified,
        configuredPeers: peerRegistry.size,
        authenticatedOutboundCount: outboundAuthenticated.length,
        authenticatedInboundCount: inboundPeers.size,
        authenticatedOutboundPeers: outboundAuthenticated,
        authenticatedInboundPeers: Array.from(inboundPeers.keys()),
      })
    );
    return;
  }
  res.writeHead(404).end();
});

const wss = new WebSocketServer({ server, path: '/p2p' });
wss.on('connection', (ws) => {
  const nonce = crypto.randomBytes(24).toString('hex');
  let authenticatedSenderId: string | null = null;

  ws.send(JSON.stringify({ kind: 'AUTH_CHALLENGE', peerId: ed25519Key.peerId, nonce }));
  ws.on('message', (raw) => {
    try {
      const msg = JSON.parse(raw.toString('utf8')) as {
        kind?: string;
        senderId?: string;
        publicKeyHex?: string;
        signatureHex?: string;
      };
      if (msg.kind === 'AUTH_RESPONSE' && msg.senderId && msg.publicKeyHex && msg.signatureHex) {
        const ok = verifyEd25519(`VEKTOR:P2P_AUTH:v1:${msg.senderId}:${nonce}`, msg.publicKeyHex, msg.signatureHex);
        if (!ok) {
          ws.close(4001, 'Invalid peer handshake signature');
          return;
        }
        authenticatedSenderId = msg.senderId;
        inboundPeers.set(msg.senderId, { authenticatedAt: Date.now(), publicKeyHex: msg.publicKeyHex });
        ws.send(JSON.stringify({ kind: 'AUTH_OK', senderId: nodeId }));
      }
    } catch {
      ws.close(4002, 'Malformed frame');
    }
  });
  ws.on('close', () => {
    if (authenticatedSenderId) {
      inboundPeers.delete(authenticatedSenderId);
    }
  });
});

let shuttingDown = false;

for (const [peerId, info] of peerRegistry.entries()) {
  const dial = () => {
    if (shuttingDown) return;
    const ws = new WebSocket(info.url);
    info.ws = ws;
    ws.on('message', (raw) => {
      try {
        const msg = JSON.parse(raw.toString('utf8')) as { kind?: string; nonce?: string };
        if (msg.kind === 'AUTH_CHALLENGE' && msg.nonce) {
          const sig = signEd25519(`VEKTOR:P2P_AUTH:v1:${nodeId}:${msg.nonce}`, ed25519Key.privateKeyPem);
          ws.send(
            JSON.stringify({
              kind: 'AUTH_RESPONSE',
              senderId: nodeId,
              publicKeyHex: ed25519Key.publicKeyHex,
              signatureHex: sig,
            })
          );
        } else if (msg.kind === 'AUTH_OK') {
          info.connected = true;
          info.lastAuthedAt = Date.now();
          console.log(`[${nodeId}] authenticated peer ${peerId} (${info.url})`);
        }
      } catch {
        // Ignore malformed peer frame
      }
    });
    ws.on('close', () => {
      info.connected = false;
      info.ws = null;
      if (!shuttingDown) {
        info.retryTimer = setTimeout(dial, 2000);
        info.retryTimer.unref?.();
      }
    });
    ws.on('error', () => {
      if (ws.readyState === WebSocket.CONNECTING || ws.readyState === WebSocket.OPEN) {
        ws.close();
      }
    });
  };
  dial();
}

function shutdown(): void {
  if (shuttingDown) return;
  shuttingDown = true;
  for (const info of peerRegistry.values()) {
    if (info.retryTimer) clearTimeout(info.retryTimer);
    info.ws?.close();
  }
  wss.close(() => {
    server.close(() => process.exit(0));
  });
}

process.on('SIGINT', shutdown);
process.on('SIGTERM', shutdown);

server.listen(port, host, () => {
  console.log(`Vektor validator daemon "${nodeId}" listening on ${host}:${port} (BLS12-381 PoP=${blsPopVerified} + Ed25519)`);
});
