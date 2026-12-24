import http from 'node:http';
import crypto from 'node:crypto';
import path from 'node:path';
import fs from 'node:fs';
import express from 'express';
import cookieParser from 'cookie-parser';
import { WebSocket, WebSocketServer } from 'ws';
import { VektorClusterEngine } from './server/nodeEngine.ts';
import { VektorIdentityEngine } from './server/identityEngine.ts';
import { VektorLedgerEngine } from './server/ledgerEngine.ts';
import {
  SESSION_COOKIE_NAME,
  STATE_COOKIE_NAME,
  buildProviderSubjectDigest,
  consumeOAuthState,
  createOAuthState,
  deleteIdentitySession,
  getProviderConfig,
  getRedirectUri,
  getVerifiedIdentitySession,
  isAllowedRequestOrigin,
  renderOAuthCallbackHtml,
  saveVerifiedIdentitySession,
  type OAuthProviderId,
} from './server/oauthHelpers.ts';
import type { NodeBehavior } from './server/types.ts';

const PORT = Number(process.env.PORT ?? 3000);
const IS_PROD = process.env.NODE_ENV === 'production';

async function main() {
  const app = express();
  app.set('trust proxy', 1); // Required so Secure SameSite=None cookies work behind TLS proxy
  app.disable('x-powered-by');
  app.use(express.json({ limit: '256kb' }));
  app.use(cookieParser());

  const identity = new VektorIdentityEngine();
  const ledger = new VektorLedgerEngine({ identity });
  const cluster = new VektorClusterEngine({ autoStart: true, intervalMs: 2800, ledger });
  await cluster.startMesh();

  // REST API endpoints (strict input validation, zero private keys exposed)
  app.get('/api/cluster/state', (_req, res) => {
    res.json(cluster.getSnapshot());
  });

  app.post('/api/cluster/step', (_req, res) => {
    const result = cluster.stepRound(true);
    res.json(result);
  });

  app.post('/api/cluster/mode', (req, res) => {
    const running = req.body?.running;
    if (typeof running !== 'boolean') {
      res.status(400).json({ error: 'Field "running" must be a boolean.' });
      return;
    }
    res.json({ snapshot: cluster.setRunning(running) });
  });

  app.post('/api/cluster/node/:id/behavior', (req, res) => {
    const id = String(req.params.id ?? '');
    const behavior = String(req.body?.behavior ?? '') as NodeBehavior;
    if (!['honest', 'offline', 'equivocator'].includes(behavior)) {
      res.status(400).json({ error: 'Invalid behavior. Use honest, offline, or equivocator.' });
      return;
    }
    const result = cluster.setNodeBehavior(id, behavior);
    if (!result.ok) {
      res.status(400).json(result);
      return;
    }
    res.json(result);
  });

  app.post('/api/cluster/node/:id/unjail', (req, res) => {
    const id = String(req.params.id ?? '');
    const result = cluster.unjailNode(id);
    if (!result.ok) {
      res.status(400).json(result);
      return;
    }
    res.json(result);
  });

  app.post('/api/cluster/partition', (req, res) => {
    const preset = String(req.body?.preset ?? '');
    if (!['none', 'majority-minority', 'deadlock-3v3'].includes(preset)) {
      res.status(400).json({ error: 'Invalid partition preset.' });
      return;
    }
    const snapshot = cluster.setPartitionPreset(
      preset as 'none' | 'majority-minority' | 'deadlock-3v3'
    );
    res.json({ snapshot });
  });

  app.post('/api/cluster/verify-qc', (_req, res) => {
    res.json(cluster.verifyClusterIntegrity());
  });

  app.post('/api/cluster/reset', (_req, res) => {
    res.json({ snapshot: cluster.resetCluster() });
  });

  // Proof-of-Personhood & Sybil-resistant Quadratic Voting endpoints
  app.get('/api/identity/state', (_req, res) => {
    res.json(identity.getSnapshot());
  });

  app.post('/api/identity/challenge', (req, res) => {
    const result = identity.issueChallenge(String(req.body?.walletAddress ?? ''));
    if (!result.ok) {
      res.status(400).json(result);
      return;
    }
    res.json(result);
  });

  // External Proof-of-Personhood OAuth 2.0 / OIDC endpoints (GitHub & Google)
  const OAUTH_COOKIE_BASE = {
    httpOnly: true,
    secure: true,
    sameSite: 'none' as const,
    path: '/',
  };
  const OAUTH_STATE_COOKIE_BASE = {
    httpOnly: true,
    secure: true,
    sameSite: 'none' as const,
    path: '/auth/callback',
  };

  app.get('/api/auth/providers', (_req, res) => {
    res.json({
      github: { configured: getProviderConfig('github').configured, label: 'GitHub OAuth' },
      google: { configured: getProviderConfig('google').configured, label: 'Google OIDC' },
      redirectUri: getRedirectUri('/auth/callback'),
    });
  });

  app.get('/api/auth/url', (req, res) => {
    const providerParam = String(req.query['provider'] ?? 'github');
    const provider: OAuthProviderId = providerParam === 'google' ? 'google' : 'github';
    const cfg = getProviderConfig(provider);
    if (!cfg.configured) {
      const envPrefix = provider === 'google' ? 'GOOGLE' : 'GITHUB';
      res.status(400).json({
        error: `${cfg.label} is not configured yet. Add ${envPrefix}_CLIENT_ID and ${envPrefix}_CLIENT_SECRET in Settings > Secrets.`,
      });
      return;
    }

    const { state, nonce, codeChallenge } = createOAuthState(provider);
    res.cookie(STATE_COOKIE_NAME, nonce, {
      ...OAUTH_STATE_COOKIE_BASE,
      maxAge: 10 * 60 * 1000,
    });

    const params = new URLSearchParams({
      client_id: cfg.clientId,
      redirect_uri: getRedirectUri('/auth/callback'),
      response_type: 'code',
      scope: cfg.scope,
      state,
      code_challenge: codeChallenge,
      code_challenge_method: 'S256',
    });
    res.json({ url: `${cfg.authorizeUrl}?${params.toString()}` });
  });

  app.get(['/auth/callback', '/auth/callback/'], async (req, res) => {
    const error = typeof req.query['error'] === 'string' ? req.query['error'] : undefined;
    const code = typeof req.query['code'] === 'string' ? req.query['code'] : undefined;
    const state = typeof req.query['state'] === 'string' ? req.query['state'] : undefined;
    const stateNonce = req.cookies?.[STATE_COOKIE_NAME] as string | undefined;

    res.clearCookie(STATE_COOKIE_NAME, OAUTH_STATE_COOKIE_BASE);

    if (error || !code) {
      res.status(400).type('html').send(renderOAuthCallbackHtml(false, error || 'Missing authorization code'));
      return;
    }

    const consumed = consumeOAuthState(state, stateNonce);
    if (!consumed.ok) {
      res.status(400).type('html').send(renderOAuthCallbackHtml(false, 'Invalid or expired OAuth state'));
      return;
    }

    const cfg = getProviderConfig(consumed.provider);
    try {
      const tokenResp = await fetch(cfg.tokenUrl, {
        method: 'POST',
        headers: {
          Accept: 'application/json',
          'Content-Type': 'application/x-www-form-urlencoded',
        },
        body: new URLSearchParams({
          grant_type: 'authorization_code',
          client_id: cfg.clientId,
          client_secret: cfg.clientSecret,
          code,
          redirect_uri: getRedirectUri('/auth/callback'),
          code_verifier: consumed.codeVerifier,
        }),
      });
      const tokenData = (await tokenResp.json()) as { access_token?: string; error?: string };
      if (!tokenResp.ok || !tokenData.access_token) {
        throw new Error(tokenData.error || 'OAuth token exchange failed');
      }

      // Fetch verified user identifier strictly on server and hash immediately (zero raw PII saved)
      let subjectDigest = '';
      let maskedLabel = '';
      let emailVerified = false;
      let antiSybilBonus = 35;

      if (consumed.provider === 'google') {
        const userResp = await fetch('https://openidconnect.googleapis.com/v1/userinfo', {
          headers: { Authorization: `Bearer ${tokenData.access_token}` },
        });
        const profile = (await userResp.json()) as { sub?: string; email_verified?: boolean };
        if (!userResp.ok || !profile.sub) throw new Error('Google userinfo lookup failed');
        if (!profile.email_verified) throw new Error('Google account email is not verified');
        subjectDigest = buildProviderSubjectDigest('google', profile.sub);
        maskedLabel = `Google OIDC #${subjectDigest.slice(0, 6)}`;
        emailVerified = true;
        antiSybilBonus = 40;
      } else {
        const userResp = await fetch('https://api.github.com/user', {
          headers: {
            Authorization: `Bearer ${tokenData.access_token}`,
            Accept: 'application/vnd.github+json',
            'User-Agent': 'Vektor-Protocol-PoP',
          },
        });
        const profile = (await userResp.json()) as { id?: number; created_at?: string; public_repos?: number };
        if (!userResp.ok || !profile.id) throw new Error('GitHub user lookup failed');
        const accountAgeDays = profile.created_at
          ? Math.max(0, (Date.now() - Date.parse(profile.created_at)) / 86_400_000)
          : 0;
        subjectDigest = buildProviderSubjectDigest('github', String(profile.id));
        maskedLabel = `GitHub #${subjectDigest.slice(0, 6)}`;
        emailVerified = true;
        antiSybilBonus = accountAgeDays >= 30 ? 40 : 25;
      }

      const sessionId = crypto.randomBytes(32).toString('hex');
      saveVerifiedIdentitySession(sessionId, {
        provider: consumed.provider,
        subjectDigest,
        maskedLabel,
        emailVerified,
        antiSybilBonus,
        verifiedAt: Date.now(),
      });

      res.cookie(SESSION_COOKIE_NAME, sessionId, {
        ...OAUTH_COOKIE_BASE,
        maxAge: 7 * 24 * 60 * 60 * 1000,
      });
      res.type('html').send(renderOAuthCallbackHtml(true));
    } catch (err) {
      console.error('External identity OAuth callback error:', err);
      // Avoid 502/503/504 (intercepted by reverse proxy warmup page)
      res.status(500).type('html').send(renderOAuthCallbackHtml(false, 'External identity verification failed'));
    }
  });

  app.get('/api/auth/status', (req, res) => {
    const sid = req.cookies?.[SESSION_COOKIE_NAME] as string | undefined;
    const session = getVerifiedIdentitySession(sid);
    if (!session) {
      res.json({ connected: false, provider: null, maskedLabel: null });
      return;
    }
    res.json({
      connected: true,
      provider: session.provider,
      maskedLabel: session.maskedLabel,
      emailVerified: session.emailVerified,
      antiSybilBonus: session.antiSybilBonus,
      verifiedAt: session.verifiedAt,
    });
  });

  app.post('/api/auth/logout', (req, res) => {
    if (!isAllowedRequestOrigin(req.headers.origin)) {
      res.status(403).json({ error: 'Forbidden origin' });
      return;
    }
    const sid = req.cookies?.[SESSION_COOKIE_NAME] as string | undefined;
    deleteIdentitySession(sid);
    res.clearCookie(SESSION_COOKIE_NAME, OAUTH_COOKIE_BASE);
    res.json({ ok: true });
  });

  app.post('/api/identity/verify', (req, res) => {
    const body = req.body ?? {};
    // Only accept externalProvider from a verified server-side HttpOnly OAuth session cookie
    const sid = req.cookies?.[SESSION_COOKIE_NAME] as string | undefined;
    const oauthSession = getVerifiedIdentitySession(sid);
    const derivedHandle = oauthSession
      ? `${oauthSession.provider}:${oauthSession.subjectDigest}`
      : typeof body.identityHandle === 'string'
      ? body.identityHandle
      : undefined;

    const result = identity.verifyAndIssueCredential({
      walletAddress: String(body.walletAddress ?? ''),
      displayAlias: String(body.displayAlias ?? ''),
      challengeId: String(body.challengeId ?? ''),
      devicePublicKeyHex: String(body.devicePublicKeyHex ?? ''),
      deviceSignatureHex: String(body.deviceSignatureHex ?? ''),
      deviceBindingType:
        body.deviceBindingType === 'webauthn_passkey'
          ? 'webauthn_passkey'
          : 'ecdsa_p256_webcrypto',
      identityHandle: derivedHandle,
      stakeBondVkt: Number(body.stakeBondVkt ?? 0),
      zkCommitmentHex: typeof body.zkCommitmentHex === 'string' ? body.zkCommitmentHex : undefined,
      externalProvider: oauthSession?.provider ?? null,
    });
    if (!result.ok) {
      res.status(result.code?.startsWith('DUPLICATE_') ? 409 : 400).json(result);
      return;
    }
    res.json(result);
  });

  app.post('/api/identity/zk-vote', (req, res) => {
    const choice = String(req.body?.choice ?? '');
    if (!['for', 'against', 'abstain'].includes(choice)) {
      res.status(400).json({ ok: false, error: 'Choice must be for, against, or abstain.' });
      return;
    }
    const result = identity.castZkRingVote({
      proposalId: String(req.body?.proposalId ?? ''),
      choice: choice as 'for' | 'against' | 'abstain',
      stakeVkt: Number(req.body?.stakeVkt ?? 0),
      zkProof: req.body?.zkProof,
    });
    if (!result.ok) {
      res.status(result.code === 'DUPLICATE_ZK_NULLIFIER' ? 409 : 400).json(result);
      return;
    }
    res.json(result);
  });

  app.post('/api/identity/link-wallet', (req, res) => {
    const result = identity.linkWalletToCredential(
      String(req.body?.credentialId ?? ''),
      String(req.body?.walletAddress ?? '')
    );
    if (!result.ok) {
      res.status(400).json(result);
      return;
    }
    res.json(result);
  });

  app.post('/api/identity/vouch', (req, res) => {
    const result = identity.vouchForIdentity(
      String(req.body?.voucherCredentialId ?? ''),
      String(req.body?.targetCredentialId ?? '')
    );
    if (!result.ok) {
      res.status(400).json(result);
      return;
    }
    res.json(result);
  });

  app.post('/api/identity/slash', (req, res) => {
    const credId = String(req.body?.credentialId ?? '');
    const reason = String(req.body?.reason ?? 'Confirmed Sybil duplicate violation').slice(0, 120);
    const result = identity.slashCredentialForSybil(credId, reason);
    if (!result.ok) {
      res.status(400).json(result);
      return;
    }
    res.json(result);
  });

  app.post('/api/identity/vote', (req, res) => {
    const choice = String(req.body?.choice ?? '');
    if (!['for', 'against', 'abstain'].includes(choice)) {
      res.status(400).json({ ok: false, error: 'Choice must be for, against, or abstain.' });
      return;
    }
    const result = identity.castShieldedVote({
      proposalId: String(req.body?.proposalId ?? ''),
      credentialId: String(req.body?.credentialId ?? ''),
      walletAddress: String(req.body?.walletAddress ?? ''),
      stakeVkt: Number(req.body?.stakeVkt ?? 0),
      choice: choice as 'for' | 'against' | 'abstain',
    });
    if (!result.ok) {
      res.status(400).json(result);
      return;
    }
    res.json(result);
  });

  app.post('/api/identity/simulate-sybil', (req, res) => {
    const result = identity.simulateSybilSplitAttack({
      proposalId: typeof req.body?.proposalId === 'string' ? req.body.proposalId : 'PROP-QV-101',
      walletCount: Number(req.body?.walletCount ?? 5),
      totalStakeVkt: Number(req.body?.totalStakeVkt ?? 10000),
    });
    if (!result.ok) {
      res.status(400).json(result);
      return;
    }
    res.json(result);
  });

  app.post('/api/identity/audit', (_req, res) => {
    res.json(identity.auditIntegrity());
  });

  app.post('/api/identity/reset', (_req, res) => {
    res.json({ snapshot: identity.reset() });
  });

  // Unified Authoritative Ledger endpoints (signed with browser ECDSA P-256 keys, finalized by 6-node Ed25519 BFT)
  app.get('/api/ledger/state', (_req, res) => {
    res.json(ledger.getSnapshot());
  });

  app.get('/api/ledger/tx/:txId/proof', (req, res) => {
    const proof = ledger.getMerkleProof(String(req.params.txId ?? ''));
    if (!proof) {
      res.status(404).json({ ok: false, error: 'Finalized transaction proof not found.' });
      return;
    }
    res.json(proof);
  });

  app.post('/api/ledger/tx', (req, res) => {
    const result = ledger.submitSignedTransaction({
      payload: req.body?.payload,
      signerPublicKeyHex: String(req.body?.signerPublicKeyHex ?? ''),
      signatureHex: String(req.body?.signatureHex ?? ''),
    });
    if (!result.ok || !result.tx) {
      res.status(result.code === 'SYBIL_UNVERIFIED' ? 403 : 400).json(result);
      return;
    }

    cluster.publishMempoolTxGossip(
      result.tx.txHash,
      `Mempool queued ${result.tx.payload.kind} (${result.tx.txHash.slice(0, 8)}…) from ${result.tx.payload.fromAddress.slice(0, 10)}…`
    );

    // If consensus is running and quorum-capable, fast-finalize cleanly into the next Ed25519 QC block
    let committedBlockHeight: number | null = null;
    const snapBefore = cluster.getSnapshot();
    const shouldFastFinalize =
      req.body?.fastFinalize !== false &&
      snapBefore.running &&
      snapBefore.health !== 'partition_halted';
    if (shouldFastFinalize) {
      const stepRes = cluster.stepRound(true);
      if (stepRes.committed && stepRes.block) {
        committedBlockHeight = stepRes.block.height;
      }
    }

    res.json({
      ok: true,
      tx: result.tx,
      status: committedBlockHeight !== null ? 'finalized' : 'pending_mempool',
      blockHeight: committedBlockHeight,
      ledgerSnapshot: ledger.getSnapshot(),
      clusterSnapshot: cluster.getSnapshot(),
    });
  });

  app.post('/api/ledger/reset', (_req, res) => {
    const snap = ledger.reset();
    broadcast({ type: 'ledger:update', ledgerSnapshot: snap });
    res.json({ snapshot: snap });
  });

  const server = http.createServer(app);

  // WebSocket server sharing port 3000 for live consensus & gossip streaming
  const wss = new WebSocketServer({ server, path: '/ws/consensus' });

  const broadcast = (payload: unknown) => {
    const serialized = JSON.stringify(payload);
    for (const client of wss.clients) {
      if (client.readyState === WebSocket.OPEN) {
        client.send(serialized);
      }
    }
  };

  cluster.subscribe((event) => {
    broadcast(event);
  });

  wss.on('connection', (socket) => {
    // Initial full snapshot sync for newly connected or reconnecting clients
    socket.send(
      JSON.stringify({
        type: 'init',
        seq: cluster.getSnapshot().lastSeq,
        snapshot: cluster.getSnapshot(),
        ledgerSnapshot: ledger.getSnapshot(),
      })
    );
  });

  // Mount Vite middleware in dev, or serve static dist/ in production
  if (!IS_PROD) {
    const { createServer: createViteServer } = await import('vite');
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else {
    const distDir = path.resolve(process.cwd(), 'dist');
    app.use(express.static(distDir));
    app.get('*', (_req, res) => {
      const indexPath = path.resolve(distDir, 'index.html');
      if (fs.existsSync(indexPath)) {
        res.sendFile(indexPath);
      } else {
        res.status(404).send('Build not found. Run npm run build first.');
      }
    });
  }

  server.listen(PORT, '0.0.0.0', () => {
    console.log(`Vektor server listening on http://localhost:${PORT} (WS: /ws/consensus)`);
  });

  const shutdown = () => {
    void cluster.destroyAsync().finally(() => {
      wss.close();
      server.close(() => process.exit(0));
    });
  };
  process.on('SIGINT', shutdown);
  process.on('SIGTERM', shutdown);
}

main().catch((err) => {
  console.error('Failed to start Vektor server:', err);
  process.exit(1);
});
