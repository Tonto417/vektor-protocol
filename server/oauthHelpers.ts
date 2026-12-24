import crypto from 'node:crypto';

export type OAuthProviderId = 'github' | 'google';

const STATE_TTL_MS = 10 * 60 * 1000; // 10 minutes
const MAX_PENDING_STATES = 1000;
const SESSION_TTL_MS = 7 * 24 * 60 * 60 * 1000; // 7 days
const MAX_SESSIONS = 5000;

interface PendingStateEntry {
  provider: OAuthProviderId;
  nonceHash: string;
  codeVerifier: string;
  expiresAt: number;
}

export interface VerifiedExternalIdentity {
  provider: OAuthProviderId;
  subjectDigest: string; // One-way SHA-256 digest of provider + sub/id (zero raw email/ID stored!)
  maskedLabel: string; // Non-PII display label, e.g. "GitHub #a91f" or "Google Verified"
  emailVerified: boolean;
  antiSybilBonus: number;
  verifiedAt: number;
  expiresAt: number;
}

const globalStore = globalThis as typeof globalThis & {
  __vektorOAuthPendingStates?: Map<string, PendingStateEntry>;
  __vektorOAuthSessions?: Map<string, VerifiedExternalIdentity>;
};

const pendingStates = (globalStore.__vektorOAuthPendingStates ??= new Map());
const sessions = (globalStore.__vektorOAuthSessions ??= new Map());

export const STATE_COOKIE_NAME = 'oauth_state_nonce';
export const SESSION_COOKIE_NAME = 'oauth_session';

export function getAppUrl(): string {
  const raw = process.env['APP_URL'] || 'http://localhost:3000';
  return raw.replace(/\/+$/, '');
}

export function getExpectedOrigin(): string {
  return new URL(getAppUrl()).origin;
}

export function isAllowedRequestOrigin(originHeader: string | undefined): boolean {
  return Boolean(originHeader && originHeader === getExpectedOrigin());
}

export function getRedirectUri(callbackPath = '/auth/callback'): string {
  return `${getAppUrl()}${callbackPath}`;
}

export function getProviderConfig(provider: OAuthProviderId): {
  configured: boolean;
  clientId: string;
  clientSecret: string;
  authorizeUrl: string;
  tokenUrl: string;
  scope: string;
  label: string;
} {
  if (provider === 'google') {
    const clientId = (process.env['GOOGLE_CLIENT_ID'] || '').trim();
    const clientSecret = (process.env['GOOGLE_CLIENT_SECRET'] || '').trim();
    return {
      configured: Boolean(clientId && clientSecret),
      clientId,
      clientSecret,
      authorizeUrl: 'https://accounts.google.com/o/oauth2/v2/auth',
      tokenUrl: 'https://oauth2.googleapis.com/token',
      scope: 'openid email profile',
      label: 'Google OIDC',
    };
  }
  const clientId = (process.env['GITHUB_CLIENT_ID'] || '').trim();
  const clientSecret = (process.env['GITHUB_CLIENT_SECRET'] || '').trim();
  return {
    configured: Boolean(clientId && clientSecret),
    clientId,
    clientSecret,
    authorizeUrl: 'https://github.com/login/oauth/authorize',
    tokenUrl: 'https://github.com/login/oauth/access_token',
    scope: 'read:user user:email',
    label: 'GitHub OAuth',
  };
}

function sha256Hex(value: string): string {
  return crypto.createHash('sha256').update(value, 'utf8').digest('hex');
}

function base64Url(buf: Buffer): string {
  return buf.toString('base64').replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '');
}

export function createOAuthState(provider: OAuthProviderId): {
  state: string;
  nonce: string;
  codeChallenge: string;
} {
  const now = Date.now();
  for (const [key, entry] of pendingStates.entries()) {
    if (entry.expiresAt <= now) pendingStates.delete(key);
  }
  while (pendingStates.size >= MAX_PENDING_STATES) {
    const oldestKey = pendingStates.keys().next().value;
    if (!oldestKey) break;
    pendingStates.delete(oldestKey);
  }
  const state = crypto.randomBytes(32).toString('hex');
  const nonce = crypto.randomBytes(32).toString('hex');
  const codeVerifier = base64Url(crypto.randomBytes(32));
  const codeChallenge = base64Url(crypto.createHash('sha256').update(codeVerifier).digest());

  pendingStates.set(state, {
    provider,
    nonceHash: sha256Hex(nonce),
    codeVerifier,
    expiresAt: now + STATE_TTL_MS,
  });
  return { state, nonce, codeChallenge };
}

export function consumeOAuthState(
  incomingState: string | undefined,
  cookieNonce: string | undefined
): { ok: true; provider: OAuthProviderId; codeVerifier: string } | { ok: false } {
  if (!incomingState || !cookieNonce) return { ok: false };
  const entry = pendingStates.get(incomingState);
  if (!entry) return { ok: false };
  pendingStates.delete(incomingState); // Single-use
  if (entry.expiresAt <= Date.now()) return { ok: false };

  const expectedBuf = Buffer.from(entry.nonceHash, 'utf8');
  const actualBuf = Buffer.from(sha256Hex(cookieNonce), 'utf8');
  if (
    expectedBuf.length !== actualBuf.length ||
    !crypto.timingSafeEqual(expectedBuf, actualBuf)
  ) {
    return { ok: false };
  }
  return { ok: true, provider: entry.provider, codeVerifier: entry.codeVerifier };
}

export function buildProviderSubjectDigest(provider: OAuthProviderId, rawSubject: string): string {
  return sha256Hex(`vektor:ext_idp:v1:${provider}:${rawSubject.trim().toLowerCase()}`);
}

export function saveVerifiedIdentitySession(
  sessionId: string,
  identity: Omit<VerifiedExternalIdentity, 'expiresAt'>
): void {
  const now = Date.now();
  for (const [key, entry] of sessions.entries()) {
    if (entry.expiresAt <= now) sessions.delete(key);
  }
  while (sessions.size >= MAX_SESSIONS) {
    const oldestKey = sessions.keys().next().value;
    if (!oldestKey) break;
    sessions.delete(oldestKey);
  }
  sessions.set(sessionId, { ...identity, expiresAt: now + SESSION_TTL_MS });
}

export function getVerifiedIdentitySession(
  sessionId: string | undefined
): VerifiedExternalIdentity | null {
  if (!sessionId) return null;
  const entry = sessions.get(sessionId);
  if (!entry) return null;
  if (entry.expiresAt <= Date.now()) {
    sessions.delete(sessionId);
    return null;
  }
  return entry;
}

export function deleteIdentitySession(sessionId: string | undefined): void {
  if (sessionId) sessions.delete(sessionId);
}

export function renderOAuthCallbackHtml(success: boolean, errorMessage?: string): string {
  const payload = success
    ? { type: 'OAUTH_AUTH_SUCCESS' }
    : { type: 'OAUTH_AUTH_ERROR', error: errorMessage || 'Authentication failed' };
  const safeJson = JSON.stringify(payload).replace(/</g, '\\u003c');
  const statusText = success
    ? 'External identity verified. This window will close automatically.'
    : 'Identity verification failed. You can close this window and try again.';

  return `<!doctype html>
<html>
  <head><meta charset="utf-8" /><title>Vektor Identity Verification</title></head>
  <body style="font-family:system-ui,sans-serif;padding:2rem;text-align:center;">
    <script>
      (function () {
        var msg = ${safeJson};
        if (window.opener) {
          window.opener.postMessage(msg, window.location.origin);
          window.close();
        } else {
          window.location.href = '/';
        }
      })();
    </script>
    <p>${statusText}</p>
  </body>
</html>`;
}
