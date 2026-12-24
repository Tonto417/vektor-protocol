import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import {
  generateNodeKeypair,
  sha256Hex,
  signEd25519,
  verifyEd25519,
  type Ed25519Keypair,
} from './crypto.ts';
import {
  deriveDeterministicZkSecret,
  isValidZkCommitment,
  verifyZkRingVoteProof,
  type ZkRingVoteProof,
} from '../src/protocol/zkProof.ts';
import type {
  DeviceBindingType,
  IdentityAuditReport,
  IdentityClusterSnapshot,
  IdentityCredentialPublic,
  IdentityTier,
  ShieldedBallotRecord,
  SybilAttackWalletResult,
  SybilAuditEvent,
  SybilEventKind,
  SybilProposalPublic,
  SybilSimulationReport,
  VoucherAttestation,
} from './identityTypes.ts';

interface PendingChallenge {
  challengeId: string;
  walletAddress: string;
  nonceHex: string;
  expiresAt: number;
  used: boolean;
}

interface InternalCredential extends IdentityCredentialPublic {
  // No plaintext email or private keys stored anywhere
}

interface PersistedIdentityRecord {
  version: 1;
  credentials: InternalCredential[];
  proposals: SybilProposalPublic[];
  recentEvents: SybilAuditEvent[];
  lastSimulation: SybilSimulationReport | null;
  sybilAttacksBlocked: number;
  amplificationPreventedVp: number;
  totalSlashedBondVkt: number;
  savedAt: number;
}

type IdentityWalEntry =
  | { type: 'CREDENTIAL_ISSUED'; timestamp: number; credentialId: string; tier: IdentityTier }
  | { type: 'WALLET_LINKED'; timestamp: number; credentialId: string; address: string }
  | { type: 'VOUCH_ADDED'; timestamp: number; voucherId: string; targetId: string }
  | { type: 'BALLOT_CAST'; timestamp: number; proposalId: string; voteNullifierHash: string; shieldedVp: number }
  | { type: 'SYBIL_BLOCKED'; timestamp: number; reason: string }
  | { type: 'SYBIL_SIMULATED'; timestamp: number; walletCount: number; savedVp: number }
  | { type: 'SYBIL_SLASHED'; timestamp: number; credentialId: string; slashedBondVkt: number };

const P256_SPKI_HEADER = Buffer.from('3059301306072a8648ce3d020106082a8648ce3d030107034200', 'hex');
const CHALLENGE_TTL_MS = 120_000;
const MAX_CHALLENGES = 500;
const DEVICE_BOUND_VP_CAP = 25;
const MIN_VOUCH_TRUST_SCORE = 75;
const MAX_VOUCHER_BONUS = 30;
const VOUCH_TRUST_PENALTY = 15;

export function roundVp(val: number, decimals = 2): number {
  const f = 10 ** decimals;
  return Math.round(val * f) / f;
}

/**
 * Canonicalizes email/handle strings to block classic Sybil alias tricks:
 * - Lowercases and trims whitespace
 * - Strips "+subaddress" tags on emails (alice+1@gmail.com -> alice@gmail.com)
 * - Maps googlemail.com -> gmail.com
 * - Removes dots in Gmail local-parts (a.l.i.c.e@gmail.com -> alice@gmail.com)
 */
export function normalizeIdentityHandle(raw: string): string {
  const trimmed = raw.trim().toLowerCase();
  if (!trimmed) return '';
  if (!trimmed.includes('@')) {
    return trimmed.replace(/[^a-z0-9._-]/g, '');
  }
  const parts = trimmed.split('@');
  if (parts.length !== 2) return trimmed;
  let [local, domain] = parts;
  if (domain === 'googlemail.com') domain = 'gmail.com';
  const plusIdx = local.indexOf('+');
  if (plusIdx >= 0) {
    local = local.slice(0, plusIdx);
  }
  if (domain === 'gmail.com') {
    local = local.replace(/\./g, '');
  }
  if (!local || !domain) return trimmed;
  return `${local}@${domain}`;
}

export function canonicalCredentialPayload(cred: {
  credentialId: string;
  primaryAddress: string;
  deviceKeyFingerprint: string;
  identityNullifierHash: string;
  tier: IdentityTier;
  createdAt: number;
}): string {
  return `VEKTOR:POP:v1:${cred.credentialId}:${cred.primaryAddress}:${cred.deviceKeyFingerprint}:${cred.identityNullifierHash}:${cred.tier}:${cred.createdAt}`;
}

export function canonicalChallengeMessage(
  challengeId: string,
  walletAddress: string,
  nonceHex: string
): string {
  return `VEKTOR:DEVICE_BIND:v1:${challengeId}:${walletAddress}:${nonceHex}`;
}

export function computeTrustScore(params: {
  hasDeviceKey: boolean;
  hasUniqueHandle: boolean;
  bondVkt: number;
  vouchers: VoucherAttestation[];
  voucherPenalty?: number;
}): { score: number; tier: IdentityTier } {
  let score = 0;
  if (params.hasDeviceKey) score += 30;
  if (params.hasUniqueHandle) score += 35;
  if (params.bondVkt >= 100) score += 15;
  else if (params.bondVkt > 0) score += Math.min(10, Math.round((params.bondVkt / 100) * 10));

  const voucherBonus = Math.min(
    MAX_VOUCHER_BONUS,
    params.vouchers.reduce((sum, v) => sum + v.weight, 0)
  );
  score += voucherBonus;
  if (params.voucherPenalty) score -= params.voucherPenalty;
  score = Math.max(0, Math.min(100, score));

  let tier: IdentityTier = 'unverified';
  if (score >= 90 && (params.hasUniqueHandle || params.vouchers.length >= 2)) {
    tier = 'steward';
  } else if (score >= 65 && (params.hasUniqueHandle || params.vouchers.length >= 2)) {
    tier = 'verified_person';
  } else if (score >= 30 && params.hasDeviceKey) {
    tier = 'device_bound';
  }
  return { score, tier };
}

function isValidWalletAddress(addr: string): boolean {
  return /^vkt1[a-z0-9]{6,64}$/i.test(addr.trim());
}

function isValidHex(str: string, minLen = 16, maxLen = 512): boolean {
  return (
    typeof str === 'string' &&
    str.length >= minLen &&
    str.length <= maxLen &&
    str.length % 2 === 0 &&
    /^[0-9a-f]+$/i.test(str)
  );
}

/**
 * Verifies a browser WebCrypto ECDSA P-256 signature over a UTF-8 challenge message.
 * Accepts either SPKI DER public key hex (91 bytes / 182 hex chars) or raw uncompressed
 * point hex (65 bytes / 130 hex chars), and IEEE P1363 raw 64-byte or ASN.1 DER signatures.
 */
export function verifyP256ChallengeSignature(
  message: string,
  publicKeyHex: string,
  signatureHex: string
): boolean {
  try {
    if (!isValidHex(publicKeyHex, 130, 220) || !isValidHex(signatureHex, 128, 160)) {
      return false;
    }
    const pubBuf = Buffer.from(publicKeyHex, 'hex');
    const spkiBuf =
      pubBuf.length === 65 && pubBuf[0] === 0x04
        ? Buffer.concat([P256_SPKI_HEADER, pubBuf])
        : pubBuf;
    const pubKey = crypto.createPublicKey({ key: spkiBuf, format: 'der', type: 'spki' });
    const sigBuf = Buffer.from(signatureHex, 'hex');
    const dsaEncoding = sigBuf.length === 64 ? 'ieee-p1363' : 'der';
    return crypto.verify(
      'sha256',
      Buffer.from(message, 'utf8'),
      { key: pubKey, dsaEncoding },
      sigBuf
    );
  } catch {
    return false;
  }
}

export class VektorIdentityEngine {
  private readonly baseDir: string;
  private readonly keysDir: string;
  private readonly walPath: string;
  private readonly snapshotPath: string;

  private readonly issuerKeypair: Ed25519Keypair;
  private readonly nullifierSaltHex: string;

  private readonly challenges = new Map<string, PendingChallenge>();
  private readonly credentials = new Map<string, InternalCredential>();
  private readonly proposals = new Map<string, SybilProposalPublic>();
  private readonly voucherPenalties = new Map<string, number>();

  private recentEvents: SybilAuditEvent[] = [];
  private lastSimulation: SybilSimulationReport | null = null;
  private sybilAttacksBlocked = 0;
  private amplificationPreventedVp = 0;
  private totalSlashedBondVkt = 0;
  private walEntries = 0;
  private lastFsyncAt: number | null = null;

  constructor(options?: { storageDir?: string }) {
    const root = path.resolve(process.cwd(), 'data');
    const resolved = options?.storageDir
      ? path.resolve(options.storageDir)
      : path.resolve(root, 'vektor-identity');

    if (options?.storageDir) {
      this.baseDir = resolved;
    } else if (resolved.startsWith(root + path.sep)) {
      this.baseDir = resolved;
    } else {
      throw new Error('Identity storage directory must remain confined inside ./data/');
    }

    this.keysDir = this.confinePath('keys');
    this.walPath = this.confinePath('identity-wal.ndjson');
    this.snapshotPath = this.confinePath('identity-snapshot.json');
    fs.mkdirSync(this.keysDir, { recursive: true });

    this.issuerKeypair = this.loadOrCreateIssuerKey();
    this.nullifierSaltHex = this.loadOrCreateNullifierSalt();
    this.countWalEntries();

    const loaded = this.loadSnapshot();
    if (loaded) {
      this.restoreFromSnapshot(loaded);
    } else {
      this.seedGenesis();
      this.persistSnapshot();
    }
  }

  private confinePath(...segments: string[]): string {
    const target = path.resolve(this.baseDir, ...segments);
    if (target !== this.baseDir && !target.startsWith(this.baseDir + path.sep)) {
      throw new Error('Invalid storage path outside identity directory.');
    }
    return target;
  }

  private loadOrCreateIssuerKey(): Ed25519Keypair {
    const keyPath = this.confinePath('keys', 'pop-issuer.json');
    if (fs.existsSync(keyPath)) {
      try {
        const parsed = JSON.parse(fs.readFileSync(keyPath, 'utf8')) as Ed25519Keypair;
        if (parsed.publicKeyHex && parsed.privateKeyPem && parsed.peerId) return parsed;
      } catch {
        // Regenerate if corrupt
      }
    }
    const created = generateNodeKeypair();
    const tmpPath = `${keyPath}.tmp`;
    fs.writeFileSync(tmpPath, JSON.stringify(created, null, 2), { mode: 0o600 });
    fs.renameSync(tmpPath, keyPath);
    return created;
  }

  private loadOrCreateNullifierSalt(): string {
    const saltPath = this.confinePath('keys', 'nullifier-salt.json');
    if (fs.existsSync(saltPath)) {
      try {
        const parsed = JSON.parse(fs.readFileSync(saltPath, 'utf8')) as { saltHex?: string };
        if (parsed.saltHex && /^[0-9a-f]{64}$/i.test(parsed.saltHex)) return parsed.saltHex;
      } catch {
        // Regenerate if corrupt
      }
    }
    const saltHex = crypto.randomBytes(32).toString('hex');
    const tmpPath = `${saltPath}.tmp`;
    fs.writeFileSync(tmpPath, JSON.stringify({ saltHex }, null, 2), { mode: 0o600 });
    fs.renameSync(tmpPath, saltPath);
    return saltHex;
  }

  private countWalEntries(): void {
    try {
      if (!fs.existsSync(this.walPath)) {
        this.walEntries = 0;
        return;
      }
      this.walEntries = fs
        .readFileSync(this.walPath, 'utf8')
        .split('\n')
        .filter((l) => l.trim().length > 0).length;
    } catch {
      this.walEntries = 0;
    }
  }

  private appendWal(entry: IdentityWalEntry): void {
    const fd = fs.openSync(this.walPath, 'a');
    try {
      fs.writeSync(fd, `${JSON.stringify(entry)}\n`);
      fs.fsyncSync(fd);
    } finally {
      fs.closeSync(fd);
    }
    this.walEntries += 1;
    this.lastFsyncAt = Date.now();
  }

  private loadSnapshot(): PersistedIdentityRecord | null {
    try {
      if (!fs.existsSync(this.snapshotPath)) return null;
      const parsed = JSON.parse(fs.readFileSync(this.snapshotPath, 'utf8')) as PersistedIdentityRecord;
      if (parsed && parsed.version === 1 && Array.isArray(parsed.credentials)) {
        return parsed;
      }
      return null;
    } catch {
      return null;
    }
  }

  private persistSnapshot(): void {
    const record: PersistedIdentityRecord = {
      version: 1,
      credentials: Array.from(this.credentials.values()),
      proposals: Array.from(this.proposals.values()),
      recentEvents: this.recentEvents.slice(0, 60),
      lastSimulation: this.lastSimulation,
      sybilAttacksBlocked: this.sybilAttacksBlocked,
      amplificationPreventedVp: roundVp(this.amplificationPreventedVp),
      totalSlashedBondVkt: this.totalSlashedBondVkt,
      savedAt: Date.now(),
    };
    const tmpPath = `${this.snapshotPath}.tmp`;
    fs.writeFileSync(tmpPath, JSON.stringify(record, null, 2), { mode: 0o600 });
    fs.renameSync(tmpPath, this.snapshotPath);
  }

  private restoreFromSnapshot(snap: PersistedIdentityRecord): void {
    this.credentials.clear();
    this.proposals.clear();
    for (const c of snap.credentials) this.credentials.set(c.credentialId, c);
    for (const p of snap.proposals) this.proposals.set(p.id, p);
    this.recentEvents = snap.recentEvents ?? [];
    this.lastSimulation = snap.lastSimulation ?? null;
    this.sybilAttacksBlocked = snap.sybilAttacksBlocked ?? 0;
    this.amplificationPreventedVp = snap.amplificationPreventedVp ?? 0;
    this.totalSlashedBondVkt = snap.totalSlashedBondVkt ?? 0;
  }

  private hmacNullifier(domain: string, value: string): string {
    return crypto
      .createHmac('sha256', Buffer.from(this.nullifierSaltHex, 'hex'))
      .update(`${domain}:${value}`, 'utf8')
      .digest('hex');
  }

  private deriveIdentityNullifier(canonicalHandle: string): string {
    return this.hmacNullifier('VEKTOR:ID_NULLIFIER:v1', canonicalHandle);
  }

  private deriveVoteNullifier(proposalId: string, identityNullifierHash: string): string {
    return this.hmacNullifier(`VEKTOR:VOTE_NULLIFIER:v1:${proposalId}`, identityNullifierHash);
  }

  private signCredential(cred: {
    credentialId: string;
    primaryAddress: string;
    deviceKeyFingerprint: string;
    identityNullifierHash: string;
    tier: IdentityTier;
    createdAt: number;
  }): string {
    return signEd25519(canonicalCredentialPayload(cred), this.issuerKeypair.privateKeyPem);
  }

  private logEvent(kind: SybilEventKind, summary: string, detail: string): void {
    const evt: SybilAuditEvent = {
      id: `evt-${crypto.randomBytes(4).toString('hex')}`,
      kind,
      summary,
      detail,
      timestamp: Date.now(),
    };
    this.recentEvents = [evt, ...this.recentEvents].slice(0, 60);
  }

  private seedGenesis(): void {
    this.credentials.clear();
    this.proposals.clear();
    this.recentEvents = [];
    this.lastSimulation = null;
    this.sybilAttacksBlocked = 0;
    this.amplificationPreventedVp = 0;
    this.totalSlashedBondVkt = 0;

    const now = Date.now() - 3_600_000;
    const genesisSeeds = [
      {
        id: 'pop-steward-helix',
        alias: 'Helix Steward',
        addr: 'vkt1helix90f3a1b2c8d4e5f6a7b8c9d0e1f',
        handle: 'steward.helix@vektor.network',
        deviceSeed: 'genesis-device-helix',
        bondVkt: 500,
        stakeForBallot: 25000,
        choice: 'for' as const,
      },
      {
        id: 'pop-steward-nordic',
        alias: 'Nordic Delegate',
        addr: 'vkt1nordc81a2b3c4d5e6f7a8b9c0d1e2f3',
        handle: 'delegate.nordic@vektor.network',
        deviceSeed: 'genesis-device-nordic',
        bondVkt: 400,
        stakeForBallot: 16000,
        choice: 'for' as const,
      },
      {
        id: 'pop-steward-kestrel',
        alias: 'Kestrel Maintainer',
        addr: 'vkt1kstrl72b3c4d5e6f7a8b9c0d1e2f3a',
        handle: 'maintainer.kestrel@vektor.network',
        deviceSeed: 'genesis-device-kestrel',
        bondVkt: 350,
        stakeForBallot: 9000,
        choice: 'against' as const,
      },
      {
        id: 'pop-auditor-limmat',
        alias: 'Limmat Auditor',
        addr: 'vkt1limmt63c4d5e6f7a8b9c0d1e2f3a4b',
        handle: 'auditor.limmat@vektor.network',
        deviceSeed: 'genesis-device-limmat',
        bondVkt: 250,
        stakeForBallot: 6400,
        choice: 'for' as const,
      },
    ];

    for (const seed of genesisSeeds) {
      const nullifier = this.deriveIdentityNullifier(normalizeIdentityHandle(seed.handle));
      const deviceFp = sha256Hex(`vektor:device:${seed.deviceSeed}`);
      const vouchers: VoucherAttestation[] = [
        {
          voucherCredentialId: 'pop-genesis-ceremony',
          voucherAlias: 'Genesis Quorum',
          weight: 15,
          signedAt: now,
        },
      ];
      const { score, tier } = computeTrustScore({
        hasDeviceKey: true,
        hasUniqueHandle: true,
        bondVkt: seed.bondVkt,
        vouchers,
      });
      const sig = this.signCredential({
        credentialId: seed.id,
        primaryAddress: seed.addr,
        deviceKeyFingerprint: deviceFp,
        identityNullifierHash: nullifier,
        tier,
        createdAt: now,
      });
      const zkCommitmentHex = deriveDeterministicZkSecret(seed.deviceSeed).commitmentHex;
      this.credentials.set(seed.id, {
        credentialId: seed.id,
        displayAlias: seed.alias,
        primaryAddress: seed.addr,
        linkedAddresses: [seed.addr],
        deviceKeyFingerprint: deviceFp,
        deviceBindingType: 'server_genesis',
        identityNullifierHash: nullifier,
        hasUniqueHandle: true,
        bondVkt: seed.bondVkt,
        slashedBondVkt: 0,
        vouchers,
        trustScore: score,
        tier,
        status: 'active',
        createdAt: now,
        updatedAt: now,
        issuerSignatureHex: sig,
        issuerPublicKeyHex: this.issuerKeypair.publicKeyHex,
        zkCommitmentHex,
        externalProvider: null,
      });
    }

    // Seed active Sybil-shielded Quadratic Voting proposal
    const proposal: SybilProposalPublic = {
      id: 'PROP-QV-101',
      title: 'Expand Public Goods Grants to 120,000 VKT',
      summary:
        'Funds open-source verification clients and zero-knowledge nullifier research. Enforces one verified human nullifier per ballot so wallet splitting yields zero extra voting power.',
      status: 'active',
      forShieldedVp: 0,
      againstShieldedVp: 0,
      abstainShieldedVp: 0,
      forNaiveVp: 0,
      againstNaiveVp: 0,
      uniqueVoters: 0,
      sybilWalletsBlocked: 0,
      amplificationSavedVp: 0,
      ballots: [],
      createdAt: now,
    };
    this.proposals.set(proposal.id, proposal);

    for (const seed of genesisSeeds) {
      this.castShieldedVoteInternal({
        proposalId: proposal.id,
        credentialId: seed.id,
        walletAddress: seed.addr,
        stakeVkt: seed.stakeForBallot,
        choice: seed.choice,
        suppressLog: true,
      });
    }

    this.logEvent(
      'credential_issued',
      'Genesis Proof-of-Personhood issuer initialized',
      '4 verified steward credentials signed with server-side RFC 8032 Ed25519 issuer key.'
    );
  }

  public getIssuerPublicKeyHex(): string {
    return this.issuerKeypair.publicKeyHex;
  }

  public issueChallenge(walletAddress: string): {
    ok: boolean;
    error?: string;
    challengeId?: string;
    nonceHex?: string;
    message?: string;
    expiresAt?: number;
  } {
    const addr = String(walletAddress ?? '').trim();
    if (!isValidWalletAddress(addr)) {
      return { ok: false, error: 'Invalid Vektor wallet address format.' };
    }

    // Prune expired challenges
    const now = Date.now();
    for (const [id, ch] of this.challenges.entries()) {
      if (ch.expiresAt < now || ch.used) {
        this.challenges.delete(id);
      }
    }
    if (this.challenges.size >= MAX_CHALLENGES) {
      const oldest = this.challenges.keys().next().value;
      if (oldest) this.challenges.delete(oldest);
    }

    const challengeId = `ch-${crypto.randomBytes(6).toString('hex')}`;
    const nonceHex = crypto.randomBytes(32).toString('hex');
    const expiresAt = now + CHALLENGE_TTL_MS;
    this.challenges.set(challengeId, {
      challengeId,
      walletAddress: addr,
      nonceHex,
      expiresAt,
      used: false,
    });

    return {
      ok: true,
      challengeId,
      nonceHex,
      message: canonicalChallengeMessage(challengeId, addr, nonceHex),
      expiresAt,
    };
  }

  public verifyAndIssueCredential(input: {
    walletAddress: string;
    displayAlias: string;
    challengeId: string;
    devicePublicKeyHex: string;
    deviceSignatureHex: string;
    deviceBindingType?: DeviceBindingType;
    identityHandle?: string;
    stakeBondVkt?: number;
    zkCommitmentHex?: string;
    externalProvider?: 'github' | 'google' | null;
  }): {
    ok: boolean;
    code?: string;
    error?: string;
    credential?: IdentityCredentialPublic;
    snapshot?: IdentityClusterSnapshot;
  } {
    const walletAddress = String(input.walletAddress ?? '').trim();
    const displayAlias = String(input.displayAlias ?? '')
      .trim()
      .replace(/[^\w\s.-]/g, '')
      .slice(0, 32);

    if (!isValidWalletAddress(walletAddress)) {
      return { ok: false, code: 'INVALID_ADDRESS', error: 'Invalid Vektor wallet address.' };
    }
    if (!displayAlias) {
      return { ok: false, code: 'INVALID_ALIAS', error: 'Provide a short display label for this identity.' };
    }

    // 1. Validate single-use cryptographic challenge
    const ch = this.challenges.get(String(input.challengeId ?? ''));
    if (!ch || ch.used || ch.expiresAt < Date.now()) {
      return {
        ok: false,
        code: 'CHALLENGE_EXPIRED',
        error: 'Cryptographic challenge is missing, expired, or already used.',
      };
    }
    if (ch.walletAddress !== walletAddress) {
      return {
        ok: false,
        code: 'CHALLENGE_MISMATCH',
        error: 'Challenge was issued for a different wallet address.',
      };
    }

    // 2. Verify real ECDSA P-256 browser WebCrypto signature
    const msg = canonicalChallengeMessage(ch.challengeId, ch.walletAddress, ch.nonceHex);
    const sigOk = verifyP256ChallengeSignature(
      msg,
      String(input.devicePublicKeyHex ?? ''),
      String(input.deviceSignatureHex ?? '')
    );
    if (!sigOk) {
      return {
        ok: false,
        code: 'INVALID_DEVICE_SIG',
        error: 'Device key ECDSA P-256 signature verification failed.',
      };
    }
    // Consume challenge immediately to prevent replay
    ch.used = true;
    this.challenges.delete(ch.challengeId);

    const deviceKeyFingerprint = sha256Hex(`vektor:device:${String(input.devicePublicKeyHex).toLowerCase()}`);

    // 3. Enforce unique active device key (blocks 1 device registering N Sybil wallets)
    for (const existing of this.credentials.values()) {
      if (existing.status === 'active' && existing.deviceKeyFingerprint === deviceKeyFingerprint) {
        this.sybilAttacksBlocked += 1;
        this.logEvent(
          'duplicate_blocked',
          `Blocked duplicate device key for ${displayAlias}`,
          `Wallet ${walletAddress.slice(0, 12)}… matched hardware fingerprint already bound to ${existing.displayAlias}. Link the wallet under the existing credential instead.`
        );
        this.appendWal({ type: 'SYBIL_BLOCKED', timestamp: Date.now(), reason: 'DUPLICATE_DEVICE_KEY' });
        this.persistSnapshot();
        return {
          ok: false,
          code: 'DUPLICATE_DEVICE_KEY',
          error: `This device key is already bound to "${existing.displayAlias}". Link additional wallets under that credential instead of minting a duplicate human identity.`,
          snapshot: this.getSnapshot(),
        };
      }
      if (existing.linkedAddresses.includes(walletAddress)) {
        return {
          ok: false,
          code: 'WALLET_ALREADY_LINKED',
          error: `Wallet is already linked to credential "${existing.displayAlias}".`,
        };
      }
    }

    // 4. Normalize unique human identifier (blocks Gmail dot/plus alias farming!)
    const rawHandle = String(input.identityHandle ?? '').trim();
    const hasUniqueHandle = rawHandle.length >= 4;
    let identityNullifierHash: string;

    if (hasUniqueHandle) {
      const canonical = normalizeIdentityHandle(rawHandle);
      if (!canonical || canonical.length < 3) {
        return { ok: false, code: 'INVALID_HANDLE', error: 'Identity handle could not be normalized.' };
      }
      identityNullifierHash = this.deriveIdentityNullifier(canonical);

      for (const existing of this.credentials.values()) {
        if (existing.identityNullifierHash === identityNullifierHash) {
          this.sybilAttacksBlocked += 1;
          this.logEvent(
            'duplicate_blocked',
            `Blocked duplicate identity nullifier (${displayAlias})`,
            `Normalized handle matched existing salted HMAC nullifier for ${existing.displayAlias} (alias/subaddress trick neutralized).`
          );
          this.appendWal({ type: 'SYBIL_BLOCKED', timestamp: Date.now(), reason: 'DUPLICATE_IDENTITY_NULLIFIER' });
          this.persistSnapshot();
          return {
            ok: false,
            code: 'DUPLICATE_IDENTITY_NULLIFIER',
            error: `That identity matches an already-verified human credential ("${existing.displayAlias}") after alias normalization. Duplicate identities are blocked.`,
            snapshot: this.getSnapshot(),
          };
        }
      }
    } else {
      // Device-only nullifier — restricted tier until unique identity handle or vouchers added
      identityNullifierHash = this.deriveIdentityNullifier(`device-only:${deviceKeyFingerprint}`);
    }

    const bondVkt = Math.max(0, Math.min(100_000, Math.round(Number(input.stakeBondVkt ?? 0))));
    const bindingType: DeviceBindingType =
      input.deviceBindingType === 'webauthn_passkey' ? 'webauthn_passkey' : 'ecdsa_p256_webcrypto';
    const { score, tier } = computeTrustScore({
      hasDeviceKey: true,
      hasUniqueHandle,
      bondVkt,
      vouchers: [],
    });
    const now = Date.now();
    const credentialId = `pop-${crypto.randomBytes(6).toString('hex')}`;
    const issuerSignatureHex = this.signCredential({
      credentialId,
      primaryAddress: walletAddress,
      deviceKeyFingerprint,
      identityNullifierHash,
      tier,
      createdAt: now,
    });

    const rawCommitment = String(input.zkCommitmentHex ?? '').trim().toLowerCase();
    let zkCommitmentHex: string;
    if (rawCommitment) {
      if (!isValidZkCommitment(rawCommitment)) {
        return {
          ok: false,
          code: 'INVALID_ZK_COMMITMENT',
          error: 'Provided ZK identity commitment is not a valid non-identity Ristretto255 point.',
        };
      }
      for (const existing of this.credentials.values()) {
        if (existing.status === 'active' && existing.zkCommitmentHex?.toLowerCase() === rawCommitment) {
          this.sybilAttacksBlocked += 1;
          return {
            ok: false,
            code: 'DUPLICATE_ZK_COMMITMENT',
            error: 'This ZK identity commitment is already registered in the active anonymity ring.',
          };
        }
      }
      zkCommitmentHex = rawCommitment;
    } else {
      // Fallback deterministic public commitment when legacy caller omits client ZK commitment
      zkCommitmentHex = deriveDeterministicZkSecret(deviceKeyFingerprint).commitmentHex;
    }

    const credential: InternalCredential = {
      credentialId,
      displayAlias,
      primaryAddress: walletAddress,
      linkedAddresses: [walletAddress],
      deviceKeyFingerprint,
      deviceBindingType: bindingType,
      identityNullifierHash,
      hasUniqueHandle,
      bondVkt,
      slashedBondVkt: 0,
      vouchers: [],
      trustScore: score,
      tier,
      status: 'active',
      createdAt: now,
      updatedAt: now,
      issuerSignatureHex,
      issuerPublicKeyHex: this.issuerKeypair.publicKeyHex,
      zkCommitmentHex,
      externalProvider: input.externalProvider ?? null,
    };

    this.credentials.set(credentialId, credential);
    this.appendWal({ type: 'CREDENTIAL_ISSUED', timestamp: now, credentialId, tier });
    this.logEvent(
      'credential_issued',
      `Issued ${tier.replace('_', ' ')} credential for ${displayAlias}`,
      `Verified ECDSA P-256 device challenge + Ed25519 issuer sig (score ${score}/100, bond ${bondVkt} VKT).`
    );
    this.persistSnapshot();

    return { ok: true, credential, snapshot: this.getSnapshot() };
  }

  public linkWalletToCredential(
    credentialId: string,
    walletAddress: string
  ): { ok: boolean; error?: string; snapshot?: IdentityClusterSnapshot } {
    const cred = this.credentials.get(credentialId);
    if (!cred || cred.status !== 'active') {
      return { ok: false, error: 'Active identity credential not found.' };
    }
    const addr = String(walletAddress ?? '').trim();
    if (!isValidWalletAddress(addr)) {
      return { ok: false, error: 'Invalid wallet address format.' };
    }
    for (const existing of this.credentials.values()) {
      if (existing.linkedAddresses.includes(addr)) {
        return { ok: false, error: `Wallet is already linked to "${existing.displayAlias}".` };
      }
    }
    cred.linkedAddresses.push(addr);
    cred.updatedAt = Date.now();
    this.appendWal({ type: 'WALLET_LINKED', timestamp: cred.updatedAt, credentialId, address: addr });
    this.logEvent(
      'wallet_linked',
      `Linked wallet to ${cred.displayAlias}`,
      `Added ${addr.slice(0, 12)}… under single human nullifier — combined stake is square-rooted once.`
    );
    this.persistSnapshot();
    return { ok: true, snapshot: this.getSnapshot() };
  }

  public vouchForIdentity(
    voucherCredentialId: string,
    targetCredentialId: string
  ): { ok: boolean; error?: string; snapshot?: IdentityClusterSnapshot } {
    if (voucherCredentialId === targetCredentialId) {
      return { ok: false, error: 'An identity cannot vouch for itself.' };
    }
    const voucher = this.credentials.get(voucherCredentialId);
    const target = this.credentials.get(targetCredentialId);
    if (!voucher || voucher.status !== 'active') {
      return { ok: false, error: 'Voucher credential is not active.' };
    }
    if (!target || target.status !== 'active') {
      return { ok: false, error: 'Target credential is not active.' };
    }
    if (voucher.trustScore < MIN_VOUCH_TRUST_SCORE) {
      return {
        ok: false,
        error: `Voucher must hold trust score ≥${MIN_VOUCH_TRUST_SCORE} to sponsor new identities.`,
      };
    }
    if (target.vouchers.some((v) => v.voucherCredentialId === voucher.credentialId)) {
      return { ok: false, error: `${voucher.displayAlias} has already vouched for ${target.displayAlias}.` };
    }

    const now = Date.now();
    target.vouchers.push({
      voucherCredentialId: voucher.credentialId,
      voucherAlias: voucher.displayAlias,
      weight: 15,
      signedAt: now,
    });
    const penalty = this.voucherPenalties.get(target.credentialId) ?? 0;
    const { score, tier } = computeTrustScore({
      hasDeviceKey: true,
      hasUniqueHandle: target.hasUniqueHandle,
      bondVkt: target.bondVkt,
      vouchers: target.vouchers,
      voucherPenalty: penalty,
    });
    target.trustScore = score;
    target.tier = tier;
    target.updatedAt = now;
    // Re-sign credential with updated tier
    target.issuerSignatureHex = this.signCredential({
      credentialId: target.credentialId,
      primaryAddress: target.primaryAddress,
      deviceKeyFingerprint: target.deviceKeyFingerprint,
      identityNullifierHash: target.identityNullifierHash,
      tier: target.tier,
      createdAt: target.createdAt,
    });

    this.appendWal({ type: 'VOUCH_ADDED', timestamp: now, voucherId: voucher.credentialId, targetId: target.credentialId });
    this.logEvent(
      'voucher_added',
      `${voucher.displayAlias} vouched for ${target.displayAlias}`,
      `Trust score updated to ${score}/100 (${tier.replace('_', ' ')}). Re-signed with Ed25519 issuer key.`
    );
    this.persistSnapshot();
    return { ok: true, snapshot: this.getSnapshot() };
  }

  public slashCredentialForSybil(credentialId: string, reason: string): {
    ok: boolean;
    error?: string;
    slashedBondVkt?: number;
    snapshot?: IdentityClusterSnapshot;
  } {
    const cred = this.credentials.get(credentialId);
    if (!cred) return { ok: false, error: 'Credential not found.' };
    if (cred.status === 'slashed') return { ok: false, error: 'Credential already slashed.' };

    const slashed = cred.bondVkt;
    cred.bondVkt = 0;
    cred.slashedBondVkt += slashed;
    cred.status = 'slashed';
    cred.trustScore = 0;
    cred.updatedAt = Date.now();
    this.totalSlashedBondVkt += slashed;

    // Penalize sponsoring vouchers (guilt-by-vouching against Sybil rings)
    for (const v of cred.vouchers) {
      const sponsor = this.credentials.get(v.voucherCredentialId);
      if (!sponsor || sponsor.status !== 'active') continue;
      const nextPenalty = (this.voucherPenalties.get(sponsor.credentialId) ?? 0) + VOUCH_TRUST_PENALTY;
      this.voucherPenalties.set(sponsor.credentialId, nextPenalty);
      const updated = computeTrustScore({
        hasDeviceKey: true,
        hasUniqueHandle: sponsor.hasUniqueHandle,
        bondVkt: sponsor.bondVkt,
        vouchers: sponsor.vouchers,
        voucherPenalty: nextPenalty,
      });
      sponsor.trustScore = updated.score;
      sponsor.tier = updated.tier;
      sponsor.updatedAt = Date.now();
      sponsor.issuerSignatureHex = this.signCredential({
        credentialId: sponsor.credentialId,
        primaryAddress: sponsor.primaryAddress,
        deviceKeyFingerprint: sponsor.deviceKeyFingerprint,
        identityNullifierHash: sponsor.identityNullifierHash,
        tier: sponsor.tier,
        createdAt: sponsor.createdAt,
      });
    }

    this.appendWal({ type: 'SYBIL_SLASHED', timestamp: cred.updatedAt, credentialId, slashedBondVkt: slashed });
    this.logEvent(
      'sybil_slashed',
      `Slashed ${cred.displayAlias} for Sybil violation`,
      `${reason} Burned ${slashed} VKT bond; applied -${VOUCH_TRUST_PENALTY} trust penalty to ${cred.vouchers.length} voucher(s).`
    );
    this.persistSnapshot();
    return { ok: true, slashedBondVkt: slashed, snapshot: this.getSnapshot() };
  }

  private recomputeProposalTallies(prop: SybilProposalPublic): void {
    let forShielded = 0;
    let againstShielded = 0;
    let abstainShielded = 0;
    let forNaive = 0;
    let againstNaive = 0;

    for (const b of prop.ballots) {
      if (b.choice === 'for') {
        forShielded += b.shieldedVp;
        forNaive += b.naiveVp;
      } else if (b.choice === 'against') {
        againstShielded += b.shieldedVp;
        againstNaive += b.naiveVp;
      } else {
        abstainShielded += b.shieldedVp;
      }
    }

    prop.forShieldedVp = roundVp(forShielded);
    prop.againstShieldedVp = roundVp(againstShielded);
    prop.abstainShieldedVp = roundVp(abstainShielded);
    prop.forNaiveVp = roundVp(forNaive);
    prop.againstNaiveVp = roundVp(againstNaive);
    prop.uniqueVoters = prop.ballots.length;
  }

  private castShieldedVoteInternal(params: {
    proposalId: string;
    credentialId: string;
    walletAddress: string;
    stakeVkt: number;
    choice: 'for' | 'against' | 'abstain';
    suppressLog?: boolean;
  }): { ok: boolean; error?: string; collapsed?: boolean; ballot?: ShieldedBallotRecord } {
    const prop = this.proposals.get(params.proposalId);
    if (!prop || prop.status !== 'active') {
      return { ok: false, error: 'Active proposal not found.' };
    }
    const cred = this.credentials.get(params.credentialId);
    if (!cred || cred.status !== 'active') {
      return { ok: false, error: 'Active verified credential required to cast shielded QV vote.' };
    }
    if (cred.tier === 'unverified') {
      return { ok: false, error: 'Unverified accounts cannot vote in shielded quadratic rounds.' };
    }
    if (!verifyEd25519(canonicalCredentialPayload(cred), this.issuerKeypair.publicKeyHex, cred.issuerSignatureHex)) {
      return { ok: false, error: 'Credential issuer signature verification failed.' };
    }
    const stake = Number(params.stakeVkt);
    if (!Number.isFinite(stake) || stake <= 0 || stake > 10_000_000) {
      return { ok: false, error: 'Stake must be a positive finite number.' };
    }
    const addr = String(params.walletAddress ?? '').trim() || cred.primaryAddress;
    if (!cred.linkedAddresses.includes(addr)) {
      return { ok: false, error: 'Wallet address is not linked to this identity credential.' };
    }

    const voteNullifierHash = this.deriveVoteNullifier(prop.id, cred.identityNullifierHash);
    const existing = prop.ballots.find((b) => b.voteNullifierHash === voteNullifierHash);

    let ballot: ShieldedBallotRecord;
    let collapsed = false;

    if (existing) {
      // Collapse additional wallet stake under the same human nullifier -> √(sum) instead of sum(√)
      collapsed = true;
      existing.walletStakes[addr] = stake;
      existing.choice = params.choice;
      const entries = Object.values(existing.walletStakes);
      const sumStake = entries.reduce((s, v) => s + v, 0);
      const sumSqrt = entries.reduce((s, v) => s + Math.sqrt(v), 0);
      const rawShielded = Math.sqrt(sumStake);
      existing.totalStakeVkt = roundVp(sumStake);
      existing.shieldedVp = roundVp(
        cred.tier === 'device_bound' ? Math.min(DEVICE_BOUND_VP_CAP, rawShielded) : rawShielded
      );
      existing.naiveVp = roundVp(sumSqrt);
      existing.castAt = Date.now();
      ballot = existing;

      const saved = Math.max(0, existing.naiveVp - existing.shieldedVp);
      if (saved > 0) {
        prop.amplificationSavedVp = roundVp(prop.amplificationSavedVp + saved);
        this.amplificationPreventedVp = roundVp(this.amplificationPreventedVp + saved);
      }
    } else {
      const rawShielded = Math.sqrt(stake);
      ballot = {
        ballotId: `bal-${crypto.randomBytes(4).toString('hex')}`,
        proposalId: prop.id,
        credentialId: cred.credentialId,
        voterAlias: cred.displayAlias,
        voteNullifierHash,
        choice: params.choice,
        walletStakes: { [addr]: stake },
        totalStakeVkt: roundVp(stake),
        shieldedVp: roundVp(
          cred.tier === 'device_bound' ? Math.min(DEVICE_BOUND_VP_CAP, rawShielded) : rawShielded
        ),
        naiveVp: roundVp(rawShielded),
        tierAtVote: cred.tier,
        castAt: Date.now(),
      };
      prop.ballots.push(ballot);
    }

    this.recomputeProposalTallies(prop);

    if (!params.suppressLog) {
      this.appendWal({
        type: 'BALLOT_CAST',
        timestamp: Date.now(),
        proposalId: prop.id,
        voteNullifierHash,
        shieldedVp: ballot.shieldedVp,
      });
      this.logEvent(
        collapsed ? 'ballot_collapsed' : 'ballot_cast',
        collapsed
          ? `Collapsed multi-wallet ballot for ${cred.displayAlias}`
          : `${cred.displayAlias} voted ${params.choice.toUpperCase()} (${ballot.shieldedVp} VP)`,
        collapsed
          ? `Combined ${Object.keys(ballot.walletStakes).length} wallets under one nullifier: √sum = ${ballot.shieldedVp} VP (naive sum√ = ${ballot.naiveVp} VP).`
          : `Nullifier ${voteNullifierHash.slice(0, 12)}… locked on ${prop.id} (${cred.tier.replace('_', ' ')}).`
      );
      this.persistSnapshot();
    }

    return { ok: true, collapsed, ballot };
  }

  public castShieldedVote(params: {
    proposalId: string;
    credentialId: string;
    walletAddress: string;
    stakeVkt: number;
    choice: 'for' | 'against' | 'abstain';
  }): { ok: boolean; error?: string; collapsed?: boolean; ballot?: ShieldedBallotRecord; snapshot?: IdentityClusterSnapshot } {
    const res = this.castShieldedVoteInternal(params);
    if (!res.ok) return res;
    return { ...res, snapshot: this.getSnapshot() };
  }

  public getActiveZkCommitmentRing(): string[] {
    const ring: string[] = [];
    const seen = new Set<string>();
    for (const c of this.credentials.values()) {
      if (c.status !== 'active') continue;
      const commitment = (
        c.zkCommitmentHex && isValidZkCommitment(c.zkCommitmentHex)
          ? c.zkCommitmentHex
          : deriveDeterministicZkSecret(c.deviceKeyFingerprint).commitmentHex
      ).toLowerCase();
      if (!seen.has(commitment)) {
        seen.add(commitment);
        ring.push(commitment);
      }
    }
    return ring.sort();
  }

  /**
   * Verifies and records an anonymous Zero-Knowledge Linkable Ring Signature (LSAG) vote.
   * The server NEVER learns the voter's secret scalar OR which credential in the ring cast the vote!
   */
  public castZkRingVote(params: {
    proposalId: string;
    choice: 'for' | 'against' | 'abstain';
    stakeVkt: number;
    zkProof: ZkRingVoteProof;
  }): {
    ok: boolean;
    code?: string;
    error?: string;
    ballot?: ShieldedBallotRecord;
    verifyMs?: number;
    snapshot?: IdentityClusterSnapshot;
  } {
    const prop = this.proposals.get(params.proposalId);
    if (!prop || prop.status !== 'active') {
      return { ok: false, code: 'INVALID_PROPOSAL', error: 'Active proposal not found.' };
    }
    if (!params.zkProof || params.zkProof.proposalId !== prop.id) {
      return { ok: false, code: 'PROPOSAL_MISMATCH', error: 'ZK proof proposalId does not match target proposal.' };
    }
    if (params.zkProof.choice !== params.choice) {
      return { ok: false, code: 'CHOICE_MISMATCH', error: 'ZK proof choice binding mismatch.' };
    }
    const stake = Number(params.stakeVkt);
    if (!Number.isFinite(stake) || stake <= 0 || stake > 10_000_000) {
      return { ok: false, code: 'INVALID_STAKE', error: 'Stake must be a positive finite number.' };
    }

    const activeRing = new Set(this.getActiveZkCommitmentRing());
    const t0 = performance.now();
    const check = verifyZkRingVoteProof(params.zkProof, activeRing);
    const verifyMs = Math.round((performance.now() - t0) * 100) / 100;
    if (!check.ok) {
      return {
        ok: false,
        code: 'INVALID_ZK_PROOF',
        error: check.error || 'Zero-knowledge ring proof verification failed.',
      };
    }

    const nullifierHex = params.zkProof.nullifierHex.toLowerCase();
    const existing = prop.ballots.find((b) => b.voteNullifierHash.toLowerCase() === nullifierHex);
    if (existing) {
      this.sybilAttacksBlocked += 1;
      prop.sybilWalletsBlocked += 1;
      this.logEvent(
        'duplicate_blocked',
        `Blocked duplicate ZK nullifier on ${prop.id}`,
        `Unlinkable Ristretto255 nullifier ${nullifierHex.slice(0, 12)}… already spent on this proposal.`
      );
      this.appendWal({ type: 'SYBIL_BLOCKED', timestamp: Date.now(), reason: 'DUPLICATE_ZK_NULLIFIER' });
      this.persistSnapshot();
      return {
        ok: false,
        code: 'DUPLICATE_ZK_NULLIFIER',
        error: 'Duplicate ZK vote blocked: this anonymous human nullifier has already voted on this proposal.',
        snapshot: this.getSnapshot(),
      };
    }

    const shieldedVp = roundVp(Math.sqrt(stake));
    const ballot: ShieldedBallotRecord = {
      ballotId: `zk-${crypto.randomBytes(4).toString('hex')}`,
      proposalId: prop.id,
      credentialId: 'anonymous-zk-ring',
      voterAlias: `Anonymous Human (1-of-${params.zkProof.ringCommitments.length})`,
      voteNullifierHash: nullifierHex,
      choice: params.choice,
      walletStakes: { 'zk-anonymous': roundVp(stake) },
      totalStakeVkt: roundVp(stake),
      shieldedVp,
      naiveVp: shieldedVp,
      tierAtVote: 'verified_person',
      castAt: Date.now(),
      zkAnonymous: true,
      zkRingSize: params.zkProof.ringCommitments.length,
    };

    prop.ballots.push(ballot);
    this.recomputeProposalTallies(prop);
    this.appendWal({
      type: 'BALLOT_CAST',
      timestamp: ballot.castAt,
      proposalId: prop.id,
      voteNullifierHash: nullifierHex,
      shieldedVp,
    });
    this.logEvent(
      'ballot_cast',
      `Verified anonymous ZK vote (${ballot.choice.toUpperCase()}, ${shieldedVp} VP)`,
      `Ristretto255 LSAG proof (1-of-${params.zkProof.ringCommitments.length}) verified in ${verifyMs} ms — nullifier ${nullifierHex.slice(0, 12)}…`
    );
    this.persistSnapshot();

    return { ok: true, ballot, verifyMs, snapshot: this.getSnapshot() };
  }

  /**
   * Simulates a coordinated multi-wallet Sybil split attack against a live proposal
   * using real normalization, device-key collision, and nullifier-collapsing checks.
   */
  public simulateSybilSplitAttack(params: {
    proposalId?: string;
    walletCount?: number;
    totalStakeVkt?: number;
  }): { ok: boolean; error?: string; report?: SybilSimulationReport; snapshot?: IdentityClusterSnapshot } {
    const proposalId = params.proposalId ?? 'PROP-QV-101';
    const prop = this.proposals.get(proposalId);
    if (!prop) return { ok: false, error: 'Target proposal not found.' };

    const walletCount = Math.max(2, Math.min(10, Math.round(Number(params.walletCount ?? 5))));
    const totalStakeVkt = Math.max(100, Math.min(1_000_000, Math.round(Number(params.totalStakeVkt ?? 10_000))));
    const perWalletStake = totalStakeVkt / walletCount;
    const perWalletNaiveVp = Math.sqrt(perWalletStake);
    const totalNaiveVp = roundVp(perWalletNaiveVp * walletCount);
    const singleHumanShieldedVp = roundVp(Math.sqrt(totalStakeVkt));

    const spoofTemplates = [
      'sybil.ops+1@gmail.com',
      'sybilops+2@gmail.com',
      's.y.b.i.l.ops@googlemail.com',
      'sybil.ops+airdrop@gmail.com',
      'SYBILOPS+gov5@gmail.com',
      'sybil.o.p.s+6@googlemail.com',
      'sybilops+farm7@gmail.com',
      's.ybilops+8@gmail.com',
      'sybil.ops+9@gmail.com',
      'sybilops+10@googlemail.com',
    ];

    const wallets: SybilAttackWalletResult[] = [];
    const seenNullifiers = new Set<string>();
    const sharedDeviceFp = sha256Hex(`vektor:attacker:device:${Date.now()}`);
    const seenDevices = new Set<string>();

    let blockedCount = 0;

    for (let i = 0; i < walletCount; i += 1) {
      const spoofedHandle = spoofTemplates[i % spoofTemplates.length];
      const normalized = normalizeIdentityHandle(spoofedHandle);
      const nullifier = this.deriveIdentityNullifier(normalized);
      const addr = `vkt1syb${(i + 1).toString().padStart(2, '0')}${sha256Hex(`${sharedDeviceFp}:${i}`).slice(0, 12)}`;

      if (i === 0) {
        seenNullifiers.add(nullifier);
        seenDevices.add(sharedDeviceFp);
        wallets.push({
          walletAddress: addr,
          spoofedHandle,
          normalizedHandle: normalized,
          stakeVkt: roundVp(perWalletStake),
          naiveVp: roundVp(perWalletNaiveVp),
          shieldedVp: singleHumanShieldedVp,
          outcome: 'collapsed_single_human',
          reason: `First identity anchored; all linked stake (${totalStakeVkt.toLocaleString()} VKT) collapsed to single √stake = ${singleHumanShieldedVp} VP.`,
        });
      } else if (seenNullifiers.has(nullifier)) {
        blockedCount += 1;
        wallets.push({
          walletAddress: addr,
          spoofedHandle,
          normalizedHandle: normalized,
          stakeVkt: roundVp(perWalletStake),
          naiveVp: roundVp(perWalletNaiveVp),
          shieldedVp: 0,
          outcome: 'blocked_duplicate_nullifier',
          reason: `Gmail alias normalized to ${normalized} — duplicate HMAC nullifier blocked.`,
        });
      } else if (seenDevices.has(sharedDeviceFp)) {
        blockedCount += 1;
        wallets.push({
          walletAddress: addr,
          spoofedHandle,
          normalizedHandle: normalized,
          stakeVkt: roundVp(perWalletStake),
          naiveVp: roundVp(perWalletNaiveVp),
          shieldedVp: 0,
          outcome: 'blocked_duplicate_device',
          reason: 'Reused ECDSA P-256 hardware key fingerprint — rejected.',
        });
      }
    }

    const savedVp = roundVp(Math.max(0, totalNaiveVp - singleHumanShieldedVp));
    const ratio = roundVp(totalNaiveVp / Math.max(0.01, singleHumanShieldedVp), 2);
    const preventedPct = roundVp((savedVp / Math.max(0.01, totalNaiveVp)) * 100, 1);

    const report: SybilSimulationReport = {
      id: `sim-${crypto.randomBytes(4).toString('hex')}`,
      proposalId: prop.id,
      walletCount,
      totalStakeVkt,
      naiveVotingPower: totalNaiveVp,
      shieldedVotingPower: singleHumanShieldedVp,
      amplificationRatio: ratio,
      amplificationPreventedPct: preventedPct,
      walletsBlocked: blockedCount,
      wallets,
      timestamp: Date.now(),
    };

    this.lastSimulation = report;
    this.sybilAttacksBlocked += blockedCount;
    this.amplificationPreventedVp = roundVp(this.amplificationPreventedVp + savedVp);
    prop.sybilWalletsBlocked += blockedCount;
    prop.amplificationSavedVp = roundVp(prop.amplificationSavedVp + savedVp);

    this.appendWal({ type: 'SYBIL_SIMULATED', timestamp: report.timestamp, walletCount, savedVp });
    this.logEvent(
      'sybil_attack_simulated',
      `Neutralized ${walletCount}-wallet Sybil split (+${savedVp} VP blocked)`,
      `Naive QV allowed ${totalNaiveVp} VP (${ratio}× exploit); Vektor nullifier & alias normalization held attacker to ${singleHumanShieldedVp} VP.`
    );
    this.persistSnapshot();

    return { ok: true, report, snapshot: this.getSnapshot() };
  }

  public auditIntegrity(): IdentityAuditReport {
    const anomalies: string[] = [];
    let ed25519Valid = 0;
    const seenNullifiers = new Set<string>();
    const seenDevices = new Set<string>();
    let voteNullifiersVerified = 0;

    for (const cred of this.credentials.values()) {
      const ok = verifyEd25519(
        canonicalCredentialPayload(cred),
        this.issuerKeypair.publicKeyHex,
        cred.issuerSignatureHex
      );
      if (!ok) {
        anomalies.push(`Invalid Ed25519 issuer signature on credential ${cred.credentialId}.`);
      } else {
        ed25519Valid += 1;
      }

      if (cred.status === 'active') {
        if (seenNullifiers.has(cred.identityNullifierHash)) {
          anomalies.push(`Duplicate active identity nullifier detected (${cred.credentialId}).`);
        } else {
          seenNullifiers.add(cred.identityNullifierHash);
        }

        if (seenDevices.has(cred.deviceKeyFingerprint)) {
          anomalies.push(`Duplicate active device fingerprint detected (${cred.credentialId}).`);
        } else {
          seenDevices.add(cred.deviceKeyFingerprint);
        }
      }
    }

    for (const prop of this.proposals.values()) {
      const propNullifiers = new Set<string>();
      for (const b of prop.ballots) {
        if (propNullifiers.has(b.voteNullifierHash)) {
          anomalies.push(`Duplicate vote nullifier on proposal ${prop.id}.`);
        } else {
          propNullifiers.add(b.voteNullifierHash);
          voteNullifiersVerified += 1;
        }
      }
    }

    let zkCommitmentsVerified = 0;
    for (const c of this.credentials.values()) {
      if (c.status === 'active' && c.zkCommitmentHex && isValidZkCommitment(c.zkCommitmentHex)) {
        zkCommitmentsVerified += 1;
      }
    }

    return {
      ok: anomalies.length === 0,
      auditedAt: Date.now(),
      credentialsVerified: this.credentials.size,
      ed25519SignaturesValid: ed25519Valid,
      uniqueNullifiersVerified: seenNullifiers.size,
      uniqueDeviceKeysVerified: seenDevices.size,
      voteNullifiersVerified,
      zkCommitmentsVerified,
      anomalies,
    };
  }

  public reset(): IdentityClusterSnapshot {
    for (const file of [this.walPath, this.snapshotPath]) {
      if (fs.existsSync(file)) fs.unlinkSync(file);
    }
    this.walEntries = 0;
    this.lastFsyncAt = null;
    this.challenges.clear();
    this.voucherPenalties.clear();
    this.seedGenesis();
    this.persistSnapshot();
    return this.getSnapshot();
  }

  private getFileSize(p: string): number {
    try {
      return fs.existsSync(p) ? fs.statSync(p).size : 0;
    } catch {
      return 0;
    }
  }

  public getActiveCredentialForAddress(walletAddress: string): IdentityCredentialPublic | null {
    const addr = String(walletAddress ?? '').trim();
    for (const c of this.credentials.values()) {
      if (c.status === 'active' && c.linkedAddresses.includes(addr)) {
        return {
          ...c,
          linkedAddresses: [...c.linkedAddresses],
          vouchers: c.vouchers.map((v) => ({ ...v })),
        };
      }
    }
    return null;
  }

  public computeVoteNullifierForProposal(
    proposalId: string,
    identityNullifierHash: string
  ): string {
    return this.deriveVoteNullifier(proposalId, identityNullifierHash);
  }

  public recordLedgerAuditEvent(kind: SybilEventKind, summary: string, detail: string): void {
    this.logEvent(kind, summary, detail);
    this.persistSnapshot();
  }

  public getSnapshot(): IdentityClusterSnapshot {
    const creds = Array.from(this.credentials.values()).sort((a, b) => b.trustScore - a.trustScore);
    let verifiedHumans = 0;
    let stewardCount = 0;
    let deviceBoundCount = 0;
    let totalBondedVkt = 0;

    for (const c of creds) {
      if (c.status !== 'active') continue;
      totalBondedVkt += c.bondVkt;
      if (c.tier === 'steward') {
        stewardCount += 1;
        verifiedHumans += 1;
      } else if (c.tier === 'verified_person') {
        verifiedHumans += 1;
      } else if (c.tier === 'device_bound') {
        deviceBoundCount += 1;
      }
    }

    return {
      issuerPublicKeyHex: this.issuerKeypair.publicKeyHex,
      issuerPeerId: this.issuerKeypair.peerId,
      stats: {
        verifiedHumans,
        stewardCount,
        deviceBoundCount,
        totalBondedVkt,
        totalSlashedBondVkt: this.totalSlashedBondVkt,
        sybilAttacksBlocked: this.sybilAttacksBlocked,
        amplificationPreventedVp: roundVp(this.amplificationPreventedVp),
      },
      credentials: creds.map((c) => ({
        ...c,
        linkedAddresses: [...c.linkedAddresses],
        vouchers: c.vouchers.map((v) => ({ ...v })),
      })),
      proposals: Array.from(this.proposals.values()).map((p) => ({
        ...p,
        ballots: p.ballots.map((b) => ({ ...b, walletStakes: { ...b.walletStakes } })),
      })),
      recentEvents: this.recentEvents.slice(0, 40),
      lastSimulation: this.lastSimulation,
      zkCommitmentRing: this.getActiveZkCommitmentRing(),
      storage: {
        dataDir: path.relative(process.cwd(), this.baseDir) || 'data/vektor-identity',
        walBytes: this.getFileSize(this.walPath),
        snapshotBytes: this.getFileSize(this.snapshotPath),
        walEntries: this.walEntries,
        lastFsyncAt: this.lastFsyncAt,
      },
    };
  }
}
