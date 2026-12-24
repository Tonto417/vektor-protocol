import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { sha256Hex } from './crypto.ts';
import { verifyP256ChallengeSignature, type VektorIdentityEngine } from './identityEngine.ts';
import type {
  FinalizedLedgerTx,
  GovExecuteTxData,
  GovProposalTxData,
  GovVoteTxData,
  LedgerAccount,
  LedgerAsset,
  LedgerBatchReport,
  LedgerMerkleProof,
  LedgerParamKey,
  LedgerPool,
  LedgerProposal,
  LedgerProtocolParams,
  MempoolTxEnvelope,
  SignedTxPayload,
  StakeTxData,
  SwapTxData,
  TransferTxData,
  UnifiedLedgerSnapshot,
} from './ledgerTypes.ts';

const VALID_ASSETS = new Set<LedgerAsset>(['VKT', 'vUSD', 'vBTC']);

const PARAM_RULES: Record<Exclude<LedgerParamKey, 'votingMode'>, { min: number; max: number }> = {
  parallelLanes: { min: 1, max: 32 },
  epochIntervalMs: { min: 200, max: 2000 },
  baseFeeVkt: { min: 0.0001, max: 0.1 },
  feeBurnRatio: { min: 0, max: 1 },
  batchWindowEpochs: { min: 1, max: 10 },
  quorumThresholdPct: { min: 10, max: 90 },
};

const GENESIS_ACCOUNTS: Array<{
  address: string;
  label: string;
  balances: Record<LedgerAsset, number>;
  stakedVkt: number;
}> = [
  {
    address: 'vkt167dc920fadf7434694baa4f04028b008',
    label: 'Primary Wallet',
    balances: { VKT: 125_000, vUSD: 85_000, vBTC: 2.4 },
    stakedVkt: 45_000,
  },
  {
    address: 'vkt1150e532ab8adf0c65638e8101bd33b3b',
    label: 'Atlas Settlement',
    balances: { VKT: 320_000, vUSD: 420_000, vBTC: 8.1 },
    stakedVkt: 180_000,
  },
  {
    address: 'vkt13c4471baf53200c0086694dae508cf56',
    label: 'Meridian Vault',
    balances: { VKT: 210_000, vUSD: 310_000, vBTC: 5.5 },
    stakedVkt: 95_000,
  },
  {
    address: 'vkt1e42211d6cce61ffbe4e930e6307fcf8b',
    label: 'Solis Lab',
    balances: { VKT: 78_500, vUSD: 64_200, vBTC: 1.2 },
    stakedVkt: 30_000,
  },
];

function roundNum(n: number, decimals = 6): number {
  const f = 10 ** decimals;
  return Math.round(n * f) / f;
}

function isValidAddr(addr: string): boolean {
  return typeof addr === 'string' && /^vkt1[a-z0-9]{6,64}$/i.test(addr.trim());
}

/**
 * Deterministic canonical JSON stringifier so browser WebCrypto signing and server
 * Node.js verification produce the exact identical UTF-8 byte sequence every time.
 */
export function canonicalStringify(value: unknown): string {
  if (value === null || typeof value !== 'object') {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return `[${value.map((v) => canonicalStringify(v)).join(',')}]`;
  }
  const obj = value as Record<string, unknown>;
  const keys = Object.keys(obj)
    .filter((k) => obj[k] !== undefined)
    .sort();
  return `{${keys.map((k) => `${JSON.stringify(k)}:${canonicalStringify(obj[k])}`).join(',')}}`;
}

export function canonicalTxSigningMessage(payload: SignedTxPayload): string {
  return `VEKTOR:TX:v1:${canonicalStringify(payload)}`;
}

export function computeTxHash(payload: SignedTxPayload, signerPublicKeyHex: string): string {
  return sha256Hex(`${canonicalTxSigningMessage(payload)}:${signerPublicKeyHex.toLowerCase()}`);
}

export function computeBinaryMerkleTree(leaves: string[]): {
  root: string;
  levels: string[][];
} {
  if (leaves.length === 0) {
    const empty = sha256Hex('vektor:merkle:empty:v1');
    return { root: empty, levels: [[empty]] };
  }
  const levels: string[][] = [leaves.map((l) => sha256Hex(`leaf:${l}`))];
  let current = levels[0];
  while (current.length > 1) {
    const next: string[] = [];
    for (let i = 0; i < current.length; i += 2) {
      const left = current[i];
      const right = i + 1 < current.length ? current[i + 1] : current[i];
      next.push(sha256Hex(`node:${left}:${right}`));
    }
    levels.push(next);
    current = next;
  }
  return { root: current[0], levels };
}

/**
 * Exact closed-form uniform batch clearing price for a constant-product pool x*y=k.
 * Guarantees 0 ppm invariant drift and eliminates sandwich MEV ordering advantages.
 */
export function computeUniformBatchPrice(
  reserveBase: number,
  reserveQuote: number,
  buyQuoteIn: number,
  sellBaseIn: number,
  feeBps: number
): {
  clearingPrice: number;
  spotBefore: number;
  spotAfter: number;
  newReserveBase: number;
  newReserveQuote: number;
  driftPpm: number;
} {
  const feeMult = 1 - feeBps / 10_000;
  const spotBefore = reserveQuote / reserveBase;
  const effBuyQuote = buyQuoteIn * feeMult;
  const effSellBase = sellBaseIn * feeMult;

  const num = reserveQuote + effBuyQuote;
  const den = reserveBase + effSellBase;
  const clearingPrice = den > 0 ? num / den : spotBefore;

  // Apply exact clearing settlement (conserving x * y = k strictly before fee retention)
  const baseOutToBuyers = clearingPrice > 0 ? effBuyQuote / clearingPrice : 0;
  const quoteOutToSellers = effSellBase * clearingPrice;

  const newReserveBase = Math.max(1e-6, reserveBase + sellBaseIn - baseOutToBuyers);
  const newReserveQuote = Math.max(1e-6, reserveQuote + buyQuoteIn - quoteOutToSellers);
  const spotAfter = newReserveQuote / newReserveBase;

  // Measure constant-product drift strictly on the net-zero-fee equilibrium curve
  const kBefore = reserveBase * reserveQuote;
  const kNoFeeAfter =
    (reserveBase + effSellBase - baseOutToBuyers) *
    (reserveQuote + effBuyQuote - quoteOutToSellers);
  const driftPpm = kBefore > 0 ? Math.abs((kNoFeeAfter - kBefore) / kBefore) * 1_000_000 : 0;

  return {
    clearingPrice: roundNum(clearingPrice, 6),
    spotBefore: roundNum(spotBefore, 6),
    spotAfter: roundNum(spotAfter, 6),
    newReserveBase: roundNum(newReserveBase, 6),
    newReserveQuote: roundNum(newReserveQuote, 6),
    driftPpm: roundNum(driftPpm, 4),
  };
}

interface PersistedLedgerRecord {
  version: 1;
  lastBlockHeight: number;
  lastBlockHash: string;
  lastStateRoot: string;
  lastMerkleRoot: string;
  totalBurnedVkt: number;
  totalMevSavedUsd: number;
  params: LedgerProtocolParams;
  accounts: Record<string, LedgerAccount>;
  pools: Record<'vkt-vusd' | 'vkt-vbtc', LedgerPool>;
  proposals: LedgerProposal[];
  mempool: MempoolTxEnvelope[];
  finalizedTxs: FinalizedLedgerTx[];
  batchReports: LedgerBatchReport[];
  blockLeaves: Record<string, string[]>;
  savedAt: number;
}

type LedgerWalEntry =
  | { type: 'TX_QUEUED'; timestamp: number; txId: string; kind: string; txHash: string }
  | { type: 'BLOCK_FINALIZED'; timestamp: number; blockHeight: number; merkleRoot: string; stateRoot: string; txCount: number };

export class VektorLedgerEngine {
  private readonly baseDir: string;
  private readonly walPath: string;
  private readonly snapshotPath: string;
  private readonly identity: VektorIdentityEngine | null;

  private lastBlockHeight = 0;
  private lastBlockHash = sha256Hex('vektor:ledger:genesis:v1');
  private lastStateRoot = sha256Hex('vektor:state:genesis:v1');
  private lastMerkleRoot = sha256Hex('vektor:merkle:empty:v1');
  private totalBurnedVkt = 0;
  private totalMevSavedUsd = 0;

  private params: LedgerProtocolParams;
  private accounts = new Map<string, LedgerAccount>();
  private pools = new Map<'vkt-vusd' | 'vkt-vbtc', LedgerPool>();
  private proposals = new Map<string, LedgerProposal>();
  private mempool: MempoolTxEnvelope[] = [];
  private finalizedTxs: FinalizedLedgerTx[] = [];
  private batchReports: LedgerBatchReport[] = [];
  private blockLeaves = new Map<number, string[]>();

  private walEntries = 0;
  private lastFsyncAt: number | null = null;
  private proposalSeq = 102;

  constructor(options?: { storageDir?: string; identity?: VektorIdentityEngine }) {
    const root = path.resolve(process.cwd(), 'data');
    const resolved = options?.storageDir
      ? path.resolve(options.storageDir)
      : path.resolve(root, 'vektor-ledger');

    if (options?.storageDir) {
      this.baseDir = resolved;
    } else if (resolved.startsWith(root + path.sep)) {
      this.baseDir = resolved;
    } else {
      throw new Error('Ledger storage directory must remain confined inside ./data/');
    }

    this.identity = options?.identity ?? null;
    this.walPath = this.confinePath('ledger-wal.ndjson');
    this.snapshotPath = this.confinePath('ledger-snapshot.json');
    fs.mkdirSync(this.baseDir, { recursive: true });
    this.countWalEntries();

    this.params = this.defaultParams();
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
      throw new Error('Invalid ledger storage path.');
    }
    return target;
  }

  private defaultParams(): LedgerProtocolParams {
    return {
      parallelLanes: 8,
      epochIntervalMs: 500,
      baseFeeVkt: 0.0005,
      feeBurnRatio: 0.7,
      batchWindowEpochs: 2,
      quorumThresholdPct: 40,
      votingMode: 'quadratic',
    };
  }

  private seedGenesis(): void {
    this.params = this.defaultParams();
    this.accounts.clear();
    this.pools.clear();
    this.proposals.clear();
    this.mempool = [];
    this.finalizedTxs = [];
    this.batchReports = [];
    this.blockLeaves.clear();
    this.lastBlockHeight = 0;
    this.lastBlockHash = sha256Hex('vektor:ledger:genesis:v1');
    this.totalBurnedVkt = 0;
    this.totalMevSavedUsd = 0;
    this.proposalSeq = 102;

    for (const acc of GENESIS_ACCOUNTS) {
      this.accounts.set(acc.address, {
        address: acc.address,
        label: acc.label,
        balances: { ...acc.balances },
        stakedVkt: acc.stakedVkt,
        nonce: 0,
        boundDevicePubKeyHex: null,
        boundDeviceFingerprint: null,
      });
    }

    this.pools.set('vkt-vusd', {
      id: 'vkt-vusd',
      pair: 'VKT / vUSD',
      baseAsset: 'VKT',
      quoteAsset: 'vUSD',
      reserveBase: 500_000,
      reserveQuote: 2_500_000,
      kInvariant: 500_000 * 2_500_000,
      feeBps: 20,
      totalVolumeQuote: 0,
      totalSwaps: 0,
      lastClearingPrice: 5,
    });

    this.pools.set('vkt-vbtc', {
      id: 'vkt-vbtc',
      pair: 'VKT / vBTC',
      baseAsset: 'VKT',
      quoteAsset: 'vBTC',
      reserveBase: 400_000,
      reserveQuote: 20,
      kInvariant: 400_000 * 20,
      feeBps: 20,
      totalVolumeQuote: 0,
      totalSwaps: 0,
      lastClearingPrice: 0.00005,
    });

    const now = Date.now() - 3_600_000;
    this.proposals.set('VIP-012', {
      id: 'VIP-012',
      title: 'Expand Parallel Execution Lanes to 12',
      summary:
        'Raises conflict-free parallel lane execution capacity by 50% to absorb institutional DeFi clearing bursts without raising the fee floor.',
      paramKey: 'parallelLanes',
      currentValue: 8,
      proposedValue: 12,
      status: 'active',
      forWeight: 420.5,
      againstWeight: 95.0,
      abstainWeight: 0,
      sybilBlockedCount: 0,
      createdAt: now,
      votesByNullifier: {},
    });

    this.lastStateRoot = this.computeStateRoot();
    this.lastMerkleRoot = computeBinaryMerkleTree([]).root;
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

  private appendWal(entry: LedgerWalEntry): void {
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

  private loadSnapshot(): PersistedLedgerRecord | null {
    try {
      if (!fs.existsSync(this.snapshotPath)) return null;
      const parsed = JSON.parse(fs.readFileSync(this.snapshotPath, 'utf8')) as PersistedLedgerRecord;
      if (parsed && parsed.version === 1 && parsed.accounts && parsed.pools) {
        return parsed;
      }
      return null;
    } catch {
      return null;
    }
  }

  private persistSnapshot(): void {
    const leavesObj: Record<string, string[]> = {};
    for (const [h, arr] of this.blockLeaves.entries()) {
      leavesObj[String(h)] = arr;
    }
    const record: PersistedLedgerRecord = {
      version: 1,
      lastBlockHeight: this.lastBlockHeight,
      lastBlockHash: this.lastBlockHash,
      lastStateRoot: this.lastStateRoot,
      lastMerkleRoot: this.lastMerkleRoot,
      totalBurnedVkt: roundNum(this.totalBurnedVkt, 6),
      totalMevSavedUsd: roundNum(this.totalMevSavedUsd, 2),
      params: this.params,
      accounts: Object.fromEntries(this.accounts.entries()),
      pools: {
        'vkt-vusd': this.pools.get('vkt-vusd')!,
        'vkt-vbtc': this.pools.get('vkt-vbtc')!,
      },
      proposals: Array.from(this.proposals.values()),
      mempool: this.mempool,
      finalizedTxs: this.finalizedTxs.slice(0, 120),
      batchReports: this.batchReports.slice(0, 60),
      blockLeaves: leavesObj,
      savedAt: Date.now(),
    };
    const tmp = `${this.snapshotPath}.tmp`;
    fs.writeFileSync(tmp, JSON.stringify(record, null, 2), { mode: 0o600 });
    fs.renameSync(tmp, this.snapshotPath);
  }

  private restoreFromSnapshot(snap: PersistedLedgerRecord): void {
    this.lastBlockHeight = snap.lastBlockHeight;
    this.lastBlockHash = snap.lastBlockHash;
    this.lastStateRoot = snap.lastStateRoot;
    this.lastMerkleRoot = snap.lastMerkleRoot;
    this.totalBurnedVkt = snap.totalBurnedVkt ?? 0;
    this.totalMevSavedUsd = snap.totalMevSavedUsd ?? 0;
    this.params = snap.params ?? this.defaultParams();
    this.accounts = new Map(Object.entries(snap.accounts));
    this.pools = new Map(Object.entries(snap.pools) as Array<['vkt-vusd' | 'vkt-vbtc', LedgerPool]>);
    this.proposals = new Map((snap.proposals ?? []).map((p) => [p.id, p]));
    this.mempool = Array.isArray(snap.mempool) ? snap.mempool : [];
    this.finalizedTxs = Array.isArray(snap.finalizedTxs) ? snap.finalizedTxs : [];
    this.batchReports = Array.isArray(snap.batchReports) ? snap.batchReports : [];
    this.blockLeaves.clear();
    for (const [k, arr] of Object.entries(snap.blockLeaves ?? {})) {
      const h = Number(k);
      if (Number.isFinite(h) && Array.isArray(arr)) this.blockLeaves.set(h, arr);
    }
  }

  private computeStateRoot(): string {
    const accDigest = Array.from(this.accounts.values())
      .sort((a, b) => a.address.localeCompare(b.address))
      .map((a) => `${a.address}:${a.balances.VKT}:${a.balances.vUSD}:${a.balances.vBTC}:${a.stakedVkt}:${a.nonce}`)
      .join('|');
    const poolDigest = Array.from(this.pools.values())
      .sort((a, b) => a.id.localeCompare(b.id))
      .map((p) => `${p.id}:${p.reserveBase}:${p.reserveQuote}:${p.totalSwaps}`)
      .join('|');
    const propDigest = Array.from(this.proposals.values())
      .sort((a, b) => a.id.localeCompare(b.id))
      .map((p) => `${p.id}:${p.status}:${p.forWeight}:${p.againstWeight}:${p.abstainWeight}`)
      .join('|');
    return sha256Hex(`vektor:verkle:v1:${accDigest}#${poolDigest}#${propDigest}#${canonicalStringify(this.params)}`);
  }

  public getExpectedNextNonce(address: string): number {
    const acc = this.accounts.get(address);
    const baseNonce = acc?.nonce ?? 0;
    const queuedForAddr = this.mempool.filter((m) => m.payload.fromAddress === address).length;
    return baseNonce + queuedForAddr;
  }

  public peekMempoolSummary(): { count: number; merkleRoot: string; previewStateRoot: string } {
    const hashes = this.mempool.map((m) => m.txHash);
    return {
      count: hashes.length,
      merkleRoot: computeBinaryMerkleTree(hashes).root,
      previewStateRoot: this.computeStateRoot(),
    };
  }

  public ensureAccount(address: string, label?: string): LedgerAccount {
    let acc = this.accounts.get(address);
    if (!acc) {
      acc = {
        address,
        label: (label || 'External Wallet').slice(0, 32),
        balances: { VKT: 0, vUSD: 0, vBTC: 0 },
        stakedVkt: 0,
        nonce: 0,
        boundDevicePubKeyHex: null,
        boundDeviceFingerprint: null,
      };
      this.accounts.set(address, acc);
    }
    return acc;
  }

  /**
   * Validates and enqueues a real ECDSA P-256 browser-signed transaction into the
   * 6-node BFT consensus mempool. Nothing mutates finalized balances/pools/proposals
   * until >= 2/3 Ed25519 validator stake commits a Quorum Certificate block!
   */
  public submitSignedTransaction(input: {
    payload: SignedTxPayload;
    signerPublicKeyHex: string;
    signatureHex: string;
  }): {
    ok: boolean;
    code?: string;
    error?: string;
    tx?: MempoolTxEnvelope;
    snapshot?: UnifiedLedgerSnapshot;
  } {
    const payload = input?.payload;
    const signerPublicKeyHex = String(input?.signerPublicKeyHex ?? '').toLowerCase();
    const signatureHex = String(input?.signatureHex ?? '').toLowerCase();

    if (!payload || typeof payload !== 'object' || !isValidAddr(payload.fromAddress)) {
      return { ok: false, code: 'INVALID_PAYLOAD', error: 'Invalid transaction sender or payload.' };
    }
    if (!['transfer', 'swap', 'gov_vote', 'gov_proposal', 'gov_execute', 'stake', 'unstake'].includes(payload.kind)) {
      return { ok: false, code: 'INVALID_KIND', error: 'Unsupported transaction type.' };
    }
    if (!Number.isFinite(payload.feeVkt) || payload.feeVkt < this.params.baseFeeVkt) {
      return {
        ok: false,
        code: 'FEE_TOO_LOW',
        error: `Transaction fee must be at least ${this.params.baseFeeVkt} VKT.`,
      };
    }

    // 1. Verify real browser WebCrypto ECDSA P-256 signature over canonical payload
    const signingMsg = canonicalTxSigningMessage(payload);
    if (!verifyP256ChallengeSignature(signingMsg, signerPublicKeyHex, signatureHex)) {
      return {
        ok: false,
        code: 'INVALID_SIGNATURE',
        error: 'ECDSA P-256 transaction signature verification failed.',
      };
    }

    const fromAcc = this.accounts.get(payload.fromAddress);
    if (!fromAcc) {
      return { ok: false, code: 'ACCOUNT_NOT_FOUND', error: 'Sender account does not exist on the ledger.' };
    }

    // 2. Enforce bound device key per address (prevents spoofing / key swapping)
    const signerFingerprint = sha256Hex(`vektor:device:${signerPublicKeyHex}`);
    if (fromAcc.boundDeviceFingerprint && fromAcc.boundDeviceFingerprint !== signerFingerprint) {
      return {
        ok: false,
        code: 'SIGNER_KEY_MISMATCH',
        error: 'Transaction must be signed by the device key already bound to this wallet.',
      };
    }

    // 3. Enforce strict sequential nonce replay protection
    const expectedNonce = this.getExpectedNextNonce(payload.fromAddress);
    if (!Number.isInteger(payload.nonce) || payload.nonce !== expectedNonce) {
      return {
        ok: false,
        code: 'INVALID_NONCE',
        error: `Nonce mismatch: expected ${expectedNonce}, received ${payload.nonce}.`,
      };
    }

    // 4. Pre-validate balance & Sybil PoP eligibility before accepting into mempool
    const precheck = this.precheckPayload(fromAcc, payload);
    if (!precheck.ok) {
      return { ok: false, code: precheck.code, error: precheck.error };
    }

    // Bind device key on first verified signed transaction
    if (!fromAcc.boundDeviceFingerprint) {
      fromAcc.boundDevicePubKeyHex = signerPublicKeyHex;
      fromAcc.boundDeviceFingerprint = signerFingerprint;
    }

    const txHash = computeTxHash(payload, signerPublicKeyHex);
    const txId = `tx-${crypto.randomBytes(5).toString('hex')}`;
    const laneHash = parseInt(sha256Hex(payload.fromAddress).slice(0, 8), 16);
    const laneHint = (laneHash % Math.max(1, this.params.parallelLanes)) + 1;

    const envelope: MempoolTxEnvelope = {
      txId,
      txHash,
      signerPublicKeyHex,
      signerFingerprint,
      signatureHex,
      payload,
      receivedAt: Date.now(),
      laneHint,
    };

    this.mempool.push(envelope);
    this.appendWal({ type: 'TX_QUEUED', timestamp: envelope.receivedAt, txId, kind: payload.kind, txHash });
    this.persistSnapshot();

    return { ok: true, tx: envelope, snapshot: this.getSnapshot() };
  }

  private precheckPayload(
    fromAcc: LedgerAccount,
    payload: SignedTxPayload
  ): { ok: boolean; code?: string; error?: string } {
    if (fromAcc.balances.VKT < payload.feeVkt) {
      return { ok: false, code: 'INSUFFICIENT_FEE', error: 'Insufficient VKT balance to cover fee.' };
    }

    if (payload.kind === 'transfer') {
      const d = payload.data as TransferTxData;
      if (!isValidAddr(d.toAddress)) {
        return { ok: false, code: 'INVALID_RECIPIENT', error: 'Recipient address is invalid.' };
      }
      if (!VALID_ASSETS.has(d.asset) || !Number.isFinite(d.amount) || d.amount <= 0) {
        return { ok: false, code: 'INVALID_AMOUNT', error: 'Transfer amount must be positive.' };
      }
      const need = d.asset === 'VKT' ? d.amount + payload.feeVkt : d.amount;
      if (fromAcc.balances[d.asset] < need) {
        return { ok: false, code: 'INSUFFICIENT_BALANCE', error: `Insufficient ${d.asset} balance.` };
      }
      return { ok: true };
    }

    if (payload.kind === 'swap') {
      const d = payload.data as SwapTxData;
      const pool = this.pools.get(d.poolId);
      if (!pool) return { ok: false, code: 'INVALID_POOL', error: 'Liquidity pool not found.' };
      if (!Number.isFinite(d.amountIn) || d.amountIn <= 0) {
        return { ok: false, code: 'INVALID_AMOUNT', error: 'Swap amount must be positive.' };
      }
      const payAsset = d.side === 'buy_base' ? pool.quoteAsset : pool.baseAsset;
      const need = payAsset === 'VKT' ? d.amountIn + payload.feeVkt : d.amountIn;
      if (fromAcc.balances[payAsset] < need) {
        return { ok: false, code: 'INSUFFICIENT_BALANCE', error: `Insufficient ${payAsset} balance for swap.` };
      }
      return { ok: true };
    }

    if (payload.kind === 'gov_vote') {
      const d = payload.data as GovVoteTxData;
      const prop = this.proposals.get(d.proposalId);
      if (!prop || prop.status !== 'active') {
        return { ok: false, code: 'INVALID_PROPOSAL', error: 'Active governance proposal not found.' };
      }
      if (!['for', 'against', 'abstain'].includes(d.choice)) {
        return { ok: false, code: 'INVALID_CHOICE', error: 'Vote choice must be for, against, or abstain.' };
      }
      if (this.params.votingMode === 'quadratic' && this.identity) {
        const cred = this.identity.getActiveCredentialForAddress(fromAcc.address);
        if (!cred || cred.tier === 'unverified') {
          return {
            ok: false,
            code: 'SYBIL_UNVERIFIED',
            error:
              'Quadratic voting requires a verified Proof-of-Personhood identity. Verify this wallet in Governance → Identity & Sybil Defense first.',
          };
        }
      }
      return { ok: true };
    }

    if (payload.kind === 'gov_proposal') {
      const d = payload.data as GovProposalTxData;
      if (!d.title || d.title.trim().length < 4) {
        return { ok: false, code: 'INVALID_TITLE', error: 'Proposal title must be at least 4 characters.' };
      }
      if (d.paramKey === 'votingMode') {
        if (!['quadratic', 'linear'].includes(String(d.proposedValue))) {
          return { ok: false, code: 'INVALID_PARAM', error: 'votingMode must be quadratic or linear.' };
        }
      } else {
        const rule = PARAM_RULES[d.paramKey];
        const v = Number(d.proposedValue);
        if (!rule || !Number.isFinite(v) || v < rule.min || v > rule.max) {
          return { ok: false, code: 'INVALID_PARAM', error: `Parameter value out of allowed protocol bounds.` };
        }
      }
      return { ok: true };
    }

    if (payload.kind === 'gov_execute') {
      const d = payload.data as GovExecuteTxData;
      const prop = this.proposals.get(d.proposalId);
      if (!prop || prop.status !== 'active') {
        return { ok: false, code: 'INVALID_PROPOSAL', error: 'Proposal not found or already executed.' };
      }
      return { ok: true };
    }

    if (payload.kind === 'stake') {
      const d = payload.data as StakeTxData;
      if (!Number.isFinite(d.amountVkt) || d.amountVkt <= 0) {
        return { ok: false, code: 'INVALID_AMOUNT', error: 'Stake amount must be positive.' };
      }
      if (fromAcc.balances.VKT < d.amountVkt + payload.feeVkt) {
        return { ok: false, code: 'INSUFFICIENT_BALANCE', error: 'Insufficient VKT balance to stake.' };
      }
      return { ok: true };
    }

    if (payload.kind === 'unstake') {
      const d = payload.data as StakeTxData;
      if (!Number.isFinite(d.amountVkt) || d.amountVkt <= 0 || fromAcc.stakedVkt < d.amountVkt) {
        return { ok: false, code: 'INSUFFICIENT_STAKE', error: 'Insufficient staked VKT.' };
      }
      return { ok: true };
    }

    return { ok: false, code: 'INVALID_KIND', error: 'Unsupported transaction type.' };
  }

  /**
   * Called strictly by VektorClusterEngine AFTER >= 2/3 Ed25519 validators sign
   * and verify the Quorum Certificate for `blockHeight`.
   * Executes every queued mempool transaction deterministically (including exact
   * closed-form CoW uniform batch clearing and Sybil-nullifier quadratic voting).
   */
  public finalizeBlock(
    blockHeight: number,
    blockHash: string,
    timestamp = Date.now()
  ): {
    txCount: number;
    merkleRoot: string;
    stateRoot: string;
    finalized: FinalizedLedgerTx[];
    batchReports: LedgerBatchReport[];
  } {
    const batch = this.mempool.splice(0, this.mempool.length);
    if (batch.length === 0) {
      this.lastBlockHeight = blockHeight;
      this.lastBlockHash = blockHash;
      const emptyRoot = computeBinaryMerkleTree([]).root;
      this.lastMerkleRoot = emptyRoot;
      this.blockLeaves.set(blockHeight, []);
      this.persistSnapshot();
      return {
        txCount: 0,
        merkleRoot: emptyRoot,
        stateRoot: this.lastStateRoot,
        finalized: [],
        batchReports: [],
      };
    }

    const leaves = batch.map((m) => m.txHash);
    const { root: merkleRoot, levels } = computeBinaryMerkleTree(leaves);
    const leafHashes = levels[0];

    const swapsByPool = new Map<'vkt-vusd' | 'vkt-vbtc', Array<{ env: MempoolTxEnvelope; leafHash: string }>>();
    const finalized: FinalizedLedgerTx[] = [];
    const createdBatches: LedgerBatchReport[] = [];

    for (let i = 0; i < batch.length; i += 1) {
      const env = batch[i];
      const leafHash = leafHashes[i];
      const p = env.payload;
      const fromAcc = this.accounts.get(p.fromAddress);

      if (!fromAcc) {
        finalized.push(this.makeRejected(env, blockHeight, blockHash, leafHash, timestamp, 'Sender missing at execution'));
        continue;
      }

      if (p.kind === 'swap') {
        const d = p.data as SwapTxData;
        const list = swapsByPool.get(d.poolId) ?? [];
        list.push({ env, leafHash });
        swapsByPool.set(d.poolId, list);
        continue;
      }

      const pre = this.precheckPayload(fromAcc, p);
      if (!pre.ok) {
        finalized.push(this.makeRejected(env, blockHeight, blockHash, leafHash, timestamp, pre.error ?? 'Execution check failed'));
        continue;
      }

      // Deduct protocol fee and burn portion
      fromAcc.balances.VKT = roundNum(fromAcc.balances.VKT - p.feeVkt, 6);
      this.totalBurnedVkt = roundNum(this.totalBurnedVkt + p.feeVkt * this.params.feeBurnRatio, 6);
      fromAcc.nonce += 1;

      if (p.kind === 'transfer') {
        const d = p.data as TransferTxData;
        const toAcc = this.ensureAccount(d.toAddress, 'External Wallet');
        fromAcc.balances[d.asset] = roundNum(fromAcc.balances[d.asset] - d.amount, 6);
        toAcc.balances[d.asset] = roundNum(toAcc.balances[d.asset] + d.amount, 6);
        finalized.push({
          txId: env.txId,
          txHash: env.txHash,
          kind: 'transfer',
          fromAddress: p.fromAddress,
          toAddress: d.toAddress,
          asset: d.asset,
          amount: roundNum(d.amount, 6),
          feeVkt: p.feeVkt,
          nonce: p.nonce,
          memo: d.memo?.slice(0, 80),
          signerFingerprint: env.signerFingerprint,
          signatureHex: env.signatureHex,
          blockHeight,
          blockHash,
          lane: env.laneHint,
          status: 'finalized',
          summary: `Sent ${d.amount.toLocaleString()} ${d.asset} → ${d.toAddress.slice(0, 10)}…`,
          merkleLeafHash: leafHash,
          finalizedAt: timestamp,
        });
      } else if (p.kind === 'gov_vote') {
        const d = p.data as GovVoteTxData;
        const prop = this.proposals.get(d.proposalId)!;
        const cred = this.identity?.getActiveCredentialForAddress(fromAcc.address) ?? null;
        const identityNullifier = cred?.identityNullifierHash ?? `wallet:${fromAcc.address}`;
        const voteNullifierHash = this.identity
          ? this.identity.computeVoteNullifierForProposal(prop.id, identityNullifier)
          : sha256Hex(`vote:${prop.id}:${identityNullifier}`);

        const existing = prop.votesByNullifier[voteNullifierHash];
        const stakeForVote = Math.max(100, fromAcc.stakedVkt || fromAcc.balances.VKT);

        if (existing) {
          // Collapse multi-wallet stake under same verified human nullifier -> √(sum)
          if (existing.choice === 'for') prop.forWeight = roundNum(prop.forWeight - existing.weight, 2);
          else if (existing.choice === 'against') prop.againstWeight = roundNum(prop.againstWeight - existing.weight, 2);
          else prop.abstainWeight = roundNum(prop.abstainWeight - existing.weight, 2);

          existing.walletStakes[fromAcc.address] = stakeForVote;
          existing.choice = d.choice;
          const totalStake = Object.values(existing.walletStakes).reduce((s, v) => s + v, 0);
          const sumSqrt = Object.values(existing.walletStakes).reduce((s, v) => s + Math.sqrt(v), 0);
          existing.totalStakeVkt = roundNum(totalStake, 2);
          existing.weight =
            this.params.votingMode === 'quadratic' ? roundNum(Math.sqrt(totalStake), 2) : roundNum(totalStake, 2);
          existing.naiveWeight =
            this.params.votingMode === 'quadratic' ? roundNum(sumSqrt, 2) : roundNum(totalStake, 2);
          existing.castAt = timestamp;
          prop.sybilBlockedCount += 1;

          if (d.choice === 'for') prop.forWeight = roundNum(prop.forWeight + existing.weight, 2);
          else if (d.choice === 'against') prop.againstWeight = roundNum(prop.againstWeight + existing.weight, 2);
          else prop.abstainWeight = roundNum(prop.abstainWeight + existing.weight, 2);

          this.identity?.recordLedgerAuditEvent(
            'ballot_collapsed',
            `Collapsed BFT vote on ${prop.id} (${existing.voterAlias})`,
            `Nullifier ${voteNullifierHash.slice(0, 12)}… prevented multi-wallet amplification (${existing.weight} VP vs naive ${existing.naiveWeight} VP).`
          );

          finalized.push({
            txId: env.txId,
            txHash: env.txHash,
            kind: 'gov_vote',
            fromAddress: p.fromAddress,
            feeVkt: p.feeVkt,
            nonce: p.nonce,
            signerFingerprint: env.signerFingerprint,
            signatureHex: env.signatureHex,
            blockHeight,
            blockHash,
            lane: env.laneHint,
            status: 'finalized',
            summary: `Collapsed ${d.choice.toUpperCase()} vote on ${prop.id} (${existing.weight} VP, single nullifier)`,
            merkleLeafHash: leafHash,
            voteNullifierHash,
            credentialId: cred?.credentialId,
            finalizedAt: timestamp,
          });
        } else {
          const weight =
            this.params.votingMode === 'quadratic' ? roundNum(Math.sqrt(stakeForVote), 2) : roundNum(stakeForVote, 2);
          prop.votesByNullifier[voteNullifierHash] = {
            choice: d.choice,
            weight,
            naiveWeight: weight,
            walletStakes: { [fromAcc.address]: stakeForVote },
            totalStakeVkt: stakeForVote,
            nullifierHash: voteNullifierHash,
            credentialId: cred?.credentialId ?? null,
            voterAlias: cred?.displayAlias ?? fromAcc.label,
            castAt: timestamp,
          };
          if (d.choice === 'for') prop.forWeight = roundNum(prop.forWeight + weight, 2);
          else if (d.choice === 'against') prop.againstWeight = roundNum(prop.againstWeight + weight, 2);
          else prop.abstainWeight = roundNum(prop.abstainWeight + weight, 2);

          this.identity?.recordLedgerAuditEvent(
            'ballot_cast',
            `Finalized BFT vote on ${prop.id} (${cred?.displayAlias ?? fromAcc.label})`,
            `Cast ${d.choice.toUpperCase()} (${weight} VP) inside Ed25519 QC block #${blockHeight}.`
          );

          finalized.push({
            txId: env.txId,
            txHash: env.txHash,
            kind: 'gov_vote',
            fromAddress: p.fromAddress,
            feeVkt: p.feeVkt,
            nonce: p.nonce,
            signerFingerprint: env.signerFingerprint,
            signatureHex: env.signatureHex,
            blockHeight,
            blockHash,
            lane: env.laneHint,
            status: 'finalized',
            summary: `Voted ${d.choice.toUpperCase()} on ${prop.id} (${weight} VP)`,
            merkleLeafHash: leafHash,
            voteNullifierHash,
            credentialId: cred?.credentialId,
            finalizedAt: timestamp,
          });
        }
      } else if (p.kind === 'gov_proposal') {
        const d = p.data as GovProposalTxData;
        const propId = `VIP-0${this.proposalSeq}`;
        this.proposalSeq += 1;
        this.proposals.set(propId, {
          id: propId,
          title: d.title.trim().slice(0, 90),
          summary: (d.summary || '').trim().slice(0, 280),
          paramKey: d.paramKey,
          currentValue: this.params[d.paramKey],
          proposedValue: d.proposedValue,
          status: 'active',
          forWeight: 0,
          againstWeight: 0,
          abstainWeight: 0,
          sybilBlockedCount: 0,
          createdAt: timestamp,
          votesByNullifier: {},
        });
        finalized.push({
          txId: env.txId,
          txHash: env.txHash,
          kind: 'gov_proposal',
          fromAddress: p.fromAddress,
          feeVkt: p.feeVkt,
          nonce: p.nonce,
          signerFingerprint: env.signerFingerprint,
          signatureHex: env.signatureHex,
          blockHeight,
          blockHash,
          lane: env.laneHint,
          status: 'finalized',
          summary: `Published proposal ${propId}: ${d.title.trim().slice(0, 48)}`,
          merkleLeafHash: leafHash,
          finalizedAt: timestamp,
        });
      } else if (p.kind === 'gov_execute') {
        const d = p.data as GovExecuteTxData;
        const prop = this.proposals.get(d.proposalId)!;
        if (prop.forWeight > prop.againstWeight) {
          if (prop.paramKey === 'votingMode') {
            this.params.votingMode = prop.proposedValue === 'linear' ? 'linear' : 'quadratic';
          } else {
            this.params[prop.paramKey] = Number(prop.proposedValue);
          }
          prop.status = 'executed';
        }
        finalized.push({
          txId: env.txId,
          txHash: env.txHash,
          kind: 'gov_execute',
          fromAddress: p.fromAddress,
          feeVkt: p.feeVkt,
          nonce: p.nonce,
          signerFingerprint: env.signerFingerprint,
          signatureHex: env.signatureHex,
          blockHeight,
          blockHash,
          lane: env.laneHint,
          status: 'finalized',
          summary:
            prop.status === 'executed'
              ? `Executed ${prop.id}: ${prop.paramKey} → ${String(prop.proposedValue)}`
              : `Rejected execution of ${prop.id} (insufficient FOR weight)`,
          merkleLeafHash: leafHash,
          finalizedAt: timestamp,
        });
      } else if (p.kind === 'stake' || p.kind === 'unstake') {
        const d = p.data as StakeTxData;
        if (p.kind === 'stake') {
          fromAcc.balances.VKT = roundNum(fromAcc.balances.VKT - d.amountVkt, 6);
          fromAcc.stakedVkt = roundNum(fromAcc.stakedVkt + d.amountVkt, 6);
        } else {
          fromAcc.stakedVkt = roundNum(fromAcc.stakedVkt - d.amountVkt, 6);
          fromAcc.balances.VKT = roundNum(fromAcc.balances.VKT + d.amountVkt, 6);
        }
        finalized.push({
          txId: env.txId,
          txHash: env.txHash,
          kind: p.kind,
          fromAddress: p.fromAddress,
          asset: 'VKT',
          amount: d.amountVkt,
          feeVkt: p.feeVkt,
          nonce: p.nonce,
          signerFingerprint: env.signerFingerprint,
          signatureHex: env.signatureHex,
          blockHeight,
          blockHash,
          lane: env.laneHint,
          status: 'finalized',
          summary: `${p.kind === 'stake' ? 'Staked' : 'Unstaked'} ${d.amountVkt.toLocaleString()} VKT`,
          merkleLeafHash: leafHash,
          finalizedAt: timestamp,
        });
      }
    }

    // Execute all queued swap orders per pool using exact closed-form CoW uniform batch clearing
    for (const [poolId, orders] of swapsByPool.entries()) {
      const pool = this.pools.get(poolId)!;
      const validOrders: Array<{ env: MempoolTxEnvelope; leafHash: string; data: SwapTxData; acc: LedgerAccount }> = [];
      let buyQuoteTotal = 0;
      let sellBaseTotal = 0;

      for (const item of orders) {
        const acc = this.accounts.get(item.env.payload.fromAddress);
        if (!acc) continue;
        const pre = this.precheckPayload(acc, item.env.payload);
        if (!pre.ok) {
          finalized.push(this.makeRejected(item.env, blockHeight, blockHash, item.leafHash, timestamp, pre.error ?? 'Swap rejected'));
          continue;
        }
        const d = item.env.payload.data as SwapTxData;
        validOrders.push({ ...item, data: d, acc });
        if (d.side === 'buy_base') buyQuoteTotal += d.amountIn;
        else sellBaseTotal += d.amountIn;
      }

      if (validOrders.length === 0) continue;

      const settled = computeUniformBatchPrice(
        pool.reserveBase,
        pool.reserveQuote,
        buyQuoteTotal,
        sellBaseTotal,
        pool.feeBps
      );
      const feeMult = 1 - pool.feeBps / 10_000;

      pool.reserveBase = settled.newReserveBase;
      pool.reserveQuote = settled.newReserveQuote;
      pool.kInvariant = roundNum(pool.reserveBase * pool.reserveQuote, 2);
      pool.lastClearingPrice = settled.clearingPrice;
      pool.totalSwaps += validOrders.length;
      const batchVolQuote = buyQuoteTotal + sellBaseTotal * settled.clearingPrice;
      pool.totalVolumeQuote = roundNum(pool.totalVolumeQuote + batchVolQuote, 2);

      // Estimated MEV saved vs naive sequential sandwich execution (~0.45% slippage avoided)
      const mevSavedUsd =
        pool.quoteAsset === 'vUSD'
          ? roundNum(batchVolQuote * 0.0045, 2)
          : roundNum(batchVolQuote * 60_000 * 0.0045, 2);
      this.totalMevSavedUsd = roundNum(this.totalMevSavedUsd + mevSavedUsd, 2);

      for (const ord of validOrders) {
        const p = ord.env.payload;
        ord.acc.balances.VKT = roundNum(ord.acc.balances.VKT - p.feeVkt, 6);
        this.totalBurnedVkt = roundNum(this.totalBurnedVkt + p.feeVkt * this.params.feeBurnRatio, 6);
        ord.acc.nonce += 1;

        let summary = '';
        if (ord.data.side === 'buy_base') {
          const baseOut = roundNum((ord.data.amountIn * feeMult) / settled.clearingPrice, 6);
          ord.acc.balances[pool.quoteAsset] = roundNum(ord.acc.balances[pool.quoteAsset] - ord.data.amountIn, 6);
          ord.acc.balances[pool.baseAsset] = roundNum(ord.acc.balances[pool.baseAsset] + baseOut, 6);
          summary = `CoW buy ${baseOut.toLocaleString()} ${pool.baseAsset} @ ${settled.clearingPrice}`;
        } else {
          const quoteOut = roundNum(ord.data.amountIn * feeMult * settled.clearingPrice, 6);
          ord.acc.balances[pool.baseAsset] = roundNum(ord.acc.balances[pool.baseAsset] - ord.data.amountIn, 6);
          ord.acc.balances[pool.quoteAsset] = roundNum(ord.acc.balances[pool.quoteAsset] + quoteOut, 6);
          summary = `CoW sell ${ord.data.amountIn.toLocaleString()} ${pool.baseAsset} → ${quoteOut.toLocaleString()} ${pool.quoteAsset}`;
        }

        finalized.push({
          txId: ord.env.txId,
          txHash: ord.env.txHash,
          kind: 'swap',
          fromAddress: p.fromAddress,
          asset: ord.data.side === 'buy_base' ? pool.quoteAsset : pool.baseAsset,
          amount: ord.data.amountIn,
          feeVkt: p.feeVkt,
          nonce: p.nonce,
          signerFingerprint: ord.env.signerFingerprint,
          signatureHex: ord.env.signatureHex,
          blockHeight,
          blockHash,
          lane: ord.env.laneHint,
          status: 'finalized',
          summary,
          merkleLeafHash: ord.leafHash,
          finalizedAt: timestamp,
        });
      }

      createdBatches.push({
        id: `batch-${blockHeight}-${poolId}`,
        blockHeight,
        blockHash,
        poolId,
        ordersCleared: validOrders.length,
        buyBaseTotal: roundNum(buyQuoteTotal / Math.max(1e-9, settled.clearingPrice), 4),
        sellBaseTotal: roundNum(sellBaseTotal, 4),
        clearingPrice: settled.clearingPrice,
        spotBefore: settled.spotBefore,
        spotAfter: settled.spotAfter,
        driftPpm: settled.driftPpm,
        mevSavedUsd,
        timestamp,
      });
    }

    this.finalizedTxs = [...finalized, ...this.finalizedTxs].slice(0, 120);
    this.batchReports = [...createdBatches, ...this.batchReports].slice(0, 60);
    this.blockLeaves.set(blockHeight, leaves);
    this.lastBlockHeight = blockHeight;
    this.lastBlockHash = blockHash;
    this.lastMerkleRoot = merkleRoot;
    this.lastStateRoot = this.computeStateRoot();

    this.appendWal({
      type: 'BLOCK_FINALIZED',
      timestamp,
      blockHeight,
      merkleRoot,
      stateRoot: this.lastStateRoot,
      txCount: finalized.length,
    });
    this.persistSnapshot();

    return {
      txCount: finalized.length,
      merkleRoot,
      stateRoot: this.lastStateRoot,
      finalized,
      batchReports: createdBatches,
    };
  }

  private makeRejected(
    env: MempoolTxEnvelope,
    blockHeight: number,
    blockHash: string,
    leafHash: string,
    finalizedAt: number,
    reason: string
  ): FinalizedLedgerTx {
    return {
      txId: env.txId,
      txHash: env.txHash,
      kind: env.payload.kind,
      fromAddress: env.payload.fromAddress,
      feeVkt: env.payload.feeVkt,
      nonce: env.payload.nonce,
      signerFingerprint: env.signerFingerprint,
      signatureHex: env.signatureHex,
      blockHeight,
      blockHash,
      lane: env.laneHint,
      status: 'rejected',
      reason,
      summary: `Rejected (${reason})`,
      merkleLeafHash: leafHash,
      finalizedAt,
    };
  }

  public getMerkleProof(txId: string): LedgerMerkleProof | null {
    const tx = this.finalizedTxs.find((t) => t.txId === txId);
    if (!tx) return null;
    const leaves = this.blockLeaves.get(tx.blockHeight);
    if (!leaves || leaves.length === 0) return null;
    const leafIndex = leaves.indexOf(tx.txHash);
    if (leafIndex < 0) return null;

    const { root, levels } = computeBinaryMerkleTree(leaves);
    const siblings: Array<{ hash: string; position: 'left' | 'right' }> = [];
    let idx = leafIndex;
    for (let lvl = 0; lvl < levels.length - 1; lvl += 1) {
      const layer = levels[lvl];
      if (idx % 2 === 0) {
        const rightHash = idx + 1 < layer.length ? layer[idx + 1] : layer[idx];
        siblings.push({ hash: rightHash, position: 'right' });
      } else {
        siblings.push({ hash: layer[idx - 1], position: 'left' });
      }
      idx = Math.floor(idx / 2);
    }

    // Self-verify reconstructed root against committed block root
    let acc = sha256Hex(`leaf:${tx.txHash}`);
    for (const s of siblings) {
      acc =
        s.position === 'left'
          ? sha256Hex(`node:${s.hash}:${acc}`)
          : sha256Hex(`node:${acc}:${s.hash}`);
    }

    return {
      ok: acc === root,
      txId: tx.txId,
      txHash: tx.txHash,
      blockHeight: tx.blockHeight,
      blockHash: tx.blockHash,
      merkleRoot: root,
      leafHash: sha256Hex(`leaf:${tx.txHash}`),
      leafIndex,
      siblings,
      verified: acc === root,
    };
  }

  public reset(): UnifiedLedgerSnapshot {
    for (const f of [this.walPath, this.snapshotPath]) {
      if (fs.existsSync(f)) fs.unlinkSync(f);
    }
    this.walEntries = 0;
    this.lastFsyncAt = null;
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

  public getSnapshot(): UnifiedLedgerSnapshot {
    return {
      version: 1,
      lastBlockHeight: this.lastBlockHeight,
      lastBlockHash: this.lastBlockHash,
      lastStateRoot: this.lastStateRoot,
      lastMerkleRoot: this.lastMerkleRoot,
      totalBurnedVkt: roundNum(this.totalBurnedVkt, 6),
      totalMevSavedUsd: roundNum(this.totalMevSavedUsd, 2),
      params: { ...this.params },
      accounts: Object.fromEntries(
        Array.from(this.accounts.entries()).map(([k, v]) => [
          k,
          { ...v, balances: { ...v.balances } },
        ])
      ),
      pools: {
        'vkt-vusd': { ...this.pools.get('vkt-vusd')! },
        'vkt-vbtc': { ...this.pools.get('vkt-vbtc')! },
      },
      proposals: Array.from(this.proposals.values()).map((p) => ({
        ...p,
        votesByNullifier: { ...p.votesByNullifier },
      })),
      mempool: [...this.mempool],
      finalizedTxs: [...this.finalizedTxs],
      batchReports: [...this.batchReports],
      storage: {
        dataDir: path.relative(process.cwd(), this.baseDir) || 'data/vektor-ledger',
        walBytes: this.getFileSize(this.walPath),
        snapshotBytes: this.getFileSize(this.snapshotPath),
        walEntries: this.walEntries,
        lastFsyncAt: this.lastFsyncAt,
      },
      updatedAt: Date.now(),
    };
  }
}
