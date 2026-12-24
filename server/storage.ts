import fs from 'node:fs';
import path from 'node:path';
import type { Ed25519Keypair } from './crypto.ts';
import type { BlsKeypair } from './bls.ts';
import type { CommittedBlock, EquivocationEvidence, StorageStats } from './types.ts';

export interface PersistedClusterRecord {
  version: 1;
  networkId: string;
  height: number;
  round: number;
  totalSlashedVkt: number;
  validatorStates: Record<
    string,
    {
      stakeVkt: number;
      slashedTotalVkt: number;
      status: 'active' | 'offline' | 'equivocator' | 'jailed';
      behavior: 'honest' | 'offline' | 'equivocator';
      jailedAtHeight: number | null;
      lastSignedHeight: number;
      lastSignedHash: string | null;
      blocksProposed: number;
    }
  >;
  blocks: CommittedBlock[];
  evidenceLog: EquivocationEvidence[];
  savedAt: number;
}

export type WalEntry =
  | { type: 'BLOCK_COMMIT'; timestamp: number; block: CommittedBlock }
  | { type: 'SLASH_EVIDENCE'; timestamp: number; evidence: EquivocationEvidence }
  | { type: 'STATE_CHECKPOINT'; timestamp: number; height: number };

export class ClusterDiskStore {
  private readonly baseDir: string;
  private readonly keysDir: string;
  private readonly walPath: string;
  private readonly snapshotPath: string;
  private walEntries = 0;
  private lastFsyncAt: number | null = null;

  constructor(customDir?: string) {
    const root = path.resolve(process.cwd(), 'data');
    const resolved = customDir ? path.resolve(customDir) : path.resolve(root, 'vektor-cluster');
    if (customDir) {
      this.baseDir = resolved;
    } else if (resolved.startsWith(root + path.sep)) {
      this.baseDir = resolved;
    } else {
      throw new Error('Cluster storage directory must remain confined inside ./data/');
    }

    this.keysDir = this.confinePath('keys');
    this.walPath = this.confinePath('wal.ndjson');
    this.snapshotPath = this.confinePath('snapshot.json');
    fs.mkdirSync(this.keysDir, { recursive: true });
    this.countWalEntries();
  }

  private confinePath(...segments: string[]): string {
    const target = path.resolve(this.baseDir, ...segments);
    if (target !== this.baseDir && !target.startsWith(this.baseDir + path.sep)) {
      throw new Error('Invalid storage path outside cluster directory.');
    }
    return target;
  }

  private sanitizeKeyId(validatorId: string): string {
    const cleaned = validatorId.replace(/[^a-z0-9-]/gi, '').toLowerCase();
    if (!cleaned) throw new Error('Invalid validator identifier.');
    return cleaned;
  }

  private countWalEntries(): void {
    try {
      if (!fs.existsSync(this.walPath)) {
        this.walEntries = 0;
        return;
      }
      const raw = fs.readFileSync(this.walPath, 'utf8');
      this.walEntries = raw
        .split('\n')
        .filter((line) => line.trim().length > 0).length;
    } catch {
      this.walEntries = 0;
    }
  }

  public loadOrCreateKeypair(validatorId: string, factory: () => Ed25519Keypair): Ed25519Keypair {
    const safeId = this.sanitizeKeyId(validatorId);
    const keyPath = this.confinePath('keys', `${safeId}.json`);
    if (fs.existsSync(keyPath)) {
      try {
        const parsed = JSON.parse(fs.readFileSync(keyPath, 'utf8')) as Ed25519Keypair;
        if (parsed.publicKeyHex && parsed.privateKeyPem && parsed.peerId) {
          return parsed;
        }
      } catch {
        // Regenerate if corrupted
      }
    }
    const created = factory();
    const tmpPath = `${keyPath}.tmp`;
    fs.writeFileSync(tmpPath, JSON.stringify(created, null, 2), { mode: 0o600 });
    fs.renameSync(tmpPath, keyPath);
    return created;
  }

  public loadOrCreateBlsKeypair(validatorId: string, factory: () => BlsKeypair): BlsKeypair {
    const safeId = this.sanitizeKeyId(validatorId);
    const keyPath = this.confinePath('keys', `${safeId}.bls.json`);
    if (fs.existsSync(keyPath)) {
      try {
        const parsed = JSON.parse(fs.readFileSync(keyPath, 'utf8')) as BlsKeypair;
        if (parsed.publicKeyHex && parsed.secretKeyHex && parsed.popSignatureHex) {
          return parsed;
        }
      } catch {
        // Regenerate if corrupted
      }
    }
    const created = factory();
    const tmpPath = `${keyPath}.tmp`;
    fs.writeFileSync(tmpPath, JSON.stringify(created, null, 2), { mode: 0o600 });
    fs.renameSync(tmpPath, keyPath);
    return created;
  }

  public appendWal(entry: WalEntry): void {
    const line = `${JSON.stringify(entry)}\n`;
    const fd = fs.openSync(this.walPath, 'a');
    try {
      fs.writeSync(fd, line);
      fs.fsyncSync(fd);
    } finally {
      fs.closeSync(fd);
    }
    this.walEntries += 1;
    this.lastFsyncAt = Date.now();
  }

  public saveSnapshot(record: PersistedClusterRecord): void {
    const tmpPath = `${this.snapshotPath}.tmp`;
    const fd = fs.openSync(tmpPath, 'w');
    try {
      fs.writeSync(fd, JSON.stringify(record, null, 2));
      fs.fsyncSync(fd);
    } finally {
      fs.closeSync(fd);
    }
    fs.renameSync(tmpPath, this.snapshotPath);
    this.lastFsyncAt = Date.now();
  }

  public loadSnapshot(): PersistedClusterRecord | null {
    if (!fs.existsSync(this.snapshotPath)) return null;
    try {
      const parsed = JSON.parse(fs.readFileSync(this.snapshotPath, 'utf8')) as PersistedClusterRecord;
      if (parsed && parsed.version === 1 && Array.isArray(parsed.blocks)) {
        return parsed;
      }
    } catch {
      return null;
    }
    return null;
  }

  public readWalBlocks(): CommittedBlock[] {
    if (!fs.existsSync(this.walPath)) return [];
    const blocks: CommittedBlock[] = [];
    const lines = fs.readFileSync(this.walPath, 'utf8').split('\n');
    for (const line of lines) {
      if (!line.trim()) continue;
      try {
        const entry = JSON.parse(line) as WalEntry;
        if (entry.type === 'BLOCK_COMMIT') blocks.push(entry.block);
      } catch {
        // Ignore trailing partial line
      }
    }
    return blocks;
  }

  public readWalEvidence(): EquivocationEvidence[] {
    if (!fs.existsSync(this.walPath)) return [];
    const out: EquivocationEvidence[] = [];
    const lines = fs.readFileSync(this.walPath, 'utf8').split('\n');
    for (const line of lines) {
      if (!line.trim()) continue;
      try {
        const entry = JSON.parse(line) as WalEntry;
        if (entry.type === 'SLASH_EVIDENCE') out.push(entry.evidence);
      } catch {
        // Ignore partial line
      }
    }
    return out;
  }

  public reset(): void {
    if (fs.existsSync(this.walPath)) fs.unlinkSync(this.walPath);
    if (fs.existsSync(this.snapshotPath)) fs.unlinkSync(this.snapshotPath);
    this.walEntries = 0;
    this.lastFsyncAt = Date.now();
  }

  public getStats(persistedBlocks: number): StorageStats {
    const walBytes = fs.existsSync(this.walPath) ? fs.statSync(this.walPath).size : 0;
    const snapshotBytes = fs.existsSync(this.snapshotPath) ? fs.statSync(this.snapshotPath).size : 0;
    return {
      dataDir: path.relative(process.cwd(), this.baseDir) || 'data/vektor-cluster',
      walBytes,
      walEntries: this.walEntries,
      snapshotBytes,
      persistedBlocks,
      lastFsyncAt: this.lastFsyncAt,
    };
  }
}
