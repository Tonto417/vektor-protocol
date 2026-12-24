import { ristretto255, ristretto255_hasher } from '@noble/curves/ed25519.js';
import { bytesToHex, hexToBytes } from '@noble/curves/utils.js';

/**
 * Genuine client-side Zero-Knowledge Linkable Ring Signature (LSAG / bLSAG) over Ristretto255.
 *
 * Security properties (ZERO trusted setup, ZERO server HMAC salt, ZERO secret leakage):
 * 1. Secret trapdoor `s` stays strictly on the user's device (IndexedDB in browser).
 * 2. Public commitment `C = s * G` is registered in the verified-human anonymity ring.
 * 3. Proposal nullifier `N = s * H_P` where `H_P = hashToCurve("VEKTOR:ZK_NULLIFIER:v1:" + proposalId)`.
 *    - Deterministic per (human, proposal): voting twice produces identical `N` (blocked!).
 *    - Unlinkable across proposals & unlinkable to `C` under DDH assumption.
 * 4. Proof proves knowledge of `s` for SOME `C_i` in the active ring AND `N = s * H_P`
 *    without revealing `s` OR which index `i` belongs to the voter!
 */
const G = ristretto255.Point.BASE;
const Fn = ristretto255.Point.Fn;
const encoder = new TextEncoder();

export interface ZkRingVoteProof {
  scheme: 'ristretto255-lsag-v1';
  proposalId: string;
  choice: 'for' | 'against' | 'abstain';
  ringCommitments: string[]; // Ordered 32-byte compressed Ristretto255 points (64 hex each)
  nullifierHex: string; // Deterministic unlinkable N = s * H_P (64 hex chars)
  c0Hex: string; // Ring closing challenge scalar (64 hex chars)
  responsesHex: string[]; // Ring response scalars r_0 .. r_{n-1} (64 hex chars each)
  createdAt: number;
}

export interface ZkIdentitySecret {
  secretScalarHex: string; // 32 bytes scalar (NEVER transmitted to server!)
  commitmentHex: string; // Public compressed 32-byte Ristretto255 point C = s * G
}

function scalarToBytesLE(n: bigint): Uint8Array {
  let x = Fn.create(n);
  const out = new Uint8Array(32);
  for (let i = 0; i < 32; i += 1) {
    out[i] = Number(x & 0xffn);
    x >>= 8n;
  }
  return out;
}

function bytesToScalarLE(bytes: Uint8Array): bigint {
  let x = 0n;
  for (let i = bytes.length - 1; i >= 0; i -= 1) {
    x = (x << 8n) | BigInt(bytes[i]);
  }
  return x;
}

function isCanonicalScalar(hex: string): boolean {
  if (!/^[0-9a-f]{64}$/i.test(hex)) return false;
  const val = bytesToScalarLE(hexToBytes(hex));
  return val >= 0n && val < Fn.ORDER;
}

function randomNonZeroScalar(): bigint {
  const buf = new Uint8Array(64);
  globalThis.crypto.getRandomValues(buf);
  const s = ristretto255_hasher.hashToScalar(buf);
  return s === 0n ? 1n : s;
}

export function deriveProposalGenerator(proposalId: string) {
  return ristretto255_hasher.hashToCurve(
    encoder.encode(`VEKTOR:ZK_NULLIFIER:v1:${proposalId}`)
  );
}

export function deriveZkCommitmentFromSecret(secretScalarHex: string): string {
  const s = bytesToScalarLE(hexToBytes(secretScalarHex));
  if (s === 0n || s >= Fn.ORDER) {
    throw new Error('Invalid Ristretto255 secret scalar.');
  }
  return bytesToHex(G.multiply(s).toBytes());
}

export function deriveDeterministicZkSecret(seedLabel: string): ZkIdentitySecret {
  const s = ristretto255_hasher.hashToScalar(encoder.encode(`VEKTOR:ZK_SEED:v1:${seedLabel}`));
  const nonZero = s === 0n ? 1n : s;
  const secretScalarHex = bytesToHex(scalarToBytesLE(nonZero));
  return {
    secretScalarHex,
    commitmentHex: bytesToHex(G.multiply(nonZero).toBytes()),
  };
}

export function generateZkIdentitySecret(): ZkIdentitySecret {
  const s = randomNonZeroScalar();
  const secretScalarHex = bytesToHex(scalarToBytesLE(s));
  return {
    secretScalarHex,
    commitmentHex: bytesToHex(G.multiply(s).toBytes()),
  };
}

export function isValidZkCommitment(commitmentHex: string): boolean {
  try {
    if (!/^[0-9a-f]{64}$/i.test(commitmentHex)) return false;
    const pt = ristretto255.Point.fromBytes(hexToBytes(commitmentHex));
    return !pt.equals(ristretto255.Point.ZERO);
  } catch {
    return false;
  }
}

export function computeZkVoteNullifier(secretScalarHex: string, proposalId: string): string {
  const s = bytesToScalarLE(hexToBytes(secretScalarHex));
  const hp = deriveProposalGenerator(proposalId);
  return bytesToHex(hp.multiply(s).toBytes());
}

function ringChallengeHash(
  proposalId: string,
  choice: string,
  ringCommitments: string[],
  nullifierHex: string,
  LHex: string,
  RHex: string
): bigint {
  const msg = `VEKTOR:LSAG:v1:${proposalId}:${choice}:${ringCommitments.join(',')}:${nullifierHex}:${LHex}:${RHex}`;
  return ristretto255_hasher.hashToScalar(encoder.encode(msg));
}

/**
 * Generates a real non-interactive Linkable Ring Signature (LSAG) proving:
 * - Knowledge of secret trapdoor `s` matching one public commitment inside `ringCommitments`
 * - Exact correctness of unlinkable nullifier `N = s * H_P`
 * - Commitment binding to `(proposalId, choice)` so proofs cannot be altered or replayed
 */
export function generateZkRingVoteProof(input: {
  secretScalarHex: string;
  proposalId: string;
  choice: 'for' | 'against' | 'abstain';
  ringCommitments: string[];
  now?: number;
}): ZkRingVoteProof {
  if (!isCanonicalScalar(input.secretScalarHex)) {
    throw new Error('Invalid ZK secret scalar.');
  }
  const s = bytesToScalarLE(hexToBytes(input.secretScalarHex));
  if (s === 0n) {
    throw new Error('ZK secret scalar cannot be zero.');
  }

  const normalizedRing = input.ringCommitments.map((c) => c.toLowerCase());
  if (normalizedRing.length < 2) {
    throw new Error('Anonymity ring requires at least 2 verified commitments.');
  }
  if (new Set(normalizedRing).size !== normalizedRing.length) {
    throw new Error('Anonymity ring contains duplicate commitments.');
  }

  const myCommitmentHex = bytesToHex(G.multiply(s).toBytes()).toLowerCase();
  const signerIdx = normalizedRing.indexOf(myCommitmentHex);
  if (signerIdx < 0) {
    throw new Error('Your ZK identity commitment is not present in the active verified ring.');
  }

  const n = normalizedRing.length;
  const ringPts = normalizedRing.map((hex) => ristretto255.Point.fromBytes(hexToBytes(hex)));
  const hp = deriveProposalGenerator(input.proposalId);
  const N = hp.multiply(s);
  const nullifierHex = bytesToHex(N.toBytes());

  const challenges: bigint[] = new Array(n).fill(0n);
  const responses: bigint[] = new Array(n).fill(0n);

  const alpha = randomNonZeroScalar();
  const LStart = G.multiply(alpha);
  const RStart = hp.multiply(alpha);

  challenges[(signerIdx + 1) % n] = ringChallengeHash(
    input.proposalId,
    input.choice,
    normalizedRing,
    nullifierHex,
    bytesToHex(LStart.toBytes()),
    bytesToHex(RStart.toBytes())
  );

  for (let step = 1; step < n; step += 1) {
    const idx = (signerIdx + step) % n;
    const r = randomNonZeroScalar();
    responses[idx] = r;
    const c = challenges[idx];
    const L = G.multiply(r).add(ringPts[idx].multiply(c));
    const R = hp.multiply(r).add(N.multiply(c));
    challenges[(idx + 1) % n] = ringChallengeHash(
      input.proposalId,
      input.choice,
      normalizedRing,
      nullifierHex,
      bytesToHex(L.toBytes()),
      bytesToHex(R.toBytes())
    );
  }

  // Close the ring cleanly at signerIdx: r_pi = (alpha - c_pi * s) mod L
  responses[signerIdx] = Fn.sub(alpha, Fn.mul(challenges[signerIdx], s));

  return {
    scheme: 'ristretto255-lsag-v1',
    proposalId: input.proposalId,
    choice: input.choice,
    ringCommitments: normalizedRing,
    nullifierHex,
    c0Hex: bytesToHex(scalarToBytesLE(challenges[0])),
    responsesHex: responses.map((r) => bytesToHex(scalarToBytesLE(r))),
    createdAt: input.now ?? Date.now(),
  };
}

/**
 * Verifies a client-submitted LSAG ZK Ring Proof in O(ringSize) curve ops.
 * Never learns the voter's secret scalar OR which commitment in the ring belongs to them!
 */
export function verifyZkRingVoteProof(
  proof: ZkRingVoteProof,
  allowedCommitments?: Set<string>
): { ok: boolean; error?: string } {
  try {
    if (!proof || proof.scheme !== 'ristretto255-lsag-v1') {
      return { ok: false, error: 'Unsupported ZK proof scheme.' };
    }
    if (!['for', 'against', 'abstain'].includes(proof.choice)) {
      return { ok: false, error: 'Invalid vote choice inside ZK proof.' };
    }
    if (!Array.isArray(proof.ringCommitments) || proof.ringCommitments.length < 2 || proof.ringCommitments.length > 256) {
      return { ok: false, error: 'ZK ring must contain between 2 and 256 verified commitments.' };
    }
    if (!Array.isArray(proof.responsesHex) || proof.responsesHex.length !== proof.ringCommitments.length) {
      return { ok: false, error: 'ZK ring response count does not match ring size.' };
    }
    if (!isCanonicalScalar(proof.c0Hex)) {
      return { ok: false, error: 'Invalid ZK ring initial challenge scalar.' };
    }
    if (!isValidZkCommitment(proof.nullifierHex)) {
      return { ok: false, error: 'Invalid or identity ZK nullifier point.' };
    }

    const normalizedRing = proof.ringCommitments.map((c) => c.toLowerCase());
    if (new Set(normalizedRing).size !== normalizedRing.length) {
      return { ok: false, error: 'ZK ring contains duplicate commitments.' };
    }

    if (allowedCommitments) {
      for (const c of normalizedRing) {
        if (!allowedCommitments.has(c)) {
          return { ok: false, error: 'ZK ring contains an unregistered or slashed identity commitment.' };
        }
      }
    }

    const ringPts = normalizedRing.map((hex) => {
      if (!isValidZkCommitment(hex)) throw new Error('Invalid commitment point in ring');
      return ristretto255.Point.fromBytes(hexToBytes(hex));
    });
    const N = ristretto255.Point.fromBytes(hexToBytes(proof.nullifierHex));
    const hp = deriveProposalGenerator(proof.proposalId);

    const c0 = bytesToScalarLE(hexToBytes(proof.c0Hex));
    let c = c0;

    for (let i = 0; i < normalizedRing.length; i += 1) {
      const rHex = proof.responsesHex[i];
      if (!isCanonicalScalar(rHex)) {
        return { ok: false, error: `Invalid ZK response scalar at index ${i}.` };
      }
      const r = bytesToScalarLE(hexToBytes(rHex));
      const L = G.multiply(r).add(ringPts[i].multiply(c));
      const R = hp.multiply(r).add(N.multiply(c));
      c = ringChallengeHash(
        proof.proposalId,
        proof.choice,
        normalizedRing,
        proof.nullifierHex.toLowerCase(),
        bytesToHex(L.toBytes()),
        bytesToHex(R.toBytes())
      );
    }

    if (c !== c0) {
      return { ok: false, error: 'ZK ring signature closing challenge mismatch.' };
    }
    return { ok: true };
  } catch {
    return { ok: false, error: 'Malformed ZK ring proof.' };
  }
}

/* ---------------- Browser IndexedDB Secret Trapdoor Vault (never localStorage!) ---------------- */
const DB_NAME = 'vektor-zk-vault-v1';
const STORE_NAME = 'secrets';
const memorySecrets = new Map<string, ZkIdentitySecret>();

function openVaultDb(): Promise<IDBDatabase | null> {
  if (typeof indexedDB === 'undefined') return Promise.resolve(null);
  return new Promise((resolve) => {
    try {
      const req = indexedDB.open(DB_NAME, 1);
      req.onupgradeneeded = () => {
        const db = req.result;
        if (!db.objectStoreNames.contains(STORE_NAME)) {
          db.createObjectStore(STORE_NAME);
        }
      };
      req.onsuccess = () => resolve(req.result);
      req.onerror = () => resolve(null);
    } catch {
      resolve(null);
    }
  });
}

export async function getOrCreateBrowserZkSecret(slotId = 'primary-zk-identity'): Promise<ZkIdentitySecret> {
  const cached = memorySecrets.get(slotId);
  if (cached) return cached;

  const db = await openVaultDb();
  if (db) {
    const existing = await new Promise<ZkIdentitySecret | null>((resolve) => {
      try {
        const tx = db.transaction(STORE_NAME, 'readonly');
        const req = tx.objectStore(STORE_NAME).get(slotId);
        req.onsuccess = () => resolve((req.result as ZkIdentitySecret) ?? null);
        req.onerror = () => resolve(null);
      } catch {
        resolve(null);
      }
    });
    if (existing && isCanonicalScalar(existing.secretScalarHex) && isValidZkCommitment(existing.commitmentHex)) {
      memorySecrets.set(slotId, existing);
      db.close();
      return existing;
    }
  }

  const created = generateZkIdentitySecret();
  memorySecrets.set(slotId, created);
  if (db) {
    await new Promise<void>((resolve) => {
      try {
        const tx = db.transaction(STORE_NAME, 'readwrite');
        tx.objectStore(STORE_NAME).put(created, slotId);
        tx.oncomplete = () => resolve();
        tx.onerror = () => resolve();
      } catch {
        resolve();
      }
    });
    db.close();
  }
  return created;
}
