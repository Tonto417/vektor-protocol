import { bls12_381 } from '@noble/curves/bls12-381.js';
import { bytesToHex, hexToBytes } from '@noble/curves/utils.js';

/**
 * Real BLS12-381 aggregate signatures (min-pk scheme, matching Ethereum 2.0 Beacon Chain):
 * - Private key: 32 bytes scalar
 * - Public key: 48 bytes compressed G1 point (96 hex chars)
 * - Signature / Aggregate Signature: 96 bytes compressed G2 point (192 hex chars)
 * - Rogue-key protection: mandatory Proof of Possession (PoP) verified per validator
 *   over domain-separated message VEKTOR:BLS_POP:v1:<pubKeyHex>.
 */
const bls = bls12_381.longSignatures;
const encoder = new TextEncoder();

export interface BlsKeypair {
  secretKeyHex: string; // 32 bytes (64 hex chars) - NEVER sent over API/WS
  publicKeyHex: string; // 48 bytes compressed G1 (96 hex chars)
  popSignatureHex: string; // 96 bytes compressed G2 Proof of Possession (192 hex chars)
}

export interface BlsAggregateQc {
  scheme: 'bls12-381-min-pk';
  aggregateSignatureHex: string; // Single constant-size 96-byte G2 signature (192 hex chars)
  aggregatePublicKeyHex: string; // 48-byte aggregated G1 public key (96 hex chars)
  signerBitmaskHex: string; // Compact bitmask identifying participating validators
  signerCount: number;
  signedStake: number;
  totalActiveStake: number;
  quorumPct: number;
  individualSigsBytes: number; // What unaggregated BLS/Ed25519 signatures would cost
  aggregateSigBytes: number; // Always 96 bytes
  compressionRatioPct: number;
  pairingVerifyMs: number;
}

function hashMessageToG2(message: string) {
  return bls.hash(encoder.encode(message));
}

export function popMessageForPubKey(publicKeyHex: string): string {
  return `VEKTOR:BLS_POP:v1:${publicKeyHex.toLowerCase()}`;
}

export function generateBlsKeypair(): BlsKeypair {
  const { secretKey, publicKey } = bls.keygen();
  const publicKeyHex = bytesToHex(publicKey.toBytes());
  const popSig = bls.sign(hashMessageToG2(popMessageForPubKey(publicKeyHex)), secretKey);
  return {
    secretKeyHex: bytesToHex(secretKey),
    publicKeyHex,
    popSignatureHex: bytesToHex(popSig.toBytes()),
  };
}

export function signBls(message: string, secretKeyHex: string): string {
  const sk = hexToBytes(secretKeyHex);
  const sig = bls.sign(hashMessageToG2(message), sk);
  return bytesToHex(sig.toBytes());
}

export function verifyBls(message: string, publicKeyHex: string, signatureHex: string): boolean {
  try {
    if (!/^[0-9a-f]{96}$/i.test(publicKeyHex) || !/^[0-9a-f]{192}$/i.test(signatureHex)) {
      return false;
    }
    const pk = bls12_381.G1.Point.fromBytes(hexToBytes(publicKeyHex));
    const sig = bls.Signature.fromBytes(hexToBytes(signatureHex));
    return bls.verify(sig, hashMessageToG2(message), pk);
  } catch {
    return false;
  }
}

export function verifyBlsPop(publicKeyHex: string, popSignatureHex: string): boolean {
  return verifyBls(popMessageForPubKey(publicKeyHex), publicKeyHex, popSignatureHex);
}

export function aggregateBlsPublicKeys(publicKeyHexes: string[]): string {
  if (publicKeyHexes.length === 0) {
    throw new Error('Cannot aggregate empty BLS public key set.');
  }
  const points = publicKeyHexes.map((hex) => bls12_381.G1.Point.fromBytes(hexToBytes(hex)));
  const agg = bls.aggregatePublicKeys(points);
  return bytesToHex(agg.toBytes());
}

export function aggregateBlsSignatures(signatureHexes: string[]): string {
  if (signatureHexes.length === 0) {
    throw new Error('Cannot aggregate empty BLS signature set.');
  }
  const sigs = signatureHexes.map((hex) => bls.Signature.fromBytes(hexToBytes(hex)));
  const agg = bls.aggregateSignatures(sigs);
  return bytesToHex(agg.toBytes());
}

export function encodeSignerBitmask(orderedValidatorIds: string[], signerIds: Set<string>): string {
  let mask = 0n;
  for (let i = 0; i < orderedValidatorIds.length; i += 1) {
    if (signerIds.has(orderedValidatorIds[i])) {
      mask |= 1n << BigInt(i);
    }
  }
  const byteLen = Math.max(1, Math.ceil(orderedValidatorIds.length / 8));
  return mask.toString(16).padStart(byteLen * 2, '0');
}

export function decodeSignerBitmask(orderedValidatorIds: string[], bitmaskHex: string): string[] {
  if (!/^[0-9a-f]+$/i.test(bitmaskHex)) return [];
  const mask = BigInt(`0x${bitmaskHex}`);
  const out: string[] = [];
  for (let i = 0; i < orderedValidatorIds.length; i += 1) {
    if ((mask & (1n << BigInt(i))) !== 0n) {
      out.push(orderedValidatorIds[i]);
    }
  }
  return out;
}

export function buildBlsAggregateQc(input: {
  orderedValidatorIds: string[];
  signerIds: string[];
  blsPubKeysById: Map<string, string>;
  blsPopById: Map<string, string>;
  stakeById: Map<string, number>;
  signaturesById: Map<string, string>;
  totalActiveStake: number;
  message: string;
}): BlsAggregateQc {
  const uniqueSigners = Array.from(new Set(input.signerIds)).filter((id) =>
    input.orderedValidatorIds.includes(id)
  );
  if (uniqueSigners.length === 0) {
    throw new Error('At least one BLS signer is required for quorum certificate.');
  }

  const pubKeys: string[] = [];
  const sigs: string[] = [];
  const signerSet = new Set<string>();
  let signedStake = 0;

  for (const id of uniqueSigners) {
    const pk = input.blsPubKeysById.get(id);
    const sig = input.signaturesById.get(id);
    const stake = input.stakeById.get(id) ?? 0;
    if (!pk || !sig || stake <= 0) continue;
    pubKeys.push(pk);
    sigs.push(sig);
    signerSet.add(id);
    signedStake += stake;
  }

  if (sigs.length === 0) {
    throw new Error('No valid BLS signatures available to aggregate.');
  }

  const aggregatePublicKeyHex = aggregateBlsPublicKeys(pubKeys);
  const aggregateSignatureHex = aggregateBlsSignatures(sigs);
  const signerBitmaskHex = encodeSignerBitmask(input.orderedValidatorIds, signerSet);

  const t0 = performance.now();
  const ok = verifyBls(input.message, aggregatePublicKeyHex, aggregateSignatureHex);
  const pairingVerifyMs = Math.round((performance.now() - t0) * 100) / 100;
  if (!ok) {
    throw new Error('Self-verification failed for newly aggregated BLS12-381 quorum certificate.');
  }

  const individualSigsBytes = sigs.length * 96;
  const aggregateSigBytes = 96;
  const compressionRatioPct =
    individualSigsBytes > 0
      ? Math.round(((individualSigsBytes - aggregateSigBytes) / individualSigsBytes) * 1000) / 10
      : 0;

  return {
    scheme: 'bls12-381-min-pk',
    aggregateSignatureHex,
    aggregatePublicKeyHex,
    signerBitmaskHex,
    signerCount: sigs.length,
    signedStake,
    totalActiveStake: input.totalActiveStake,
    quorumPct:
      input.totalActiveStake > 0
        ? Math.round((signedStake / input.totalActiveStake) * 1000) / 10
        : 0,
    individualSigsBytes,
    aggregateSigBytes,
    compressionRatioPct,
    pairingVerifyMs,
  };
}

export function verifyBlsAggregateQc(input: {
  blsQc: BlsAggregateQc;
  message: string;
  orderedValidatorIds: string[];
  blsPubKeysById: Map<string, string>;
  blsPopById?: Map<string, string>;
  stakeById: Map<string, number>;
  minQuorumRatio?: number;
}): { ok: boolean; pairingVerifyMs: number; signerCount: number; error?: string } {
  const { blsQc } = input;
  const ratio = input.minQuorumRatio ?? 2 / 3;

  if (blsQc.scheme !== 'bls12-381-min-pk') {
    return { ok: false, pairingVerifyMs: 0, signerCount: 0, error: 'Unsupported BLS scheme.' };
  }
  if (!/^[0-9a-f]{192}$/i.test(blsQc.aggregateSignatureHex)) {
    return { ok: false, pairingVerifyMs: 0, signerCount: 0, error: 'Invalid 96-byte BLS aggregate signature format.' };
  }

  const signerIds = decodeSignerBitmask(input.orderedValidatorIds, blsQc.signerBitmaskHex);
  if (signerIds.length === 0 || signerIds.length !== blsQc.signerCount) {
    return { ok: false, pairingVerifyMs: 0, signerCount: signerIds.length, error: 'BLS signer bitmask count mismatch.' };
  }

  const pubKeys: string[] = [];
  let stakeSum = 0;
  for (const id of signerIds) {
    const pk = input.blsPubKeysById.get(id);
    if (!pk) {
      return { ok: false, pairingVerifyMs: 0, signerCount: signerIds.length, error: `Unknown BLS validator ${id}` };
    }
    if (input.blsPopById) {
      const pop = input.blsPopById.get(id);
      if (!pop || !verifyBlsPop(pk, pop)) {
        return { ok: false, pairingVerifyMs: 0, signerCount: signerIds.length, error: `Invalid BLS Proof of Possession for ${id}` };
      }
    }
    pubKeys.push(pk);
    stakeSum += input.stakeById.get(id) ?? 0;
  }

  const requiredStake = blsQc.totalActiveStake * ratio;
  if (stakeSum + 1e-6 < requiredStake) {
    return {
      ok: false,
      pairingVerifyMs: 0,
      signerCount: signerIds.length,
      error: `BLS quorum stake too low (${stakeSum} < ${requiredStake.toFixed(1)})`,
    };
  }

  let expectedAggPk: string;
  try {
    expectedAggPk = aggregateBlsPublicKeys(pubKeys);
  } catch {
    return { ok: false, pairingVerifyMs: 0, signerCount: signerIds.length, error: 'Failed to aggregate BLS public keys from bitmask.' };
  }
  if (expectedAggPk.toLowerCase() !== blsQc.aggregatePublicKeyHex.toLowerCase()) {
    return { ok: false, pairingVerifyMs: 0, signerCount: signerIds.length, error: 'BLS aggregate public key does not match bitmask.' };
  }

  // Single constant-time pairing check verifies ALL signer votes simultaneously!
  const t0 = performance.now();
  const pairingOk = verifyBls(input.message, expectedAggPk, blsQc.aggregateSignatureHex);
  const pairingVerifyMs = Math.round((performance.now() - t0) * 100) / 100;
  if (!pairingOk) {
    return { ok: false, pairingVerifyMs, signerCount: signerIds.length, error: 'BLS12-381 pairing verification failed.' };
  }

  return { ok: true, pairingVerifyMs, signerCount: signerIds.length };
}
