import crypto from 'node:crypto';
import type { CommittedBlock, EquivocationEvidence, QuorumCertificate, SignedVote } from './types.ts';

export interface Ed25519Keypair {
  publicKeyHex: string; // Raw 32-byte Ed25519 public key in hex (extracted from SPKI DER tail)
  publicKeyPem: string;
  privateKeyPem: string;
  peerId: string;
}

const SPKI_ED25519_PREFIX = Buffer.from('302a300506032b6570032100', 'hex');

export function sha256Hex(input: string | Buffer): string {
  return crypto.createHash('sha256').update(input).digest('hex');
}

export function derivePeerId(publicKeyHex: string): string {
  const digest = sha256Hex(Buffer.from(`vektor:libp2p:peer:${publicKeyHex}`, 'utf8'));
  // Readable libp2p-style peer identifier derived deterministically from the Ed25519 public key
  return `12D3KooW${digest.slice(0, 32)}`;
}

export function generateNodeKeypair(): Ed25519Keypair {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519');
  const spkiDer = publicKey.export({ type: 'spki', format: 'der' });
  const rawPub = spkiDer.subarray(spkiDer.length - 32);
  const publicKeyHex = rawPub.toString('hex');
  return {
    publicKeyHex,
    publicKeyPem: publicKey.export({ type: 'spki', format: 'pem' }).toString(),
    privateKeyPem: privateKey.export({ type: 'pkcs8', format: 'pem' }).toString(),
    peerId: derivePeerId(publicKeyHex),
  };
}

export function signEd25519(message: string, privateKeyPem: string): string {
  const privKey = crypto.createPrivateKey(privateKeyPem);
  return crypto.sign(null, Buffer.from(message, 'utf8'), privKey).toString('hex');
}

export function verifyEd25519(message: string, publicKeyHex: string, signatureHex: string): boolean {
  try {
    if (!/^[0-9a-f]{64}$/i.test(publicKeyHex) || !/^[0-9a-f]{128}$/i.test(signatureHex)) {
      return false;
    }
    const rawPub = Buffer.from(publicKeyHex, 'hex');
    const spkiDer = Buffer.concat([SPKI_ED25519_PREFIX, rawPub]);
    const pubKey = crypto.createPublicKey({ key: spkiDer, format: 'der', type: 'spki' });
    return crypto.verify(null, Buffer.from(message, 'utf8'), pubKey, Buffer.from(signatureHex, 'hex'));
  } catch {
    return false;
  }
}

export function canonicalProposalMessage(
  height: number,
  round: number,
  blockHash: string,
  parentHash: string,
  stateRoot: string
): string {
  return `VEKTOR:PROPOSE:v1:${height}:${round}:${blockHash}:${parentHash}:${stateRoot}`;
}

export function canonicalVoteMessage(
  height: number,
  round: number,
  phase: 'prevote' | 'precommit',
  blockHash: string
): string {
  return `VEKTOR:VOTE:v1:${height}:${round}:${phase.toUpperCase()}:${blockHash}`;
}

export function computeBlockHash(
  height: number,
  round: number,
  parentHash: string,
  proposerId: string,
  stateRoot: string,
  txCount: number,
  timestamp: number,
  variant = 'canonical'
): string {
  return sha256Hex(
    `block:${height}:${round}:${parentHash}:${proposerId}:${stateRoot}:${txCount}:${timestamp}:${variant}`
  );
}

export function buildQuorumCertificate(
  height: number,
  round: number,
  blockHash: string,
  parentHash: string,
  totalActiveStake: number,
  votes: SignedVote[],
  stakeByValidatorId: Map<string, number>,
  now = Date.now()
): QuorumCertificate {
  const uniqueByValidator = new Map<string, SignedVote>();
  for (const vote of votes) {
    if (vote.blockHash === blockHash && vote.height === height && vote.round === round) {
      uniqueByValidator.set(vote.validatorId, vote);
    }
  }

  const signatures: QuorumCertificate['signatures'] = [];
  let signedStake = 0;

  for (const vote of uniqueByValidator.values()) {
    const stake = stakeByValidatorId.get(vote.validatorId) ?? 0;
    if (stake <= 0) continue;
    signedStake += stake;
    signatures.push({
      validatorId: vote.validatorId,
      peerId: vote.peerId,
      publicKeyHex: vote.publicKeyHex,
      stake,
      signatureHex: vote.signatureHex,
    });
  }

  signatures.sort((a, b) => a.validatorId.localeCompare(b.validatorId));
  const aggregateDigestHex = sha256Hex(
    `qc:${height}:${round}:${blockHash}:${signatures.map((s) => `${s.validatorId}:${s.signatureHex}`).join('|')}`
  );

  return {
    height,
    round,
    blockHash,
    parentHash,
    totalActiveStake,
    signedStake,
    quorumPct: totalActiveStake > 0 ? Math.round((signedStake / totalActiveStake) * 1000) / 10 : 0,
    signatures,
    aggregateDigestHex,
    verifiedAt: now,
  };
}

export function verifyQuorumCertificate(
  qc: QuorumCertificate,
  validatorPubKeys: Map<string, string>,
  minQuorumRatio = 2 / 3
): { ok: boolean; verifiedCount: number; error?: string } {
  const seen = new Set<string>();
  let verifiedStake = 0;
  let verifiedCount = 0;
  const msg = canonicalVoteMessage(qc.height, qc.round, 'precommit', qc.blockHash);

  for (const sig of qc.signatures) {
    if (seen.has(sig.validatorId)) {
      return { ok: false, verifiedCount, error: `Duplicate signature from ${sig.validatorId}` };
    }
    seen.add(sig.validatorId);
    const registeredPub = validatorPubKeys.get(sig.validatorId);
    if (!registeredPub || registeredPub !== sig.publicKeyHex) {
      return { ok: false, verifiedCount, error: `Unknown or mismatched public key for ${sig.validatorId}` };
    }
    if (!verifyEd25519(msg, sig.publicKeyHex, sig.signatureHex)) {
      return { ok: false, verifiedCount, error: `Invalid Ed25519 signature from ${sig.validatorId}` };
    }
    verifiedStake += sig.stake;
    verifiedCount += 1;
  }

  const requiredStake = qc.totalActiveStake * minQuorumRatio;
  if (verifiedStake + 1e-6 < requiredStake) {
    return {
      ok: false,
      verifiedCount,
      error: `Insufficient quorum stake (${verifiedStake} < ${requiredStake.toFixed(1)})`,
    };
  }

  const expectedDigest = sha256Hex(
    `qc:${qc.height}:${qc.round}:${qc.blockHash}:${qc.signatures.map((s) => `${s.validatorId}:${s.signatureHex}`).join('|')}`
  );
  if (expectedDigest !== qc.aggregateDigestHex) {
    return { ok: false, verifiedCount, error: 'QC aggregate digest mismatch' };
  }

  return { ok: true, verifiedCount };
}

export function verifyCommittedBlock(
  block: CommittedBlock,
  validatorPubKeys: Map<string, string>
): { ok: boolean; verifiedSigs: number; error?: string } {
  const proposerPub = validatorPubKeys.get(block.proposerId);
  if (!proposerPub) {
    return { ok: false, verifiedSigs: 0, error: `Unknown proposer ${block.proposerId}` };
  }
  const propMsg = canonicalProposalMessage(
    block.height,
    block.round,
    block.hash,
    block.parentHash,
    block.stateRoot
  );
  if (!verifyEd25519(propMsg, proposerPub, block.proposerSigHex)) {
    return { ok: false, verifiedSigs: 0, error: `Invalid proposer Ed25519 signature at #${block.height}` };
  }
  const qcCheck = verifyQuorumCertificate(block.qc, validatorPubKeys);
  if (!qcCheck.ok) {
    return { ok: false, verifiedSigs: qcCheck.verifiedCount, error: qcCheck.error };
  }
  return { ok: true, verifiedSigs: qcCheck.verifiedCount + 1 };
}

export function verifyEquivocationEvidence(ev: EquivocationEvidence): boolean {
  if (ev.blockHashA === ev.blockHashB) return false;
  const msgA = canonicalVoteMessage(ev.height, ev.round, 'prevote', ev.blockHashA);
  const msgB = canonicalVoteMessage(ev.height, ev.round, 'prevote', ev.blockHashB);
  const validA = verifyEd25519(msgA, ev.publicKeyHex, ev.signatureAHex);
  const validB = verifyEd25519(msgB, ev.publicKeyHex, ev.signatureBHex);
  return validA && validB;
}
