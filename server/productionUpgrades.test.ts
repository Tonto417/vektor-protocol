import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import crypto from 'node:crypto';
import {
  buildBlsAggregateQc,
  generateBlsKeypair,
  signBls,
  verifyBlsAggregateQc,
  verifyBlsPop,
} from './bls.ts';
import { VektorClusterEngine } from './nodeEngine.ts';
import { VektorIdentityEngine } from './identityEngine.ts';
import {
  computeZkVoteNullifier,
  generateZkIdentitySecret,
  generateZkRingVoteProof,
  verifyZkRingVoteProof,
} from '../src/protocol/zkProof.ts';
import {
  buildProviderSubjectDigest,
  consumeOAuthState,
  createOAuthState,
  isAllowedRequestOrigin,
} from './oauthHelpers.ts';

function makeTempDir(prefix: string): string {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

test('BLS12-381 aggregates 6 validator signatures into 96 bytes with PoP and rejects tampering', () => {
  const ids = ['val-a', 'val-b', 'val-c', 'val-d', 'val-e', 'val-f'];
  const keys = new Map<string, ReturnType<typeof generateBlsKeypair>>();
  const pubKeys = new Map<string, string>();
  const pops = new Map<string, string>();
  const stakes = new Map<string, number>();
  const sigs = new Map<string, string>();
  const msg = 'VEKTOR:VOTE:v1:42:0:PRECOMMIT:deadbeef';

  for (const id of ids) {
    const kp = generateBlsKeypair();
    assert.equal(kp.publicKeyHex.length, 96, 'Compressed BLS12-381 G1 pubkey must be 48 bytes');
    assert.equal(kp.popSignatureHex.length, 192, 'BLS12-381 G2 PoP signature must be 96 bytes');
    assert.equal(verifyBlsPop(kp.publicKeyHex, kp.popSignatureHex), true);
    keys.set(id, kp);
    pubKeys.set(id, kp.publicKeyHex);
    pops.set(id, kp.popSignatureHex);
    stakes.set(id, 1_000_000);
    sigs.set(id, signBls(msg, kp.secretKeyHex));
  }

  const blsQc = buildBlsAggregateQc({
    orderedValidatorIds: ids,
    signerIds: ids,
    blsPubKeysById: pubKeys,
    blsPopById: pops,
    stakeById: stakes,
    signaturesById: sigs,
    totalActiveStake: 6_000_000,
    message: msg,
  });

  assert.equal(blsQc.aggregateSigBytes, 96);
  assert.equal(blsQc.aggregateSignatureHex.length, 192);
  assert.equal(blsQc.signerBitmaskHex, '3f');
  assert.equal(blsQc.compressionRatioPct, 83.3);

  const okRes = verifyBlsAggregateQc({
    blsQc,
    message: msg,
    orderedValidatorIds: ids,
    blsPubKeysById: pubKeys,
    blsPopById: pops,
    stakeById: stakes,
  });
  assert.equal(okRes.ok, true);
  assert.equal(okRes.signerCount, 6);

  // Tampered message must fail pairing check
  const badMsg = verifyBlsAggregateQc({
    blsQc,
    message: 'VEKTOR:VOTE:v1:42:0:PRECOMMIT:badbeef0',
    orderedValidatorIds: ids,
    blsPubKeysById: pubKeys,
    blsPopById: pops,
    stakeById: stakes,
  });
  assert.equal(badMsg.ok, false);

  // Forged bitmask omitting one signer must fail aggregate pubkey check
  const badMask = verifyBlsAggregateQc({
    blsQc: { ...blsQc, signerBitmaskHex: '1f', signerCount: 5 },
    message: msg,
    orderedValidatorIds: ids,
    blsPubKeysById: pubKeys,
    blsPopById: pops,
    stakeById: stakes,
  });
  assert.equal(badMask.ok, false);

  // Rogue-key / invalid PoP must be rejected
  const badPops = new Map(pops);
  badPops.set('val-a', sigs.get('val-b')!);
  const rogueRes = verifyBlsAggregateQc({
    blsQc,
    message: msg,
    orderedValidatorIds: ids,
    blsPubKeysById: pubKeys,
    blsPopById: badPops,
    stakeById: stakes,
  });
  assert.equal(rogueRes.ok, false);
});

test('6-socket TCP/WS P2P mesh authenticates 30 links, enforces partition drops, and verifies BLS QCs', async () => {
  const dir = makeTempDir('vektor-mesh-test-');
  const cluster = new VektorClusterEngine({ storageDir: dir, autoStart: false });
  try {
    await cluster.startMesh();
    const initialSnap = cluster.getSnapshot();
    assert.equal(initialSnap.transport?.mode, 'multi-socket-ws');
    assert.equal(initialSnap.transport?.activeSockets, 30, 'Full 6-node directed mesh has 6x5 = 30 TCP/WS links');

    const step1 = cluster.stepRound(true);
    assert.equal(step1.committed, true);
    assert.ok(step1.block?.blsQc, 'New committed block must include BLS12-381 aggregate QC');
    assert.equal(step1.block?.blsQc?.aggregateSigBytes, 96);

    const postStep = cluster.getSnapshot();
    assert.ok((postStep.transport?.totalWireMessages ?? 0) >= 3);
    assert.ok((postStep.transport?.totalBytesTransferred ?? 0) > 500);

    // Split 3 vs 3 -> real wire frames must drop across partition & consensus must halt
    cluster.setPartitionPreset('deadlock-3v3');
    const halted = cluster.stepRound(true);
    assert.equal(halted.committed, false);
    assert.ok((cluster.getSnapshot().transport?.totalDroppedFrames ?? 0) > 0);

    // Integrity audit verifies both BLS12-381 pairing QCs and all 6 PoPs
    const audit = cluster.verifyClusterIntegrity();
    assert.equal(audit.ok, true, audit.anomalies.join('; '));
    assert.equal(audit.blsPopVerified, 6);
    assert.ok((audit.blsAggregateQcsVerified ?? 0) >= 4);
  } finally {
    await cluster.destroyAsync();
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('Client-side Ristretto255 LSAG ZK ring proof hides voter, unlinks proposals, and blocks double-voting', () => {
  const dir = makeTempDir('vektor-zk-test-');
  try {
    const identity = new VektorIdentityEngine({ storageDir: dir });

    // Generate browser-side ZK secret trapdoor & real ECDSA P-256 device key
    const zkSecret = generateZkIdentitySecret();
    const { publicKey, privateKey } = crypto.generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
    const pubDerHex = publicKey.export({ type: 'spki', format: 'der' }).toString('hex');
    const walletAddress = 'vkt1zkuser000000000000000000001234';

    const ch = identity.issueChallenge(walletAddress);
    assert.equal(ch.ok, true);
    const sigHex = crypto
      .sign('sha256', Buffer.from(ch.message!, 'utf8'), { key: privateKey, dsaEncoding: 'ieee-p1363' })
      .toString('hex');

    const reg = identity.verifyAndIssueCredential({
      walletAddress,
      displayAlias: 'ZK Voter',
      challengeId: ch.challengeId!,
      devicePublicKeyHex: pubDerHex,
      deviceSignatureHex: sigHex,
      identityHandle: 'zk.human@vektor.network',
      stakeBondVkt: 100,
      zkCommitmentHex: zkSecret.commitmentHex,
    });
    assert.equal(reg.ok, true);

    const ring = identity.getActiveZkCommitmentRing();
    assert.ok(ring.length >= 5, 'Anonymity ring should include genesis stewards + new user');

    // Cross-proposal nullifiers must be unlinkable
    const n1 = computeZkVoteNullifier(zkSecret.secretScalarHex, 'PROP-QV-101');
    const n2 = computeZkVoteNullifier(zkSecret.secretScalarHex, 'PROP-QV-102');
    assert.notEqual(n1, n2);
    assert.notEqual(n1, zkSecret.commitmentHex);

    // Generate real LSAG ring proof strictly on client side (no secret ever passed to engine)
    const proof = generateZkRingVoteProof({
      secretScalarHex: zkSecret.secretScalarHex,
      proposalId: 'PROP-QV-101',
      choice: 'for',
      ringCommitments: ring,
    });
    assert.equal(verifyZkRingVoteProof(proof, new Set(ring)).ok, true);

    // Tampering with vote choice must invalidate proof
    assert.equal(
      verifyZkRingVoteProof({ ...proof, choice: 'against' }, new Set(ring)).ok,
      false
    );

    // Submit anonymous ZK vote (no credentialId or walletAddress passed!)
    const vote1 = identity.castZkRingVote({
      proposalId: 'PROP-QV-101',
      choice: 'for',
      stakeVkt: 10_000,
      zkProof: proof,
    });
    assert.equal(vote1.ok, true);
    assert.equal(vote1.ballot?.zkAnonymous, true);
    assert.equal(vote1.ballot?.shieldedVp, 100);

    // Re-voting with a brand new proof randomness (different c0/responses) produces SAME nullifier -> BLOCKED!
    const proof2 = generateZkRingVoteProof({
      secretScalarHex: zkSecret.secretScalarHex,
      proposalId: 'PROP-QV-101',
      choice: 'against',
      ringCommitments: ring,
    });
    assert.equal(proof2.nullifierHex, proof.nullifierHex);
    const vote2 = identity.castZkRingVote({
      proposalId: 'PROP-QV-101',
      choice: 'against',
      stakeVkt: 10_000,
      zkProof: proof2,
    });
    assert.equal(vote2.ok, false);
    assert.equal(vote2.code, 'DUPLICATE_ZK_NULLIFIER');

    const audit = identity.auditIntegrity();
    assert.equal(audit.ok, true, audit.anomalies.join('; '));
    assert.equal(audit.zkCommitmentsVerified, ring.length);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('OAuth helpers enforce single-use browser-bound CSRF state, PKCE, and non-PII subject digests', () => {
  const { state, nonce, codeChallenge } = createOAuthState('github');
  assert.ok(codeChallenge.length >= 43);

  // Wrong browser cookie nonce must fail
  assert.equal(consumeOAuthState(state, 'wrong-nonce').ok, false);
  // State was already consumed (single-use) even with correct nonce
  assert.equal(consumeOAuthState(state, nonce).ok, false);

  const pair = createOAuthState('google');
  const consumed = consumeOAuthState(pair.state, pair.nonce);
  assert.equal(consumed.ok, true);
  if (consumed.ok) assert.equal(consumed.provider, 'google');

  const d1 = buildProviderSubjectDigest('github', '123456');
  const d2 = buildProviderSubjectDigest('google', '123456');
  assert.notEqual(d1, d2);
  assert.equal(isAllowedRequestOrigin('https://evil.example'), false);
});
