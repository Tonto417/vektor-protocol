import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {
  VektorIdentityEngine,
  normalizeIdentityHandle,
  verifyP256ChallengeSignature,
} from './identityEngine.ts';

function makeTempDir(): string {
  return fs.mkdtempSync(path.join(os.tmpdir(), 'vektor-identity-test-'));
}

function makeDeviceKeypair() {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' });
  const pubSpkiHex = publicKey.export({ type: 'spki', format: 'der' }).toString('hex');
  return {
    publicKeyHex: pubSpkiHex,
    sign(message: string): string {
      // Sign with IEEE P1363 raw 64-byte format to match browser WebCrypto ECDSA
      return crypto
        .sign('sha256', Buffer.from(message, 'utf8'), { key: privateKey, dsaEncoding: 'ieee-p1363' })
        .toString('hex');
    },
  };
}

test('normalizeIdentityHandle defeats Gmail dot, plus-alias, and googlemail Sybil tricks', () => {
  assert.equal(normalizeIdentityHandle('Alice.Smith+1@gmail.com'), 'alicesmith@gmail.com');
  assert.equal(normalizeIdentityHandle('a.l.i.c.e.s.m.i.t.h+gov@googlemail.com'), 'alicesmith@gmail.com');
  assert.equal(normalizeIdentityHandle('  ALICESMITH+airdrop@GMAIL.COM  '), 'alicesmith@gmail.com');
  assert.equal(normalizeIdentityHandle('bob+tag@proton.me'), 'bob@proton.me');
});

test('ECDSA P-256 challenge verification accepts valid WebCrypto-format signatures and rejects replay/forgery', () => {
  const dir = makeTempDir();
  try {
    const engine = new VektorIdentityEngine({ storageDir: dir });
    const device = makeDeviceKeypair();
    const addr = 'vkt1alice0001234567890abcdef';

    const ch = engine.issueChallenge(addr);
    assert.equal(ch.ok, true);
    const sig = device.sign(ch.message!);
    assert.equal(verifyP256ChallengeSignature(ch.message!, device.publicKeyHex, sig), true);
    assert.equal(verifyP256ChallengeSignature(`${ch.message!}:x`, device.publicKeyHex, sig), false);

    // Mint valid Tier 2 Verified Person credential
    const issued = engine.verifyAndIssueCredential({
      walletAddress: addr,
      displayAlias: 'Alice Main',
      challengeId: ch.challengeId!,
      devicePublicKeyHex: device.publicKeyHex,
      deviceSignatureHex: sig,
      identityHandle: 'alice.smith@gmail.com',
      stakeBondVkt: 100,
    });
    assert.equal(issued.ok, true);
    assert.equal(issued.credential?.tier, 'verified_person');
    assert.equal(issued.credential?.trustScore, 80);

    // Replaying exact same challenge must fail
    const replay = engine.verifyAndIssueCredential({
      walletAddress: addr,
      displayAlias: 'Alice Replay',
      challengeId: ch.challengeId!,
      devicePublicKeyHex: device.publicKeyHex,
      deviceSignatureHex: sig,
      identityHandle: 'other@example.com',
    });
    assert.equal(replay.ok, false);
    assert.equal(replay.code, 'CHALLENGE_EXPIRED');

    // Reusing same device key for a second Sybil wallet must be blocked
    const ch2 = engine.issueChallenge('vkt1sybil0001234567890abcdef');
    const dupDevice = engine.verifyAndIssueCredential({
      walletAddress: 'vkt1sybil0001234567890abcdef',
      displayAlias: 'Alice Alt Device',
      challengeId: ch2.challengeId!,
      devicePublicKeyHex: device.publicKeyHex,
      deviceSignatureHex: device.sign(ch2.message!),
      identityHandle: 'completely.different@example.com',
    });
    assert.equal(dupDevice.ok, false);
    assert.equal(dupDevice.code, 'DUPLICATE_DEVICE_KEY');

    // Using a different device with a Gmail alias of Alice's handle must be blocked
    const device2 = makeDeviceKeypair();
    const ch3 = engine.issueChallenge('vkt1sybil0009999999999abcdef');
    const dupAlias = engine.verifyAndIssueCredential({
      walletAddress: 'vkt1sybil0009999999999abcdef',
      displayAlias: 'Alice Alias Farm',
      challengeId: ch3.challengeId!,
      devicePublicKeyHex: device2.publicKeyHex,
      deviceSignatureHex: device2.sign(ch3.message!),
      identityHandle: 'a.l.i.c.e.smith+vote2@googlemail.com',
    });
    assert.equal(dupAlias.ok, false);
    assert.equal(dupAlias.code, 'DUPLICATE_IDENTITY_NULLIFIER');
    assert.equal(engine.getSnapshot().stats.sybilAttacksBlocked, 2);

    // Cold-boot restart preserves credential, nullifiers, and passes Ed25519 audit
    const engine2 = new VektorIdentityEngine({ storageDir: dir });
    const audit = engine2.auditIntegrity();
    assert.equal(audit.ok, true);
    assert.equal(audit.credentialsVerified, 5);
    assert.equal(audit.ed25519SignaturesValid, 5);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('wallet linking collapses quadratic vote to √(sum) and Sybil slashing penalizes sponsoring vouchers', () => {
  const dir = makeTempDir();
  try {
    const engine = new VektorIdentityEngine({ storageDir: dir });
    const dev = makeDeviceKeypair();
    const w1 = 'vkt1user001aaaaaaaaaaaa';
    const w2 = 'vkt1user002bbbbbbbbbbbb';

    const ch = engine.issueChallenge(w1);
    const issued = engine.verifyAndIssueCredential({
      walletAddress: w1,
      displayAlias: 'Carol',
      challengeId: ch.challengeId!,
      devicePublicKeyHex: dev.publicKeyHex,
      deviceSignatureHex: dev.sign(ch.message!),
      identityHandle: 'carol@example.org',
      stakeBondVkt: 100,
    });
    assert.equal(issued.ok, true);
    const credId = issued.credential!.credentialId;

    // Link second wallet and cast two votes of 5,000 VKT each -> √10,000 = 100 VP (NOT 2 × √5,000 = 141.42 VP)
    const link = engine.linkWalletToCredential(credId, w2);
    assert.equal(link.ok, true);

    const v1 = engine.castShieldedVote({
      proposalId: 'PROP-QV-101',
      credentialId: credId,
      walletAddress: w1,
      stakeVkt: 5000,
      choice: 'for',
    });
    assert.equal(v1.ok, true);
    assert.equal(v1.collapsed, false);

    const v2 = engine.castShieldedVote({
      proposalId: 'PROP-QV-101',
      credentialId: credId,
      walletAddress: w2,
      stakeVkt: 5000,
      choice: 'for',
    });
    assert.equal(v2.ok, true);
    assert.equal(v2.collapsed, true);
    assert.equal(v2.ballot?.shieldedVp, 100);
    assert.ok((v2.ballot?.naiveVp ?? 0) > 141);

    // Steward vouches for Carol -> Carol reaches Steward (95)
    const beforeHelix = engine.getSnapshot().credentials.find((c) => c.credentialId === 'pop-steward-helix')!;
    const vouch = engine.vouchForIdentity('pop-steward-helix', credId);
    assert.equal(vouch.ok, true);
    const carolAfterVouch = vouch.snapshot!.credentials.find((c) => c.credentialId === credId)!;
    assert.equal(carolAfterVouch.trustScore, 95);
    assert.equal(carolAfterVouch.tier, 'steward');

    // Slashing Carol for Sybil fraud burns her 100 VKT bond AND penalizes Helix by -15 trust
    const slash = engine.slashCredentialForSybil(credId, 'Confirmed split ring');
    assert.equal(slash.ok, true);
    assert.equal(slash.slashedBondVkt, 100);
    const afterHelix = slash.snapshot!.credentials.find((c) => c.credentialId === 'pop-steward-helix')!;
    assert.equal(afterHelix.trustScore, beforeHelix.trustScore - 15);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('5-wallet Sybil split attack simulation proves exact amplification neutralization', () => {
  const dir = makeTempDir();
  try {
    const engine = new VektorIdentityEngine({ storageDir: dir });
    const sim = engine.simulateSybilSplitAttack({
      proposalId: 'PROP-QV-101',
      walletCount: 5,
      totalStakeVkt: 10000,
    });
    assert.equal(sim.ok, true);
    assert.equal(sim.report?.shieldedVotingPower, 100);
    assert.equal(sim.report?.walletsBlocked, 4);
    assert.ok((sim.report?.naiveVotingPower ?? 0) > 223);
    assert.ok((sim.report?.amplificationPreventedPct ?? 0) > 55);
    assert.equal(engine.auditIntegrity().ok, true);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});
