import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { VektorIdentityEngine } from './identityEngine.ts';
import {
  VektorLedgerEngine,
  canonicalTxSigningMessage,
  computeUniformBatchPrice,
} from './ledgerEngine.ts';
import { VektorClusterEngine } from './nodeEngine.ts';
import type { SignedTxPayload } from './ledgerTypes.ts';

function makeTempDir(prefix: string): string {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

function makeDeviceKey() {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' });
  const publicKeyHex = publicKey.export({ type: 'spki', format: 'der' }).toString('hex');
  return {
    publicKeyHex,
    sign(message: string): string {
      return crypto
        .sign('sha256', Buffer.from(message, 'utf8'), { key: privateKey, dsaEncoding: 'ieee-p1363' })
        .toString('hex');
    },
  };
}

function signTx(device: ReturnType<typeof makeDeviceKey>, payload: SignedTxPayload) {
  return {
    payload,
    signerPublicKeyHex: device.publicKeyHex,
    signatureHex: device.sign(canonicalTxSigningMessage(payload)),
  };
}

const FOUNDER = 'vkt167dc920fadf7434694baa4f04028b008';
const ATLAS = 'vkt1150e532ab8adf0c65638e8101bd33b3b';
const MERIDIAN = 'vkt13c4471baf53200c0086694dae508cf56';

test('ECDSA P-256 signed transfer commits inside 6-node Ed25519 QC block with verified Merkle proof', () => {
  const root = makeTempDir('vektor-unified-tx-');
  try {
    const identity = new VektorIdentityEngine({ storageDir: path.join(root, 'id') });
    const ledger = new VektorLedgerEngine({ storageDir: path.join(root, 'ledger'), identity });
    const cluster = new VektorClusterEngine({
      storageDir: path.join(root, 'cluster'),
      autoStart: false,
      ledger,
    });

    const dev = makeDeviceKey();
    const attacker = makeDeviceKey();
    const beforeFounder = ledger.getSnapshot().accounts[FOUNDER].balances.VKT;
    const beforeAtlas = ledger.getSnapshot().accounts[ATLAS].balances.VKT;

    const payload: SignedTxPayload = {
      kind: 'transfer',
      fromAddress: FOUNDER,
      nonce: 0,
      feeVkt: 0.0005,
      timestamp: Date.now(),
      data: { toAddress: ATLAS, asset: 'VKT', amount: 500, memo: 'settlement' },
    };

    // Forged signature rejected
    const forged = ledger.submitSignedTransaction({
      payload,
      signerPublicKeyHex: dev.publicKeyHex,
      signatureHex: '0'.repeat(128),
    });
    assert.equal(forged.ok, false);
    assert.equal(forged.code, 'INVALID_SIGNATURE');

    // Valid signature accepted into mempool (does NOT mutate balance yet!)
    const queued = ledger.submitSignedTransaction(signTx(dev, payload));
    assert.equal(queued.ok, true);
    assert.equal(ledger.getSnapshot().mempool.length, 1);
    assert.equal(ledger.getSnapshot().accounts[FOUNDER].balances.VKT, beforeFounder);

    // Replay with same nonce rejected
    const replay = ledger.submitSignedTransaction(signTx(dev, payload));
    assert.equal(replay.ok, false);
    assert.equal(replay.code, 'INVALID_NONCE');

    // Different device key impersonating FOUNDER rejected
    const spoof = ledger.submitSignedTransaction(signTx(attacker, { ...payload, nonce: 1 }));
    assert.equal(spoof.ok, false);
    assert.equal(spoof.code, 'SIGNER_KEY_MISMATCH');

    // Commit via 6-node Ed25519 BFT consensus round
    const step = cluster.stepRound(false);
    assert.equal(step.committed, true);
    assert.equal(step.block?.txCount, 1);
    assert.ok(step.block?.merkleRoot);

    const after = ledger.getSnapshot();
    assert.equal(after.mempool.length, 0);
    assert.equal(after.accounts[FOUNDER].balances.VKT, beforeFounder - 500 - 0.0005);
    assert.equal(after.accounts[ATLAS].balances.VKT, beforeAtlas + 500);

    // Verify real binary SHA-256 Merkle proof matches committed block root
    const proof = ledger.getMerkleProof(queued.tx!.txId);
    assert.ok(proof);
    assert.equal(proof.verified, true);
    assert.equal(proof.merkleRoot, step.block!.merkleRoot);
    assert.equal(cluster.verifyClusterIntegrity().ok, true);

    // Cold-boot persistence check
    cluster.destroy();
    const ledger2 = new VektorLedgerEngine({ storageDir: path.join(root, 'ledger'), identity });
    assert.equal(ledger2.getSnapshot().accounts[ATLAS].balances.VKT, beforeAtlas + 500);
    assert.equal(ledger2.getMerkleProof(queued.tx!.txId)?.verified, true);
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});

test('3 vs 3 network partition holds signed transactions safely in mempool until mesh heals', () => {
  const root = makeTempDir('vektor-unified-part-');
  try {
    const ledger = new VektorLedgerEngine({ storageDir: path.join(root, 'ledger') });
    const cluster = new VektorClusterEngine({
      storageDir: path.join(root, 'cluster'),
      autoStart: false,
      ledger,
    });
    const dev = makeDeviceKey();
    const beforeFounder = ledger.getSnapshot().accounts[FOUNDER].balances.VKT;

    cluster.setPartitionPreset('deadlock-3v3');
    const tx = ledger.submitSignedTransaction(
      signTx(dev, {
        kind: 'transfer',
        fromAddress: FOUNDER,
        nonce: 0,
        feeVkt: 0.0005,
        timestamp: Date.now(),
        data: { toAddress: ATLAS, asset: 'VKT', amount: 250 },
      })
    );
    assert.equal(tx.ok, true);

    // Cannot finalize while partitioned 3 vs 3
    const stalled = cluster.stepRound(false);
    assert.equal(stalled.committed, false);
    assert.equal(ledger.getSnapshot().mempool.length, 1);
    assert.equal(ledger.getSnapshot().accounts[FOUNDER].balances.VKT, beforeFounder);

    // Heal mesh -> next QC block commits the queued signed transfer
    cluster.setPartitionPreset('none');
    const committed = cluster.stepRound(false);
    assert.equal(committed.committed, true);
    assert.equal(ledger.getSnapshot().mempool.length, 0);
    assert.equal(ledger.getSnapshot().accounts[FOUNDER].balances.VKT, beforeFounder - 250 - 0.0005);
    cluster.destroy();
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});

test('CoW uniform batch clearing settles opposing signed swaps inside one BFT block with 0 ppm drift', () => {
  const root = makeTempDir('vektor-unified-cow-');
  try {
    const check = computeUniformBatchPrice(500_000, 2_500_000, 10_000, 2_000, 20);
    assert.ok(check.driftPpm < 0.01);

    const ledger = new VektorLedgerEngine({ storageDir: path.join(root, 'ledger') });
    const cluster = new VektorClusterEngine({
      storageDir: path.join(root, 'cluster'),
      autoStart: false,
      ledger,
    });
    const devA = makeDeviceKey();
    const devB = makeDeviceKey();

    assert.equal(
      ledger.submitSignedTransaction(
        signTx(devA, {
          kind: 'swap',
          fromAddress: FOUNDER,
          nonce: 0,
          feeVkt: 0.0005,
          timestamp: Date.now(),
          data: { poolId: 'vkt-vusd', side: 'buy_base', amountIn: 5_000, minOut: 0 },
        })
      ).ok,
      true
    );
    assert.equal(
      ledger.submitSignedTransaction(
        signTx(devB, {
          kind: 'swap',
          fromAddress: MERIDIAN,
          nonce: 0,
          feeVkt: 0.0005,
          timestamp: Date.now(),
          data: { poolId: 'vkt-vusd', side: 'sell_base', amountIn: 1_000, minOut: 0 },
        })
      ).ok,
      true
    );

    const step = cluster.stepRound(false);
    assert.equal(step.committed, true);
    assert.equal(step.block?.txCount, 2);

    const snap = ledger.getSnapshot();
    assert.equal(snap.batchReports.length, 1);
    assert.equal(snap.batchReports[0].ordersCleared, 2);
    assert.ok(snap.batchReports[0].driftPpm < 0.01);
    assert.ok(snap.totalMevSavedUsd > 0);
    cluster.destroy();
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});

test('unified quadratic gov_vote blocks unverified accounts and collapses linked wallets to one human nullifier', () => {
  const root = makeTempDir('vektor-unified-gov-');
  try {
    const identity = new VektorIdentityEngine({ storageDir: path.join(root, 'id') });
    const ledger = new VektorLedgerEngine({ storageDir: path.join(root, 'ledger'), identity });
    const cluster = new VektorClusterEngine({
      storageDir: path.join(root, 'cluster'),
      autoStart: false,
      ledger,
    });

    const devFounder = makeDeviceKey();
    const devAtlas = makeDeviceKey();

    // Unverified account blocked from quadratic vote
    const unverifiedVote = ledger.submitSignedTransaction(
      signTx(devFounder, {
        kind: 'gov_vote',
        fromAddress: FOUNDER,
        nonce: 0,
        feeVkt: 0.0005,
        timestamp: Date.now(),
        data: { proposalId: 'VIP-012', choice: 'for' },
      })
    );
    assert.equal(unverifiedVote.ok, false);
    assert.equal(unverifiedVote.code, 'SYBIL_UNVERIFIED');

    // Verify FOUNDER with PoP identity, then link ATLAS under the SAME human credential
    const ch = identity.issueChallenge(FOUNDER);
    const issued = identity.verifyAndIssueCredential({
      walletAddress: FOUNDER,
      displayAlias: 'Founder Verified',
      challengeId: ch.challengeId!,
      devicePublicKeyHex: devFounder.publicKeyHex,
      deviceSignatureHex: devFounder.sign(ch.message!),
      identityHandle: 'founder@vektor.example',
      stakeBondVkt: 100,
    });
    assert.equal(issued.ok, true);
    assert.equal(identity.linkWalletToCredential(issued.credential!.credentialId, ATLAS).ok, true);

    const beforeFor = ledger.getSnapshot().proposals.find((p) => p.id === 'VIP-012')!.forWeight;

    // Vote from FOUNDER (45,000 staked) and ATLAS (180,000 staked) -> collapsed to √(225,000) = 474.34 VP!
    assert.equal(
      ledger.submitSignedTransaction(
        signTx(devFounder, {
          kind: 'gov_vote',
          fromAddress: FOUNDER,
          nonce: 0,
          feeVkt: 0.0005,
          timestamp: Date.now(),
          data: { proposalId: 'VIP-012', choice: 'for' },
        })
      ).ok,
      true
    );
    assert.equal(
      ledger.submitSignedTransaction(
        signTx(devAtlas, {
          kind: 'gov_vote',
          fromAddress: ATLAS,
          nonce: 0,
          feeVkt: 0.0005,
          timestamp: Date.now(),
          data: { proposalId: 'VIP-012', choice: 'for' },
        })
      ).ok,
      true
    );

    const step = cluster.stepRound(false);
    assert.equal(step.committed, true);

    const prop = ledger.getSnapshot().proposals.find((p) => p.id === 'VIP-012')!;
    const addedVp = Math.round((prop.forWeight - beforeFor) * 100) / 100;
    // Exact math: √(45,000 + 180,000) = 474.34 (NOT √45,000 + √180,000 = 636.40!)
    assert.equal(addedVp, 474.34);
    assert.equal(prop.sybilBlockedCount, 1);
    assert.equal(Object.keys(prop.votesByNullifier).length, 1);
    cluster.destroy();
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});
