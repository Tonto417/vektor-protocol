import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {
  canonicalVoteMessage,
  generateNodeKeypair,
  signEd25519,
  verifyEd25519,
  verifyEquivocationEvidence,
} from './crypto.ts';
import { VektorClusterEngine } from './nodeEngine.ts';

function makeTempDir(): string {
  return fs.mkdtempSync(path.join(os.tmpdir(), 'vektor-bft-test-'));
}

test('Ed25519 key generation, signing, verification, and forgery rejection work with real node:crypto', () => {
  const kpA = generateNodeKeypair();
  const kpB = generateNodeKeypair();
  assert.match(kpA.peerId, /^12D3KooW[0-9a-f]{32}$/);
  assert.notEqual(kpA.publicKeyHex, kpB.publicKeyHex);

  const msg = canonicalVoteMessage(5, 0, 'precommit', 'a'.repeat(64));
  const sig = signEd25519(msg, kpA.privateKeyPem);

  assert.equal(verifyEd25519(msg, kpA.publicKeyHex, sig), true);
  assert.equal(verifyEd25519(msg, kpB.publicKeyHex, sig), false);
  assert.equal(verifyEd25519(`${msg}:tampered`, kpA.publicKeyHex, sig), false);
  assert.equal(verifyEd25519(msg, kpA.publicKeyHex, '0'.repeat(128)), false);
});

test('6-node cluster commits blocks with valid Ed25519 QCs and persists across cold restart', () => {
  const dir = makeTempDir();
  try {
    const engine1 = new VektorClusterEngine({ storageDir: dir, autoStart: false });
    const startHeight = engine1.getSnapshot().height;
    assert.equal(startHeight, 3);

    const stepRes = engine1.stepRound(false);
    assert.equal(stepRes.committed, true);
    assert.equal(stepRes.snapshot.height, 4);
    assert.equal(stepRes.snapshot.storage.persistedBlocks, 4);

    const audit1 = engine1.verifyClusterIntegrity();
    assert.equal(audit1.ok, true);
    assert.equal(audit1.blocksAudited, 4);
    assert.ok(audit1.signaturesVerified >= 28);
    engine1.destroy();

    // Cold-boot second engine from identical disk directory
    const engine2 = new VektorClusterEngine({ storageDir: dir, autoStart: false });
    const recovered = engine2.getSnapshot();
    assert.equal(recovered.height, 4);
    assert.equal(recovered.recentBlocks[0].height, 4);
    assert.equal(engine2.verifyClusterIntegrity().ok, true);
    engine2.destroy();
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('network partitions enforce BFT liveness (4 vs 2) and safety halt (3 vs 3) with zero split-brain', () => {
  const dir = makeTempDir();
  try {
    const engine = new VektorClusterEngine({ storageDir: dir, autoStart: false });

    // Split 4 vs 2 (70% vs 30%): majority keeps finalizing
    const splitMaj = engine.setPartitionPreset('majority-minority');
    assert.equal(splitMaj.groupAStakePct, 70);
    assert.equal(splitMaj.groupBStakePct, 30);
    assert.equal(splitMaj.health, 'minority_stalled');

    const majStep = engine.stepRound(false);
    assert.equal(majStep.committed, true);
    assert.equal(majStep.block?.partitionGroup, 'A');
    assert.ok((majStep.block?.qc.quorumPct ?? 0) >= 66.7);

    // Split 3 vs 3 (51.5% vs 48.5%): NEITHER side reaches 2/3, so consensus MUST halt safely
    const splitDead = engine.setPartitionPreset('deadlock-3v3');
    assert.equal(splitDead.health, 'partition_halted');
    const prevHeight = splitDead.height;

    const haltedStep = engine.stepRound(false);
    assert.equal(haltedStep.committed, false);
    assert.equal(haltedStep.snapshot.height, prevHeight);
    assert.equal(haltedStep.snapshot.round, 1);

    // Heal mesh: partition clears (engine stays paused since autoStart: false), stepping resumes liveness
    const healed = engine.setPartitionPreset('none');
    assert.equal(healed.partitionActive, false);
    assert.equal(healed.groupAStakePct, 100);
    assert.equal(healed.health, 'paused');
    const resumed = engine.stepRound(false);
    assert.equal(resumed.committed, true);
    assert.equal(resumed.snapshot.height, prevHeight + 1);
    assert.equal(engine.verifyClusterIntegrity().ok, true);
    engine.destroy();
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('malicious equivocator double-signing is cryptographically proven, slashed 15%, and jailed', () => {
  const dir = makeTempDir();
  try {
    const engine = new VektorClusterEngine({ storageDir: dir, autoStart: false });
    const beforeNode = engine.getSnapshot().nodes.find((n) => n.id === 'val-zurich')!;
    const expectedSlash = Math.round(beforeNode.stakeVkt * 0.15);

    const armed = engine.setNodeBehavior('val-zurich', 'equivocator');
    assert.equal(armed.ok, true);

    const stepRes = engine.stepRound(false);
    assert.ok(stepRes.slashed);
    assert.equal(stepRes.slashed.validatorId, 'val-zurich');
    assert.equal(stepRes.slashed.slashedAmountVkt, expectedSlash);
    assert.equal(verifyEquivocationEvidence(stepRes.slashed), true);

    const afterNode = stepRes.snapshot.nodes.find((n) => n.id === 'val-zurich')!;
    assert.equal(afterNode.status, 'jailed');
    assert.equal(afterNode.slashedTotalVkt, expectedSlash);
    assert.equal(afterNode.stakeVkt, beforeNode.stakeVkt - expectedSlash);

    // Remaining 5 honest nodes still keep committing with valid QCs
    assert.equal(stepRes.committed, true);
    assert.equal(engine.verifyClusterIntegrity().ok, true);

    // Operator can unjail with the reduced stake intact
    const unjailed = engine.unjailNode('val-zurich');
    assert.equal(unjailed.ok, true);
    const restored = unjailed.snapshot.nodes.find((n) => n.id === 'val-zurich')!;
    assert.equal(restored.status, 'active');
    assert.equal(restored.stakeVkt, beforeNode.stakeVkt - expectedSlash);
    engine.destroy();
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});
