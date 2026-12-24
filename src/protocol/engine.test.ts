import test from 'node:test';
import assert from 'node:assert/strict';
import {
  buildMerkleProof,
  computeMerkleRoot,
  deriveAddress,
  isValidVktAddress,
  sha256,
  verifyMerkleProof,
} from './crypto';
import {
  addPoolLiquidity,
  auditChainIntegrity,
  calculateVotingPower,
  castGovernanceVote,
  computeChainComparison,
  computeUniformBatchClearing,
  createContendedBurst,
  createGenesisState,
  createGovernanceProposal,
  createParallelBurst,
  estimateFee,
  estimateStakingAprPct,
  executeGovernanceProposal,
  finalizeNextEpoch,
  getTotalNetworkVotingPower,
  quoteSwap,
  registerValidator,
  removePoolLiquidity,
  scheduleParallelLanes,
  simulateCommitteeVotes,
  stakeToValidator,
  submitSwapOrder,
  submitTransfer,
  unstakeFromValidator,
} from './engine';

test('sha256 matches FIPS 180-4 test vectors', () => {
  assert.equal(
    sha256(''),
    'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855'
  );
  assert.equal(
    sha256('abc'),
    'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad'
  );
});

test('deriveAddress creates valid deterministic vkt1 addresses', () => {
  const first = deriveAddress('seed-alpha');
  const second = deriveAddress('seed-alpha');
  const different = deriveAddress('seed-beta');

  assert.equal(first.address, second.address);
  assert.notEqual(first.address, different.address);
  assert.equal(isValidVktAddress(first.address), true);
  assert.equal(isValidVktAddress('invalid-address'), false);
});

test('Merkle proofs verify authentic leaves and reject tampered hashes', () => {
  const leaves = ['a', 'b', 'c', 'd', 'e'].map((v) => sha256(v));
  const root = computeMerkleRoot(leaves);
  const proof = buildMerkleProof(leaves, leaves[2]);

  assert.ok(proof);
  assert.equal(proof.root, root);
  assert.equal(verifyMerkleProof(proof, root), true);

  const tampered = { ...proof, leafHash: sha256('tampered') };
  assert.equal(verifyMerkleProof(tampered, root), false);
});

test('parallel lane scheduler spreads disjoint transactions and serializes hot-key conflicts', () => {
  const state = createGenesisState(1000);
  const parallel = createParallelBurst(state, 16, 1000);
  const parResult = scheduleParallelLanes(parallel.pendingTxs, 8);
  assert.equal(parResult.conflictCount, 0);
  assert.ok(parResult.laneUtilization.every((count) => count === 2));

  const contended = createContendedBurst(state, 12, 1000);
  const hotResult = scheduleParallelLanes(contended.pendingTxs, 8);
  assert.equal(hotResult.conflictCount, 11);
  assert.equal(hotResult.laneUtilization.filter((c) => c > 0).length, 1);
  assert.ok(hotResult.scheduled[1].serializedReason?.includes('shared state key'));
});

test('exact closed-form CoW batch clearing conserves x*y=k invariant and eliminates MEV', () => {
  const state = createGenesisState(1000);
  const pool = state.pools['vkt-vusd'];

  // Single-sided A->B swap must match exact constant-product quote
  const singleOrder = {
    id: 'single',
    poolId: pool.id,
    trader: state.activeAccountAddress,
    tokenIn: 'VKT' as const,
    tokenOut: 'vUSD' as const,
    amountIn: 2500,
    minAmountOut: 0,
    submittedAt: 1,
  };
  const singleQuote = quoteSwap(pool, 'VKT', 2500);
  const singleBatch = computeUniformBatchClearing(pool, [singleOrder], 7, 1000);
  assert.ok(Math.abs(singleBatch.fills[0].amountOut - singleQuote.amountOut) < 0.01);
  assert.ok(singleBatch.report.invariantDriftPpm < 1);

  // Two-sided opposing flow must conserve invariant AND match order permutation identically
  const orderA = {
    id: 'a',
    poolId: pool.id,
    trader: state.activeAccountAddress,
    tokenIn: 'VKT' as const,
    tokenOut: 'vUSD' as const,
    amountIn: 15_000,
    minAmountOut: 0,
    submittedAt: 1,
  };
  const orderB = {
    id: 'b',
    poolId: pool.id,
    trader: state.activeAccountAddress,
    tokenIn: 'vUSD' as const,
    tokenOut: 'VKT' as const,
    amountIn: 48_000,
    minAmountOut: 0,
    submittedAt: 2,
  };

  const forward = computeUniformBatchClearing(pool, [orderA, orderB], 7, 1000);
  const reversed = computeUniformBatchClearing(pool, [orderB, orderA], 7, 1000);

  assert.equal(forward.report.uniformPrice, reversed.report.uniformPrice);
  // Clearing price must stay tightly anchored to pool spot (~4.25), not order ratio (3.2)
  assert.ok(forward.report.uniformPrice > 4.2 && forward.report.uniformPrice < 4.3);
  const feeRate = pool.feeBps / 10_000;
  const expectedPrice =
    (pool.reserveB + 48_000 * (1 - feeRate)) / (pool.reserveA + 15_000 * (1 - feeRate));
  assert.ok(Math.abs(forward.report.uniformPrice - expectedPrice) < 0.00001);
  assert.ok(forward.report.invariantDriftPpm < 1);
  assert.ok(reversed.report.invariantDriftPpm < 1);
  assert.ok(forward.report.coincidenceMatchedUsd > 0);
  assert.equal(forward.report.mevExtractedBatchUsd, 0);
  assert.equal(reversed.report.mevExtractedBatchUsd, 0);
  // Pool invariant strictly grows once LP fees are retained
  assert.ok(
    forward.nextPool.reserveA * forward.nextPool.reserveB >= pool.reserveA * pool.reserveB
  );
});

test('two-way liquidity provisioning add and remove returns proportional reserves', () => {
  const state = createGenesisState(1000);
  const initialPool = state.pools['vkt-vusd'];
  const added = addPoolLiquidity(state, 'vkt-vusd', 1000);
  assert.equal(added.ok, true);
  const lpDelta =
    added.state.pools['vkt-vusd'].totalLpShares - initialPool.totalLpShares;
  assert.ok(lpDelta > 0);

  const removed = removePoolLiquidity(added.state, 'vkt-vusd', lpDelta);
  assert.equal(removed.ok, true);
  assert.ok(Math.abs(removed.data!.amountA - 1000) < 0.01);
  assert.ok(
    Math.abs(removed.state.pools['vkt-vusd'].reserveA - initialPool.reserveA) < 0.1
  );

  const overWithdraw = removePoolLiquidity(added.state, 'vkt-vusd', 999_999_999);
  assert.equal(overWithdraw.ok, false);
});

test('submitTransfer enforces balance and address validation and updates state', () => {
  const state = createGenesisState(1000);
  const senderAddr = state.activeAccountAddress;
  const recipientAddr = Object.keys(state.accounts).find((a) => a !== senderAddr)!;

  assert.equal(submitTransfer(state, { to: 'not-valid', amount: 10, asset: 'VKT' }).ok, false);
  assert.equal(submitTransfer(state, { to: recipientAddr, amount: 999_999_999, asset: 'VKT' }).ok, false);
  assert.equal(submitTransfer(state, { to: senderAddr, amount: 5, asset: 'VKT' }).ok, false);

  const okRes = submitTransfer(state, { to: recipientAddr, amount: 250, asset: 'VKT', memo: 'Invoice 42' });
  assert.equal(okRes.ok, true);
  const fee = estimateFee(state.params, 0);
  assert.equal(
    okRes.state.accounts[senderAddr].balances.VKT,
    state.accounts[senderAddr].balances.VKT - 250 - fee
  );
  assert.equal(
    okRes.state.accounts[recipientAddr].balances.VKT,
    state.accounts[recipientAddr].balances.VKT + 250
  );

  const finalized = finalizeNextEpoch(okRes.state, 2000);
  assert.equal(finalized.pendingTxs.length, 0);
  assert.equal(finalized.epochs.length, state.epochs.length + 1);
  assert.ok(finalized.transactions.some((tx) => tx.memo === 'Invoice 42' && tx.status === 'finalized'));
});

test('governance enforces real quorum, validator committee voting, and dynamic votingMode re-weighting', () => {
  assert.equal(calculateVotingPower(10_000, 'linear'), 10_000);
  assert.equal(calculateVotingPower(10_000, 'quadratic'), 100);

  const state = createGenesisState(1000);
  assert.ok(getTotalNetworkVotingPower(state) > 0);
  assert.ok(estimateStakingAprPct(state) >= 1.5);

  const staked = stakeToValidator(state, 'val-helix', 500);
  assert.equal(staked.ok, true);
  const unstaked = unstakeFromValidator(staked.state, 'val-helix', 200);
  assert.equal(unstaked.ok, true);

  const proposalRes = createGovernanceProposal(unstaked.state, {
    title: 'Boost Parallel Execution Lanes to 16',
    summary: 'Maximizes horizontal DAG lane throughput across validator hardware.',
    paramKey: 'parallelLanes',
    proposedValue: 16,
  });
  assert.equal(proposalRes.ok, true);
  const propId = proposalRes.data!.id;

  const voted = castGovernanceVote(proposalRes.state, propId, 'for');
  assert.equal(voted.ok, true);

  // Must fail quorum before committee joins
  const premature = executeGovernanceProposal(voted.state, propId);
  assert.equal(premature.ok, false);
  assert.ok(premature.error?.includes('Quorum not met'));

  // Simulate validator committee voting to meet quorum
  const committee = simulateCommitteeVotes(voted.state, propId);
  assert.equal(committee.ok, true);

  const executed = executeGovernanceProposal(committee.state, propId);
  assert.equal(executed.ok, true);
  assert.equal(executed.state.params.parallelLanes, 16);

  const beforeComp = computeChainComparison(state.params).find((r) => r.isVektor)!;
  const afterComp = computeChainComparison(executed.state.params).find((r) => r.isVektor)!;
  assert.ok(afterComp.throughputTps > beforeComp.throughputTps);

  // Swapping also updates balances cleanly
  const swapped = submitSwapOrder(executed.state, { poolId: 'vkt-vusd', tokenIn: 'VKT', amountIn: 100 });
  assert.equal(swapped.ok, true);
});

test('auditChainIntegrity verifies clean chain and detects tampered hashes or Merkle roots', () => {
  const clean = finalizeNextEpoch(createGenesisState(1000), 2000);
  const report = auditChainIntegrity(clean, 3000);
  assert.equal(report.ok, true);
  assert.equal(report.anomalies.length, 0);
  assert.equal(report.epochsChecked, clean.epochs.length);
  assert.ok(report.transactionsVerified > 0);
  assert.equal(report.merkleRootsMatched, clean.epochs.length);

  // Verify Merkle inclusion proof on a newly finalized epoch using canonical epoch.txIds order
  const latestEpoch = clean.epochs[clean.epochs.length - 1];
  const txById = new Map(clean.transactions.map((t) => [t.id, t]));
  const orderedLeaves = latestEpoch.txIds.map((id) => txById.get(id)!.hash);
  const targetLeaf = orderedLeaves[Math.floor(orderedLeaves.length / 2)];
  const proof = buildMerkleProof(orderedLeaves, targetLeaf);
  assert.ok(proof);
  assert.equal(verifyMerkleProof(proof, latestEpoch.merkleRoot), true);

  // Tamper with a finalized transaction amount
  const corrupted = {
    ...clean,
    transactions: clean.transactions.map((tx, idx) =>
      idx === 0 ? { ...tx, amount: tx.amount + 9999 } : tx
    ),
  };
  const badReport = auditChainIntegrity(corrupted, 3000);
  assert.equal(badReport.ok, false);
  assert.ok(badReport.anomalies.some((a) => a.includes('Hash mismatch')));

  // Tamper with an epoch header hash
  const badEpochHash = {
    ...clean,
    epochs: clean.epochs.map((ep, idx) =>
      idx === clean.epochs.length - 1 ? { ...ep, hash: sha256('forged-epoch') } : ep
    ),
  };
  assert.ok(auditChainIntegrity(badEpochHash, 3000).anomalies.some((a) => a.includes('Epoch hash mismatch')));

  // Tamper with a known sender signature
  const knownTxIdx = clean.transactions.findIndex((tx) => Boolean(clean.accounts[tx.from]));
  assert.ok(knownTxIdx >= 0);
  const badSig = {
    ...clean,
    transactions: clean.transactions.map((tx, idx) =>
      idx === knownTxIdx ? { ...tx, signature: 'sig_forged' } : tx
    ),
  };
  assert.ok(auditChainIntegrity(badSig, 3000).anomalies.some((a) => a.includes('Invalid signature')));
});

test('validator registration and governance proposals charge fees without double-counting voting power', () => {
  const state = createGenesisState(1000);
  const senderAddr = state.activeAccountAddress;
  const senderBefore = state.accounts[senderAddr];
  const vpBefore = getTotalNetworkVotingPower(state);
  const fee = estimateFee(state.params, state.pendingTxs.length);

  // Reject NaN commission / stake cleanly
  assert.equal(
    registerValidator(state, { name: 'Bad', region: 'NYC', commissionPct: Number.NaN, selfStake: 1000 }).ok,
    false
  );

  // Valid validator bond charges bond + fee and adds sqrt(selfStake) VP exactly once
  const reg = registerValidator(state, {
    name: 'Alpine Quorum',
    region: 'Geneva, CH',
    commissionPct: 4,
    selfStake: 10_000,
  });
  assert.equal(reg.ok, true);
  assert.equal(
    reg.state.accounts[senderAddr].balances.VKT,
    senderBefore.balances.VKT - 10_000 - fee
  );
  // sender.stakedVkt must NOT increase (bond lives in validator.selfStake)
  assert.equal(reg.state.accounts[senderAddr].stakedVkt, senderBefore.stakedVkt);
  const vpDelta = getTotalNetworkVotingPower(reg.state) - vpBefore;
  assert.ok(Math.abs(vpDelta - calculateVotingPower(10_000, state.params.votingMode)) < 0.05);

  // Governance proposal creation also charges network fee
  const propFee = estimateFee(reg.state.params, reg.state.pendingTxs.length);
  const balBeforeProp = reg.state.accounts[senderAddr].balances.VKT;
  const prop = createGovernanceProposal(reg.state, {
    title: 'Tighten Batch Window to 1 Epoch',
    summary: 'Reduces clearing delay for time-sensitive institutional settlement.',
    paramKey: 'batchWindowEpochs',
    proposedValue: 1,
  });
  assert.equal(prop.ok, true);
  assert.equal(
    prop.state.accounts[senderAddr].balances.VKT,
    Math.round((balBeforeProp - propFee) * 1e6) / 1e6
  );
});

test('CoW batch clearing stays positive and invariant-conserving across vkt-vbtc and extreme orders', () => {
  const state = createGenesisState(1000);
  const btcPool = state.pools['vkt-vbtc'];
  const extremeOrders = [
    {
      id: 'ex-a',
      poolId: btcPool.id,
      trader: state.activeAccountAddress,
      tokenIn: 'VKT' as const,
      tokenOut: 'vBTC' as const,
      amountIn: 500_000,
      minAmountOut: 0,
      submittedAt: 1,
    },
    {
      id: 'ex-b',
      poolId: btcPool.id,
      trader: state.activeAccountAddress,
      tokenIn: 'vBTC' as const,
      tokenOut: 'VKT' as const,
      amountIn: 12.5,
      minAmountOut: 0,
      submittedAt: 2,
    },
  ];
  const fwd = computeUniformBatchClearing(btcPool, extremeOrders, 7, 1000);
  const rev = computeUniformBatchClearing(btcPool, [...extremeOrders].reverse(), 7, 1000);

  assert.equal(fwd.report.uniformPrice, rev.report.uniformPrice);
  assert.ok(fwd.nextPool.reserveA > 0 && fwd.nextPool.reserveB > 0);
  assert.ok(fwd.report.invariantDriftPpm < 1);
  assert.ok(fwd.report.coincidenceMatchedUsd > 0);
});
