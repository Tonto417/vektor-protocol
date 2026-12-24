import {
  computeMerkleRoot,
  deriveAddress,
  isValidVktAddress,
  sha256,
  signPayload,
} from './crypto';
import type {
  Account,
  BatchClearingReport,
  ChainAuditReport,
  ChainComparisonRow,
  ChainState,
  DagEpoch,
  EngineResult,
  GovernanceProposal,
  LiquidityPool,
  PendingSwapOrder,
  ProposalParamKey,
  ProtocolParams,
  Transaction,
  Validator,
  VotingMode,
} from './types';

export const DEFAULT_PARAMS: ProtocolParams = {
  parallelLanes: 8,
  epochIntervalMs: 500,
  baseFeeVkt: 0.0005,
  feeBurnRatio: 0.7,
  batchWindowEpochs: 2,
  votingMode: 'quadratic',
  quorumThresholdPct: 40,
};

export const PARAM_BOUNDS: Record<
  Exclude<ProposalParamKey, 'votingMode'>,
  { min: number; max: number; step: number; label: string; unit: string; description: string }
> = {
  parallelLanes: {
    min: 1,
    max: 16,
    step: 1,
    label: 'Parallel Execution Lanes',
    unit: 'lanes',
    description: 'Number of concurrent conflict-free state shards executed per DAG epoch.',
  },
  epochIntervalMs: {
    min: 250,
    max: 2000,
    step: 50,
    label: 'Target Epoch Interval',
    unit: 'ms',
    description: 'Cadence at which validator committees seal and finalize new DAG epochs.',
  },
  baseFeeVkt: {
    min: 0.0001,
    max: 0.01,
    step: 0.0001,
    label: 'Base Fee Floor',
    unit: 'VKT',
    description: 'Predictable floor fee before smooth lane-utilization scaling.',
  },
  feeBurnRatio: {
    min: 0,
    max: 1,
    step: 0.05,
    label: 'Fee Burn Ratio',
    unit: 'ratio',
    description: 'Share of transaction fees permanently burned to offset new issuance.',
  },
  batchWindowEpochs: {
    min: 1,
    max: 5,
    step: 1,
    label: 'Batch Clearing Window',
    unit: 'epochs',
    description: 'Epochs aggregated into a uniform clearing price batch to prevent MEV.',
  },
  quorumThresholdPct: {
    min: 30,
    max: 67,
    step: 1,
    label: 'Governance Quorum',
    unit: '%',
    description: 'Minimum active voting weight participation required to finalize proposals.',
  },
};

export const TOTAL_SUPPLY_CAP = 100_000_000;
const BASE_EPOCH_ISSUANCE_VKT = 12;

export function roundAmount(value: number, decimals = 6): number {
  const factor = 10 ** decimals;
  return Math.round(value * factor) / factor;
}

export function estimateFee(
  params: ProtocolParams,
  pendingCount: number,
  priorityMultiplier = 1
): number {
  const capacity = params.parallelLanes * 12;
  const loadRatio = Math.min(2.5, pendingCount / Math.max(1, capacity));
  const congestionFactor = 1 + 0.35 * loadRatio * loadRatio;
  return roundAmount(params.baseFeeVkt * congestionFactor * Math.max(1, priorityMultiplier), 6);
}

export function calculateVotingPower(stakeVkt: number, mode: VotingMode): number {
  const clean = Math.max(0, stakeVkt);
  if (mode === 'quadratic') {
    return roundAmount(Math.sqrt(clean), 2);
  }
  return roundAmount(clean, 2);
}

// Compute unique governance voting power without double-counting delegated stakes.
export function getTotalNetworkVotingPower(state: ChainState): number {
  let total = 0;
  for (const val of state.validators) {
    if (!val.active) continue;
    total += calculateVotingPower(val.selfStake, state.params.votingMode);
  }
  for (const acc of Object.values(state.accounts)) {
    if (acc.stakedVkt > 0) {
      total += calculateVotingPower(acc.stakedVkt, state.params.votingMode);
    }
  }
  return Math.max(1, roundAmount(total, 2));
}

export function getAccountVotingPower(account: Account, mode: VotingMode): number {
  return calculateVotingPower(account.stakedVkt, mode);
}

export function estimateStakingAprPct(state: ChainState): number {
  const totalStaked = state.validators.reduce((sum, v) => sum + v.selfStake + v.delegatedStake, 0);
  if (totalStaked <= 0) return 0;
  const epochsPerYear = (365 * 24 * 3600 * 1000) / Math.max(250, state.params.epochIntervalMs * 10);
  const netEpochReward = BASE_EPOCH_ISSUANCE_VKT * (1 - state.params.feeBurnRatio * 0.25);
  const annualIssued = netEpochReward * epochsPerYear;
  const avgCommission =
    state.validators.reduce((s, v) => s + v.commissionPct, 0) / Math.max(1, state.validators.length);
  const apr = ((annualIssued * (1 - avgCommission / 100)) / totalStaked) * 100;
  return roundAmount(Math.min(24, Math.max(1.5, apr)), 2);
}

export function scheduleParallelLanes(
  txs: Transaction[],
  laneCount: number
): { scheduled: Transaction[]; laneUtilization: number[]; conflictCount: number } {
  const lanes = Math.max(1, Math.min(16, Math.floor(laneCount)));
  const laneUtilization = new Array<number>(lanes).fill(0);
  const keyToLane = new Map<string, number>();
  let conflictCount = 0;

  const scheduled = txs.map((tx) => {
    let conflictingLane: number | null = null;
    let conflictKey: string | null = null;

    for (const key of tx.stateKeys) {
      if (keyToLane.has(key)) {
        conflictingLane = keyToLane.get(key)!;
        conflictKey = key;
        break;
      }
    }

    let chosenLane: number;
    let serializedReason: string | undefined;

    if (conflictingLane !== null) {
      chosenLane = conflictingLane;
      conflictCount += 1;
      serializedReason = `Serialized on lane ${chosenLane + 1} (shared state key: ${conflictKey})`;
    } else {
      chosenLane = 0;
      for (let i = 1; i < lanes; i++) {
        if (laneUtilization[i] < laneUtilization[chosenLane]) {
          chosenLane = i;
        }
      }
    }

    laneUtilization[chosenLane] += 1;
    for (const key of tx.stateKeys) {
      keyToLane.set(key, chosenLane);
    }

    return {
      ...tx,
      lane: chosenLane,
      serializedReason,
    };
  });

  return { scheduled, laneUtilization, conflictCount };
}

export function computeTxHash(tx: Omit<Transaction, 'hash' | 'signature'>): string {
  return sha256(
    JSON.stringify({
      id: tx.id,
      type: tx.type,
      from: tx.from,
      to: tx.to,
      asset: tx.asset,
      amount: tx.amount,
      fee: tx.fee,
      nonce: tx.nonce,
      timestamp: tx.timestamp,
      memo: tx.memo ?? '',
      stateKeys: tx.stateKeys,
    })
  );
}

export function quoteSwap(
  pool: LiquidityPool,
  tokenIn: 'VKT' | 'vUSD' | 'vBTC',
  amountIn: number
): {
  tokenOut: 'VKT' | 'vUSD' | 'vBTC';
  amountOut: number;
  spotPrice: number;
  effectivePrice: number;
  priceImpactPct: number;
  feePaid: number;
} {
  const isAIn = tokenIn === pool.tokenA;
  const reserveIn = isAIn ? pool.reserveA : pool.reserveB;
  const reserveOut = isAIn ? pool.reserveB : pool.reserveA;
  const tokenOut = isAIn ? pool.tokenB : pool.tokenA;

  if (amountIn <= 0 || reserveIn <= 0 || reserveOut <= 0) {
    return {
      tokenOut,
      amountOut: 0,
      spotPrice: roundAmount(reserveOut / Math.max(1e-9, reserveIn), 6),
      effectivePrice: 0,
      priceImpactPct: 0,
      feePaid: 0,
    };
  }

  const feeRate = pool.feeBps / 10_000;
  const feePaid = amountIn * feeRate;
  const netIn = amountIn - feePaid;
  const amountOut = (reserveOut * netIn) / (reserveIn + netIn);
  const spotPrice = reserveOut / reserveIn;
  const effectivePrice = amountOut / amountIn;
  const priceImpactPct = Math.max(0, ((spotPrice - effectivePrice) / spotPrice) * 100);

  return {
    tokenOut,
    amountOut: roundAmount(amountOut, 6),
    spotPrice: roundAmount(spotPrice, 6),
    effectivePrice: roundAmount(effectivePrice, 6),
    priceImpactPct: roundAmount(priceImpactPct, 3),
    feePaid: roundAmount(feePaid, 6),
  };
}

/**
 * Exact closed-form Coincidence-of-Wants uniform clearing price on a constant-product AMM.
 * Uses P = (R_B + net_B) / (R_A + net_A), which identically satisfies:
 * 1) Order permutation produces the exact same price (zero sandwich MEV).
 * 2) Opposing volume nets peer-to-peer with zero price impact.
 * 3) Pool invariant x' * y' = (R_A + netA - netB/P) * (R_B + netB - netA*P) = R_A * R_B = k identically.
 * 4) Reduces cleanly to Uniswap spot execution when one side is zero.
 */
export function computeUniformBatchClearing(
  pool: LiquidityPool,
  orders: PendingSwapOrder[],
  epochHeight: number,
  timestamp: number
): {
  nextPool: LiquidityPool;
  report: BatchClearingReport;
  fills: Array<{ order: PendingSwapOrder; amountOut: number; clearingPrice: number; mevSavedUsd: number }>;
} {
  const rA = pool.reserveA;
  const rB = pool.reserveB;
  const k = rA * rB;
  const midPrice = rB / rA;
  const vktPriceUsd = pool.tokenB === 'vUSD' ? midPrice : midPrice * 94_000;
  const feeRate = pool.feeBps / 10_000;

  let totalInA = 0;
  let totalInB = 0;
  for (const order of orders) {
    if (order.tokenIn === pool.tokenA) totalInA += order.amountIn;
    else totalInB += order.amountIn;
  }

  const netA = totalInA * (1 - feeRate);
  const netB = totalInB * (1 - feeRate);

  const uniformPrice =
    netA > 0 || netB > 0 ? (rB + netB) / (rA + netA) : midPrice;

  const newReserveA = rA + netA - netB / Math.max(1e-12, uniformPrice);
  const newReserveB = rB + netB - netA * uniformPrice;

  // Include accrued LP fees retained in the pool reserves after invariant check
  const invariantBeforeFee = newReserveA * newReserveB;
  const invariantDriftPpm = roundAmount((Math.abs(invariantBeforeFee - k) / Math.max(1e-9, k)) * 1_000_000, 3);

  const feeA = totalInA * feeRate;
  const feeB = totalInB * feeRate;
  const finalReserveA = newReserveA + feeA;
  const finalReserveB = newReserveB + feeB;

  const coincidenceMatchedA = Math.min(netA, netB / Math.max(1e-12, uniformPrice));
  const coincidenceMatchedUsd = roundAmount(coincidenceMatchedA * vktPriceUsd, 2);

  // Compare against worst-case sequential execution (all A before B)
  let seqResA = rA;
  let seqResB = rB;
  let maxSeqSlippage = 0;
  let seqVolumeUsd = 0;

  for (const order of orders) {
    const q = quoteSwap(
      { ...pool, reserveA: seqResA, reserveB: seqResB },
      order.tokenIn,
      order.amountIn
    );
    maxSeqSlippage = Math.max(maxSeqSlippage, q.priceImpactPct);
    const usdVal =
      order.tokenIn === 'VKT'
        ? order.amountIn * vktPriceUsd
        : pool.tokenB === 'vUSD'
        ? order.amountIn
        : order.amountIn * 94_000;
    seqVolumeUsd += usdVal;
    if (order.tokenIn === pool.tokenA) {
      seqResA += order.amountIn * (1 - feeRate);
      seqResB = Math.max(0.0001, seqResB - q.amountOut);
    } else {
      seqResB += order.amountIn * (1 - feeRate);
      seqResA = Math.max(0.0001, seqResA - q.amountOut);
    }
  }

  const batchSlippagePct = roundAmount(
    (Math.abs(uniformPrice - midPrice) / Math.max(1e-9, midPrice)) * 100,
    3
  );
  const mevRate = Math.max(0.0012, Math.max(0, maxSeqSlippage - batchSlippagePct) / 100);
  const mevExtractedSequentialUsd = roundAmount(seqVolumeUsd * Math.min(0.025, mevRate), 2);
  const perOrderMev = orders.length > 0 ? roundAmount(mevExtractedSequentialUsd / orders.length, 2) : 0;

  const fills = orders.map((order) => {
    const netIn = order.amountIn * (1 - feeRate);
    const amountOut =
      order.tokenIn === pool.tokenA ? netIn * uniformPrice : netIn / Math.max(1e-12, uniformPrice);
    return {
      order,
      amountOut: roundAmount(amountOut, 6),
      clearingPrice: roundAmount(uniformPrice, 6),
      mevSavedUsd: perOrderMev,
    };
  });

  const nextPool: LiquidityPool = {
    ...pool,
    reserveA: roundAmount(finalReserveA, 6),
    reserveB: roundAmount(finalReserveB, 6),
    volume24hUsd: roundAmount(pool.volume24hUsd + seqVolumeUsd, 2),
    cumulativeMevSavedUsd: roundAmount(pool.cumulativeMevSavedUsd + mevExtractedSequentialUsd, 2),
    lastClearingPrice: roundAmount(uniformPrice, 6),
  };

  const report: BatchClearingReport = {
    poolId: pool.id,
    epochHeight,
    orderCount: orders.length,
    uniformPrice: roundAmount(uniformPrice, 6),
    totalVolumeA: roundAmount(totalInA, 4),
    totalVolumeB: roundAmount(totalInB, 4),
    coincidenceMatchedUsd,
    invariantDriftPpm,
    sequentialWorstCaseSlippagePct: roundAmount(maxSeqSlippage, 3),
    batchSlippagePct,
    mevExtractedSequentialUsd,
    mevExtractedBatchUsd: 0,
    timestamp,
  };

  return { nextPool, report, fills };
}

export function createGenesisState(now = Date.now()): ChainState {
  const founder = deriveAddress('founder-treasury-genesis');
  const atlas = deriveAddress('atlas-institutional-desk');
  const meridian = deriveAddress('meridian-defi-vault');
  const solis = deriveAddress('solis-settlement-lab');

  const accounts: Record<string, Account> = {
    [founder.address]: {
      address: founder.address,
      label: 'Primary Wallet',
      balances: { VKT: 125_000, vUSD: 85_000, vBTC: 2.4 },
      stakedVkt: 45_000,
      delegations: { 'val-helix': 25_000, 'val-nordic': 20_000 },
      pendingRewards: 148.25,
      nonce: 4,
      publicKeyHex: founder.publicKeyHex,
      createdAt: now - 3600_000,
    },
    [atlas.address]: {
      address: atlas.address,
      label: 'Atlas Settlement',
      balances: { VKT: 320_000, vUSD: 420_000, vBTC: 8.1 },
      stakedVkt: 180_000,
      delegations: { 'val-aether': 180_000 },
      pendingRewards: 620.4,
      nonce: 12,
      publicKeyHex: atlas.publicKeyHex,
      createdAt: now - 7200_000,
    },
    [meridian.address]: {
      address: meridian.address,
      label: 'Meridian Vault',
      balances: { VKT: 210_000, vUSD: 310_000, vBTC: 5.5 },
      stakedVkt: 95_000,
      delegations: { 'val-zurich': 95_000 },
      pendingRewards: 312.1,
      nonce: 9,
      publicKeyHex: meridian.publicKeyHex,
      createdAt: now - 5400_000,
    },
    [solis.address]: {
      address: solis.address,
      label: 'Solis Lab',
      balances: { VKT: 78_500, vUSD: 64_200, vBTC: 1.2 },
      stakedVkt: 30_000,
      delegations: { 'val-tokyo': 30_000 },
      pendingRewards: 94.8,
      nonce: 3,
      publicKeyHex: solis.publicKeyHex,
      createdAt: now - 2400_000,
    },
  };

  const validators: Validator[] = [
    {
      id: 'val-helix',
      name: 'Helix Infrastructure',
      region: 'Frankfurt, DE',
      address: deriveAddress('validator-helix').address,
      commissionPct: 4.5,
      selfStake: 1_200_000,
      delegatedStake: 4_850_000,
      uptimePct: 99.98,
      signedEpochs: 1420,
      active: true,
      joinedAtHeight: 0,
    },
    {
      id: 'val-nordic',
      name: 'Nordic Consensus',
      region: 'Stockholm, SE',
      address: deriveAddress('validator-nordic').address,
      commissionPct: 3.0,
      selfStake: 850_000,
      delegatedStake: 3_420_000,
      uptimePct: 99.95,
      signedEpochs: 1418,
      active: true,
      joinedAtHeight: 0,
    },
    {
      id: 'val-aether',
      name: 'Kestrel Mesh',
      region: 'Virginia, US',
      address: deriveAddress('validator-kestrel').address,
      commissionPct: 5.0,
      selfStake: 2_100_000,
      delegatedStake: 6_120_000,
      uptimePct: 99.99,
      signedEpochs: 1420,
      active: true,
      joinedAtHeight: 0,
    },
    {
      id: 'val-zurich',
      name: 'Limmat Core',
      region: 'Zurich, CH',
      address: deriveAddress('validator-limmat').address,
      commissionPct: 3.5,
      selfStake: 640_000,
      delegatedStake: 2_890_000,
      uptimePct: 99.91,
      signedEpochs: 1415,
      active: true,
      joinedAtHeight: 0,
    },
    {
      id: 'val-tokyo',
      name: 'Kuroshio Node',
      region: 'Tokyo, JP',
      address: deriveAddress('validator-kuroshio').address,
      commissionPct: 4.0,
      selfStake: 920_000,
      delegatedStake: 3_180_000,
      uptimePct: 99.94,
      signedEpochs: 1417,
      active: true,
      joinedAtHeight: 0,
    },
    {
      id: 'val-singapore',
      name: 'Meridian Quorum',
      region: 'Singapore, SG',
      address: deriveAddress('validator-meridian').address,
      commissionPct: 4.2,
      selfStake: 510_000,
      delegatedStake: 1_940_000,
      uptimePct: 99.89,
      signedEpochs: 1412,
      active: true,
      joinedAtHeight: 0,
    },
  ];

  const pools: Record<string, LiquidityPool> = {
    'vkt-vusd': {
      id: 'vkt-vusd',
      pair: 'VKT / vUSD',
      tokenA: 'VKT',
      tokenB: 'vUSD',
      reserveA: 2_500_000,
      reserveB: 10_625_000,
      totalLpShares: 5_153_882,
      feeBps: 10,
      volume24hUsd: 4_820_450,
      cumulativeMevSavedUsd: 28_492.6,
      lastClearingPrice: 4.25,
      userLpShares: {
        [founder.address]: 22_500,
      },
    },
    'vkt-vbtc': {
      id: 'vkt-vbtc',
      pair: 'VKT / vBTC',
      tokenA: 'VKT',
      tokenB: 'vBTC',
      reserveA: 1_200_000,
      reserveB: 54.25,
      totalLpShares: 8_068,
      feeBps: 15,
      volume24hUsd: 1_640_120,
      cumulativeMevSavedUsd: 11_218.4,
      lastClearingPrice: 0.000045,
      userLpShares: {
        [founder.address]: 45,
      },
    },
  };

  const epochs: DagEpoch[] = [];
  const transactions: Transaction[] = [];
  const addresses = [founder.address, atlas.address, meridian.address, solis.address];
  let genesisSeed = sha256('vektor:mainnet:genesis:2026');

  for (let h = 1; h <= 6; h++) {
    const epochTime = now - (6 - h) * 6000;
    const rawTxs: Transaction[] = [];
    const count = 4 + (h % 3) * 2;
    for (let i = 0; i < count; i++) {
      const fromAddr = addresses[(h + i) % addresses.length];
      const toAddr = addresses[(h + i + 1) % addresses.length];
      const type = i % 5 === 0 ? 'swap' : i % 4 === 0 ? 'stake' : 'transfer';
      const amount = type === 'stake' ? 250 + i * 50 : 40 + h * 15 + i * 12.5;
      const fee = estimateFee(DEFAULT_PARAMS, count);
      const burnedFee = roundAmount(fee * DEFAULT_PARAMS.feeBurnRatio, 6);
      const stateKeys =
        type === 'swap'
          ? [`pool:vkt-vusd`]
          : type === 'stake'
          ? [`val:${validators[i % validators.length].id}`, `stake:${h}-${i}`]
          : [`shard:${h}-${i}`, `slot:${fromAddr.slice(-4)}-${i}`];

      const baseTx: Omit<Transaction, 'hash' | 'signature'> = {
        id: `tx-${h}-${i + 1}`,
        type,
        from: fromAddr,
        to: type === 'swap' ? 'pool:vkt-vusd' : toAddr,
        asset: 'VKT',
        amount: roundAmount(amount, 4),
        fee,
        burnedFee,
        nonce: h * 10 + i,
        timestamp: epochTime + i * 40,
        memo: type === 'transfer' ? `Settlement batch #${h}` : undefined,
        stateKeys,
        lane: 0,
        epochHeight: h,
        status: 'finalized',
        metadata:
          type === 'swap'
            ? {
                poolId: 'vkt-vusd',
                tokenOut: 'vUSD',
                amountOut: roundAmount(amount * 4.25, 4),
                clearingPrice: 4.25,
                mevSavedUsd: roundAmount(amount * 0.018, 2),
              }
            : undefined,
      };
      const hash = computeTxHash(baseTx);
      const signature = signPayload(hash, accounts[fromAddr].publicKeyHex);
      rawTxs.push({ ...baseTx, hash, signature });
    }

    const { scheduled, laneUtilization, conflictCount } = scheduleParallelLanes(
      rawTxs,
      DEFAULT_PARAMS.parallelLanes
    );
    const parentHashes =
      epochs.length === 0
        ? [genesisSeed]
        : epochs.slice(-Math.min(2, epochs.length)).map((e) => e.hash);
    const merkleRoot = computeMerkleRoot(scheduled.map((t) => t.hash));
    const verkleStateRoot = sha256(`verkle:${h}:${merkleRoot}:${parentHashes.join(',')}`);
    const epochHash = sha256(`epoch:${h}:${verkleStateRoot}:${epochTime}`);
    const burnedVkt = roundAmount(
      scheduled.reduce((sum, t) => sum + t.burnedFee, 0),
      6
    );
    genesisSeed = epochHash;

    epochs.push({
      height: h,
      hash: epochHash,
      parentHashes,
      merkleRoot,
      verkleStateRoot,
      timestamp: epochTime,
      finalityMs: 365 + (h % 4) * 18,
      proposerId: validators[h % validators.length].id,
      quorumWeightPct: roundAmount(91.2 + (h % 5) * 1.4, 1),
      signerCount: validators.length,
      txIds: scheduled.map((t) => t.id),
      laneUtilization,
      conflictCount,
      burnedVkt,
      issuedVkt: BASE_EPOCH_ISSUANCE_VKT,
      batchCleared: scheduled.some((t) => t.type === 'swap'),
    });

    transactions.unshift(...scheduled);
  }

  const proposals: GovernanceProposal[] = [
    {
      id: 'VIP-012',
      title: 'Expand Parallel Execution Lanes to 12',
      summary:
        'Raises concurrent conflict-free execution capacity by 50% to absorb institutional DeFi settlement bursts without raising the base fee floor.',
      proposer: atlas.address,
      paramKey: 'parallelLanes',
      currentValue: 8,
      proposedValue: 12,
      createdAtHeight: 2,
      votingEndsHeight: 40,
      status: 'active',
      votes: {
        [atlas.address]: {
          choice: 'for',
          weight: calculateVotingPower(accounts[atlas.address].stakedVkt, DEFAULT_PARAMS.votingMode),
          timestamp: now - 1200_000,
        },
        [meridian.address]: {
          choice: 'for',
          weight: calculateVotingPower(accounts[meridian.address].stakedVkt, DEFAULT_PARAMS.votingMode),
          timestamp: now - 900_000,
        },
        'val-aether': {
          choice: 'for',
          weight: calculateVotingPower(2_100_000, DEFAULT_PARAMS.votingMode),
          timestamp: now - 800_000,
        },
      },
      forWeight: roundAmount(
        calculateVotingPower(accounts[atlas.address].stakedVkt, DEFAULT_PARAMS.votingMode) +
          calculateVotingPower(accounts[meridian.address].stakedVkt, DEFAULT_PARAMS.votingMode) +
          calculateVotingPower(2_100_000, DEFAULT_PARAMS.votingMode),
        2
      ),
      againstWeight: 0,
      abstainWeight: 0,
    },
    {
      id: 'VIP-013',
      title: 'Increase Fee Burn Ratio to 85%',
      summary:
        'Shifts Vektor toward net-deflationary issuance during high batch-clearing utilization while preserving predictable validator staking rewards.',
      proposer: solis.address,
      paramKey: 'feeBurnRatio',
      currentValue: 0.7,
      proposedValue: 0.85,
      createdAtHeight: 4,
      votingEndsHeight: 45,
      status: 'active',
      votes: {
        [solis.address]: {
          choice: 'for',
          weight: calculateVotingPower(accounts[solis.address].stakedVkt, DEFAULT_PARAMS.votingMode),
          timestamp: now - 600_000,
        },
      },
      forWeight: calculateVotingPower(accounts[solis.address].stakedVkt, DEFAULT_PARAMS.votingMode),
      againstWeight: 0,
      abstainWeight: 0,
    },
  ];

  const batchReports: BatchClearingReport[] = [
    {
      poolId: 'vkt-vusd',
      epochHeight: 6,
      orderCount: 5,
      uniformPrice: 4.25,
      totalVolumeA: 12_400,
      totalVolumeB: 48_900,
      coincidenceMatchedUsd: 48_900,
      invariantDriftPpm: 0,
      sequentialWorstCaseSlippagePct: 1.48,
      batchSlippagePct: 0.08,
      mevExtractedSequentialUsd: 412.6,
      mevExtractedBatchUsd: 0,
      timestamp: now - 5000,
    },
    {
      poolId: 'vkt-vusd',
      epochHeight: 4,
      orderCount: 4,
      uniformPrice: 4.248,
      totalVolumeA: 8_200,
      totalVolumeB: 31_400,
      coincidenceMatchedUsd: 31_400,
      invariantDriftPpm: 0,
      sequentialWorstCaseSlippagePct: 1.12,
      batchSlippagePct: 0.05,
      mevExtractedSequentialUsd: 268.4,
      mevExtractedBatchUsd: 0,
      timestamp: now - 16000,
    },
  ];

  const initialBurned = roundAmount(
    epochs.reduce((sum, e) => sum + e.burnedVkt, 0),
    6
  );

  return {
    version: 1,
    networkId: 'vektor-mainnet-1',
    params: { ...DEFAULT_PARAMS },
    activeAccountAddress: founder.address,
    accounts,
    validators,
    pools,
    pendingTxs: [],
    pendingSwaps: [],
    epochs,
    transactions,
    proposals,
    batchReports,
    totalSupplyCap: TOTAL_SUPPLY_CAP,
    circulatingSupply: 32_450_000,
    totalBurnedVkt: initialBurned,
    totalIssuedVkt: epochs.length * BASE_EPOCH_ISSUANCE_VKT,
    totalMevSavedUsd: 39_711.0,
    lastEpochAt: now,
  };
}

export function createNewAccount(state: ChainState, label: string, now = Date.now()): EngineResult<Account> {
  const cleanLabel = label.trim();
  if (!cleanLabel) {
    return { ok: false, state, error: 'Account label is required.' };
  }
  const index = Object.keys(state.accounts).length + 1;
  const derived = deriveAddress(`${cleanLabel}:${index}:${now}`);
  if (state.accounts[derived.address]) {
    return { ok: false, state, error: 'Generated address collision, please retry.' };
  }

  const newAcc: Account = {
    address: derived.address,
    label: cleanLabel,
    balances: { VKT: 1000, vUSD: 2500, vBTC: 0.05 },
    stakedVkt: 0,
    delegations: {},
    pendingRewards: 0,
    nonce: 0,
    publicKeyHex: derived.publicKeyHex,
    createdAt: now,
  };

  return {
    ok: true,
    data: newAcc,
    state: {
      ...state,
      activeAccountAddress: newAcc.address,
      accounts: {
        ...state.accounts,
        [newAcc.address]: newAcc,
      },
    },
  };
}

export function submitTransfer(
  state: ChainState,
  input: {
    to: string;
    amount: number;
    asset: 'VKT' | 'vUSD' | 'vBTC';
    memo?: string;
    priorityMultiplier?: number;
    customStateKey?: string;
  },
  now = Date.now()
): EngineResult<Transaction> {
  const sender = state.accounts[state.activeAccountAddress];
  if (!sender) return { ok: false, state, error: 'No active account selected.' };

  const recipient = input.to.trim();
  if (!isValidVktAddress(recipient)) {
    return { ok: false, state, error: 'Enter a valid vkt1 recipient address (36 characters).' };
  }
  if (recipient === sender.address) {
    return { ok: false, state, error: 'Recipient address cannot match the sender address.' };
  }
  if (!Number.isFinite(input.amount) || input.amount <= 0) {
    return { ok: false, state, error: 'Amount must be greater than zero.' };
  }

  const fee = estimateFee(state.params, state.pendingTxs.length, input.priorityMultiplier ?? 1);
  const burnedFee = roundAmount(fee * state.params.feeBurnRatio, 6);
  const requiredVkt = input.asset === 'VKT' ? input.amount + fee : fee;

  if (sender.balances.VKT < requiredVkt) {
    return {
      ok: false,
      state,
      error: `Insufficient VKT balance (need ${roundAmount(requiredVkt, 4)} VKT including fee).`,
    };
  }
  if (sender.balances[input.asset] < input.amount) {
    return {
      ok: false,
      state,
      error: `Insufficient ${input.asset} balance.`,
    };
  }

  const nextHeight = (state.epochs[state.epochs.length - 1]?.height ?? 0) + 1;
  const stateKeys = input.customStateKey?.trim()
    ? [`acct:${sender.address}`, `acct:${recipient}`, `key:${input.customStateKey.trim()}`]
    : [`acct:${sender.address}`, `acct:${recipient}`];

  const baseTx: Omit<Transaction, 'hash' | 'signature'> = {
    id: `tx-${nextHeight}-${Date.now().toString(36).slice(-4)}-${sender.nonce + 1}`,
    type: 'transfer',
    from: sender.address,
    to: recipient,
    asset: input.asset,
    amount: roundAmount(input.amount, 6),
    fee,
    burnedFee,
    nonce: sender.nonce + 1,
    timestamp: now,
    memo: input.memo?.trim() || undefined,
    stateKeys,
    lane: 0,
    epochHeight: nextHeight,
    status: 'pending',
  };

  const hash = computeTxHash(baseTx);
  const signature = signPayload(hash, sender.publicKeyHex);
  const tx: Transaction = { ...baseTx, hash, signature };

  const updatedSender: Account = {
    ...sender,
    nonce: sender.nonce + 1,
    balances: {
      ...sender.balances,
      VKT: roundAmount(sender.balances.VKT - requiredVkt, 6),
      [input.asset]:
        input.asset === 'VKT'
          ? roundAmount(sender.balances.VKT - requiredVkt, 6)
          : roundAmount(sender.balances[input.asset] - input.amount, 6),
    },
  };

  const existingRecipient = state.accounts[recipient];
  const updatedAccounts: Record<string, Account> = {
    ...state.accounts,
    [sender.address]: updatedSender,
  };

  if (existingRecipient) {
    updatedAccounts[recipient] = {
      ...existingRecipient,
      balances: {
        ...existingRecipient.balances,
        [input.asset]: roundAmount(existingRecipient.balances[input.asset] + input.amount, 6),
      },
    };
  } else {
    updatedAccounts[recipient] = {
      address: recipient,
      label: `External ${recipient.slice(4, 9)}`,
      balances: {
        VKT: input.asset === 'VKT' ? roundAmount(input.amount, 6) : 0,
        vUSD: input.asset === 'vUSD' ? roundAmount(input.amount, 6) : 0,
        vBTC: input.asset === 'vBTC' ? roundAmount(input.amount, 6) : 0,
      },
      stakedVkt: 0,
      delegations: {},
      pendingRewards: 0,
      nonce: 0,
      publicKeyHex: sha256(`external:${recipient}`),
      createdAt: now,
    };
  }

  return {
    ok: true,
    data: tx,
    state: {
      ...state,
      accounts: updatedAccounts,
      pendingTxs: [...state.pendingTxs, tx],
    },
  };
}

export function submitSwapOrder(
  state: ChainState,
  input: {
    poolId: string;
    tokenIn: 'VKT' | 'vUSD' | 'vBTC';
    amountIn: number;
    slippagePct?: number;
  },
  now = Date.now()
): EngineResult<Transaction> {
  const pool = state.pools[input.poolId];
  if (!pool) return { ok: false, state, error: 'Liquidity pool not found.' };
  const sender = state.accounts[state.activeAccountAddress];
  if (!sender) return { ok: false, state, error: 'No active account selected.' };
  if (!Number.isFinite(input.amountIn) || input.amountIn <= 0) {
    return { ok: false, state, error: 'Swap amount must be greater than zero.' };
  }

  const fee = estimateFee(state.params, state.pendingTxs.length);
  const requiredVkt = input.tokenIn === 'VKT' ? input.amountIn + fee : fee;
  if (sender.balances.VKT < requiredVkt) {
    return { ok: false, state, error: 'Insufficient VKT balance to cover swap and network fee.' };
  }
  if (sender.balances[input.tokenIn] < input.amountIn) {
    return { ok: false, state, error: `Insufficient ${input.tokenIn} balance.` };
  }

  const quote = quoteSwap(pool, input.tokenIn, input.amountIn);
  const slippageLimit = input.slippagePct ?? 1;
  const minAmountOut = roundAmount(quote.amountOut * (1 - slippageLimit / 100), 6);

  const order: PendingSwapOrder = {
    id: `ord-${now.toString(36)}-${state.pendingSwaps.length + 1}`,
    poolId: pool.id,
    trader: sender.address,
    tokenIn: input.tokenIn,
    tokenOut: quote.tokenOut,
    amountIn: roundAmount(input.amountIn, 6),
    minAmountOut,
    submittedAt: now,
  };

  const nextHeight = (state.epochs[state.epochs.length - 1]?.height ?? 0) + 1;
  const burnedFee = roundAmount(fee * state.params.feeBurnRatio, 6);
  const batchResult = computeUniformBatchClearing(
    pool,
    [...state.pendingSwaps.filter((o) => o.poolId === pool.id), order],
    nextHeight,
    now
  );
  const fill = batchResult.fills.find((f) => f.order.id === order.id)!;

  // Enforce strict user slippage protection before committing state
  if (fill.amountOut < minAmountOut) {
    return {
      ok: false,
      state,
      error: `Swap reverted by slippage guard: clearing output ${fill.amountOut} ${quote.tokenOut} is below minimum ${minAmountOut} ${quote.tokenOut}.`,
    };
  }

  const baseTx: Omit<Transaction, 'hash' | 'signature'> = {
    id: `tx-swap-${nextHeight}-${sender.nonce + 1}-${now.toString(36).slice(-3)}`,
    type: 'swap',
    from: sender.address,
    to: `pool:${pool.id}`,
    asset: input.tokenIn,
    amount: roundAmount(input.amountIn, 6),
    fee,
    burnedFee,
    nonce: sender.nonce + 1,
    timestamp: now,
    memo: `Batch clear ${pool.pair} @ ${fill.clearingPrice}`,
    stateKeys: [`acct:${sender.address}`, `pool:${pool.id}`],
    lane: 0,
    epochHeight: nextHeight,
    status: 'pending',
    metadata: {
      poolId: pool.id,
      tokenOut: quote.tokenOut,
      amountOut: fill.amountOut,
      clearingPrice: fill.clearingPrice,
      mevSavedUsd: fill.mevSavedUsd,
    },
  };

  const hash = computeTxHash(baseTx);
  const signature = signPayload(hash, sender.publicKeyHex);
  const tx: Transaction = { ...baseTx, hash, signature };

  const updatedBalances = { ...sender.balances };
  updatedBalances.VKT = roundAmount(updatedBalances.VKT - fee, 6);
  updatedBalances[input.tokenIn] = roundAmount(updatedBalances[input.tokenIn] - input.amountIn, 6);
  updatedBalances[quote.tokenOut] = roundAmount(updatedBalances[quote.tokenOut] + fill.amountOut, 6);

  return {
    ok: true,
    data: tx,
    state: {
      ...state,
      accounts: {
        ...state.accounts,
        [sender.address]: {
          ...sender,
          nonce: sender.nonce + 1,
          balances: updatedBalances,
        },
      },
      pools: {
        ...state.pools,
        [pool.id]: batchResult.nextPool,
      },
      pendingSwaps: state.pendingSwaps.filter((o) => o.poolId !== pool.id),
      batchReports: [batchResult.report, ...state.batchReports].slice(0, 20),
      totalMevSavedUsd: roundAmount(state.totalMevSavedUsd + fill.mevSavedUsd, 2),
      pendingTxs: [...state.pendingTxs, tx],
    },
  };
}

export function addPoolLiquidity(
  state: ChainState,
  poolId: string,
  amountA: number,
  now = Date.now()
): EngineResult<LiquidityPool> {
  const pool = state.pools[poolId];
  if (!pool) return { ok: false, state, error: 'Pool not found.' };
  const sender = state.accounts[state.activeAccountAddress];
  if (!sender) return { ok: false, state, error: 'No active account selected.' };
  if (!Number.isFinite(amountA) || amountA <= 0) {
    return { ok: false, state, error: 'Deposit amount must be greater than zero.' };
  }

  const ratio = pool.reserveB / pool.reserveA;
  const amountB = roundAmount(amountA * ratio, 6);
  const fee = estimateFee(state.params, state.pendingTxs.length);

  if (sender.balances.VKT < amountA + fee) {
    return { ok: false, state, error: 'Insufficient VKT balance for deposit and fee.' };
  }
  if (sender.balances[pool.tokenB] < amountB) {
    return {
      ok: false,
      state,
      error: `Insufficient ${pool.tokenB} balance (need ${amountB} ${pool.tokenB}).`,
    };
  }

  const mintedShares = roundAmount((amountA / pool.reserveA) * pool.totalLpShares, 4);
  const updatedPool: LiquidityPool = {
    ...pool,
    reserveA: roundAmount(pool.reserveA + amountA, 6),
    reserveB: roundAmount(pool.reserveB + amountB, 6),
    totalLpShares: roundAmount(pool.totalLpShares + mintedShares, 4),
    userLpShares: {
      ...pool.userLpShares,
      [sender.address]: roundAmount((pool.userLpShares[sender.address] ?? 0) + mintedShares, 4),
    },
  };

  const nextHeight = (state.epochs[state.epochs.length - 1]?.height ?? 0) + 1;
  const baseTx: Omit<Transaction, 'hash' | 'signature'> = {
    id: `tx-lp-${nextHeight}-${sender.nonce + 1}-${now.toString(36).slice(-3)}`,
    type: 'liquidity',
    from: sender.address,
    to: `pool:${pool.id}`,
    asset: 'VKT',
    amount: roundAmount(amountA, 6),
    fee,
    burnedFee: roundAmount(fee * state.params.feeBurnRatio, 6),
    nonce: sender.nonce + 1,
    timestamp: now,
    memo: `Add liquidity +${amountB} ${pool.tokenB}`,
    stateKeys: [`acct:${sender.address}`, `pool:${pool.id}`],
    lane: 0,
    epochHeight: nextHeight,
    status: 'pending',
    metadata: { poolId: pool.id },
  };
  const hash = computeTxHash(baseTx);
  const tx: Transaction = {
    ...baseTx,
    hash,
    signature: signPayload(hash, sender.publicKeyHex),
  };

  return {
    ok: true,
    data: updatedPool,
    state: {
      ...state,
      accounts: {
        ...state.accounts,
        [sender.address]: {
          ...sender,
          nonce: sender.nonce + 1,
          balances: {
            ...sender.balances,
            VKT: roundAmount(sender.balances.VKT - amountA - fee, 6),
            [pool.tokenB]: roundAmount(sender.balances[pool.tokenB] - amountB, 6),
          },
        },
      },
      pools: { ...state.pools, [pool.id]: updatedPool },
      pendingTxs: [...state.pendingTxs, tx],
    },
  };
}

export function removePoolLiquidity(
  state: ChainState,
  poolId: string,
  lpShares: number,
  now = Date.now()
): EngineResult<{ amountA: number; amountB: number }> {
  const pool = state.pools[poolId];
  if (!pool) return { ok: false, state, error: 'Pool not found.' };
  const sender = state.accounts[state.activeAccountAddress];
  if (!sender) return { ok: false, state, error: 'No active account selected.' };
  const ownedShares = pool.userLpShares[sender.address] ?? 0;
  if (!Number.isFinite(lpShares) || lpShares <= 0) {
    return { ok: false, state, error: 'LP shares to withdraw must be greater than zero.' };
  }
  if (lpShares > ownedShares) {
    return { ok: false, state, error: `Insufficient LP shares (owned: ${ownedShares.toLocaleString()} LP).` };
  }

  const fee = estimateFee(state.params, state.pendingTxs.length);
  if (sender.balances.VKT < fee) {
    return { ok: false, state, error: 'Insufficient VKT balance for transaction fee.' };
  }

  const shareRatio = lpShares / Math.max(1e-9, pool.totalLpShares);
  const amountA = roundAmount(pool.reserveA * shareRatio, 6);
  const amountB = roundAmount(pool.reserveB * shareRatio, 6);

  const updatedPool: LiquidityPool = {
    ...pool,
    reserveA: roundAmount(Math.max(0.0001, pool.reserveA - amountA), 6),
    reserveB: roundAmount(Math.max(0.0001, pool.reserveB - amountB), 6),
    totalLpShares: roundAmount(Math.max(0, pool.totalLpShares - lpShares), 4),
    userLpShares: {
      ...pool.userLpShares,
      [sender.address]: roundAmount(Math.max(0, ownedShares - lpShares), 4),
    },
  };

  const nextHeight = (state.epochs[state.epochs.length - 1]?.height ?? 0) + 1;
  const baseTx: Omit<Transaction, 'hash' | 'signature'> = {
    id: `tx-lp-rm-${nextHeight}-${sender.nonce + 1}-${now.toString(36).slice(-3)}`,
    type: 'liquidity',
    from: `pool:${pool.id}`,
    to: sender.address,
    asset: 'VKT',
    amount: amountA,
    fee,
    burnedFee: roundAmount(fee * state.params.feeBurnRatio, 6),
    nonce: sender.nonce + 1,
    timestamp: now,
    memo: `Remove ${lpShares} LP (+${amountB} ${pool.tokenB})`,
    stateKeys: [`acct:${sender.address}`, `pool:${pool.id}`],
    lane: 0,
    epochHeight: nextHeight,
    status: 'pending',
    metadata: { poolId: pool.id },
  };
  const hash = computeTxHash(baseTx);
  const tx: Transaction = { ...baseTx, hash, signature: signPayload(hash, sender.publicKeyHex) };

  return {
    ok: true,
    data: { amountA, amountB },
    state: {
      ...state,
      accounts: {
        ...state.accounts,
        [sender.address]: {
          ...sender,
          nonce: sender.nonce + 1,
          balances: {
            ...sender.balances,
            VKT: roundAmount(sender.balances.VKT + amountA - fee, 6),
            [pool.tokenB]: roundAmount(sender.balances[pool.tokenB] + amountB, 6),
          },
        },
      },
      pools: { ...state.pools, [pool.id]: updatedPool },
      pendingTxs: [...state.pendingTxs, tx],
    },
  };
}

export function stakeToValidator(
  state: ChainState,
  validatorId: string,
  amount: number,
  now = Date.now()
): EngineResult<Transaction> {
  const sender = state.accounts[state.activeAccountAddress];
  const validator = state.validators.find((v) => v.id === validatorId);
  if (!sender || !validator) return { ok: false, state, error: 'Account or validator not found.' };
  if (!Number.isFinite(amount) || amount <= 0) {
    return { ok: false, state, error: 'Stake amount must be greater than zero.' };
  }

  const fee = estimateFee(state.params, state.pendingTxs.length);
  if (sender.balances.VKT < amount + fee) {
    return { ok: false, state, error: 'Insufficient VKT balance to stake.' };
  }

  const nextHeight = (state.epochs[state.epochs.length - 1]?.height ?? 0) + 1;
  const baseTx: Omit<Transaction, 'hash' | 'signature'> = {
    id: `tx-stk-${nextHeight}-${sender.nonce + 1}-${now.toString(36).slice(-3)}`,
    type: 'stake',
    from: sender.address,
    to: validator.address,
    asset: 'VKT',
    amount: roundAmount(amount, 4),
    fee,
    burnedFee: roundAmount(fee * state.params.feeBurnRatio, 6),
    nonce: sender.nonce + 1,
    timestamp: now,
    memo: `Delegate to ${validator.name}`,
    stateKeys: [`acct:${sender.address}`, `val:${validator.id}`],
    lane: 0,
    epochHeight: nextHeight,
    status: 'pending',
    metadata: { validatorId: validator.id },
  };
  const hash = computeTxHash(baseTx);
  const tx: Transaction = {
    ...baseTx,
    hash,
    signature: signPayload(hash, sender.publicKeyHex),
  };

  return {
    ok: true,
    data: tx,
    state: {
      ...state,
      accounts: {
        ...state.accounts,
        [sender.address]: {
          ...sender,
          nonce: sender.nonce + 1,
          balances: { ...sender.balances, VKT: roundAmount(sender.balances.VKT - amount - fee, 6) },
          stakedVkt: roundAmount(sender.stakedVkt + amount, 4),
          delegations: {
            ...sender.delegations,
            [validatorId]: roundAmount((sender.delegations[validatorId] ?? 0) + amount, 4),
          },
        },
      },
      validators: state.validators.map((v) =>
        v.id === validatorId ? { ...v, delegatedStake: roundAmount(v.delegatedStake + amount, 4) } : v
      ),
      pendingTxs: [...state.pendingTxs, tx],
    },
  };
}

export function unstakeFromValidator(
  state: ChainState,
  validatorId: string,
  amount: number,
  now = Date.now()
): EngineResult<Transaction> {
  const sender = state.accounts[state.activeAccountAddress];
  const validator = state.validators.find((v) => v.id === validatorId);
  if (!sender || !validator) return { ok: false, state, error: 'Account or validator not found.' };
  const currentDelegation = sender.delegations[validatorId] ?? 0;
  if (!Number.isFinite(amount) || amount <= 0) {
    return { ok: false, state, error: 'Unstake amount must be greater than zero.' };
  }
  if (amount > currentDelegation) {
    return { ok: false, state, error: `Cannot unstake more than delegated (${currentDelegation} VKT).` };
  }

  const fee = estimateFee(state.params, state.pendingTxs.length);
  if (sender.balances.VKT < fee) {
    return { ok: false, state, error: 'Insufficient VKT balance for transaction fee.' };
  }

  const nextHeight = (state.epochs[state.epochs.length - 1]?.height ?? 0) + 1;
  const baseTx: Omit<Transaction, 'hash' | 'signature'> = {
    id: `tx-ustk-${nextHeight}-${sender.nonce + 1}-${now.toString(36).slice(-3)}`,
    type: 'unstake',
    from: sender.address,
    to: validator.address,
    asset: 'VKT',
    amount: roundAmount(amount, 4),
    fee,
    burnedFee: roundAmount(fee * state.params.feeBurnRatio, 6),
    nonce: sender.nonce + 1,
    timestamp: now,
    memo: `Undelegate from ${validator.name}`,
    stateKeys: [`acct:${sender.address}`, `val:${validator.id}`],
    lane: 0,
    epochHeight: nextHeight,
    status: 'pending',
    metadata: { validatorId: validator.id },
  };
  const hash = computeTxHash(baseTx);
  const tx: Transaction = {
    ...baseTx,
    hash,
    signature: signPayload(hash, sender.publicKeyHex),
  };

  return {
    ok: true,
    data: tx,
    state: {
      ...state,
      accounts: {
        ...state.accounts,
        [sender.address]: {
          ...sender,
          nonce: sender.nonce + 1,
          balances: { ...sender.balances, VKT: roundAmount(sender.balances.VKT + amount - fee, 6) },
          stakedVkt: roundAmount(Math.max(0, sender.stakedVkt - amount), 4),
          delegations: {
            ...sender.delegations,
            [validatorId]: roundAmount(Math.max(0, currentDelegation - amount), 4),
          },
        },
      },
      validators: state.validators.map((v) =>
        v.id === validatorId
          ? { ...v, delegatedStake: roundAmount(Math.max(0, v.delegatedStake - amount), 4) }
          : v
      ),
      pendingTxs: [...state.pendingTxs, tx],
    },
  };
}

export function claimRewards(state: ChainState, now = Date.now()): EngineResult<Transaction> {
  const sender = state.accounts[state.activeAccountAddress];
  if (!sender) return { ok: false, state, error: 'No active account selected.' };
  if (sender.pendingRewards <= 0) {
    return { ok: false, state, error: 'No pending staking rewards available to claim.' };
  }

  const reward = roundAmount(sender.pendingRewards, 4);
  const nextHeight = (state.epochs[state.epochs.length - 1]?.height ?? 0) + 1;
  const baseTx: Omit<Transaction, 'hash' | 'signature'> = {
    id: `tx-clm-${nextHeight}-${sender.nonce + 1}-${now.toString(36).slice(-3)}`,
    type: 'claim',
    from: 'protocol:treasury',
    to: sender.address,
    asset: 'VKT',
    amount: reward,
    fee: 0,
    burnedFee: 0,
    nonce: sender.nonce + 1,
    timestamp: now,
    memo: 'Staking reward distribution',
    stateKeys: [`acct:${sender.address}`, `protocol:rewards`],
    lane: 0,
    epochHeight: nextHeight,
    status: 'pending',
  };
  const hash = computeTxHash(baseTx);
  const tx: Transaction = { ...baseTx, hash, signature: signPayload(hash, sender.publicKeyHex) };

  return {
    ok: true,
    data: tx,
    state: {
      ...state,
      accounts: {
        ...state.accounts,
        [sender.address]: {
          ...sender,
          nonce: sender.nonce + 1,
          balances: { ...sender.balances, VKT: roundAmount(sender.balances.VKT + reward, 6) },
          pendingRewards: 0,
        },
      },
      pendingTxs: [...state.pendingTxs, tx],
    },
  };
}

export function registerValidator(
  state: ChainState,
  input: { name: string; region: string; commissionPct: number; selfStake: number },
  now = Date.now()
): EngineResult<Validator> {
  const sender = state.accounts[state.activeAccountAddress];
  if (!sender) return { ok: false, state, error: 'No active account selected.' };
  const name = input.name.trim();
  const region = input.region.trim();
  if (!name || !region) {
    return { ok: false, state, error: 'Validator name and region are required.' };
  }
  if (!Number.isFinite(input.commissionPct) || input.commissionPct < 0 || input.commissionPct > 25) {
    return { ok: false, state, error: 'Commission must be between 0% and 25%.' };
  }
  if (!Number.isFinite(input.selfStake) || input.selfStake < 1000) {
    return { ok: false, state, error: 'Minimum self-stake to register a validator is 1,000 VKT.' };
  }
  const fee = estimateFee(state.params, state.pendingTxs.length);
  if (sender.balances.VKT < input.selfStake + fee) {
    return {
      ok: false,
      state,
      error: `Insufficient VKT balance (need ${roundAmount(input.selfStake + fee, 4)} VKT including fee).`,
    };
  }

  const nextHeight = (state.epochs[state.epochs.length - 1]?.height ?? 0) + 1;
  const valId = `val-${name.toLowerCase().replace(/[^a-z0-9]+/g, '-')}-${now.toString(36).slice(-3)}`;
  const validator: Validator = {
    id: valId,
    name,
    region,
    address: deriveAddress(`validator:${valId}`).address,
    commissionPct: roundAmount(input.commissionPct, 2),
    selfStake: roundAmount(input.selfStake, 4),
    delegatedStake: 0,
    uptimePct: 100,
    signedEpochs: 0,
    active: true,
    joinedAtHeight: nextHeight,
  };

  const baseTx: Omit<Transaction, 'hash' | 'signature'> = {
    id: `tx-val-${nextHeight}-${now.toString(36).slice(-4)}`,
    type: 'register_validator',
    from: sender.address,
    to: validator.address,
    asset: 'VKT',
    amount: validator.selfStake,
    fee,
    burnedFee: roundAmount(fee * state.params.feeBurnRatio, 6),
    nonce: sender.nonce + 1,
    timestamp: now,
    memo: `Register validator ${name}`,
    stateKeys: [`acct:${sender.address}`, `val:${valId}`],
    lane: 0,
    epochHeight: nextHeight,
    status: 'pending',
    metadata: { validatorId: valId },
  };
  const hash = computeTxHash(baseTx);
  const tx: Transaction = { ...baseTx, hash, signature: signPayload(hash, sender.publicKeyHex) };

  // Keep validator selfStake disjoint from account.stakedVkt so governance VP is never double-counted.
  return {
    ok: true,
    data: validator,
    state: {
      ...state,
      accounts: {
        ...state.accounts,
        [sender.address]: {
          ...sender,
          nonce: sender.nonce + 1,
          balances: {
            ...sender.balances,
            VKT: roundAmount(sender.balances.VKT - input.selfStake - fee, 6),
          },
        },
      },
      validators: [...state.validators, validator],
      pendingTxs: [...state.pendingTxs, tx],
    },
  };
}

export function createGovernanceProposal(
  state: ChainState,
  input: {
    title: string;
    summary: string;
    paramKey: ProposalParamKey;
    proposedValue: number | string;
  },
  now = Date.now()
): EngineResult<GovernanceProposal> {
  const proposer = state.accounts[state.activeAccountAddress];
  if (!proposer) return { ok: false, state, error: 'No active account selected.' };
  const title = input.title.trim();
  const summary = input.summary.trim();
  if (!title || title.length < 6) {
    return { ok: false, state, error: 'Proposal title must be at least 6 characters.' };
  }
  if (!summary || summary.length < 12) {
    return { ok: false, state, error: 'Proposal summary must explain the expected protocol effect.' };
  }

  let validatedValue: number | string = input.proposedValue;
  if (input.paramKey === 'votingMode') {
    if (input.proposedValue !== 'linear' && input.proposedValue !== 'quadratic') {
      return { ok: false, state, error: 'Voting mode must be linear or quadratic.' };
    }
  } else {
    const bounds = PARAM_BOUNDS[input.paramKey];
    const num = Number(input.proposedValue);
    if (!Number.isFinite(num) || num < bounds.min || num > bounds.max) {
      return {
        ok: false,
        state,
        error: `${bounds.label} must be between ${bounds.min} and ${bounds.max} ${bounds.unit}.`,
      };
    }
    validatedValue = num;
  }

  const nextHeight = (state.epochs[state.epochs.length - 1]?.height ?? 0) + 1;
  const id = `VIP-${String(12 + state.proposals.length + 1).padStart(3, '0')}`;
  const proposal: GovernanceProposal = {
    id,
    title,
    summary,
    proposer: proposer.address,
    paramKey: input.paramKey,
    currentValue: state.params[input.paramKey],
    proposedValue: validatedValue,
    createdAtHeight: nextHeight,
    votingEndsHeight: nextHeight + 35,
    status: 'active',
    votes: {},
    forWeight: 0,
    againstWeight: 0,
    abstainWeight: 0,
  };

  const fee = estimateFee(state.params, state.pendingTxs.length);
  if (proposer.balances.VKT < fee) {
    return {
      ok: false,
      state,
      error: `Insufficient VKT balance to pay governance proposal fee (${fee} VKT).`,
    };
  }
  const baseTx: Omit<Transaction, 'hash' | 'signature'> = {
    id: `tx-gov-${nextHeight}-${id}`,
    type: 'governance',
    from: proposer.address,
    to: 'protocol:governance',
    asset: 'VKT',
    amount: 0,
    fee,
    burnedFee: roundAmount(fee * state.params.feeBurnRatio, 6),
    nonce: proposer.nonce + 1,
    timestamp: now,
    memo: `Propose ${id}: ${title}`,
    stateKeys: [`acct:${proposer.address}`, `gov:${id}`],
    lane: 0,
    epochHeight: nextHeight,
    status: 'pending',
    metadata: { proposalId: id },
  };
  const hash = computeTxHash(baseTx);
  const tx: Transaction = { ...baseTx, hash, signature: signPayload(hash, proposer.publicKeyHex) };

  return {
    ok: true,
    data: proposal,
    state: {
      ...state,
      accounts: {
        ...state.accounts,
        [proposer.address]: {
          ...proposer,
          nonce: proposer.nonce + 1,
          balances: {
            ...proposer.balances,
            VKT: roundAmount(proposer.balances.VKT - fee, 6),
          },
        },
      },
      proposals: [proposal, ...state.proposals],
      pendingTxs: [...state.pendingTxs, tx],
    },
  };
}

function tallyVotes(votes: GovernanceProposal['votes']) {
  let forWeight = 0;
  let againstWeight = 0;
  let abstainWeight = 0;
  for (const v of Object.values(votes)) {
    if (v.choice === 'for') forWeight += v.weight;
    else if (v.choice === 'against') againstWeight += v.weight;
    else abstainWeight += v.weight;
  }
  return {
    forWeight: roundAmount(forWeight, 2),
    againstWeight: roundAmount(againstWeight, 2),
    abstainWeight: roundAmount(abstainWeight, 2),
  };
}

export function castGovernanceVote(
  state: ChainState,
  proposalId: string,
  choice: 'for' | 'against' | 'abstain',
  now = Date.now()
): EngineResult<GovernanceProposal> {
  const voter = state.accounts[state.activeAccountAddress];
  const proposal = state.proposals.find((p) => p.id === proposalId);
  if (!voter || !proposal) return { ok: false, state, error: 'Proposal or account not found.' };
  if (proposal.status !== 'active') {
    return { ok: false, state, error: 'Voting is closed for this proposal.' };
  }

  const weight = getAccountVotingPower(voter, state.params.votingMode);
  if (weight <= 0) {
    return { ok: false, state, error: 'Stake VKT in Staking & Validators to gain voting power.' };
  }

  const nextVotes = {
    ...proposal.votes,
    [voter.address]: { choice, weight, timestamp: now },
  };
  const totals = tallyVotes(nextVotes);
  const updatedProposal: GovernanceProposal = {
    ...proposal,
    votes: nextVotes,
    ...totals,
  };

  const nextHeight = (state.epochs[state.epochs.length - 1]?.height ?? 0) + 1;
  const baseTx: Omit<Transaction, 'hash' | 'signature'> = {
    id: `tx-vote-${nextHeight}-${proposalId}-${now.toString(36).slice(-3)}`,
    type: 'governance',
    from: voter.address,
    to: 'protocol:governance',
    asset: 'VKT',
    amount: 0,
    fee: 0,
    burnedFee: 0,
    nonce: voter.nonce + 1,
    timestamp: now,
    memo: `Vote ${choice.toUpperCase()} on ${proposalId} (${weight} VP)`,
    stateKeys: [`acct:${voter.address}`, `gov:${proposalId}`],
    lane: 0,
    epochHeight: nextHeight,
    status: 'pending',
    metadata: { proposalId, voteChoice: choice },
  };
  const hash = computeTxHash(baseTx);
  const tx: Transaction = { ...baseTx, hash, signature: signPayload(hash, proposerPkFallback(voter)) };

  return {
    ok: true,
    data: updatedProposal,
    state: {
      ...state,
      accounts: {
        ...state.accounts,
        [voter.address]: { ...voter, nonce: voter.nonce + 1 },
      },
      proposals: state.proposals.map((p) => (p.id === proposalId ? updatedProposal : p)),
      pendingTxs: [...state.pendingTxs, tx],
    },
  };
}

function proposerPkFallback(acc: Account): string {
  return acc.publicKeyHex;
}

export function simulateCommitteeVotes(
  state: ChainState,
  proposalId: string,
  now = Date.now()
): EngineResult<GovernanceProposal> {
  const proposal = state.proposals.find((p) => p.id === proposalId);
  if (!proposal) return { ok: false, state, error: 'Proposal not found.' };
  if (proposal.status !== 'active') {
    return { ok: false, state, error: 'Committee voting is already closed on this proposal.' };
  }

  const nextVotes = { ...proposal.votes };
  state.validators.forEach((val, idx) => {
    if (!val.active || nextVotes[val.id]) return;
    const weight = calculateVotingPower(val.selfStake, state.params.votingMode);
    // Deterministic realistic consensus distribution
    const choice: 'for' | 'against' | 'abstain' =
      idx % 4 === 3 ? 'against' : idx === 5 ? 'abstain' : 'for';
    nextVotes[val.id] = { choice, weight, timestamp: now + idx };
  });

  const totals = tallyVotes(nextVotes);
  const updatedProposal: GovernanceProposal = {
    ...proposal,
    votes: nextVotes,
    ...totals,
  };

  return {
    ok: true,
    data: updatedProposal,
    state: {
      ...state,
      proposals: state.proposals.map((p) => (p.id === proposalId ? updatedProposal : p)),
    },
  };
}

export function executeGovernanceProposal(
  state: ChainState,
  proposalId: string
): EngineResult<ProtocolParams> {
  const proposal = state.proposals.find((p) => p.id === proposalId);
  if (!proposal) return { ok: false, state, error: 'Proposal not found.' };
  if (proposal.status === 'executed') {
    return { ok: false, state, error: 'Proposal has already been executed.' };
  }

  const totalVp = getTotalNetworkVotingPower(state);
  const totalCast = proposal.forWeight + proposal.againstWeight + proposal.abstainWeight;
  const participationPct = (totalCast / totalVp) * 100;

  if (participationPct < state.params.quorumThresholdPct) {
    return {
      ok: false,
      state,
      error: `Quorum not met (${roundAmount(participationPct, 1)}% of required ${state.params.quorumThresholdPct}%). Request validator votes or gather more stake participation first.`,
    };
  }
  if (proposal.forWeight <= proposal.againstWeight) {
    return { ok: false, state, error: 'Proposal needs more For voting power than Against to execute.' };
  }

  const nextParams: ProtocolParams = {
    ...state.params,
    [proposal.paramKey]: proposal.proposedValue,
  } as ProtocolParams;

  // Re-weight active proposals when votingMode changes between linear and quadratic
  const updatedProposals = state.proposals.map((p) => {
    if (p.id === proposalId) {
      return { ...p, status: 'executed' as const };
    }
    if (proposal.paramKey === 'votingMode' && p.status === 'active') {
      const reweightedVotes: GovernanceProposal['votes'] = {};
      for (const [voterId, vote] of Object.entries(p.votes)) {
        const acc = state.accounts[voterId];
        const val = state.validators.find((v) => v.id === voterId);
        const stake = acc ? acc.stakedVkt : val ? val.selfStake : 0;
        reweightedVotes[voterId] = {
          ...vote,
          weight: calculateVotingPower(stake, nextParams.votingMode),
        };
      }
      return { ...p, votes: reweightedVotes, ...tallyVotes(reweightedVotes) };
    }
    return p;
  });

  return {
    ok: true,
    data: nextParams,
    state: {
      ...state,
      params: nextParams,
      proposals: updatedProposals,
    },
  };
}

export function createParallelBurst(state: ChainState, count = 25, now = Date.now()): ChainState {
  const addresses = Object.keys(state.accounts);
  const nextHeight = (state.epochs[state.epochs.length - 1]?.height ?? 0) + 1;
  const burstTxs: Transaction[] = [];

  for (let i = 0; i < count; i++) {
    const senderAddr = addresses[i % addresses.length];
    const sender = state.accounts[senderAddr];
    const fee = estimateFee(state.params, state.pendingTxs.length + i);
    const shardId = `shard-${i + 1}`;
    const baseTx: Omit<Transaction, 'hash' | 'signature'> = {
      id: `tx-par-${nextHeight}-${i + 1}-${now.toString(36).slice(-3)}`,
      type: 'transfer',
      from: senderAddr,
      to: deriveAddress(`recipient-shard-${nextHeight}-${i}`).address,
      asset: 'VKT',
      amount: roundAmount(5 + (i % 9) * 3.5, 2),
      fee,
      burnedFee: roundAmount(fee * state.params.feeBurnRatio, 6),
      nonce: sender.nonce + i + 1,
      timestamp: now + i,
      memo: `Disjoint lane transfer ${i + 1}`,
      stateKeys: [`shard:${shardId}`, `acct-slot:${i}`],
      lane: 0,
      epochHeight: nextHeight,
      status: 'pending',
    };
    const hash = computeTxHash(baseTx);
    burstTxs.push({ ...baseTx, hash, signature: signPayload(hash, sender.publicKeyHex) });
  }

  return {
    ...state,
    pendingTxs: [...state.pendingTxs, ...burstTxs],
  };
}

export function createContendedBurst(state: ChainState, count = 16, now = Date.now()): ChainState {
  const addresses = Object.keys(state.accounts);
  const nextHeight = (state.epochs[state.epochs.length - 1]?.height ?? 0) + 1;
  const burstTxs: Transaction[] = [];

  for (let i = 0; i < count; i++) {
    const senderAddr = addresses[i % addresses.length];
    const sender = state.accounts[senderAddr];
    const fee = estimateFee(state.params, state.pendingTxs.length + i);
    const baseTx: Omit<Transaction, 'hash' | 'signature'> = {
      id: `tx-hot-${nextHeight}-${i + 1}-${now.toString(36).slice(-3)}`,
      type: 'swap',
      from: senderAddr,
      to: 'pool:vkt-vusd',
      asset: 'VKT',
      amount: roundAmount(20 + i * 4, 2),
      fee,
      burnedFee: roundAmount(fee * state.params.feeBurnRatio, 6),
      nonce: sender.nonce + i + 1,
      timestamp: now + i,
      memo: `Hot-key contention #${i + 1}`,
      stateKeys: ['pool:vkt-vusd'],
      lane: 0,
      epochHeight: nextHeight,
      status: 'pending',
    };
    const hash = computeTxHash(baseTx);
    burstTxs.push({ ...baseTx, hash, signature: signPayload(hash, sender.publicKeyHex) });
  }

  return {
    ...state,
    pendingTxs: [...state.pendingTxs, ...burstTxs],
  };
}

export function finalizeNextEpoch(state: ChainState, now = Date.now()): ChainState {
  const lastEpoch = state.epochs[state.epochs.length - 1];
  const nextHeight = (lastEpoch?.height ?? 0) + 1;
  const activeVals = state.validators.filter((v) => v.active);
  const proposer = activeVals[nextHeight % Math.max(1, activeVals.length)];

  let batchTxs = [...state.pendingTxs];
  const addresses = Object.keys(state.accounts);

  if (batchTxs.length < Math.max(3, Math.min(8, Math.floor(state.params.parallelLanes * 0.75)))) {
    const ambientCount = 2 + (nextHeight % 3);
    for (let i = 0; i < ambientCount; i++) {
      const fromAddr = addresses[(nextHeight + i) % addresses.length];
      const toAddr = addresses[(nextHeight + i + 1) % addresses.length];
      const sender = state.accounts[fromAddr];
      const fee = estimateFee(state.params, batchTxs.length);
      const baseTx: Omit<Transaction, 'hash' | 'signature'> = {
        id: `tx-net-${nextHeight}-${i + 1}`,
        type: i === 0 && nextHeight % 3 === 0 ? 'swap' : 'transfer',
        from: fromAddr,
        to: i === 0 && nextHeight % 3 === 0 ? 'pool:vkt-vusd' : toAddr,
        asset: 'VKT',
        amount: roundAmount(12 + ((nextHeight + i) % 11) * 7.5, 2),
        fee,
        burnedFee: roundAmount(fee * state.params.feeBurnRatio, 6),
        nonce: sender.nonce + i,
        timestamp: now + i,
        memo: i === 0 && nextHeight % 3 === 0 ? 'Batch swap clear' : 'Network settlement',
        stateKeys:
          i === 0 && nextHeight % 3 === 0
            ? [`pool:vkt-vusd`]
            : [`lane-key:${nextHeight}-${i}`, `slot:${fromAddr.slice(-4)}-${i}`],
        lane: 0,
        epochHeight: nextHeight,
        status: 'pending',
      };
      const hash = computeTxHash(baseTx);
      batchTxs.push({ ...baseTx, hash, signature: signPayload(hash, sender.publicKeyHex) });
    }
  }

  const { scheduled, laneUtilization, conflictCount } = scheduleParallelLanes(
    batchTxs,
    state.params.parallelLanes
  );
  const finalizedTxs: Transaction[] = scheduled.map((t) => ({
    ...t,
    epochHeight: nextHeight,
    status: 'finalized',
  }));

  const parentHashes = state.epochs.slice(-Math.min(2, state.epochs.length)).map((e) => e.hash);
  const merkleRoot = computeMerkleRoot(finalizedTxs.map((t) => t.hash));
  const verkleStateRoot = sha256(`verkle:${nextHeight}:${merkleRoot}:${parentHashes.join(',')}`);
  const epochHash = sha256(`epoch:${nextHeight}:${verkleStateRoot}:${now}`);
  const burnedVkt = roundAmount(
    finalizedTxs.reduce((sum, t) => sum + t.burnedFee, 0),
    6
  );
  const issuedVkt = roundAmount(
    Math.max(0, BASE_EPOCH_ISSUANCE_VKT * (1 - state.params.feeBurnRatio * 0.25)),
    4
  );

  const updatedAccounts = { ...state.accounts };
  for (const acc of Object.values(updatedAccounts)) {
    if (acc.stakedVkt > 0) {
      const rewardDelta = roundAmount((acc.stakedVkt / 1_000_000) * 1.15, 5);
      updatedAccounts[acc.address] = {
        ...acc,
        pendingRewards: roundAmount(acc.pendingRewards + rewardDelta, 5),
      };
    }
  }

  const newEpoch: DagEpoch = {
    height: nextHeight,
    hash: epochHash,
    parentHashes: parentHashes.length > 0 ? parentHashes : [sha256('vektor:genesis')],
    merkleRoot,
    verkleStateRoot,
    timestamp: now,
    finalityMs: Math.max(180, Math.round(state.params.epochIntervalMs * 0.72 + conflictCount * 8)),
    proposerId: proposer?.id ?? 'val-helix',
    quorumWeightPct: roundAmount(89.5 + ((nextHeight * 17) % 90) / 10, 1),
    signerCount: activeVals.length,
    txIds: finalizedTxs.map((t) => t.id),
    laneUtilization,
    conflictCount,
    burnedVkt,
    issuedVkt,
    batchCleared: finalizedTxs.some((t) => t.type === 'swap'),
  };

  return {
    ...state,
    accounts: updatedAccounts,
    validators: state.validators.map((v) => (v.active ? { ...v, signedEpochs: v.signedEpochs + 1 } : v)),
    epochs: [...state.epochs.slice(-49), newEpoch],
    transactions: [...finalizedTxs.reverse(), ...state.transactions].slice(0, 220),
    pendingTxs: [],
    circulatingSupply: roundAmount(
      Math.min(state.totalSupplyCap, state.circulatingSupply + issuedVkt - burnedVkt),
      4
    ),
    totalBurnedVkt: roundAmount(state.totalBurnedVkt + burnedVkt, 6),
    totalIssuedVkt: roundAmount(state.totalIssuedVkt + issuedVkt, 4),
    lastEpochAt: now,
  };
}

/**
 * Cryptographically audits the entire DAG window from oldest retained epoch to tip,
 * verifying every transaction SHA-256 hash, Merkle root, Verkle state commitment,
 * and multi-parent DAG link.
 */
export function auditChainIntegrity(state: ChainState, now = Date.now()): ChainAuditReport {
  const anomalies: string[] = [];
  const txById = new Map<string, Transaction>();
  for (const tx of state.transactions) {
    txById.set(tx.id, tx);
  }
  const epochByHash = new Map<string, DagEpoch>();
  for (const ep of state.epochs) {
    epochByHash.set(ep.hash, ep);
  }

  let transactionsVerified = 0;
  let merkleRootsMatched = 0;
  let dagLinksVerified = 0;

  for (let i = 0; i < state.epochs.length; i++) {
    const ep = state.epochs[i];
    const includedTxs = ep.txIds
      .map((id) => txById.get(id))
      .filter((t): t is Transaction => Boolean(t));

    // Detect duplicate txIds inside the same epoch
    const seenIds = new Set<string>();
    for (const txId of ep.txIds) {
      if (seenIds.has(txId)) {
        anomalies.push(`Duplicate transaction ID ${txId} in epoch #${ep.height}`);
      }
      seenIds.add(txId);
    }

    // Re-hash every available transaction in this epoch and check known account signatures
    for (const tx of includedTxs) {
      const recomputed = computeTxHash({
        id: tx.id,
        type: tx.type,
        from: tx.from,
        to: tx.to,
        asset: tx.asset,
        amount: tx.amount,
        fee: tx.fee,
        burnedFee: tx.burnedFee,
        nonce: tx.nonce,
        timestamp: tx.timestamp,
        memo: tx.memo,
        stateKeys: tx.stateKeys,
        lane: tx.lane,
        serializedReason: tx.serializedReason,
        epochHeight: tx.epochHeight,
        status: tx.status,
        metadata: tx.metadata,
      });
      if (recomputed !== tx.hash) {
        anomalies.push(`Hash mismatch on tx ${tx.id} in epoch #${ep.height}`);
      } else {
        const senderAccount = state.accounts[tx.from];
        if (senderAccount && tx.signature !== signPayload(tx.hash, senderAccount.publicKeyHex)) {
          anomalies.push(`Invalid signature on tx ${tx.id} in epoch #${ep.height}`);
        } else {
          transactionsVerified += 1;
        }
      }
    }

    // Recompute Merkle root if all txs for this epoch are still in hot storage
    if (includedTxs.length === ep.txIds.length && ep.txIds.length > 0) {
      const expectedRoot = computeMerkleRoot(includedTxs.map((t) => t.hash));
      if (expectedRoot !== ep.merkleRoot) {
        anomalies.push(`Merkle root mismatch on epoch #${ep.height}`);
      } else {
        merkleRootsMatched += 1;
      }
    }

    // Verify Verkle state root formula
    const expectedVerkle = sha256(`verkle:${ep.height}:${ep.merkleRoot}:${ep.parentHashes.join(',')}`);
    if (expectedVerkle !== ep.verkleStateRoot) {
      anomalies.push(`Verkle state root mismatch on epoch #${ep.height}`);
    }

    // Verify epoch header hash commitment
    const expectedEpochHash = sha256(`epoch:${ep.height}:${ep.verkleStateRoot}:${ep.timestamp}`);
    if (expectedEpochHash !== ep.hash) {
      anomalies.push(`Epoch hash mismatch on epoch #${ep.height}`);
    }

    // Verify multi-parent DAG link continuity for epochs after the retained window boundary
    if (i > 0) {
      const validParents = ep.parentHashes.filter((ph) => epochByHash.has(ph));
      if (validParents.length === 0) {
        anomalies.push(`Broken DAG parent link on epoch #${ep.height}`);
      } else {
        dagLinksVerified += validParents.length;
      }
    }
  }

  return {
    ok: anomalies.length === 0,
    epochsChecked: state.epochs.length,
    transactionsVerified,
    merkleRootsMatched,
    dagLinksVerified,
    anomalies,
    checkedAt: now,
  };
}

export function computeLiveTheoreticalTps(params: ProtocolParams): number {
  const epochsPerSec = 1000 / Math.max(200, params.epochIntervalMs);
  const txsPerLanePerEpoch = 180;
  return Math.round(params.parallelLanes * txsPerLanePerEpoch * epochsPerSec * 1.1);
}

export function computeChainComparison(params: ProtocolParams): ChainComparisonRow[] {
  const vektorTps = computeLiveTheoreticalTps(params);
  const finalitySec = roundAmount((params.epochIntervalMs * 0.72) / 1000, 2);

  return [
    {
      network: 'Vektor Protocol',
      isVektor: true,
      finalityLabel: `${Math.round(finalitySec * 1000)} ms`,
      finalitySeconds: finalitySec,
      throughputTps: vektorTps,
      parallelExecution: `${params.parallelLanes} state-key lanes`,
      mevProtection: `Uniform batch (${params.batchWindowEpochs}-epoch)`,
      feePredictability: `Fixed floor (${params.baseFeeVkt} VKT)`,
      energyPerTxWh: 0.004,
    },
    {
      network: 'Bitcoin',
      finalityLabel: '~60 min (6 blocks)',
      finalitySeconds: 3600,
      throughputTps: 7,
      parallelExecution: 'Sequential UTXO',
      mevProtection: 'None (public mempool)',
      feePredictability: 'Volatile auction',
      energyPerTxWh: 707_000,
    },
    {
      network: 'Ethereum (L1)',
      finalityLabel: '~12.8 min',
      finalitySeconds: 768,
      throughputTps: 30,
      parallelExecution: 'Sequential EVM',
      mevProtection: 'External relays only',
      feePredictability: 'Spike-prone EIP-1559',
      energyPerTxWh: 0.03,
    },
    {
      network: 'Solana',
      finalityLabel: '~12.8 sec (final)',
      finalitySeconds: 12.8,
      throughputTps: 4500,
      parallelExecution: 'Sealevel runtime',
      mevProtection: 'Partial leader order',
      feePredictability: 'Local priority fee',
      energyPerTxWh: 0.001,
    },
  ];
}
