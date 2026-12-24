export type TxType =
  | 'transfer'
  | 'swap'
  | 'liquidity'
  | 'stake'
  | 'unstake'
  | 'claim'
  | 'governance'
  | 'register_validator';

export type VotingMode = 'linear' | 'quadratic';

export interface ProtocolParams {
  parallelLanes: number; // 1 - 16
  epochIntervalMs: number; // 250 - 2000
  baseFeeVkt: number; // 0.0001 - 0.01
  feeBurnRatio: number; // 0 - 1
  batchWindowEpochs: number; // 1 - 5
  votingMode: VotingMode;
  quorumThresholdPct: number; // 30 - 67
}

export interface Account {
  address: string;
  label: string;
  balances: {
    VKT: number;
    vUSD: number;
    vBTC: number;
  };
  stakedVkt: number;
  delegations: Record<string, number>;
  pendingRewards: number;
  nonce: number;
  publicKeyHex: string;
  createdAt: number;
}

export interface Transaction {
  id: string;
  hash: string;
  type: TxType;
  from: string;
  to: string;
  asset: 'VKT' | 'vUSD' | 'vBTC';
  amount: number;
  fee: number;
  burnedFee: number;
  nonce: number;
  timestamp: number;
  memo?: string;
  stateKeys: string[]; // Declared read/write footprint for parallel scheduling
  lane: number; // Assigned execution lane (0 .. parallelLanes - 1)
  serializedReason?: string; // Set when hot-key conflict forced serialization
  signature: string;
  epochHeight: number;
  status: 'finalized' | 'pending';
  metadata?: {
    poolId?: string;
    tokenOut?: 'VKT' | 'vUSD' | 'vBTC';
    amountOut?: number;
    clearingPrice?: number;
    mevSavedUsd?: number;
    validatorId?: string;
    proposalId?: string;
    voteChoice?: 'for' | 'against' | 'abstain';
  };
}

export interface DagEpoch {
  height: number;
  hash: string;
  parentHashes: string[]; // Multiple parent hashes form the DAG
  merkleRoot: string;
  verkleStateRoot: string;
  timestamp: number;
  finalityMs: number;
  proposerId: string;
  quorumWeightPct: number;
  signerCount: number;
  txIds: string[];
  laneUtilization: number[]; // Count of txs per parallel lane
  conflictCount: number;
  burnedVkt: number;
  issuedVkt: number;
  batchCleared: boolean;
}

export interface Validator {
  id: string;
  name: string;
  region: string;
  address: string;
  commissionPct: number;
  selfStake: number;
  delegatedStake: number;
  uptimePct: number;
  signedEpochs: number;
  active: boolean;
  joinedAtHeight: number;
}

export interface LiquidityPool {
  id: string;
  pair: string;
  tokenA: 'VKT';
  tokenB: 'vUSD' | 'vBTC';
  reserveA: number;
  reserveB: number;
  totalLpShares: number;
  feeBps: number; // e.g., 10 = 0.10%
  volume24hUsd: number;
  cumulativeMevSavedUsd: number;
  lastClearingPrice: number;
  userLpShares: Record<string, number>;
}

export interface PendingSwapOrder {
  id: string;
  poolId: string;
  trader: string;
  tokenIn: 'VKT' | 'vUSD' | 'vBTC';
  tokenOut: 'VKT' | 'vUSD' | 'vBTC';
  amountIn: number;
  minAmountOut: number;
  submittedAt: number;
}

export interface BatchClearingReport {
  poolId: string;
  epochHeight: number;
  orderCount: number;
  uniformPrice: number;
  totalVolumeA: number;
  totalVolumeB: number;
  coincidenceMatchedUsd: number;
  invariantDriftPpm: number; // Parts per million drift from exact x*y=k
  sequentialWorstCaseSlippagePct: number;
  batchSlippagePct: number;
  mevExtractedSequentialUsd: number;
  mevExtractedBatchUsd: number;
  timestamp: number;
}

export interface ChainAuditReport {
  ok: boolean;
  epochsChecked: number;
  transactionsVerified: number;
  merkleRootsMatched: number;
  dagLinksVerified: number;
  anomalies: string[];
  checkedAt: number;
}

export type ProposalParamKey = keyof ProtocolParams;

export interface GovernanceProposal {
  id: string;
  title: string;
  summary: string;
  proposer: string;
  paramKey: ProposalParamKey;
  currentValue: number | string;
  proposedValue: number | string;
  createdAtHeight: number;
  votingEndsHeight: number;
  status: 'active' | 'passed' | 'rejected' | 'executed';
  votes: Record<
    string,
    {
      choice: 'for' | 'against' | 'abstain';
      weight: number;
      timestamp: number;
    }
  >;
  forWeight: number;
  againstWeight: number;
  abstainWeight: number;
}

export interface MerkleProofStep {
  hash: string;
  position: 'left' | 'right';
}

export interface MerkleProof {
  leafHash: string;
  root: string;
  steps: MerkleProofStep[];
}

export interface ChainComparisonRow {
  network: string;
  isVektor?: boolean;
  finalityLabel: string;
  finalitySeconds: number;
  throughputTps: number;
  parallelExecution: string;
  mevProtection: string;
  feePredictability: string;
  energyPerTxWh: number;
}

export interface ChainState {
  version: number;
  networkId: string;
  params: ProtocolParams;
  activeAccountAddress: string;
  accounts: Record<string, Account>;
  validators: Validator[];
  pools: Record<string, LiquidityPool>;
  pendingTxs: Transaction[];
  pendingSwaps: PendingSwapOrder[];
  epochs: DagEpoch[];
  transactions: Transaction[];
  proposals: GovernanceProposal[];
  batchReports: BatchClearingReport[];
  totalSupplyCap: number;
  circulatingSupply: number;
  totalBurnedVkt: number;
  totalIssuedVkt: number;
  totalMevSavedUsd: number;
  lastEpochAt: number;
}

export interface EngineResult<T = ChainState> {
  ok: boolean;
  state: ChainState;
  data?: T;
  error?: string;
}
