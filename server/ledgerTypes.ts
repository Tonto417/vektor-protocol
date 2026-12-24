export type LedgerAsset = 'VKT' | 'vUSD' | 'vBTC';

export type LedgerTxKind =
  | 'transfer'
  | 'swap'
  | 'gov_vote'
  | 'gov_proposal'
  | 'gov_execute'
  | 'stake'
  | 'unstake';

export type LedgerParamKey =
  | 'parallelLanes'
  | 'epochIntervalMs'
  | 'baseFeeVkt'
  | 'feeBurnRatio'
  | 'batchWindowEpochs'
  | 'quorumThresholdPct'
  | 'votingMode';

export interface TransferTxData {
  toAddress: string;
  asset: LedgerAsset;
  amount: number;
  memo?: string;
}

export interface SwapTxData {
  poolId: 'vkt-vusd' | 'vkt-vbtc';
  side: 'buy_base' | 'sell_base';
  amountIn: number;
  minOut: number;
}

export interface GovVoteTxData {
  proposalId: string;
  choice: 'for' | 'against' | 'abstain';
}

export interface GovProposalTxData {
  title: string;
  summary: string;
  paramKey: LedgerParamKey;
  proposedValue: number | string;
}

export interface GovExecuteTxData {
  proposalId: string;
}

export interface StakeTxData {
  validatorId: string;
  amountVkt: number;
}

export type TxPayloadData =
  | TransferTxData
  | SwapTxData
  | GovVoteTxData
  | GovProposalTxData
  | GovExecuteTxData
  | StakeTxData;

export interface SignedTxPayload {
  kind: LedgerTxKind;
  fromAddress: string;
  nonce: number;
  feeVkt: number;
  timestamp: number;
  data: TxPayloadData;
}

export interface MempoolTxEnvelope {
  txId: string;
  txHash: string;
  signerPublicKeyHex: string;
  signerFingerprint: string;
  signatureHex: string;
  payload: SignedTxPayload;
  receivedAt: number;
  laneHint: number;
}

export interface FinalizedLedgerTx {
  txId: string;
  txHash: string;
  kind: LedgerTxKind;
  fromAddress: string;
  toAddress?: string;
  asset?: LedgerAsset;
  amount?: number;
  feeVkt: number;
  nonce: number;
  memo?: string;
  signerFingerprint: string;
  signatureHex: string;
  blockHeight: number;
  blockHash: string;
  lane: number;
  status: 'finalized' | 'rejected';
  reason?: string;
  summary: string;
  merkleLeafHash: string;
  voteNullifierHash?: string;
  credentialId?: string;
  finalizedAt: number;
}

export interface LedgerAccount {
  address: string;
  label: string;
  balances: Record<LedgerAsset, number>;
  stakedVkt: number;
  nonce: number;
  boundDevicePubKeyHex: string | null;
  boundDeviceFingerprint: string | null;
}

export interface LedgerPool {
  id: 'vkt-vusd' | 'vkt-vbtc';
  pair: string;
  baseAsset: LedgerAsset;
  quoteAsset: LedgerAsset;
  reserveBase: number;
  reserveQuote: number;
  kInvariant: number;
  feeBps: number;
  totalVolumeQuote: number;
  totalSwaps: number;
  lastClearingPrice: number;
}

export interface LedgerProtocolParams {
  parallelLanes: number;
  epochIntervalMs: number;
  baseFeeVkt: number;
  feeBurnRatio: number;
  batchWindowEpochs: number;
  quorumThresholdPct: number;
  votingMode: 'quadratic' | 'linear';
}

export interface LedgerProposalVote {
  choice: 'for' | 'against' | 'abstain';
  weight: number;
  naiveWeight: number;
  walletStakes: Record<string, number>;
  totalStakeVkt: number;
  nullifierHash: string;
  credentialId: string | null;
  voterAlias: string;
  castAt: number;
}

export interface LedgerProposal {
  id: string;
  title: string;
  summary: string;
  paramKey: LedgerParamKey;
  currentValue: number | string;
  proposedValue: number | string;
  status: 'active' | 'executed';
  forWeight: number;
  againstWeight: number;
  abstainWeight: number;
  sybilBlockedCount: number;
  createdAt: number;
  votesByNullifier: Record<string, LedgerProposalVote>;
}

export interface LedgerBatchReport {
  id: string;
  blockHeight: number;
  blockHash: string;
  poolId: 'vkt-vusd' | 'vkt-vbtc';
  ordersCleared: number;
  buyBaseTotal: number;
  sellBaseTotal: number;
  clearingPrice: number;
  spotBefore: number;
  spotAfter: number;
  driftPpm: number;
  mevSavedUsd: number;
  timestamp: number;
}

export interface LedgerMerkleProof {
  ok: boolean;
  txId: string;
  txHash: string;
  blockHeight: number;
  blockHash: string;
  merkleRoot: string;
  leafHash: string;
  leafIndex: number;
  siblings: Array<{ hash: string; position: 'left' | 'right' }>;
  verified: boolean;
}

export interface LedgerStorageStats {
  dataDir: string;
  walBytes: number;
  snapshotBytes: number;
  walEntries: number;
  lastFsyncAt: number | null;
}

export interface UnifiedLedgerSnapshot {
  version: 1;
  lastBlockHeight: number;
  lastBlockHash: string;
  lastStateRoot: string;
  lastMerkleRoot: string;
  totalBurnedVkt: number;
  totalMevSavedUsd: number;
  params: LedgerProtocolParams;
  accounts: Record<string, LedgerAccount>;
  pools: Record<'vkt-vusd' | 'vkt-vbtc', LedgerPool>;
  proposals: LedgerProposal[];
  mempool: MempoolTxEnvelope[];
  finalizedTxs: FinalizedLedgerTx[];
  batchReports: LedgerBatchReport[];
  storage: LedgerStorageStats;
  updatedAt: number;
}
