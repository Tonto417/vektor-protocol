import type { BlsAggregateQc } from './bls.ts';

export type NodeBehavior = 'honest' | 'offline' | 'equivocator';

export type NodeStatus = 'active' | 'offline' | 'equivocator' | 'jailed';

export type PartitionGroup = 'A' | 'B';

export type GossipTopic =
  | '/vektor/bft/1.0'
  | '/vektor/tx/1.0'
  | '/vektor/evidence/1.0';

export type GossipMessageType =
  | 'PROPOSE'
  | 'PREVOTE'
  | 'PRECOMMIT'
  | 'COMMIT'
  | 'EQUIVOCATION_EVIDENCE'
  | 'SYNC_RESPONSE';

export interface SignedVote {
  height: number;
  round: number;
  phase: 'prevote' | 'precommit';
  blockHash: string;
  validatorId: string;
  peerId: string;
  publicKeyHex: string;
  signatureHex: string;
  timestamp: number;
}

export interface QuorumCertificate {
  height: number;
  round: number;
  blockHash: string;
  parentHash: string;
  totalActiveStake: number;
  signedStake: number;
  quorumPct: number;
  signatures: Array<{
    validatorId: string;
    peerId: string;
    publicKeyHex: string;
    stake: number;
    signatureHex: string;
  }>;
  aggregateDigestHex: string;
  verifiedAt: number;
}

export interface CommittedBlock {
  height: number;
  round: number;
  hash: string;
  parentHash: string;
  proposerId: string;
  proposerPeerId: string;
  proposerSigHex: string;
  stateRoot: string;
  merkleRoot?: string;
  txCount: number;
  timestamp: number;
  finalityMs: number;
  partitionGroup: PartitionGroup | 'unified';
  qc: QuorumCertificate;
  blsQc?: BlsAggregateQc;
}

export interface EquivocationEvidence {
  id: string;
  validatorId: string;
  validatorName: string;
  peerId: string;
  publicKeyHex: string;
  height: number;
  round: number;
  blockHashA: string;
  signatureAHex: string;
  blockHashB: string;
  signatureBHex: string;
  slashedAmountVkt: number;
  remainingStakeVkt: number;
  detectedBy: string;
  timestamp: number;
}

export interface GossipEnvelope {
  id: string;
  seq: number;
  topic: GossipTopic;
  type: GossipMessageType;
  senderId: string;
  senderName: string;
  senderPeerId: string;
  height: number;
  round: number;
  blockHash?: string;
  hops: number;
  deliveredPeers: number;
  droppedByPartition: number;
  latencyMs: number;
  summary: string;
  timestamp: number;
}

export interface PublicNodeInfo {
  id: string;
  name: string;
  region: string;
  peerId: string;
  publicKeyHex: string;
  stakeVkt: number;
  initialStakeVkt: number;
  slashedTotalVkt: number;
  behavior: NodeBehavior;
  status: NodeStatus;
  jailedAtHeight: number | null;
  partitionGroup: PartitionGroup;
  height: number;
  lastSignedHeight: number;
  lastSignedHash: string | null;
  peersConnected: number;
  avgLatencyMs: number;
  messagesSent: number;
  messagesReceived: number;
  droppedPackets: number;
  blocksProposed: number;
  uptimePct: number;
  blsPublicKeyHex?: string;
  blsPopVerified?: boolean;
  listenAddr?: string;
  authenticatedPeers?: number;
  wireBytesSent?: number;
}

export interface StorageStats {
  dataDir: string;
  walBytes: number;
  walEntries: number;
  snapshotBytes: number;
  persistedBlocks: number;
  lastFsyncAt: number | null;
}

export interface QcAuditReport {
  ok: boolean;
  blocksAudited: number;
  signaturesVerified: number;
  blsAggregateQcsVerified?: number;
  blsPopVerified?: number;
  avgBlsPairingMs?: number;
  evidenceVerified: number;
  anomalies: string[];
  checkedAt: number;
}

export type ConsensusHealth = 'finalizing' | 'minority_stalled' | 'partition_halted' | 'paused';

export interface MeshTransportSummary {
  mode: 'multi-socket-ws' | 'in-process';
  activeSockets: number;
  totalWireMessages: number;
  totalBytesTransferred: number;
  totalDroppedFrames: number;
  avgHandshakeMs: number;
  blsScheme: 'bls12-381-min-pk';
  blsAggregateSigBytes: number;
}

export interface ClusterSnapshot {
  networkId: string;
  running: boolean;
  height: number;
  round: number;
  health: ConsensusHealth;
  healthReason: string;
  partitionActive: boolean;
  partitionPreset: 'none' | 'majority-minority' | 'deadlock-3v3' | 'custom';
  groupAStakePct: number;
  groupBStakePct: number;
  totalActiveStake: number;
  totalSlashedVkt: number;
  quorumThresholdPct: number;
  nodes: PublicNodeInfo[];
  recentBlocks: CommittedBlock[];
  recentGossip: GossipEnvelope[];
  evidenceLog: EquivocationEvidence[];
  storage: StorageStats;
  transport?: MeshTransportSummary;
  lastSeq: number;
  updatedAt: number;
}
