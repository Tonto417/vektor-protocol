export type IdentityTier = 'unverified' | 'device_bound' | 'verified_person' | 'steward';

export type DeviceBindingType = 'ecdsa_p256_webcrypto' | 'webauthn_passkey' | 'server_genesis';

export interface VoucherAttestation {
  voucherCredentialId: string;
  voucherAlias: string;
  weight: number;
  signedAt: number;
}

export interface IdentityCredentialPublic {
  credentialId: string;
  displayAlias: string;
  primaryAddress: string;
  linkedAddresses: string[];
  deviceKeyFingerprint: string;
  deviceBindingType: DeviceBindingType;
  identityNullifierHash: string;
  hasUniqueHandle: boolean;
  bondVkt: number;
  slashedBondVkt: number;
  vouchers: VoucherAttestation[];
  trustScore: number;
  tier: IdentityTier;
  status: 'active' | 'flagged' | 'slashed';
  createdAt: number;
  updatedAt: number;
  issuerSignatureHex: string;
  issuerPublicKeyHex: string;
  zkCommitmentHex?: string;
  externalProvider?: 'github' | 'google' | null;
}

export interface ShieldedBallotRecord {
  ballotId: string;
  proposalId: string;
  credentialId: string;
  voterAlias: string;
  voteNullifierHash: string;
  choice: 'for' | 'against' | 'abstain';
  walletStakes: Record<string, number>;
  totalStakeVkt: number;
  shieldedVp: number;
  naiveVp: number;
  tierAtVote: IdentityTier;
  castAt: number;
  zkAnonymous?: boolean;
  zkRingSize?: number;
}

export interface SybilProposalPublic {
  id: string;
  title: string;
  summary: string;
  status: 'active' | 'closed';
  forShieldedVp: number;
  againstShieldedVp: number;
  abstainShieldedVp: number;
  forNaiveVp: number;
  againstNaiveVp: number;
  uniqueVoters: number;
  sybilWalletsBlocked: number;
  amplificationSavedVp: number;
  ballots: ShieldedBallotRecord[];
  createdAt: number;
}

export type SybilEventKind =
  | 'credential_issued'
  | 'wallet_linked'
  | 'voucher_added'
  | 'duplicate_blocked'
  | 'sybil_attack_simulated'
  | 'sybil_slashed'
  | 'ballot_cast'
  | 'ballot_collapsed';

export interface SybilAuditEvent {
  id: string;
  kind: SybilEventKind;
  summary: string;
  detail: string;
  timestamp: number;
}

export interface SybilAttackWalletResult {
  walletAddress: string;
  spoofedHandle: string;
  normalizedHandle: string;
  stakeVkt: number;
  naiveVp: number;
  shieldedVp: number;
  outcome: 'blocked_duplicate_nullifier' | 'blocked_duplicate_device' | 'collapsed_single_human';
  reason: string;
}

export interface SybilSimulationReport {
  id: string;
  proposalId: string;
  walletCount: number;
  totalStakeVkt: number;
  naiveVotingPower: number;
  shieldedVotingPower: number;
  amplificationRatio: number;
  amplificationPreventedPct: number;
  walletsBlocked: number;
  wallets: SybilAttackWalletResult[];
  timestamp: number;
}

export interface IdentityAuditReport {
  ok: boolean;
  auditedAt: number;
  credentialsVerified: number;
  ed25519SignaturesValid: number;
  uniqueNullifiersVerified: number;
  uniqueDeviceKeysVerified: number;
  voteNullifiersVerified: number;
  zkCommitmentsVerified?: number;
  anomalies: string[];
}

export interface IdentityStorageStats {
  dataDir: string;
  walBytes: number;
  snapshotBytes: number;
  walEntries: number;
  lastFsyncAt: number | null;
}

export interface IdentityClusterSnapshot {
  issuerPublicKeyHex: string;
  issuerPeerId: string;
  stats: {
    verifiedHumans: number;
    stewardCount: number;
    deviceBoundCount: number;
    totalBondedVkt: number;
    totalSlashedBondVkt: number;
    sybilAttacksBlocked: number;
    amplificationPreventedVp: number;
  };
  credentials: IdentityCredentialPublic[];
  proposals: SybilProposalPublic[];
  recentEvents: SybilAuditEvent[];
  lastSimulation: SybilSimulationReport | null;
  zkCommitmentRing?: string[];
  storage: IdentityStorageStats;
}
