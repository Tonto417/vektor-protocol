import {
  buildQuorumCertificate,
  canonicalProposalMessage,
  canonicalVoteMessage,
  computeBlockHash,
  generateNodeKeypair,
  sha256Hex,
  signEd25519,
  verifyCommittedBlock,
  verifyEd25519,
  verifyEquivocationEvidence,
  type Ed25519Keypair,
} from './crypto.ts';
import {
  buildBlsAggregateQc,
  generateBlsKeypair,
  signBls,
  verifyBlsAggregateQc,
  verifyBlsPop,
  type BlsKeypair,
} from './bls.ts';
import { GossipMeshRouter } from './gossip.ts';
import { MultiSocketP2pMesh } from './p2pMesh.ts';
import { ClusterDiskStore } from './storage.ts';
import type { VektorLedgerEngine } from './ledgerEngine.ts';
import type { UnifiedLedgerSnapshot } from './ledgerTypes.ts';
import type {
  ClusterSnapshot,
  CommittedBlock,
  ConsensusHealth,
  EquivocationEvidence,
  GossipEnvelope,
  NodeBehavior,
  NodeStatus,
  PartitionGroup,
  PublicNodeInfo,
  QcAuditReport,
  SignedVote,
} from './types.ts';

interface ValidatorNodeConfig {
  id: string;
  name: string;
  region: string;
  initialStakeVkt: number;
  baseLatencyMs: number;
}

interface InternalValidatorNode extends ValidatorNodeConfig {
  keypair: Ed25519Keypair;
  blsKeypair: BlsKeypair;
  blsPopVerified: boolean;
  stakeVkt: number;
  slashedTotalVkt: number;
  behavior: NodeBehavior;
  status: NodeStatus;
  jailedAtHeight: number | null;
  partitionGroup: PartitionGroup;
  height: number;
  lastSignedHeight: number;
  lastSignedHash: string | null;
  messagesSent: number;
  messagesReceived: number;
  droppedPackets: number;
  blocksProposed: number;
  uptimePct: number;
}

export interface ClusterEvent {
  type:
    | 'cluster:update'
    | 'gossip:envelope'
    | 'consensus:commit'
    | 'consensus:stall'
    | 'evidence:slashed'
    | 'ledger:update';
  seq: number;
  snapshot?: ClusterSnapshot;
  envelope?: GossipEnvelope;
  block?: CommittedBlock;
  evidence?: EquivocationEvidence;
  ledgerSnapshot?: UnifiedLedgerSnapshot;
  reason?: string;
}

const DEFAULT_VALIDATORS: ValidatorNodeConfig[] = [
  { id: 'val-helix', name: 'Helix Infrastructure', region: 'Frankfurt, DE', initialStakeVkt: 2_000_000, baseLatencyMs: 28 },
  { id: 'val-nordic', name: 'Nordic Consensus', region: 'Stockholm, SE', initialStakeVkt: 1_750_000, baseLatencyMs: 36 },
  { id: 'val-aether', name: 'Kestrel Mesh', region: 'Virginia, US', initialStakeVkt: 1_850_000, baseLatencyMs: 52 },
  { id: 'val-zurich', name: 'Limmat Core', region: 'Zurich, CH', initialStakeVkt: 1_400_000, baseLatencyMs: 31 },
  { id: 'val-tokyo', name: 'Kuroshio Node', region: 'Tokyo, JP', initialStakeVkt: 1_550_000, baseLatencyMs: 68 },
  { id: 'val-singapore', name: 'Meridian Quorum', region: 'Singapore, SG', initialStakeVkt: 1_450_000, baseLatencyMs: 61 },
];

const QUORUM_RATIO = 2 / 3;
const SLASH_FRACTION = 0.15;
const GENESIS_HASH = sha256Hex('vektor:mainnet:bft:genesis:v1');

export class VektorClusterEngine {
  private readonly networkId = 'vektor-bft-mainnet-1';
  private readonly store: ClusterDiskStore;
  private readonly ledger: VektorLedgerEngine | null;
  private readonly gossip = new GossipMeshRouter();
  private readonly p2pMesh = new MultiSocketP2pMesh();
  private meshActive = false;
  private readonly nodes = new Map<string, InternalValidatorNode>();
  private readonly listeners = new Set<(event: ClusterEvent) => void>();

  private running = true;
  private height = 0;
  private round = 0;
  private totalSlashedVkt = 0;
  private partitionPreset: ClusterSnapshot['partitionPreset'] = 'none';
  private blocks: CommittedBlock[] = [];
  private recentGossip: GossipEnvelope[] = [];
  private evidenceLog: EquivocationEvidence[] = [];
  private health: ConsensusHealth = 'finalizing';
  private healthReason = 'All validators connected; sub-second BFT quorum active.';
  private timer: NodeJS.Timeout | null = null;
  private eventSeq = 0;

  constructor(options?: {
    storageDir?: string;
    autoStart?: boolean;
    intervalMs?: number;
    ledger?: VektorLedgerEngine;
  }) {
    this.store = new ClusterDiskStore(options?.storageDir);
    this.ledger = options?.ledger ?? null;
    this.initNodes();
    this.recoverFromDisk();

    if (this.blocks.length === 0) {
      // Seed 3 real cryptographically signed genesis-era blocks with valid Ed25519 QCs
      for (let i = 0; i < 3; i++) {
        this.stepRound(false);
      }
    }

    this.running = options?.autoStart !== false;
    if (this.running) {
      this.startLoop(options?.intervalMs ?? 2800);
    }
  }

  private initNodes(): void {
    for (const cfg of DEFAULT_VALIDATORS) {
      const keypair = this.store.loadOrCreateKeypair(cfg.id, generateNodeKeypair);
      const blsKeypair = this.store.loadOrCreateBlsKeypair(cfg.id, generateBlsKeypair);
      const blsPopVerified = verifyBlsPop(blsKeypair.publicKeyHex, blsKeypair.popSignatureHex);
      const node: InternalValidatorNode = {
        ...cfg,
        keypair,
        blsKeypair,
        blsPopVerified,
        stakeVkt: cfg.initialStakeVkt,
        slashedTotalVkt: 0,
        behavior: 'honest',
        status: 'active',
        jailedAtHeight: null,
        partitionGroup: 'A',
        height: 0,
        lastSignedHeight: 0,
        lastSignedHash: null,
        messagesSent: 0,
        messagesReceived: 0,
        droppedPackets: 0,
        blocksProposed: 0,
        uptimePct: 99.96,
      };
      this.nodes.set(cfg.id, node);
      this.gossip.registerPeer({
        id: node.id,
        name: node.name,
        peerId: node.keypair.peerId,
        partitionGroup: node.partitionGroup,
        online: true,
        baseLatencyMs: node.baseLatencyMs,
      });
    }
  }

  private recoverFromDisk(): void {
    const snap = this.store.loadSnapshot();
    if (!snap) return;

    this.height = snap.height;
    this.round = snap.round;
    this.totalSlashedVkt = snap.totalSlashedVkt ?? 0;
    this.blocks = Array.isArray(snap.blocks) ? snap.blocks.slice(-80) : [];
    this.evidenceLog = Array.isArray(snap.evidenceLog) ? snap.evidenceLog.slice(-50) : [];

    // Reconcile any newer blocks appended to WAL after last snapshot
    const knownHeights = new Set(this.blocks.map((b) => b.height));
    const walBlocks = this.store.readWalBlocks();
    for (const b of walBlocks) {
      if (!knownHeights.has(b.height)) {
        this.blocks.push(b);
        knownHeights.add(b.height);
        this.height = Math.max(this.height, b.height);
      }
    }
    this.blocks.sort((a, b) => a.height - b.height);
    if (this.blocks.length > 80) {
      this.blocks = this.blocks.slice(-80);
    }

    for (const [id, st] of Object.entries(snap.validatorStates ?? {})) {
      const node = this.nodes.get(id);
      if (!node) continue;
      node.stakeVkt = st.stakeVkt;
      node.slashedTotalVkt = st.slashedTotalVkt;
      node.status = st.status;
      node.behavior = st.behavior;
      node.jailedAtHeight = st.jailedAtHeight;
      node.lastSignedHeight = st.lastSignedHeight;
      node.lastSignedHash = st.lastSignedHash;
      node.blocksProposed = st.blocksProposed;
      node.height = this.height;
      this.syncPeerState(id, { online: st.status !== 'offline' && st.status !== 'jailed' });
    }
  }

  private persistCheckpoint(): void {
    const validatorStates: Record<
      string,
      {
        stakeVkt: number;
        slashedTotalVkt: number;
        status: NodeStatus;
        behavior: NodeBehavior;
        jailedAtHeight: number | null;
        lastSignedHeight: number;
        lastSignedHash: string | null;
        blocksProposed: number;
      }
    > = {};
    for (const node of this.nodes.values()) {
      validatorStates[node.id] = {
        stakeVkt: node.stakeVkt,
        slashedTotalVkt: node.slashedTotalVkt,
        status: node.status,
        behavior: node.behavior,
        jailedAtHeight: node.jailedAtHeight,
        lastSignedHeight: node.lastSignedHeight,
        lastSignedHash: node.lastSignedHash,
        blocksProposed: node.blocksProposed,
      };
    }

    this.store.saveSnapshot({
      version: 1,
      networkId: this.networkId,
      height: this.height,
      round: this.round,
      totalSlashedVkt: this.totalSlashedVkt,
      validatorStates,
      blocks: this.blocks.slice(-80),
      evidenceLog: this.evidenceLog.slice(-50),
      savedAt: Date.now(),
    });
  }

  public startLoop(intervalMs = 2800): void {
    this.stopLoop();
    this.running = true;
    this.timer = setInterval(() => {
      if (this.running) {
        this.stepRound(true);
      }
    }, intervalMs);
    this.timer.unref?.();
  }

  public stopLoop(): void {
    if (this.timer) {
      clearInterval(this.timer);
      this.timer = null;
    }
  }

  public async startMesh(): Promise<void> {
    if (this.meshActive) return;
    await this.p2pMesh.start(
      Array.from(this.nodes.values()).map((n) => ({
        id: n.id,
        name: n.name,
        keypair: n.keypair,
        partitionGroup: n.partitionGroup,
        online: n.status !== 'offline' && n.status !== 'jailed',
        baseLatencyMs: n.baseLatencyMs,
      }))
    );
    this.meshActive = true;
    this.emit({ type: 'cluster:update', snapshot: this.getSnapshot() });
  }

  public async destroyAsync(): Promise<void> {
    this.stopLoop();
    this.listeners.clear();
    if (this.meshActive) {
      await this.p2pMesh.close();
      this.meshActive = false;
    }
  }

  public destroy(): void {
    this.stopLoop();
    this.listeners.clear();
    if (this.meshActive) {
      void this.p2pMesh.close();
      this.meshActive = false;
    }
  }

  private publishGossip(input: Parameters<GossipMeshRouter['publish']>[0]) {
    if (this.meshActive) {
      return this.p2pMesh.broadcastWire(input);
    }
    return this.gossip.publish(input);
  }

  private syncPeerState(id: string, patch: { partitionGroup?: PartitionGroup; online?: boolean }): void {
    this.gossip.updatePeer(id, patch);
    if (this.meshActive) {
      this.p2pMesh.updatePeer(id, patch);
    }
  }

  public subscribe(listener: (event: ClusterEvent) => void): () => void {
    this.listeners.add(listener);
    return () => this.listeners.delete(listener);
  }

  private emit(event: Omit<ClusterEvent, 'seq'>): void {
    this.eventSeq += 1;
    const payload: ClusterEvent = { ...event, seq: this.eventSeq };
    for (const listener of this.listeners) {
      listener(payload);
    }
  }

  private recordGossip(envelope: GossipEnvelope, deliveredTo: string[], droppedTo: string[], emitEvent: boolean): void {
    const sender = this.nodes.get(envelope.senderId);
    if (sender) {
      sender.messagesSent += 1;
      sender.droppedPackets += droppedTo.length;
    }
    for (const peerId of deliveredTo) {
      const peer = this.nodes.get(peerId);
      if (peer) peer.messagesReceived += 1;
    }
    this.recentGossip.unshift(envelope);
    if (this.recentGossip.length > 60) {
      this.recentGossip.length = 60;
    }
    if (emitEvent) {
      this.emit({ type: 'gossip:envelope', envelope });
    }
  }

  private getValidatorPubKeyMap(): Map<string, string> {
    const map = new Map<string, string>();
    for (const node of this.nodes.values()) {
      map.set(node.id, node.keypair.publicKeyHex);
    }
    return map;
  }

  private getStakeMap(): Map<string, number> {
    const map = new Map<string, number>();
    for (const node of this.nodes.values()) {
      map.set(node.id, node.stakeVkt);
    }
    return map;
  }

  private getBlsMaps(): {
    orderedIds: string[];
    pubKeys: Map<string, string>;
    pops: Map<string, string>;
  } {
    const orderedIds: string[] = [];
    const pubKeys = new Map<string, string>();
    const pops = new Map<string, string>();
    for (const node of this.nodes.values()) {
      orderedIds.push(node.id);
      pubKeys.set(node.id, node.blsKeypair.publicKeyHex);
      pops.set(node.id, node.blsKeypair.popSignatureHex);
    }
    orderedIds.sort();
    return { orderedIds, pubKeys, pops };
  }

  private getActiveStakeTotal(): number {
    let total = 0;
    for (const node of this.nodes.values()) {
      if (node.status !== 'jailed') {
        total += node.stakeVkt;
      }
    }
    return Math.max(1, total);
  }

  public setRunning(running: boolean): ClusterSnapshot {
    this.running = running;
    if (!running) {
      this.health = 'paused';
      this.healthReason = 'Consensus loop paused by operator.';
    } else {
      this.evaluateHealth();
    }
    const snapshot = this.getSnapshot();
    this.emit({ type: 'cluster:update', snapshot });
    return snapshot;
  }

  public setNodeBehavior(nodeId: string, behavior: NodeBehavior): { ok: boolean; error?: string; snapshot: ClusterSnapshot } {
    const node = this.nodes.get(nodeId);
    if (!node) {
      return { ok: false, error: 'Validator node not found.', snapshot: this.getSnapshot() };
    }
    if (node.status === 'jailed') {
      return { ok: false, error: 'Validator is jailed for equivocation. Unjail it first.', snapshot: this.getSnapshot() };
    }

    node.behavior = behavior;
    node.status = behavior === 'offline' ? 'offline' : behavior === 'equivocator' ? 'equivocator' : 'active';
    this.syncPeerState(nodeId, { online: behavior !== 'offline' });
    this.evaluateHealth();
    this.persistCheckpoint();

    const snapshot = this.getSnapshot();
    this.emit({ type: 'cluster:update', snapshot });
    return { ok: true, snapshot };
  }

  public unjailNode(nodeId: string): { ok: boolean; error?: string; snapshot: ClusterSnapshot } {
    const node = this.nodes.get(nodeId);
    if (!node) {
      return { ok: false, error: 'Validator node not found.', snapshot: this.getSnapshot() };
    }
    if (node.status !== 'jailed') {
      return { ok: false, error: 'Validator is not currently jailed.', snapshot: this.getSnapshot() };
    }
    node.status = 'active';
    node.behavior = 'honest';
    node.jailedAtHeight = null;
    this.syncPeerState(nodeId, { online: true });
    this.evaluateHealth();
    this.persistCheckpoint();

    const snapshot = this.getSnapshot();
    this.emit({ type: 'cluster:update', snapshot });
    return { ok: true, snapshot };
  }

  public setPartitionPreset(
    preset: 'none' | 'majority-minority' | 'deadlock-3v3'
  ): ClusterSnapshot {
    this.partitionPreset = preset;
    const all = Array.from(this.nodes.values());

    if (preset === 'none') {
      for (const n of all) {
        n.partitionGroup = 'A';
        this.syncPeerState(n.id, { partitionGroup: 'A' });
      }
      // Heal nodes in lagging partition up to canonical tip
      for (const n of all) {
        if (n.status !== 'offline' && n.status !== 'jailed' && n.height < this.height) {
          n.height = this.height;
          const res = this.publishGossip({
            topic: '/vektor/bft/1.0',
            type: 'SYNC_RESPONSE',
            senderId: all[0].id,
            height: this.height,
            round: this.round,
            blockHash: this.blocks[this.blocks.length - 1]?.hash,
            summary: `Synced ${n.name} to tip #${this.height} after partition heal`,
          });
          this.recordGossip(res.envelope, res.deliveredTo, res.droppedTo, true);
        }
      }
    } else if (preset === 'majority-minority') {
      // Group A: Helix (2.0M) + Nordic (1.75M) + Kestrel (1.85M) + Limmat (1.4M) = 7.0M (70%)
      // Group B: Kuroshio (1.55M) + Meridian (1.45M) = 3.0M (30%)
      const groupB = new Set(['val-tokyo', 'val-singapore']);
      for (const n of all) {
        const grp: PartitionGroup = groupB.has(n.id) ? 'B' : 'A';
        n.partitionGroup = grp;
        this.syncPeerState(n.id, { partitionGroup: grp });
      }
    } else if (preset === 'deadlock-3v3') {
      // Group A: Helix (2.0M) + Nordic (1.75M) + Limmat (1.4M) = 5.15M (51.5%)
      // Group B: Kestrel (1.85M) + Kuroshio (1.55M) + Meridian (1.45M) = 4.85M (48.5%)
      const groupB = new Set(['val-aether', 'val-tokyo', 'val-singapore']);
      for (const n of all) {
        const grp: PartitionGroup = groupB.has(n.id) ? 'B' : 'A';
        n.partitionGroup = grp;
        this.syncPeerState(n.id, { partitionGroup: grp });
      }
    }

    this.evaluateHealth();
    const snapshot = this.getSnapshot();
    this.emit({ type: 'cluster:update', snapshot });
    return snapshot;
  }

  private evaluateHealth(): void {
    const total = this.getActiveStakeTotal();
    let stakeA = 0;
    let stakeB = 0;
    for (const n of this.nodes.values()) {
      if (n.status === 'offline' || n.status === 'jailed') continue;
      if (n.partitionGroup === 'A') stakeA += n.stakeVkt;
      else stakeB += n.stakeVkt;
    }
    const pctA = (stakeA / total) * 100;
    const pctB = (stakeB / total) * 100;

    if (pctA < 66.66 && pctB < 66.66) {
      this.health = 'partition_halted';
      this.healthReason = `Neither side ≥66.7% (${pctA.toFixed(1)}% / ${pctB.toFixed(1)}%). Zero conflicting commits.`;
      return;
    }
    if (this.partitionPreset !== 'none') {
      const maj = pctA >= 66.66 ? 'Group A' : 'Group B';
      const min = pctA >= 66.66 ? 'Group B' : 'Group A';
      this.health = 'minority_stalled';
      this.healthReason = `${maj} finalizing (≥66.7%); ${min} stalled safely.`;
      return;
    }
    if (!this.running) {
      this.health = 'paused';
      this.healthReason = 'Consensus loop paused by operator.';
      return;
    }
    this.health = 'finalizing';
    this.healthReason = `Healthy BFT quorum (${Math.max(pctA, pctB).toFixed(1)}% reachable active stake).`;
  }

  private handleEquivocation(
    culprit: InternalValidatorNode,
    height: number,
    round: number,
    hashA: string,
    hashB: string,
    detector: InternalValidatorNode,
    emitEvents: boolean
  ): EquivocationEvidence | null {
    const msgA = canonicalVoteMessage(height, round, 'prevote', hashA);
    const msgB = canonicalVoteMessage(height, round, 'prevote', hashB);
    const sigA = signEd25519(msgA, culprit.keypair.privateKeyPem);
    const sigB = signEd25519(msgB, culprit.keypair.privateKeyPem);

    const slashedAmount = Math.round(culprit.stakeVkt * SLASH_FRACTION);
    const remainingStake = Math.max(0, culprit.stakeVkt - slashedAmount);

    const evidence: EquivocationEvidence = {
      id: `ev-${height}-${round}-${culprit.id}`,
      validatorId: culprit.id,
      validatorName: culprit.name,
      peerId: culprit.keypair.peerId,
      publicKeyHex: culprit.keypair.publicKeyHex,
      height,
      round,
      blockHashA: hashA,
      signatureAHex: sigA,
      blockHashB: hashB,
      signatureBHex: sigB,
      slashedAmountVkt: slashedAmount,
      remainingStakeVkt: remainingStake,
      detectedBy: detector.name,
      timestamp: Date.now(),
    };

    // Real cryptographic check before applying irreversible slashing penalty
    if (!verifyEquivocationEvidence(evidence)) {
      return null;
    }

    culprit.stakeVkt = remainingStake;
    culprit.slashedTotalVkt += slashedAmount;
    culprit.status = 'jailed';
    culprit.behavior = 'honest';
    culprit.jailedAtHeight = height;
    this.totalSlashedVkt += slashedAmount;
    this.syncPeerState(culprit.id, { online: false });

    this.evidenceLog.unshift(evidence);
    if (this.evidenceLog.length > 50) this.evidenceLog.length = 50;

    this.store.appendWal({ type: 'SLASH_EVIDENCE', timestamp: Date.now(), evidence });

    const evGossip = this.publishGossip({
      topic: '/vektor/evidence/1.0',
      type: 'EQUIVOCATION_EVIDENCE',
      senderId: detector.id,
      height,
      round,
      blockHash: hashA,
      summary: `Double-sign detected on ${culprit.name}; slashed ${slashedAmount.toLocaleString()} VKT (15%) & jailed`,
      payload: evidence,
    });
    this.recordGossip(evGossip.envelope, evGossip.deliveredTo, evGossip.droppedTo, emitEvents);

    if (emitEvents) {
      this.emit({ type: 'evidence:slashed', evidence });
    }
    return evidence;
  }

  public stepRound(emitEvents = true): {
    committed: boolean;
    block?: CommittedBlock;
    slashed?: EquivocationEvidence;
    snapshot: ClusterSnapshot;
  } {
    const now = Date.now();
    const nextHeight = this.height + 1;
    const totalActiveStake = this.getActiveStakeTotal();
    const stakeMap = this.getStakeMap();
    const allNodes = Array.from(this.nodes.values());

    // Find any online group that has >= 2/3 stake; otherwise check whether an equivocator is online
    const onlineNodes = allNodes.filter((n) => n.status !== 'offline' && n.status !== 'jailed');
    const groupA = onlineNodes.filter((n) => n.partitionGroup === 'A');
    const groupB = onlineNodes.filter((n) => n.partitionGroup === 'B');
    const stakeA = groupA.reduce((s, n) => s + n.stakeVkt, 0);
    const stakeB = groupB.reduce((s, n) => s + n.stakeVkt, 0);

    // Check for malicious equivocator validator even before consensus quorum completes
    let slashed: EquivocationEvidence | undefined;
    const equivocator = onlineNodes.find((n) => n.behavior === 'equivocator');
    if (equivocator) {
      const parentHash = this.blocks[this.blocks.length - 1]?.hash ?? GENESIS_HASH;
      const rootA = sha256Hex(`state:${nextHeight}:${this.round}:A:${now}`);
      const rootB = sha256Hex(`state:${nextHeight}:${this.round}:B:${now}`);
      const hashA = computeBlockHash(nextHeight, this.round, parentHash, equivocator.id, rootA, 12, now, 'fork-A');
      const hashB = computeBlockHash(nextHeight, this.round, parentHash, equivocator.id, rootB, 12, now, 'fork-B');
      const detector = onlineNodes.find(
        (n) => n.id !== equivocator.id && n.partitionGroup === equivocator.partitionGroup
      );
      if (detector) {
        // Gossip conflicting double-signed prevotes first so the mesh log reveals the attack
        const gA = this.publishGossip({
          topic: '/vektor/bft/1.0',
          type: 'PREVOTE',
          senderId: equivocator.id,
          height: nextHeight,
          round: this.round,
          blockHash: hashA,
          summary: `CONFLICTING vote #A (${hashA.slice(0, 8)}…) from ${equivocator.name}`,
        });
        this.recordGossip(gA.envelope, gA.deliveredTo, gA.droppedTo, emitEvents);

        const gB = this.publishGossip({
          topic: '/vektor/bft/1.0',
          type: 'PREVOTE',
          senderId: equivocator.id,
          height: nextHeight,
          round: this.round,
          blockHash: hashB,
          summary: `CONFLICTING vote #B (${hashB.slice(0, 8)}…) from ${equivocator.name}`,
        });
        this.recordGossip(gB.envelope, gB.deliveredTo, gB.droppedTo, emitEvents);

        slashed = this.handleEquivocation(equivocator, nextHeight, this.round, hashA, hashB, detector, emitEvents) ?? undefined;
      }
    }

    // Recompute live stake after any slashing/jailing
    const postTotalStake = this.getActiveStakeTotal();
    const postOnline = Array.from(this.nodes.values()).filter((n) => n.status !== 'offline' && n.status !== 'jailed');
    const postA = postOnline.filter((n) => n.partitionGroup === 'A');
    const postB = postOnline.filter((n) => n.partitionGroup === 'B');
    const postStakeA = postA.reduce((s, n) => s + n.stakeVkt, 0);
    const postStakeB = postB.reduce((s, n) => s + n.stakeVkt, 0);

    const activeGroup =
      postStakeA >= postTotalStake * QUORUM_RATIO
        ? postA
        : postStakeB >= postTotalStake * QUORUM_RATIO
        ? postB
        : null;

    if (!activeGroup) {
      this.round += 1;
      this.evaluateHealth();
      const stallMsg = this.publishGossip({
        topic: '/vektor/bft/1.0',
        type: 'PREVOTE',
        senderId: onlineNodes[0]?.id ?? allNodes[0].id,
        height: nextHeight,
        round: this.round,
        summary: `Quorum unreachable (A: ${((stakeA / totalActiveStake) * 100).toFixed(1)}%, B: ${((stakeB / totalActiveStake) * 100).toFixed(1)}%) — advancing round ${this.round}`,
      });
      this.recordGossip(stallMsg.envelope, stallMsg.deliveredTo, stallMsg.droppedTo, emitEvents);
      if (slashed) {
        this.persistCheckpoint();
      }
      const snapshot = this.getSnapshot();
      if (emitEvents) {
        this.emit({ type: 'consensus:stall', reason: this.healthReason, snapshot });
      }
      return { committed: false, slashed, snapshot };
    }

    // Select deterministic round-robin proposer inside the quorum-capable partition
    const proposer = activeGroup[nextHeight % activeGroup.length];
    const parentHash = this.blocks[this.blocks.length - 1]?.hash ?? GENESIS_HASH;
    const mempoolSummary = this.ledger?.peekMempoolSummary() ?? null;
    const txCount = mempoolSummary ? mempoolSummary.count : 0;
    const merkleRoot = mempoolSummary ? mempoolSummary.merkleRoot : sha256Hex('vektor:merkle:empty:v1');
    const stateRoot = mempoolSummary
      ? sha256Hex(`verkle:bft:${nextHeight}:${this.round}:${parentHash}:${merkleRoot}:${mempoolSummary.previewStateRoot}`)
      : sha256Hex(`verkle:bft:${nextHeight}:${this.round}:${parentHash}:${txCount}:${now}`);
    const blockHash = computeBlockHash(nextHeight, this.round, parentHash, proposer.id, stateRoot, txCount, now);
    const propMsg = canonicalProposalMessage(nextHeight, this.round, blockHash, parentHash, stateRoot);
    const proposerSigHex = signEd25519(propMsg, proposer.keypair.privateKeyPem);

    // Phase 1: PROPOSE
    const propGossip = this.publishGossip({
      topic: '/vektor/bft/1.0',
      type: 'PROPOSE',
      senderId: proposer.id,
      height: nextHeight,
      round: this.round,
      blockHash,
      summary: `Proposed #${nextHeight} (${blockHash.slice(0, 8)}…) with ${txCount} txs`,
    });
    this.recordGossip(propGossip.envelope, propGossip.deliveredTo, propGossip.droppedTo, emitEvents);

    // Phase 2: PREVOTE (every reachable validator verifies proposer's Ed25519 signature first)
    const prevotes: SignedVote[] = [];
    let prevoteStake = 0;
    for (const node of activeGroup) {
      if (!verifyEd25519(propMsg, proposer.keypair.publicKeyHex, proposerSigHex)) continue;
      const voteMsg = canonicalVoteMessage(nextHeight, this.round, 'prevote', blockHash);
      const signatureHex = signEd25519(voteMsg, node.keypair.privateKeyPem);
      prevotes.push({
        height: nextHeight,
        round: this.round,
        phase: 'prevote',
        blockHash,
        validatorId: node.id,
        peerId: node.keypair.peerId,
        publicKeyHex: node.keypair.publicKeyHex,
        signatureHex,
        timestamp: now,
      });
      prevoteStake += node.stakeVkt;
    }

    const pvGossip = this.publishGossip({
      topic: '/vektor/bft/1.0',
      type: 'PREVOTE',
      senderId: proposer.id,
      height: nextHeight,
      round: this.round,
      blockHash,
      summary: `Collected ${prevotes.length} prevotes (${((prevoteStake / postTotalStake) * 100).toFixed(1)}% stake)`,
    });
    this.recordGossip(pvGossip.envelope, pvGossip.deliveredTo, pvGossip.droppedTo, emitEvents);

    // Phase 3: PRECOMMIT (only after >= 2/3 verified prevotes)
    const precommits: SignedVote[] = [];
    if (prevoteStake >= postTotalStake * QUORUM_RATIO) {
      for (const node of activeGroup) {
        const voteMsg = canonicalVoteMessage(nextHeight, this.round, 'precommit', blockHash);
        const signatureHex = signEd25519(voteMsg, node.keypair.privateKeyPem);
        precommits.push({
          height: nextHeight,
          round: this.round,
          phase: 'precommit',
          blockHash,
          validatorId: node.id,
          peerId: node.keypair.peerId,
          publicKeyHex: node.keypair.publicKeyHex,
          signatureHex,
          timestamp: now,
        });
      }
    }

    const qc = buildQuorumCertificate(
      nextHeight,
      this.round,
      blockHash,
      parentHash,
      postTotalStake,
      precommits,
      this.getStakeMap(),
      now
    );

    // Aggregate ALL precommit signatures into ONE constant-size 96-byte BLS12-381 G2 signature
    const precommitMsg = canonicalVoteMessage(nextHeight, this.round, 'precommit', blockHash);
    const blsSigsById = new Map<string, string>();
    for (const node of activeGroup) {
      if (node.blsPopVerified) {
        blsSigsById.set(node.id, signBls(precommitMsg, node.blsKeypair.secretKeyHex));
      }
    }
    const blsMaps = this.getBlsMaps();
    const blsQc =
      blsSigsById.size > 0
        ? buildBlsAggregateQc({
            orderedValidatorIds: blsMaps.orderedIds,
            signerIds: Array.from(blsSigsById.keys()),
            blsPubKeysById: blsMaps.pubKeys,
            blsPopById: blsMaps.pops,
            stakeById: this.getStakeMap(),
            signaturesById: blsSigsById,
            totalActiveStake: postTotalStake,
            message: precommitMsg,
          })
        : undefined;

    const finalityMs = Math.max(
      140,
      Math.round(activeGroup.reduce((s, n) => s + n.baseLatencyMs, 0) / activeGroup.length * 4.2 + this.round * 90)
    );

    const block: CommittedBlock = {
      height: nextHeight,
      round: this.round,
      hash: blockHash,
      parentHash,
      proposerId: proposer.id,
      proposerPeerId: proposer.keypair.peerId,
      proposerSigHex,
      stateRoot,
      merkleRoot,
      txCount,
      timestamp: now,
      finalityMs,
      partitionGroup: this.partitionPreset === 'none' ? 'unified' : proposer.partitionGroup,
      qc,
      blsQc,
    };

    // Strict self-audit before committing to disk WAL
    const check = verifyCommittedBlock(block, this.getValidatorPubKeyMap());
    if (!check.ok) {
      this.round += 1;
      const snapshot = this.getSnapshot();
      return { committed: false, slashed, snapshot };
    }

    // Commit mempool transactions deterministically ONLY AFTER >= 2/3 Ed25519 QC verification succeeds
    let ledgerSnapshot: UnifiedLedgerSnapshot | undefined;
    if (this.ledger) {
      this.ledger.finalizeBlock(nextHeight, blockHash, now);
      ledgerSnapshot = this.ledger.getSnapshot();
    }

    // Commit to disk WAL & update node views
    this.height = nextHeight;
    this.round = 0;
    proposer.blocksProposed += 1;
    for (const node of activeGroup) {
      node.height = nextHeight;
      node.lastSignedHeight = nextHeight;
      node.lastSignedHash = blockHash;
    }

    this.blocks.push(block);
    if (this.blocks.length > 80) this.blocks.shift();

    this.store.appendWal({ type: 'BLOCK_COMMIT', timestamp: now, block });
    this.persistCheckpoint();

    const commitGossip = this.publishGossip({
      topic: '/vektor/bft/1.0',
      type: 'COMMIT',
      senderId: proposer.id,
      height: nextHeight,
      round: 0,
      blockHash,
      summary: blsQc
        ? `Committed #${nextHeight} (${txCount} txs) with 96B BLS12-381 agg QC (${blsQc.signerCount} signers, ${blsQc.compressionRatioPct}% saved)`
        : `Committed #${nextHeight} (${txCount} txs) with ${qc.signatures.length}-signer QC (${qc.quorumPct.toFixed(1)}% stake)`,
    });
    this.recordGossip(commitGossip.envelope, commitGossip.deliveredTo, commitGossip.droppedTo, emitEvents);

    this.evaluateHealth();
    const snapshot = this.getSnapshot();
    if (emitEvents) {
      this.emit({ type: 'consensus:commit', block, snapshot, ledgerSnapshot });
    }
    return { committed: true, block, slashed, snapshot };
  }

  public publishMempoolTxGossip(txHash: string, summary: string): void {
    const sender = Array.from(this.nodes.values()).find((n) => n.status === 'active') ?? Array.from(this.nodes.values())[0];
    if (!sender) return;
    const res = this.publishGossip({
      topic: '/vektor/tx/1.0',
      type: 'PROPOSE',
      senderId: sender.id,
      height: this.height + 1,
      round: this.round,
      blockHash: txHash,
      summary,
    });
    this.recordGossip(res.envelope, res.deliveredTo, res.droppedTo, true);
    if (this.ledger) {
      this.emit({ type: 'ledger:update', ledgerSnapshot: this.ledger.getSnapshot() });
    }
  }

  public verifyClusterIntegrity(): QcAuditReport {
    const pubKeys = this.getValidatorPubKeyMap();
    const blsMaps = this.getBlsMaps();
    const stakeMap = this.getStakeMap();
    const anomalies: string[] = [];
    let signaturesVerified = 0;
    let blsAggregateQcsVerified = 0;
    let blsPairingSumMs = 0;
    let evidenceVerified = 0;

    let blsPopValidCount = 0;
    for (const node of this.nodes.values()) {
      if (verifyBlsPop(node.blsKeypair.publicKeyHex, node.blsKeypair.popSignatureHex)) {
        blsPopValidCount += 1;
      } else {
        anomalies.push(`Invalid BLS12-381 Proof of Possession for ${node.id}`);
      }
    }

    // Verify committed blocks persisted on disk WAL (plus current in-memory blocks)
    const blockList = this.blocks;
    for (let i = 0; i < blockList.length; i++) {
      const block = blockList[i];
      if (i > 0 && block.parentHash !== blockList[i - 1].hash) {
        anomalies.push(`Broken chain link at height #${block.height}`);
      }
      const res = verifyCommittedBlock(block, pubKeys);
      signaturesVerified += res.verifiedSigs;
      if (!res.ok) {
        anomalies.push(`Block #${block.height} failed QC check: ${res.error}`);
      }
      if (block.blsQc) {
        const msg = canonicalVoteMessage(block.height, block.round, 'precommit', block.hash);
        const blsCheck = verifyBlsAggregateQc({
          blsQc: block.blsQc,
          message: msg,
          orderedValidatorIds: blsMaps.orderedIds,
          blsPubKeysById: blsMaps.pubKeys,
          blsPopById: blsMaps.pops,
          stakeById: stakeMap,
        });
        if (!blsCheck.ok) {
          anomalies.push(`Block #${block.height} failed BLS12-381 pairing check: ${blsCheck.error}`);
        } else {
          blsAggregateQcsVerified += 1;
          blsPairingSumMs += blsCheck.pairingVerifyMs;
        }
      }
    }

    for (const ev of this.evidenceLog) {
      if (!verifyEquivocationEvidence(ev)) {
        anomalies.push(`Invalid equivocation proof ${ev.id}`);
      } else {
        evidenceVerified += 1;
      }
    }

    return {
      ok: anomalies.length === 0,
      blocksAudited: blockList.length,
      signaturesVerified,
      blsAggregateQcsVerified,
      blsPopVerified: blsPopValidCount,
      avgBlsPairingMs:
        blsAggregateQcsVerified > 0
          ? Math.round((blsPairingSumMs / blsAggregateQcsVerified) * 100) / 100
          : 0,
      evidenceVerified,
      anomalies,
      checkedAt: Date.now(),
    };
  }

  public resetCluster(): ClusterSnapshot {
    this.store.reset();
    this.ledger?.reset();
    this.height = 0;
    this.round = 0;
    this.totalSlashedVkt = 0;
    this.partitionPreset = 'none';
    this.blocks = [];
    this.recentGossip = [];
    this.evidenceLog = [];

    for (const node of this.nodes.values()) {
      node.stakeVkt = node.initialStakeVkt;
      node.slashedTotalVkt = 0;
      node.behavior = 'honest';
      node.status = 'active';
      node.jailedAtHeight = null;
      node.partitionGroup = 'A';
      node.height = 0;
      node.lastSignedHeight = 0;
      node.lastSignedHash = null;
      node.messagesSent = 0;
      node.messagesReceived = 0;
      node.droppedPackets = 0;
      node.blocksProposed = 0;
      this.syncPeerState(node.id, { partitionGroup: 'A', online: true });
    }

    for (let i = 0; i < 3; i++) {
      this.stepRound(false);
    }
    this.evaluateHealth();
    const snapshot = this.getSnapshot();
    this.emit({ type: 'cluster:update', snapshot });
    return snapshot;
  }

  public getSnapshot(): ClusterSnapshot {
    const totalActiveStake = this.getActiveStakeTotal();
    let stakeA = 0;
    let stakeB = 0;

    const nodes: PublicNodeInfo[] = Array.from(this.nodes.values()).map((n) => {
      if (n.status !== 'offline' && n.status !== 'jailed') {
        if (n.partitionGroup === 'A') stakeA += n.stakeVkt;
        else stakeB += n.stakeVkt;
      }
      const wireStats = this.meshActive ? this.p2pMesh.getStats(n.id) : null;
      return {
        id: n.id,
        name: n.name,
        region: n.region,
        peerId: n.keypair.peerId,
        publicKeyHex: n.keypair.publicKeyHex,
        blsPublicKeyHex: n.blsKeypair.publicKeyHex,
        blsPopVerified: n.blsPopVerified,
        listenAddr: wireStats?.listenAddr,
        authenticatedPeers: wireStats?.authenticatedPeers ?? 0,
        wireBytesSent: wireStats?.bytesSent ?? 0,
        stakeVkt: n.stakeVkt,
        initialStakeVkt: n.initialStakeVkt,
        slashedTotalVkt: n.slashedTotalVkt,
        behavior: n.behavior,
        status: n.status,
        jailedAtHeight: n.jailedAtHeight,
        partitionGroup: n.partitionGroup,
        height: n.height,
        lastSignedHeight: n.lastSignedHeight,
        lastSignedHash: n.lastSignedHash,
        peersConnected: this.gossip.getReachablePeers(n.id).length,
        avgLatencyMs: n.baseLatencyMs,
        messagesSent: n.messagesSent,
        messagesReceived: n.messagesReceived,
        droppedPackets: n.droppedPackets,
        blocksProposed: n.blocksProposed,
        uptimePct: n.status === 'offline' ? 0 : n.status === 'jailed' ? 74.2 : n.uptimePct,
      };
    });

    const meshSummary = this.p2pMesh.getMeshSummary();

    return {
      networkId: this.networkId,
      running: this.running,
      height: this.height,
      round: this.round,
      health: this.health,
      healthReason: this.healthReason,
      partitionActive: this.partitionPreset !== 'none',
      partitionPreset: this.partitionPreset,
      groupAStakePct: Math.round((stakeA / totalActiveStake) * 1000) / 10,
      groupBStakePct: Math.round((stakeB / totalActiveStake) * 1000) / 10,
      totalActiveStake,
      totalSlashedVkt: this.totalSlashedVkt,
      quorumThresholdPct: 66.7,
      nodes,
      recentBlocks: [...this.blocks].reverse().slice(0, 12),
      recentGossip: this.recentGossip.slice(0, 40),
      evidenceLog: this.evidenceLog.slice(0, 20),
      storage: this.store.getStats(this.blocks.length),
      transport: {
        ...meshSummary,
        blsScheme: 'bls12-381-min-pk',
        blsAggregateSigBytes: 96,
      },
      lastSeq: this.gossip.getCurrentSeq(),
      updatedAt: Date.now(),
    };
  }
}
