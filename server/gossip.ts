import crypto from 'node:crypto';
import type { GossipEnvelope, GossipMessageType, GossipTopic, PartitionGroup } from './types.ts';

export interface GossipPeerEndpoint {
  id: string;
  name: string;
  peerId: string;
  partitionGroup: PartitionGroup;
  online: boolean;
  baseLatencyMs: number;
  onMessage?: (msg: {
    id: string;
    topic: GossipTopic;
    type: GossipMessageType;
    senderId: string;
    payload: unknown;
    hops: number;
  }) => void;
}

/**
 * In-process libp2p-style GossipSub router with:
 * - Topic-based pub/sub routing (/vektor/bft/1.0, /vektor/evidence/1.0)
 * - Seen-message deduplication cache (prevents broadcast storms)
 * - Genuine network partition enforcement (group A <-> group B packets are dropped)
 * - Deterministic per-peer latency accounting
 */
export class GossipMeshRouter {
  private readonly peers = new Map<string, GossipPeerEndpoint>();
  private readonly seenIds = new Set<string>();
  private readonly seenQueue: string[] = [];
  private readonly maxSeen = 1200;
  private seq = 0;

  public registerPeer(peer: GossipPeerEndpoint): void {
    this.peers.set(peer.id, peer);
  }

  public updatePeer(
    id: string,
    patch: Partial<Pick<GossipPeerEndpoint, 'partitionGroup' | 'online' | 'baseLatencyMs'>>
  ): void {
    const peer = this.peers.get(id);
    if (!peer) return;
    Object.assign(peer, patch);
  }

  public getReachablePeers(senderId: string): GossipPeerEndpoint[] {
    const sender = this.peers.get(senderId);
    if (!sender || !sender.online) return [];
    const out: GossipPeerEndpoint[] = [];
    for (const peer of this.peers.values()) {
      if (peer.id === senderId || !peer.online) continue;
      if (peer.partitionGroup !== sender.partitionGroup) continue;
      out.push(peer);
    }
    return out;
  }

  public getPartitionDroppedCount(senderId: string): number {
    const sender = this.peers.get(senderId);
    if (!sender) return 0;
    let dropped = 0;
    for (const peer of this.peers.values()) {
      if (peer.id === senderId || !peer.online) continue;
      if (peer.partitionGroup !== sender.partitionGroup) dropped += 1;
    }
    return dropped;
  }

  public canCommunicate(aId: string, bId: string): boolean {
    const a = this.peers.get(aId);
    const b = this.peers.get(bId);
    if (!a || !b || !a.online || !b.online) return false;
    return a.partitionGroup === b.partitionGroup;
  }

  public publish(input: {
    topic: GossipTopic;
    type: GossipMessageType;
    senderId: string;
    height: number;
    round: number;
    blockHash?: string;
    summary: string;
    payload?: unknown;
    messageId?: string;
  }): { envelope: GossipEnvelope; deliveredTo: string[]; droppedTo: string[] } {
    const sender = this.peers.get(input.senderId);
    if (!sender) {
      throw new Error(`Unknown gossip sender: ${input.senderId}`);
    }

    const id = input.messageId ?? crypto.createHash('sha256').update(`${Date.now()}:${this.seq}:${input.senderId}:${input.type}:${input.height}:${input.round}:${input.blockHash ?? ''}`).digest('hex').slice(0, 16);
    const isDuplicate = this.seenIds.has(id);
    if (!isDuplicate) {
      this.seenIds.add(id);
      this.seenQueue.push(id);
      if (this.seenQueue.length > this.maxSeen) {
        const oldest = this.seenQueue.shift();
        if (oldest) this.seenIds.delete(oldest);
      }
    }

    const deliveredTo: string[] = [];
    const droppedTo: string[] = [];
    let maxLatency = sender.baseLatencyMs;

    if (!isDuplicate && sender.online) {
      for (const peer of this.peers.values()) {
        if (peer.id === sender.id) continue;
        if (!peer.online) continue;
        if (peer.partitionGroup !== sender.partitionGroup) {
          droppedTo.push(peer.id);
          continue;
        }
        const hopLatency = Math.round((sender.baseLatencyMs + peer.baseLatencyMs) / 2);
        maxLatency = Math.max(maxLatency, hopLatency);
        deliveredTo.push(peer.id);
        peer.onMessage?.({
          id,
          topic: input.topic,
          type: input.type,
          senderId: sender.id,
          payload: input.payload,
          hops: deliveredTo.length > 3 ? 2 : 1,
        });
      }
    }

    this.seq += 1;
    const envelope: GossipEnvelope = {
      id,
      seq: this.seq,
      topic: input.topic,
      type: input.type,
      senderId: sender.id,
      senderName: sender.name,
      senderPeerId: sender.peerId,
      height: input.height,
      round: input.round,
      blockHash: input.blockHash,
      hops: deliveredTo.length > 3 ? 2 : 1,
      deliveredPeers: deliveredTo.length,
      droppedByPartition: droppedTo.length,
      latencyMs: maxLatency,
      summary: input.summary,
      timestamp: Date.now(),
    };

    return { envelope, deliveredTo, droppedTo };
  }

  public getCurrentSeq(): number {
    return this.seq;
  }
}
