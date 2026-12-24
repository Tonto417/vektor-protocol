import React, { useCallback, useEffect, useRef, useState } from 'react';
import {
  CheckCircle2,
  Pause,
  Play,
  RotateCcw,
  ShieldAlert,
  ShieldCheck,
  StepForward,
  Wifi,
  WifiOff,
} from 'lucide-react';
import type {
  ClusterSnapshot,
  CommittedBlock,
  EquivocationEvidence,
  GossipEnvelope,
  NodeBehavior,
  QcAuditReport,
} from '../../server/types';
import { shortenHash } from '../protocol/crypto';

type WsMessage =
  | { type: 'init'; seq: number; snapshot: ClusterSnapshot }
  | { type: 'cluster:update'; seq: number; snapshot: ClusterSnapshot }
  | { type: 'gossip:envelope'; seq: number; envelope: GossipEnvelope }
  | { type: 'consensus:commit'; seq: number; block: CommittedBlock; snapshot: ClusterSnapshot }
  | { type: 'consensus:stall'; seq: number; reason: string; snapshot: ClusterSnapshot }
  | { type: 'evidence:slashed'; seq: number; evidence: EquivocationEvidence };

function formatBytes(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

export const ConsensusView: React.FC = () => {
  const [snapshot, setSnapshot] = useState<ClusterSnapshot | null>(null);
  const [wsConnected, setWsConnected] = useState(false);
  const [auditReport, setAuditReport] = useState<(QcAuditReport & { auditedHeight: number; auditedEvidenceCount: number }) | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [confirmReset, setConfirmReset] = useState(false);
  const [gossipFilter, setGossipFilter] = useState<'all' | 'bft' | 'evidence' | 'dropped'>('all');
  const [expandedBlockHeight, setExpandedBlockHeight] = useState<number | null>(null);
  const [expandedEvidenceId, setExpandedEvidenceId] = useState<string | null>(null);

  const seenGossipIdsRef = useRef<Set<string>>(new Set());
  const wsRef = useRef<WebSocket | null>(null);
  const reconnectTimerRef = useRef<number | null>(null);

  const fetchSnapshot = useCallback(async () => {
    try {
      const res = await fetch('/api/cluster/state');
      if (!res.ok) return;
      const data = (await res.json()) as ClusterSnapshot;
      setSnapshot(data);
      seenGossipIdsRef.current = new Set(data.recentGossip.map((g) => g.id));
    } catch {
      // Wait for WS reconnect
    }
  }, []);

  useEffect(() => {
    let disposed = false;

    const connect = () => {
      if (disposed) return;
      const protocol = window.location.protocol === 'https:' ? 'wss:' : 'ws:';
      const socket = new WebSocket(`${protocol}//${window.location.host}/ws/consensus`);
      wsRef.current = socket;

      socket.onopen = () => {
        if (disposed) return;
        setWsConnected(true);
        setError(null);
      };

      socket.onmessage = (event) => {
        if (disposed) return;
        try {
          const msg = JSON.parse(String(event.data)) as WsMessage;
          if (msg.type === 'init' || msg.type === 'cluster:update') {
            setSnapshot(msg.snapshot);
            seenGossipIdsRef.current = new Set(msg.snapshot.recentGossip.map((g) => g.id));
          } else if (msg.type === 'consensus:commit' || msg.type === 'consensus:stall') {
            setSnapshot(msg.snapshot);
            seenGossipIdsRef.current = new Set(msg.snapshot.recentGossip.map((g) => g.id));
          } else if (msg.type === 'gossip:envelope') {
            // Idempotent append guarding against reconnect duplicates
            if (seenGossipIdsRef.current.has(msg.envelope.id)) return;
            seenGossipIdsRef.current.add(msg.envelope.id);
            setSnapshot((prev) => {
              if (!prev) return prev;
              return {
                ...prev,
                recentGossip: [msg.envelope, ...prev.recentGossip].slice(0, 40),
              };
            });
          } else if (msg.type === 'evidence:slashed') {
            setNotice(
              `Cryptographic slashing executed: ${msg.evidence.validatorName} lost ${msg.evidence.slashedAmountVkt.toLocaleString()} VKT and was jailed.`
            );
          }
        } catch {
          // Ignore malformed WS frames
        }
      };

      socket.onclose = () => {
        if (disposed) return;
        setWsConnected(false);
        reconnectTimerRef.current = window.setTimeout(connect, 1800);
      };

      socket.onerror = () => {
        socket.close();
      };
    };

    fetchSnapshot();
    connect();

    return () => {
      disposed = true;
      if (reconnectTimerRef.current !== null) window.clearTimeout(reconnectTimerRef.current);
      wsRef.current?.close();
    };
  }, [fetchSnapshot]);

  const callApi = async (url: string, body?: Record<string, unknown>, okMessage?: string) => {
    setBusy(true);
    setError(null);
    try {
      const res = await fetch(url, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: body ? JSON.stringify(body) : undefined,
      });
      const data = await res.json();
      if (!res.ok) {
        setError(data?.error ?? 'Consensus engine rejected action.');
        return null;
      }
      if (data?.snapshot) setSnapshot(data.snapshot as ClusterSnapshot);
      if (okMessage) setNotice(okMessage);
      return data;
    } catch {
      setError('Could not reach the backend consensus node engine.');
      return null;
    } finally {
      setBusy(false);
    }
  };

  const handleBehavior = (nodeId: string, behavior: NodeBehavior, nodeName: string) => {
    const label =
      behavior === 'equivocator'
        ? `${nodeName} armed to double-sign on its next round.`
        : behavior === 'offline'
        ? `${nodeName} taken offline.`
        : `${nodeName} restored to honest consensus.`;
    callApi(`/api/cluster/node/${encodeURIComponent(nodeId)}/behavior`, { behavior }, label);
  };

  const handleUnjail = (nodeId: string, nodeName: string) => {
    callApi(`/api/cluster/node/${encodeURIComponent(nodeId)}/unjail`, undefined, `${nodeName} unjailed with reduced bond.`);
  };

  const handleVerifyQcs = async () => {
    setAuditReport(null);
    const data = await callApi('/api/cluster/verify-qc');
    if (data && typeof data.ok === 'boolean') {
      const snapHeight = data.snapshot?.height ?? snapshot?.height ?? 0;
      const snapEvidence = data.snapshot?.evidenceLog?.length ?? snapshot?.evidenceLog.length ?? 0;
      setAuditReport({
        ...(data as QcAuditReport),
        auditedHeight: snapHeight,
        auditedEvidenceCount: snapEvidence,
      });
    }
  };

  const handleReset = () => {
    if (!confirmReset) {
      setConfirmReset(true);
      window.setTimeout(() => setConfirmReset(false), 4000);
      return;
    }
    setConfirmReset(false);
    setAuditReport(null);
    callApi('/api/cluster/reset', undefined, 'Cluster WAL wiped and 6 validator nodes restarted at genesis.');
  };

  if (!snapshot) {
    return (
      <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-10 text-center text-sm text-slate-500 dark:text-slate-400">
        Connecting to live multi-node Ed25519 consensus cluster…
      </div>
    );
  }

  const filteredGossip = snapshot.recentGossip.filter((g) => {
    if (gossipFilter === 'bft') return g.topic === '/vektor/bft/1.0';
    if (gossipFilter === 'evidence') return g.topic === '/vektor/evidence/1.0';
    if (gossipFilter === 'dropped') return g.droppedByPartition > 0;
    return true;
  });

  const healthColor =
    snapshot.health === 'finalizing'
      ? 'text-emerald-700 dark:text-emerald-400'
      : snapshot.health === 'minority_stalled'
      ? 'text-amber-700 dark:text-amber-400'
      : snapshot.health === 'partition_halted'
      ? 'text-red-700 dark:text-red-400'
      : 'text-slate-600 dark:text-slate-400';

  const healthLabel =
    snapshot.health === 'finalizing'
      ? 'Finalizing'
      : snapshot.health === 'minority_stalled'
      ? 'Minority Stalled'
      : snapshot.health === 'partition_halted'
      ? 'Safety Halt'
      : 'Paused';

  return (
    <div className="space-y-6">
      {/* Header & Controls */}
      <div className="flex flex-col gap-4">
        <div className="max-w-3xl">
          <div className="flex items-center gap-2 text-xs text-slate-500 dark:text-slate-400 mb-1">
            {wsConnected ? (
              <span className="inline-flex items-center gap-1 text-emerald-700 dark:text-emerald-400 font-medium">
                <Wifi className="w-3.5 h-3.5" /> Live WebSocket Stream
              </span>
            ) : (
              <span className="inline-flex items-center gap-1 text-amber-700 dark:text-amber-400 font-medium">
                <WifiOff className="w-3.5 h-3.5" /> Reconnecting…
              </span>
            )}
            <span aria-hidden="true">·</span>
            <span className="font-mono">BLS12-381 Aggregate QC + Ed25519 Mesh</span>
          </div>
          <h1 className="text-2xl font-bold tracking-tight text-slate-900 dark:text-slate-100">
            Distributed Consensus & Mesh Network
          </h1>
          <p className="text-sm text-slate-600 dark:text-slate-400 mt-1">
            6 independent TCP/WebSocket peer listeners with mutual Ed25519 handshakes, constant-size 96-byte BLS12-381 aggregate Quorum Certificates (PoP verified), fsynced disk WAL storage, partition isolation, and automated slashing.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <button
            type="button"
            disabled={busy}
            onClick={handleVerifyQcs}
            className="px-3.5 py-2 text-xs font-medium bg-white dark:bg-slate-900 border border-slate-300 dark:border-slate-700 hover:bg-slate-50 dark:hover:bg-slate-800 text-slate-900 dark:text-slate-100 rounded-lg inline-flex items-center gap-1.5 whitespace-nowrap cursor-pointer disabled:opacity-50"
          >
            <ShieldCheck className="w-3.5 h-3.5" />
            Verify All QCs
          </button>
          <button
            type="button"
            disabled={busy}
            onClick={() => callApi('/api/cluster/mode', { running: !snapshot.running })}
            className="px-3.5 py-2 text-xs font-medium bg-white dark:bg-slate-900 border border-slate-300 dark:border-slate-700 hover:bg-slate-50 dark:hover:bg-slate-800 text-slate-900 dark:text-slate-100 rounded-lg inline-flex items-center gap-1.5 whitespace-nowrap cursor-pointer disabled:opacity-50"
          >
            {snapshot.running ? <Pause className="w-3.5 h-3.5" /> : <Play className="w-3.5 h-3.5" />}
            {snapshot.running ? 'Pause Rounds' : 'Resume Rounds'}
          </button>
          <button
            type="button"
            disabled={busy}
            onClick={() => callApi('/api/cluster/step')}
            className="px-3.5 py-2 text-xs font-medium bg-blue-700 hover:bg-blue-800 text-white rounded-lg inline-flex items-center gap-1.5 whitespace-nowrap cursor-pointer disabled:opacity-50"
          >
            <StepForward className="w-3.5 h-3.5" />
            Step BFT Round
          </button>
          <button
            type="button"
            disabled={busy}
            onClick={handleReset}
            className={`px-3.5 py-2 text-xs font-medium border rounded-lg inline-flex items-center gap-1.5 whitespace-nowrap cursor-pointer disabled:opacity-50 ${
              confirmReset
                ? 'bg-red-700 hover:bg-red-800 border-red-700 text-white'
                : 'bg-white dark:bg-slate-900 border-slate-300 dark:border-slate-700 hover:bg-slate-50 dark:hover:bg-slate-800 text-slate-800 dark:text-slate-200'
            }`}
          >
            <RotateCcw className="w-3.5 h-3.5" />
            {confirmReset ? 'Confirm Reset' : 'Reset Cluster'}
          </button>
        </div>
      </div>

      {/* Feedback banners */}
      {error && (
        <div role="alert" className="text-xs px-4 py-2.5 rounded-lg border bg-red-50 dark:bg-red-950/40 border-red-200 dark:border-red-900 text-red-800 dark:text-red-300">
          {error}
        </div>
      )}
      {notice && (
        <div role="status" className="text-xs px-4 py-2.5 rounded-lg border bg-slate-900 dark:bg-slate-100 text-white dark:text-slate-900 border-slate-900 dark:border-slate-100">
          {notice}
        </div>
      )}
      {auditReport && (() => {
        const isStale =
          snapshot.height > auditReport.auditedHeight ||
          snapshot.evidenceLog.length > auditReport.auditedEvidenceCount;
        return (
          <div
            role="status"
            className={`flex flex-wrap items-center justify-between gap-3 px-4 py-3 rounded-xl border text-xs ${
              !auditReport.ok
                ? 'bg-red-50 dark:bg-red-950/40 border-red-200 dark:border-red-900 text-red-900 dark:text-red-200'
                : isStale
                ? 'bg-slate-50 dark:bg-slate-800/60 border-slate-200 dark:border-slate-700 text-slate-800 dark:text-slate-200'
                : 'bg-emerald-50 dark:bg-emerald-950/40 border-emerald-200 dark:border-emerald-900 text-emerald-900 dark:text-emerald-200'
            }`}
          >
            <div className="flex items-center gap-2 font-medium">
              {auditReport.ok ? (
                <CheckCircle2 className={`w-4 h-4 shrink-0 ${isStale ? 'text-slate-500 dark:text-slate-400' : ''}`} />
              ) : (
                <ShieldAlert className="w-4 h-4 shrink-0" />
              )}
              <span>
                {!auditReport.ok
                  ? `Audit flagged ${auditReport.anomalies.length} issue(s): ${auditReport.anomalies[0]}`
                  : isStale
                  ? `Verified through block #${auditReport.auditedHeight} (new blocks or proofs added since audit).`
                  : 'All BLS12-381 pairing QCs, Proofs of Possession, Ed25519 proposals, and slashing proofs verified.'}
              </span>
            </div>
            <div className="flex items-center gap-3 font-mono tabular-nums">
              <span>
                {auditReport.blocksAudited} blocks · {auditReport.blsAggregateQcsVerified ?? 0} BLS QCs ({auditReport.avgBlsPairingMs ?? 0}ms avg) ·{' '}
                {auditReport.blsPopVerified ?? 0}/6 PoP · {auditReport.evidenceVerified} proofs
              </span>
              {isStale && (
                <button
                  type="button"
                  disabled={busy}
                  onClick={handleVerifyQcs}
                  className="font-sans font-medium underline underline-offset-2 text-blue-700 dark:text-blue-400 hover:text-blue-800 dark:hover:text-blue-300 cursor-pointer disabled:opacity-50"
                >
                  Re-verify
                </button>
              )}
            </div>
          </div>
        );
      })()}

      {/* 4-column status strip */}
      <div className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-4 border border-slate-200 dark:border-slate-800 rounded-xl bg-white dark:bg-slate-900 divide-y sm:divide-y-0 sm:divide-x divide-slate-200 dark:divide-slate-800">
        <div className="p-4">
          <div className="text-xs text-slate-500 dark:text-slate-400">Committed Height / Round</div>
          <div className="font-mono tabular-nums text-xl font-semibold text-slate-900 dark:text-slate-100 mt-1">
            #{snapshot.height} · R{snapshot.round}
          </div>
          <div className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
            Requires ≥{snapshot.quorumThresholdPct}% stake quorum
          </div>
        </div>
        <div className="p-4">
          <div className="text-xs text-slate-500 dark:text-slate-400">Consensus Safety Status</div>
          <div className={`text-xl font-semibold mt-1 ${healthColor}`}>{healthLabel}</div>
          <div className="text-xs text-slate-500 dark:text-slate-400 mt-0.5 line-clamp-2">
            {snapshot.healthReason}
          </div>
        </div>
        <div className="p-4">
          <div className="text-xs text-slate-500 dark:text-slate-400">Disk WAL & Snapshot</div>
          <div className="font-mono tabular-nums text-xl font-semibold text-slate-900 dark:text-slate-100 mt-1">
            {formatBytes(snapshot.storage.walBytes + snapshot.storage.snapshotBytes)}
          </div>
          <div className="text-xs text-slate-500 dark:text-slate-400 mt-0.5 font-mono tabular-nums">
            {snapshot.storage.walEntries} WAL entries · {snapshot.storage.persistedBlocks} blocks
          </div>
        </div>
        <div className="p-4">
          <div className="text-xs text-slate-500 dark:text-slate-400">TCP/WS Mesh & BLS QC</div>
          <div className="font-mono tabular-nums text-xl font-semibold text-slate-900 dark:text-slate-100 mt-1">
            {snapshot.transport?.activeSockets ?? 0} sockets · 96B
          </div>
          <div className="text-xs text-slate-500 dark:text-slate-400 mt-0.5 font-mono tabular-nums">
            {snapshot.transport
              ? `${formatBytes(snapshot.transport.totalBytesTransferred)} wire · ${snapshot.transport.avgHandshakeMs}ms auth`
              : `${snapshot.evidenceLog.length} double-sign proofs`}
          </div>
        </div>
      </div>

      {/* Network Partition Matrix */}
      <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-5 space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div>
            <h2 className="text-base font-semibold text-slate-900 dark:text-slate-100">
              Network Partition Control
            </h2>
            <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
              Drop real gossip traffic across partition boundaries to verify BFT liveness (4 vs 2) and safety halts (3 vs 3).
            </p>
          </div>
          <div className="flex flex-wrap items-center gap-1 p-1 bg-slate-100 dark:bg-slate-800 rounded-lg">
            {(
              [
                { id: 'none', label: 'Heal Mesh' },
                { id: 'majority-minority', label: 'Split 4 vs 2' },
                { id: 'deadlock-3v3', label: 'Split 3 vs 3' },
              ] as const
            ).map((opt) => (
              <button
                key={opt.id}
                type="button"
                disabled={busy}
                onClick={() => callApi('/api/cluster/partition', { preset: opt.id })}
                className={`px-3 py-1.5 text-xs font-medium rounded-md whitespace-nowrap cursor-pointer ${
                  snapshot.partitionPreset === opt.id
                    ? 'bg-white dark:bg-slate-900 text-slate-900 dark:text-slate-100 shadow-xs'
                    : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-100'
                }`}
              >
                {opt.label}
              </button>
            ))}
          </div>
        </div>

        {/* Live Stake Partition Bar with 66.7% Quorum Marker */}
        <div className="space-y-1.5">
          <div className="relative h-3 w-full rounded-full bg-slate-100 dark:bg-slate-800 overflow-hidden flex">
            <div
              className="h-full bg-blue-700 transition-all duration-300"
              style={{ width: `${snapshot.groupAStakePct}%` }}
            />
            <div
              className="h-full bg-amber-600 transition-all duration-300"
              style={{ width: `${snapshot.groupBStakePct}%` }}
            />
            <div
              className="absolute top-0 bottom-0 w-0.5 bg-slate-900 dark:bg-white"
              style={{ left: '66.7%' }}
              title="66.7% BFT Quorum Threshold"
            />
          </div>
          <div className="flex flex-wrap justify-between gap-2 text-xs font-mono tabular-nums text-slate-600 dark:text-slate-400">
            <span>
              Group A: {snapshot.groupAStakePct.toFixed(1)}% online stake
              {snapshot.groupAStakePct >= 66.7 ? ' (quorum)' : ' (below quorum)'}
            </span>
            <span>Quorum line: 66.7%</span>
            <span>
              Group B: {snapshot.groupBStakePct.toFixed(1)}% online stake
              {snapshot.groupBStakePct >= 66.7 ? ' (quorum)' : snapshot.groupBStakePct > 0 ? ' (stalled)' : ''}
            </span>
          </div>
        </div>
      </div>

      {/* 6-Node Validator Mesh Table */}
      <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl overflow-hidden">
        <div className="px-5 py-4 border-b border-slate-200 dark:border-slate-800">
          <h2 className="text-base font-semibold text-slate-900 dark:text-slate-100">
            Validator Nodes & Fault Injection
          </h2>
          <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
            Private Ed25519 &amp; BLS12-381 keys stay strictly inside {snapshot.storage.dataDir}/keys/. Multi-host deployment uses server/validatorDaemon.ts.
          </p>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse text-sm">
            <thead>
              <tr className="border-b border-slate-200 dark:border-slate-800 text-xs font-medium text-slate-500 dark:text-slate-400 bg-slate-50/70 dark:bg-slate-800/40">
                <th className="py-3 px-5">Node / PeerID</th>
                <th className="py-3 px-3">Partition</th>
                <th className="py-3 px-3 text-right">Stake / Slashed</th>
                <th className="py-3 px-3 text-right">Peers / Latency</th>
                <th className="py-3 px-3">Status</th>
                <th className="py-3 px-5 text-right">Fault Controls</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-200 dark:divide-slate-800">
              {snapshot.nodes.map((node) => {
                const statusClass =
                  node.status === 'active'
                    ? 'text-emerald-700 dark:text-emerald-400'
                    : node.status === 'equivocator'
                    ? 'text-amber-700 dark:text-amber-400'
                    : node.status === 'jailed'
                    ? 'text-red-700 dark:text-red-400'
                    : 'text-slate-500 dark:text-slate-400';

                return (
                  <tr key={node.id} className="hover:bg-slate-50/60 dark:hover:bg-slate-800/40">
                    <td className="py-3 px-5">
                      <div className="font-medium text-slate-900 dark:text-slate-100 whitespace-nowrap">
                        {node.name}
                      </div>
                      <div className="font-mono text-xs text-slate-500 dark:text-slate-400 whitespace-nowrap">
                        {shortenHash(node.peerId, 12, 6)} · {node.region}
                      </div>
                      {node.listenAddr && (
                        <div className="font-mono text-[11px] text-slate-400 dark:text-slate-500 whitespace-nowrap">
                          {node.listenAddr} · {node.authenticatedPeers ?? 0} authed{node.blsPopVerified ? ' · BLS PoP ok' : ''}
                        </div>
                      )}
                    </td>
                    <td className="py-3 px-3 font-mono text-xs text-slate-700 dark:text-slate-300 whitespace-nowrap">
                      Group {node.partitionGroup}
                    </td>
                    <td className="py-3 px-3 font-mono tabular-nums text-xs text-right whitespace-nowrap">
                      <div className="text-slate-900 dark:text-slate-100">
                        {node.stakeVkt.toLocaleString()} VKT
                      </div>
                      {node.slashedTotalVkt > 0 && (
                        <div className="text-red-700 dark:text-red-400">
                          -{node.slashedTotalVkt.toLocaleString()} slashed
                        </div>
                      )}
                    </td>
                    <td className="py-3 px-3 font-mono tabular-nums text-xs text-right text-slate-600 dark:text-slate-400 whitespace-nowrap">
                      <div>{node.peersConnected} peers · {node.avgLatencyMs}ms</div>
                      {typeof node.wireBytesSent === 'number' && node.wireBytesSent > 0 && (
                        <div className="text-[11px] text-slate-400 dark:text-slate-500">
                          {formatBytes(node.wireBytesSent)} sent
                        </div>
                      )}
                    </td>
                    <td className={`py-3 px-3 text-xs font-medium capitalize whitespace-nowrap ${statusClass}`}>
                      {node.status}
                    </td>
                    <td className="py-3 px-5 text-right whitespace-nowrap">
                      <div className="inline-flex items-center gap-1.5">
                        {node.status === 'jailed' ? (
                          <button
                            type="button"
                            disabled={busy}
                            onClick={() => handleUnjail(node.id, node.name)}
                            className="px-2.5 py-1 text-xs font-medium border border-slate-300 dark:border-slate-700 hover:bg-slate-100 dark:hover:bg-slate-800 rounded text-slate-800 dark:text-slate-200 cursor-pointer"
                          >
                            Unjail
                          </button>
                        ) : (
                          <>
                            <button
                              type="button"
                              disabled={busy}
                              onClick={() =>
                                handleBehavior(
                                  node.id,
                                  node.behavior === 'equivocator' ? 'honest' : 'equivocator',
                                  node.name
                                )
                              }
                              className={`px-2.5 py-1 text-xs font-medium rounded border cursor-pointer ${
                                node.behavior === 'equivocator'
                                  ? 'bg-amber-600 border-amber-600 text-white'
                                  : 'border-amber-300 dark:border-amber-800 text-amber-800 dark:text-amber-300 hover:bg-amber-50 dark:hover:bg-amber-950/40'
                              }`}
                            >
                              {node.behavior === 'equivocator' ? 'Armed' : 'Double-Sign'}
                            </button>
                            <button
                              type="button"
                              disabled={busy}
                              onClick={() =>
                                handleBehavior(
                                  node.id,
                                  node.status === 'offline' ? 'honest' : 'offline',
                                  node.name
                                )
                              }
                              className="px-2.5 py-1 text-xs font-medium border border-slate-300 dark:border-slate-700 hover:bg-slate-100 dark:hover:bg-slate-800 rounded text-slate-700 dark:text-slate-300 cursor-pointer"
                            >
                              {node.status === 'offline' ? 'Online' : 'Offline'}
                            </button>
                          </>
                        )}
                      </div>
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      </div>

      {/* Bottom 2-column inspector: Live Gossip Stream + QC & Slashing Proofs */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6 items-start">
        <div className="lg:col-span-6 bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl overflow-hidden">
          <div className="px-5 py-3.5 border-b border-slate-200 dark:border-slate-800 flex flex-wrap items-center justify-between gap-2">
            <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
              Live GossipSub Traffic
            </h2>
            <div className="flex items-center gap-1 text-xs">
              {(
                [
                  { id: 'all', label: 'All' },
                  { id: 'bft', label: 'BFT' },
                  { id: 'evidence', label: 'Slashing' },
                  { id: 'dropped', label: 'Dropped' },
                ] as const
              ).map((f) => (
                <button
                  key={f.id}
                  type="button"
                  onClick={() => setGossipFilter(f.id)}
                  className={`px-2 py-1 rounded cursor-pointer ${
                    gossipFilter === f.id
                      ? 'bg-slate-900 dark:bg-blue-700 text-white'
                      : 'text-slate-600 dark:text-slate-400 hover:bg-slate-100 dark:hover:bg-slate-800'
                  }`}
                >
                  {f.label}
                </button>
              ))}
            </div>
          </div>

          <div className="divide-y divide-slate-200 dark:divide-slate-800 max-h-[420px] overflow-y-auto">
            {filteredGossip.length === 0 ? (
              <div className="p-6 text-xs text-center text-slate-500 dark:text-slate-400">
                No gossip frames matching this filter yet.
              </div>
            ) : (
              filteredGossip.map((g) => (
                <div key={g.id} className="px-5 py-3 text-xs space-y-1">
                  <div className="flex items-center justify-between gap-2">
                    <span
                      className={`font-mono font-semibold ${
                        g.type === 'EQUIVOCATION_EVIDENCE'
                          ? 'text-red-700 dark:text-red-400'
                          : g.type === 'COMMIT'
                          ? 'text-emerald-700 dark:text-emerald-400'
                          : 'text-blue-700 dark:text-blue-400'
                      }`}
                    >
                      {g.type}
                    </span>
                    <span className="font-mono tabular-nums text-slate-500 dark:text-slate-400">
                      #{g.height}·R{g.round} · {g.deliveredPeers} delivered
                      {g.droppedByPartition > 0 ? ` · ${g.droppedByPartition} dropped` : ''}
                    </span>
                  </div>
                  <div className="text-slate-800 dark:text-slate-200">{g.summary}</div>
                  <div className="font-mono text-[11px] text-slate-500 dark:text-slate-400">
                    {g.topic} · {g.senderName} ({g.latencyMs}ms)
                  </div>
                </div>
              ))
            )}
          </div>
        </div>

        <div className="lg:col-span-6 space-y-6">
          {/* Slashing Evidence Log */}
          {snapshot.evidenceLog.length > 0 && (
            <div className="bg-white dark:bg-slate-900 border border-red-200 dark:border-red-900/60 rounded-xl overflow-hidden">
              <div className="px-5 py-3.5 border-b border-red-200 dark:border-red-900/60 bg-red-50/60 dark:bg-red-950/30">
                <h2 className="text-sm font-semibold text-red-900 dark:text-red-200">
                  Cryptographic Slashing Evidence ({snapshot.evidenceLog.length})
                </h2>
              </div>
              <div className="divide-y divide-slate-200 dark:divide-slate-800">
                {snapshot.evidenceLog.map((ev) => {
                  const open = expandedEvidenceId === ev.id;
                  return (
                    <div key={ev.id} className="p-4 text-xs space-y-2">
                      <button
                        type="button"
                        onClick={() => setExpandedEvidenceId(open ? null : ev.id)}
                        className="w-full text-left flex items-center justify-between gap-2 cursor-pointer"
                      >
                        <div>
                          <div className="font-semibold text-slate-900 dark:text-slate-100">
                            {ev.validatorName} double-signed Height #{ev.height} · R{ev.round}
                          </div>
                          <div className="text-slate-500 dark:text-slate-400">
                            Detected by {ev.detectedBy} · Slashed{' '}
                            <span className="font-mono text-red-700 dark:text-red-400 font-medium">
                              {ev.slashedAmountVkt.toLocaleString()} VKT
                            </span>
                          </div>
                        </div>
                        <span className="text-blue-700 dark:text-blue-400 shrink-0">
                          {open ? 'Hide proof' : 'Inspect'}
                        </span>
                      </button>

                      {open && (
                        <div className="font-mono text-[11px] bg-slate-50 dark:bg-slate-800/70 border border-slate-200 dark:border-slate-700 rounded-lg p-3 space-y-1.5 break-all">
                          <div>
                            <span className="font-sans text-slate-500">PubKey: </span>
                            {ev.publicKeyHex}
                          </div>
                          <div>
                            <span className="font-sans text-slate-500">Fork A: </span>
                            {shortenHash(ev.blockHashA, 12, 8)} · Sig {shortenHash(ev.signatureAHex, 16, 8)}
                          </div>
                          <div>
                            <span className="font-sans text-slate-500">Fork B: </span>
                            {shortenHash(ev.blockHashB, 12, 8)} · Sig {shortenHash(ev.signatureBHex, 16, 8)}
                          </div>
                        </div>
                      )}
                    </div>
                  );
                })}
              </div>
            </div>
          )}

          {/* Recent BLS12-381 Aggregate Quorum Certificates */}
          <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl overflow-hidden">
            <div className="px-5 py-3.5 border-b border-slate-200 dark:border-slate-800">
              <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                Committed BLS12-381 Quorum Certificates
              </h2>
            </div>
            <div className="divide-y divide-slate-200 dark:divide-slate-800 max-h-[360px] overflow-y-auto">
              {snapshot.recentBlocks.map((b) => {
                const open = expandedBlockHeight === b.height;
                return (
                  <div key={b.height} className="px-5 py-3 text-xs space-y-2">
                    <button
                      type="button"
                      onClick={() => setExpandedBlockHeight(open ? null : b.height)}
                      className="w-full text-left flex items-center justify-between gap-2 cursor-pointer"
                    >
                      <div className="min-w-0">
                        <div className="font-mono font-semibold text-slate-900 dark:text-slate-100">
                          Block #{b.height} · {shortenHash(b.hash, 10, 6)}
                        </div>
                        <div className="text-slate-500 dark:text-slate-400 font-mono tabular-nums mt-0.5">
                          {b.blsQc
                            ? `96B BLS12-381 agg (${b.blsQc.signerCount} signers, -${b.blsQc.compressionRatioPct}% size, ${b.blsQc.pairingVerifyMs}ms pairing)`
                            : `${b.qc.signatures.length} Ed25519 sigs`} · {b.qc.quorumPct.toFixed(1)}% quorum
                        </div>
                      </div>
                      <span className="text-blue-700 dark:text-blue-400 shrink-0">
                        {open ? 'Hide QC' : 'View QC'}
                      </span>
                    </button>

                    {open && (
                      <div className="bg-slate-50 dark:bg-slate-800/70 border border-slate-200 dark:border-slate-700 rounded-lg p-3 space-y-2 font-mono text-[11px]">
                        {b.blsQc && (
                          <div className="space-y-1 pb-2 border-b border-slate-200 dark:border-slate-700">
                            <div className="break-all">
                              <span className="font-sans text-slate-500">BLS12-381 Agg Sig (96B G2): </span>
                              {shortenHash(b.blsQc.aggregateSignatureHex, 24, 16)}
                            </div>
                            <div className="break-all">
                              <span className="font-sans text-slate-500">Agg PubKey (48B G1): </span>
                              {shortenHash(b.blsQc.aggregatePublicKeyHex, 20, 12)}
                            </div>
                            <div>
                              <span className="font-sans text-slate-500">Signer Bitmask: </span>
                              0x{b.blsQc.signerBitmaskHex} ({b.blsQc.aggregateSigBytes}B vs {b.blsQc.individualSigsBytes}B unaggregated)
                            </div>
                          </div>
                        )}
                        <div className="break-all">
                          <span className="font-sans text-slate-500">QC Digest: </span>
                          {b.qc.aggregateDigestHex}
                        </div>
                        <div className="space-y-1">
                          {b.qc.signatures.map((sig) => (
                            <div key={sig.validatorId} className="flex justify-between gap-2 text-slate-700 dark:text-slate-300">
                              <span className="font-sans shrink-0">{sig.validatorId}</span>
                              <span className="truncate">{shortenHash(sig.signatureHex, 14, 10)}</span>
                            </div>
                          ))}
                        </div>
                      </div>
                    )}
                  </div>
                );
              })}
            </div>
          </div>
        </div>
      </div>
    </div>
  );
};
