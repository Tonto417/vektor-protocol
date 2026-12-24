import React, { useCallback, useEffect, useState } from 'react';
import {
  ArrowLeftRight,
  CheckCircle2,
  Clock,
  Layers,
  Scale,
  Send,
  ShieldCheck,
  Wifi,
  WifiOff,
} from 'lucide-react';
import { shortenHash } from '../protocol/crypto';
import { signAndSubmitLedgerTx } from '../protocol/txSigner';
import type {
  LedgerAsset,
  LedgerMerkleProof,
  UnifiedLedgerSnapshot,
} from '../../server/ledgerTypes';
import type { ClusterSnapshot } from '../../server/types';

interface UnifiedLedgerViewProps {
  activeWalletAddress: string;
  ledgerSnapshot: UnifiedLedgerSnapshot | null;
  clusterSnapshot: ClusterSnapshot | null;
  wsConnected: boolean;
  onLedgerUpdated: (snap: UnifiedLedgerSnapshot) => void;
  onClusterUpdated: (snap: ClusterSnapshot) => void;
}

export const UnifiedLedgerView: React.FC<UnifiedLedgerViewProps> = ({
  activeWalletAddress,
  ledgerSnapshot,
  clusterSnapshot,
  wsConnected,
  onLedgerUpdated,
  onClusterUpdated,
}) => {
  const [mode, setMode] = useState<'transfer' | 'swap' | 'gov_vote'>('transfer');
  const [toAddress, setToAddress] = useState('vkt1150e532ab8adf0c65638e8101bd33b3b');
  const [asset, setAsset] = useState<LedgerAsset>('VKT');
  const [amount, setAmount] = useState('250');
  const [swapPool, setSwapPool] = useState<'vkt-vusd' | 'vkt-vbtc'>('vkt-vusd');
  const [swapSide, setSwapSide] = useState<'buy_base' | 'sell_base'>('buy_base');
  const [swapAmount, setSwapAmount] = useState('500');
  const [voteChoice, setVoteChoice] = useState<'for' | 'against'>('for');
  const [queueOnly, setQueueOnly] = useState(false);

  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [proof, setProof] = useState<LedgerMerkleProof | null>(null);

  const refresh = useCallback(async () => {
    try {
      const [lRes, cRes] = await Promise.all([
        fetch('/api/ledger/state'),
        fetch('/api/cluster/state'),
      ]);
      if (lRes.ok) onLedgerUpdated((await lRes.json()) as UnifiedLedgerSnapshot);
      if (cRes.ok) onClusterUpdated((await cRes.json()) as ClusterSnapshot);
    } catch {
      // Non-fatal initial refresh
    }
  }, [onLedgerUpdated, onClusterUpdated]);

  useEffect(() => {
    if (!ledgerSnapshot) refresh();
  }, [ledgerSnapshot, refresh]);

  if (!ledgerSnapshot) {
    return (
      <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-10 text-center text-sm text-slate-500 dark:text-slate-400">
        Connecting to unified BFT ledger…
      </div>
    );
  }

  const acc = ledgerSnapshot.accounts[activeWalletAddress] ?? Object.values(ledgerSnapshot.accounts)[0];
  const expectedNonce =
    (acc?.nonce ?? 0) +
    ledgerSnapshot.mempool.filter((m) => m.payload.fromAddress === acc?.address).length;
  const activeProposal = ledgerSnapshot.proposals.find((p) => p.status === 'active') ?? ledgerSnapshot.proposals[0];

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!acc) return;
    setBusy(true);
    setError(null);
    setNotice(null);

    try {
      let data;
      if (mode === 'transfer') {
        data = {
          toAddress: toAddress.trim(),
          asset,
          amount: Number(amount),
          memo: 'Signed BFT transfer',
        };
      } else if (mode === 'swap') {
        data = {
          poolId: swapPool,
          side: swapSide,
          amountIn: Number(swapAmount),
          minOut: 0,
        };
      } else {
        if (!activeProposal) {
          setError('No active governance proposal found.');
          return;
        }
        data = {
          proposalId: activeProposal.id,
          choice: voteChoice,
        };
      }

      const res = await signAndSubmitLedgerTx({
        kind: mode,
        fromAddress: acc.address,
        data,
        fastFinalize: !queueOnly,
      });

      if (!res.ok) {
        setError(res.error ?? 'Transaction rejected.');
        return;
      }

      if (res.ledgerSnapshot) onLedgerUpdated(res.ledgerSnapshot);
      if (res.clusterSnapshot) onClusterUpdated(res.clusterSnapshot);

      if (res.status === 'finalized' && res.blockHeight !== null) {
        setNotice(
          `Signed ${mode} finalized in Ed25519 QC block #${res.blockHeight} (${shortenHash(res.tx?.txHash ?? '', 10, 6)}).`
        );
      } else {
        setNotice(
          `Signed ${mode} queued in 6-node BFT mempool (${shortenHash(res.tx?.txHash ?? '', 10, 6)}) — awaiting ≥66.7% quorum.`
        );
      }
    } finally {
      setBusy(false);
    }
  };

  const handleVerifyProof = async (txId: string) => {
    setError(null);
    setProof(null);
    try {
      const res = await fetch(`/api/ledger/tx/${encodeURIComponent(txId)}/proof`);
      const data = await res.json();
      if (!res.ok) {
        setError(data?.error ?? 'Could not load Merkle proof.');
        return;
      }
      setProof(data as LedgerMerkleProof);
    } catch {
      setError('Failed to verify Merkle inclusion proof.');
    }
  };

  const isPartitionHalted = clusterSnapshot?.health === 'partition_halted';

  return (
    <div className="space-y-6">
      <div className="flex flex-col gap-2">
        <div className="flex items-center gap-2 text-xs text-slate-500 dark:text-slate-400">
          {wsConnected ? (
            <span className="inline-flex items-center gap-1 text-emerald-700 dark:text-emerald-400 font-medium">
              <Wifi className="w-3.5 h-3.5" /> Live BFT Ledger Stream
            </span>
          ) : (
            <span className="inline-flex items-center gap-1 text-amber-700 dark:text-amber-400 font-medium">
              <WifiOff className="w-3.5 h-3.5" /> Syncing…
            </span>
          )}
          <span aria-hidden="true">·</span>
          <span className="font-mono">ECDSA P-256 → Ed25519 QC → Disk WAL</span>
        </div>
        <h1 className="text-2xl font-bold tracking-tight text-slate-900 dark:text-slate-100">
          Unified Authoritative BFT Ledger
        </h1>
        <p className="text-sm text-slate-600 dark:text-slate-400 max-w-3xl">
          Every wallet transfer, CoW batch swap, and quadratic governance vote is signed by your browser&apos;s non-extractable ECDSA P-256 key, queued in the 6-node Ed25519 BFT mempool, checked against the Sybil nullifier registry, and committed to disk with a verifiable Merkle root.
        </p>
      </div>

      {/* 4-column KPI strip */}
      <div className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-4 border border-slate-200 dark:border-slate-800 rounded-xl bg-white dark:bg-slate-900 divide-y sm:divide-y-0 sm:divide-x divide-slate-200 dark:divide-slate-800">
        <div className="p-4">
          <div className="text-xs text-slate-500 dark:text-slate-400">Finalized Height</div>
          <div className="font-mono tabular-nums text-xl font-semibold text-slate-900 dark:text-slate-100 mt-1">
            #{ledgerSnapshot.lastBlockHeight}
          </div>
          <div className="text-xs text-slate-500 dark:text-slate-400 mt-0.5 font-mono">
            Merkle: {shortenHash(ledgerSnapshot.lastMerkleRoot, 8, 6)}
          </div>
        </div>
        <div className="p-4">
          <div className="text-xs text-slate-500 dark:text-slate-400">BFT Mempool Queue</div>
          <div className="font-mono tabular-nums text-xl font-semibold text-slate-900 dark:text-slate-100 mt-1">
            {ledgerSnapshot.mempool.length} pending
          </div>
          <div className={`text-xs mt-0.5 ${isPartitionHalted ? 'text-red-700 dark:text-red-400 font-medium' : 'text-slate-500 dark:text-slate-400'}`}>
            {isPartitionHalted ? 'Halted (3v3 partition) — queued safely' : 'Ready for next ≥66.7% QC block'}
          </div>
        </div>
        <div className="p-4">
          <div className="text-xs text-slate-500 dark:text-slate-400">Authoritative Balances</div>
          <div className="font-mono tabular-nums text-lg font-semibold text-slate-900 dark:text-slate-100 mt-1">
            {acc?.balances.VKT.toLocaleString(undefined, { maximumFractionDigits: 2 })} VKT
          </div>
          <div className="text-xs text-slate-500 dark:text-slate-400 mt-0.5 font-mono tabular-nums">
            {acc?.balances.vUSD.toLocaleString(undefined, { maximumFractionDigits: 2 })} vUSD · Nonce {expectedNonce}
          </div>
        </div>
        <div className="p-4">
          <div className="text-xs text-slate-500 dark:text-slate-400">MEV Saved / Burned</div>
          <div className="font-mono tabular-nums text-xl font-semibold text-slate-900 dark:text-slate-100 mt-1">
            ${ledgerSnapshot.totalMevSavedUsd.toLocaleString(undefined, { maximumFractionDigits: 2 })}
          </div>
          <div className="text-xs text-slate-500 dark:text-slate-400 mt-0.5 font-mono tabular-nums">
            {ledgerSnapshot.totalBurnedVkt} VKT burned · {ledgerSnapshot.finalizedTxs.length} txs
          </div>
        </div>
      </div>

      {/* Banners */}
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

      {/* Merkle Proof Inspector */}
      {proof && (
        <div className="bg-emerald-50 dark:bg-emerald-950/40 border border-emerald-200 dark:border-emerald-900 rounded-xl p-4 text-xs space-y-2">
          <div className="flex flex-wrap items-center justify-between gap-2 text-emerald-900 dark:text-emerald-200 font-medium">
            <span className="inline-flex items-center gap-1.5">
              <CheckCircle2 className="w-4 h-4" />
              Merkle Inclusion Proof {proof.verified ? 'Verified' : 'Invalid'} · Block #{proof.blockHeight}
            </span>
            <button
              type="button"
              onClick={() => setProof(null)}
              className="underline cursor-pointer"
            >
              Dismiss
            </button>
          </div>
          <div className="font-mono text-emerald-800 dark:text-emerald-300 break-all space-y-1">
            <div><strong>Tx Hash:</strong> {proof.txHash}</div>
            <div><strong>Merkle Root:</strong> {proof.merkleRoot}</div>
            <div><strong>Leaf Index:</strong> {proof.leafIndex} · <strong>Sibling Steps:</strong> {proof.siblings.length}</div>
          </div>
        </div>
      )}

      {/* Signed Transaction Composer */}
      <form
        onSubmit={handleSubmit}
        className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-5 space-y-4"
      >
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div>
            <h2 className="text-base font-semibold text-slate-900 dark:text-slate-100">
              Sign &amp; Submit Transaction to BFT Mempool
            </h2>
            <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5 font-mono">
              Sender: {acc?.label} ({shortenHash(acc?.address ?? '', 10, 6)}) · Bound Key:{' '}
              {acc?.boundDeviceFingerprint ? shortenHash(acc.boundDeviceFingerprint, 8, 4) : 'binds on first tx'}
            </p>
          </div>

          <div className="inline-flex items-center gap-1 p-1 bg-slate-100 dark:bg-slate-800 rounded-lg">
            {(
              [
                { id: 'transfer', label: 'Transfer', icon: Send },
                { id: 'swap', label: 'CoW Swap', icon: ArrowLeftRight },
                { id: 'gov_vote', label: 'Sybil Vote', icon: Scale },
              ] as const
            ).map((opt) => {
              const Icon = opt.icon;
              return (
                <button
                  key={opt.id}
                  type="button"
                  onClick={() => setMode(opt.id)}
                  className={`px-3 py-1.5 text-xs font-medium rounded-md inline-flex items-center gap-1.5 cursor-pointer ${
                    mode === opt.id
                      ? 'bg-white dark:bg-slate-900 text-slate-900 dark:text-slate-100 shadow-xs'
                      : 'text-slate-600 dark:text-slate-400'
                  }`}
                >
                  <Icon className="w-3.5 h-3.5" />
                  {opt.label}
                </button>
              );
            })}
          </div>
        </div>

        {mode === 'transfer' && (
          <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
            <div className="md:col-span-2">
              <label htmlFor="ul-to" className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1">
                Recipient Address
              </label>
              <input
                id="ul-to"
                type="text"
                value={toAddress}
                onChange={(e) => setToAddress(e.target.value)}
                className="w-full px-3 py-2 text-xs font-mono bg-white dark:bg-slate-950 border border-slate-300 dark:border-slate-700 rounded-lg text-slate-900 dark:text-slate-100"
              />
            </div>
            <div className="grid grid-cols-2 gap-2">
              <div>
                <label htmlFor="ul-amt" className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1">
                  Amount
                </label>
                <input
                  id="ul-amt"
                  type="number"
                  min={0.01}
                  step="any"
                  value={amount}
                  onChange={(e) => setAmount(e.target.value)}
                  className="w-full px-3 py-2 text-xs font-mono bg-white dark:bg-slate-950 border border-slate-300 dark:border-slate-700 rounded-lg text-slate-900 dark:text-slate-100"
                />
              </div>
              <div>
                <label htmlFor="ul-asset" className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1">
                  Asset
                </label>
                <select
                  id="ul-asset"
                  value={asset}
                  onChange={(e) => setAsset(e.target.value as LedgerAsset)}
                  className="w-full px-2.5 py-2 text-xs bg-white dark:bg-slate-950 border border-slate-300 dark:border-slate-700 rounded-lg text-slate-900 dark:text-slate-100"
                >
                  <option value="VKT">VKT</option>
                  <option value="vUSD">vUSD</option>
                  <option value="vBTC">vBTC</option>
                </select>
              </div>
            </div>
          </div>
        )}

        {mode === 'swap' && (
          <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
            <div>
              <label htmlFor="ul-pool" className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1">
                Liquidity Pool
              </label>
              <select
                id="ul-pool"
                value={swapPool}
                onChange={(e) => setSwapPool(e.target.value as 'vkt-vusd' | 'vkt-vbtc')}
                className="w-full px-3 py-2 text-xs bg-white dark:bg-slate-950 border border-slate-300 dark:border-slate-700 rounded-lg text-slate-900 dark:text-slate-100"
              >
                <option value="vkt-vusd">VKT / vUSD</option>
                <option value="vkt-vbtc">VKT / vBTC</option>
              </select>
            </div>
            <div>
              <label htmlFor="ul-side" className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1">
                Direction
              </label>
              <select
                id="ul-side"
                value={swapSide}
                onChange={(e) => setSwapSide(e.target.value as 'buy_base' | 'sell_base')}
                className="w-full px-3 py-2 text-xs bg-white dark:bg-slate-950 border border-slate-300 dark:border-slate-700 rounded-lg text-slate-900 dark:text-slate-100"
              >
                <option value="buy_base">Buy VKT (Uniform CoW)</option>
                <option value="sell_base">Sell VKT (Uniform CoW)</option>
              </select>
            </div>
            <div>
              <label htmlFor="ul-swp-amt" className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1">
                Amount In
              </label>
              <input
                id="ul-swp-amt"
                type="number"
                min={0.01}
                step="any"
                value={swapAmount}
                onChange={(e) => setSwapAmount(e.target.value)}
                className="w-full px-3 py-2 text-xs font-mono bg-white dark:bg-slate-950 border border-slate-300 dark:border-slate-700 rounded-lg text-slate-900 dark:text-slate-100"
              />
            </div>
          </div>
        )}

        {mode === 'gov_vote' && (
          <div className="flex flex-wrap items-center justify-between gap-3 text-xs border border-slate-200 dark:border-slate-800 rounded-lg p-3">
            <div>
              <div className="font-mono text-slate-500 dark:text-slate-400">{activeProposal?.id ?? 'No Proposal'}</div>
              <div className="font-medium text-slate-900 dark:text-slate-100 mt-0.5">
                {activeProposal?.title ?? 'No active proposals'}
              </div>
              <div className="text-slate-500 dark:text-slate-400 mt-0.5">
                Requires verified Proof-of-Personhood identity in quadratic mode.
              </div>
            </div>
            <div className="flex items-center gap-2">
              <button
                type="button"
                onClick={() => setVoteChoice('for')}
                className={`px-3 py-1.5 rounded-md font-medium border cursor-pointer ${
                  voteChoice === 'for'
                    ? 'bg-emerald-700 border-emerald-700 text-white'
                    : 'border-slate-300 dark:border-slate-700 text-slate-700 dark:text-slate-300'
                }`}
              >
                For
              </button>
              <button
                type="button"
                onClick={() => setVoteChoice('against')}
                className={`px-3 py-1.5 rounded-md font-medium border cursor-pointer ${
                  voteChoice === 'against'
                    ? 'bg-red-700 border-red-700 text-white'
                    : 'border-slate-300 dark:border-slate-700 text-slate-700 dark:text-slate-300'
                }`}
              >
                Against
              </button>
            </div>
          </div>
        )}

        <div className="flex flex-wrap items-center justify-between gap-3 pt-1">
          <label className="flex items-center gap-2 text-xs text-slate-600 dark:text-slate-400 cursor-pointer">
            <input
              type="checkbox"
              checked={queueOnly}
              onChange={(e) => setQueueOnly(e.target.checked)}
              className="rounded border-slate-300 dark:border-slate-700"
            />
            Queue only (wait for next scheduled BFT round / test 3v3 partition hold)
          </label>

          <button
            type="submit"
            disabled={busy}
            className="px-4 py-2 text-xs font-medium bg-blue-700 hover:bg-blue-800 text-white rounded-lg inline-flex items-center gap-1.5 cursor-pointer disabled:opacity-50"
          >
            <ShieldCheck className="w-3.5 h-3.5" />
            {busy ? 'Signing ECDSA P-256…' : 'Sign & Broadcast to BFT'}
          </button>
        </div>
      </form>

      {/* Mempool Queue (only highlighted when non-empty) */}
      {ledgerSnapshot.mempool.length > 0 && (
        <div className="bg-amber-50 dark:bg-amber-950/30 border border-amber-200 dark:border-amber-900 rounded-xl p-4 space-y-2">
          <div className="flex items-center gap-2 text-xs font-semibold text-amber-900 dark:text-amber-300">
            <Clock className="w-4 h-4" />
            BFT Mempool Queue ({ledgerSnapshot.mempool.length} awaiting ≥66.7% Ed25519 QC)
          </div>
          <div className="divide-y divide-amber-200/70 dark:divide-amber-900/60 font-mono text-xs">
            {ledgerSnapshot.mempool.map((m) => (
              <div key={m.txId} className="py-2 flex flex-wrap justify-between gap-2 text-amber-900 dark:text-amber-200">
                <span>
                  {m.payload.kind.toUpperCase()} · {shortenHash(m.txHash, 10, 6)} · nonce {m.payload.nonce}
                </span>
                <span>lane {m.laneHint} · from {shortenHash(m.payload.fromAddress, 8, 4)}</span>
              </div>
            ))}
          </div>
        </div>
      )}

      {/* Finalized On-Chain Transactions */}
      <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl overflow-hidden">
        <div className="px-5 py-4 border-b border-slate-200 dark:border-slate-800 flex items-center gap-2">
          <Layers className="w-4 h-4 text-slate-600 dark:text-slate-400" />
          <div>
            <h2 className="text-base font-semibold text-slate-900 dark:text-slate-100">
              Finalized Authoritative Transactions ({ledgerSnapshot.finalizedTxs.length})
            </h2>
            <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
              Every row is ECDSA P-256 signed, committed inside a verified Ed25519 QC block, and backed by a binary SHA-256 Merkle proof.
            </p>
          </div>
        </div>
        {ledgerSnapshot.finalizedTxs.length === 0 ? (
          <div className="px-5 py-8 text-center text-xs text-slate-500 dark:text-slate-400">
            No user-signed transactions finalized yet. Sign and broadcast a transfer, CoW swap, or Sybil vote above.
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse text-xs">
              <thead>
                <tr className="border-b border-slate-200 dark:border-slate-800 text-slate-500 dark:text-slate-400 bg-slate-50/70 dark:bg-slate-800/40">
                  <th className="py-2.5 px-5">Block / Lane</th>
                  <th className="py-2.5 px-3">Type</th>
                  <th className="py-2.5 px-3">Summary</th>
                  <th className="py-2.5 px-3">Tx Hash</th>
                  <th className="py-2.5 px-5 text-right">Proof</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-200 dark:divide-slate-800">
                {ledgerSnapshot.finalizedTxs.slice(0, 20).map((tx) => (
                  <tr key={tx.txId} className="hover:bg-slate-50/60 dark:hover:bg-slate-800/40">
                    <td className="py-2.5 px-5 font-mono tabular-nums text-slate-900 dark:text-slate-100 whitespace-nowrap">
                      #{tx.blockHeight} · L{tx.lane}
                    </td>
                    <td className="py-2.5 px-3 font-mono uppercase text-slate-600 dark:text-slate-400 whitespace-nowrap">
                      {tx.kind}
                    </td>
                    <td className="py-2.5 px-3 text-slate-800 dark:text-slate-200">
                      {tx.summary}
                    </td>
                    <td className="py-2.5 px-3 font-mono text-slate-500 dark:text-slate-400 whitespace-nowrap">
                      {shortenHash(tx.txHash, 8, 6)}
                    </td>
                    <td className="py-2.5 px-5 text-right whitespace-nowrap">
                      <button
                        type="button"
                        onClick={() => handleVerifyProof(tx.txId)}
                        className="text-blue-700 dark:text-blue-400 hover:underline font-medium cursor-pointer"
                      >
                        Merkle Proof
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>

      {/* CoW Uniform Batch Settlement Reports */}
      {ledgerSnapshot.batchReports.length > 0 && (
        <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl overflow-hidden">
          <div className="px-5 py-3.5 border-b border-slate-200 dark:border-slate-800">
            <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
              CoW Uniform Batch Settlements (On-Chain)
            </h2>
          </div>
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse text-xs font-mono">
              <thead>
                <tr className="border-b border-slate-200 dark:border-slate-800 text-slate-500 dark:text-slate-400 bg-slate-50/70 dark:bg-slate-800/40 font-sans">
                  <th className="py-2.5 px-5">Block</th>
                  <th className="py-2.5 px-3">Pool</th>
                  <th className="py-2.5 px-3 text-right">Orders</th>
                  <th className="py-2.5 px-3 text-right">Clearing Price</th>
                  <th className="py-2.5 px-3 text-right">Invariant Drift</th>
                  <th className="py-2.5 px-5 text-right">MEV Saved</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-200 dark:divide-slate-800 tabular-nums">
                {ledgerSnapshot.batchReports.slice(0, 10).map((b) => (
                  <tr key={b.id}>
                    <td className="py-2.5 px-5">#{b.blockHeight}</td>
                    <td className="py-2.5 px-3 uppercase">{b.poolId}</td>
                    <td className="py-2.5 px-3 text-right">{b.ordersCleared}</td>
                    <td className="py-2.5 px-3 text-right">{b.clearingPrice}</td>
                    <td className="py-2.5 px-3 text-right text-emerald-700 dark:text-emerald-400">
                      {b.driftPpm} ppm
                    </td>
                    <td className="py-2.5 px-5 text-right">${b.mevSavedUsd.toLocaleString()}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}
    </div>
  );
};
