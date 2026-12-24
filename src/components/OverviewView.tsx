import React from 'react';
import { ArrowRight } from 'lucide-react';
import { shortenHash } from '../protocol/crypto';
import { computeChainComparison, computeLiveTheoreticalTps } from '../protocol/engine';
import type { ChainState, DagEpoch, Transaction } from '../protocol/types';
import { DagCanvas } from './DagCanvas';

interface OverviewViewProps {
  state: ChainState;
  darkMode: boolean;
  onSelectEpoch: (epoch: DagEpoch) => void;
  onSelectTx: (tx: Transaction) => void;
  onParallelBurst: () => void;
  onContendedBurst: () => void;
  onNavigate: (tab: string) => void;
  selectedEpochHeight?: number | null;
}

export const OverviewView: React.FC<OverviewViewProps> = ({
  state,
  darkMode,
  onSelectEpoch,
  onSelectTx,
  onParallelBurst,
  onContendedBurst,
  onNavigate,
  selectedEpochHeight,
}) => {
  const latestEpoch = state.epochs[state.epochs.length - 1];
  const theoreticalTps = computeLiveTheoreticalTps(state.params);
  const comparisonRows = computeChainComparison(state.params);
  const recentTxs = state.transactions.slice(0, 7);

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-end justify-between gap-4">
        <div>
          <h1 className="text-2xl font-bold tracking-tight text-slate-900 dark:text-slate-100">
            Vektor Network Overview
          </h1>
          <p className="text-sm text-slate-600 dark:text-slate-400 mt-1 max-w-2xl">
            A parallel BlockDAG Layer 1 replacing sequential queues, slow probabilistic finality, and MEV mempool extraction with deterministic state-key execution and uniform batch clearing.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <button
            type="button"
            onClick={onParallelBurst}
            className="px-4 py-2 text-xs font-medium bg-white dark:bg-slate-900 border border-slate-300 dark:border-slate-700 hover:bg-slate-50 dark:hover:bg-slate-800 text-slate-900 dark:text-slate-100 rounded-lg transition-colors whitespace-nowrap shrink-0 cursor-pointer"
          >
            Simulate 25 Parallel Txs
          </button>
          <button
            type="button"
            onClick={onContendedBurst}
            className="px-4 py-2 text-xs font-medium bg-white dark:bg-slate-900 border border-slate-300 dark:border-slate-700 hover:bg-slate-50 dark:hover:bg-slate-800 text-slate-900 dark:text-slate-100 rounded-lg transition-colors whitespace-nowrap shrink-0 cursor-pointer"
          >
            Simulate Hot-Key Burst
          </button>
        </div>
      </div>

      {/* Dominant visual anchor: interactive BlockDAG Canvas */}
      <DagCanvas
        epochs={state.epochs}
        params={state.params}
        darkMode={darkMode}
        onSelectEpoch={onSelectEpoch}
        selectedEpochHeight={selectedEpochHeight}
      />

      {/* Full-width 4-column KPI strip */}
      <div className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-4 border border-slate-200 dark:border-slate-800 rounded-xl bg-white dark:bg-slate-900 divide-y sm:divide-y-0 sm:divide-x divide-slate-200 dark:divide-slate-800">
        <div className="p-5">
          <div className="text-xs text-slate-500 dark:text-slate-400">Finalized Epoch</div>
          <div className="text-2xl font-semibold font-mono tabular-nums text-slate-900 dark:text-slate-100 mt-1">
            #{latestEpoch?.height ?? 0}
          </div>
          <div className="text-xs text-slate-500 dark:text-slate-400 mt-1">
            {state.pendingTxs.length} pending in queue · {(latestEpoch?.quorumWeightPct ?? 0).toFixed(1)}% quorum
          </div>
        </div>

        <div className="p-5">
          <div className="text-xs text-slate-500 dark:text-slate-400">Parallel Capacity</div>
          <div className="text-2xl font-semibold font-mono tabular-nums text-slate-900 dark:text-slate-100 mt-1">
            {theoreticalTps.toLocaleString()} TPS
          </div>
          <div className="text-xs text-slate-500 dark:text-slate-400 mt-1">
            {state.params.parallelLanes} lanes · {state.params.epochIntervalMs}ms cadence
          </div>
        </div>

        <div className="p-5">
          <div className="text-xs text-slate-500 dark:text-slate-400">Settlement Finality</div>
          <div className="text-2xl font-semibold font-mono tabular-nums text-emerald-700 dark:text-emerald-400 mt-1">
            {latestEpoch?.finalityMs ?? 360} ms
          </div>
          <div className="text-xs text-slate-500 dark:text-slate-400 mt-1">
            Two-phase BFT irreversible finality
          </div>
        </div>

        <div className="p-5">
          <div className="text-xs text-slate-500 dark:text-slate-400">VKT Burned / MEV Saved</div>
          <div className="text-2xl font-semibold font-mono tabular-nums text-slate-900 dark:text-slate-100 mt-1">
            ${Math.round(state.totalMevSavedUsd).toLocaleString()}
          </div>
          <div className="text-xs text-slate-500 dark:text-slate-400 mt-1 font-mono tabular-nums">
            {state.totalBurnedVkt.toFixed(4)} VKT burned · {Math.round(state.params.feeBurnRatio * 100)}% ratio
          </div>
        </div>
      </div>

      {/* Claim-to-proof architecture benchmark matrix */}
      <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl overflow-hidden">
        <div className="flex flex-wrap items-center justify-between gap-2 px-5 py-4 border-b border-slate-200 dark:border-slate-800">
          <div>
            <h2 className="text-base font-semibold text-slate-900 dark:text-slate-100">
              How Vektor Solves Legacy Bottlenecks
            </h2>
            <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
              Vektor row updates live whenever on-chain governance changes protocol parameters.
            </p>
          </div>
          <button
            type="button"
            onClick={() => onNavigate('governance')}
            className="text-xs font-medium text-blue-700 dark:text-blue-400 hover:underline flex items-center gap-1 whitespace-nowrap cursor-pointer"
          >
            Adjust protocol rules
            <ArrowRight className="w-3.5 h-3.5" />
          </button>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse text-sm">
            <thead>
              <tr className="border-b border-slate-200 dark:border-slate-800 text-xs font-medium text-slate-500 dark:text-slate-400 bg-slate-50/70 dark:bg-slate-800/40">
                <th className="py-3 px-5">Network</th>
                <th className="py-3 px-4">Finality</th>
                <th className="py-3 px-4 text-right">Throughput</th>
                <th className="py-3 px-4">Execution Model</th>
                <th className="py-3 px-4">MEV Protection</th>
                <th className="py-3 px-5">Fee Market</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-200 dark:divide-slate-800">
              {comparisonRows.map((row) => (
                <tr
                  key={row.network}
                  className={
                    row.isVektor
                      ? 'bg-blue-50/60 dark:bg-blue-950/25 font-medium'
                      : 'hover:bg-slate-50/60 dark:hover:bg-slate-800/30'
                  }
                >
                  <td className="py-3 px-5 text-slate-900 dark:text-slate-100 whitespace-nowrap">
                    {row.network}
                  </td>
                  <td
                    className={`py-3 px-4 font-mono tabular-nums text-xs whitespace-nowrap ${
                      row.isVektor
                        ? 'text-emerald-700 dark:text-emerald-400'
                        : 'text-slate-600 dark:text-slate-400'
                    }`}
                  >
                    {row.finalityLabel}
                  </td>
                  <td className="py-3 px-4 font-mono tabular-nums text-xs text-right text-slate-900 dark:text-slate-100 whitespace-nowrap">
                    {row.throughputTps.toLocaleString()} TPS
                  </td>
                  <td className="py-3 px-4 text-xs text-slate-700 dark:text-slate-300 whitespace-nowrap">
                    {row.parallelExecution}
                  </td>
                  <td className="py-3 px-4 text-xs text-slate-700 dark:text-slate-300 whitespace-nowrap">
                    {row.mevProtection}
                  </td>
                  <td className="py-3 px-5 text-xs text-slate-700 dark:text-slate-300 whitespace-nowrap">
                    {row.feePredictability}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>

      {/* Recent finalized transactions ledger */}
      <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl overflow-hidden">
        <div className="flex items-center justify-between gap-2 px-5 py-4 border-b border-slate-200 dark:border-slate-800">
          <h2 className="text-base font-semibold text-slate-900 dark:text-slate-100">
            Recent Finalized Transactions
          </h2>
          <button
            type="button"
            onClick={() => onNavigate('explorer')}
            className="text-xs font-medium text-blue-700 dark:text-blue-400 hover:underline flex items-center gap-1 whitespace-nowrap cursor-pointer"
          >
            Open Explorer
            <ArrowRight className="w-3.5 h-3.5" />
          </button>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse text-sm">
            <thead>
              <tr className="border-b border-slate-200 dark:border-slate-800 text-xs font-medium text-slate-500 dark:text-slate-400 bg-slate-50/70 dark:bg-slate-800/40">
                <th className="py-2.5 px-5">Hash</th>
                <th className="py-2.5 px-4">Type</th>
                <th className="py-2.5 px-4">Epoch / Lane</th>
                <th className="py-2.5 px-4">From</th>
                <th className="py-2.5 px-4 text-right">Amount</th>
                <th className="py-2.5 px-5 text-right">Fee</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-200 dark:divide-slate-800">
              {recentTxs.map((tx) => (
                <tr
                  key={tx.id}
                  onClick={() => onSelectTx(tx)}
                  className="hover:bg-slate-50 dark:hover:bg-slate-800/50 transition-colors cursor-pointer"
                >
                  <td className="py-2.5 px-5 font-mono text-xs text-blue-700 dark:text-blue-400 whitespace-nowrap">
                    {shortenHash(tx.hash, 8, 6)}
                  </td>
                  <td className="py-2.5 px-4 text-xs text-slate-700 dark:text-slate-300 capitalize whitespace-nowrap">
                    {tx.type.replace('_', ' ')}
                  </td>
                  <td className="py-2.5 px-4 font-mono tabular-nums text-xs text-slate-600 dark:text-slate-400 whitespace-nowrap">
                    #{tx.epochHeight} · Lane {tx.lane + 1}
                  </td>
                  <td className="py-2.5 px-4 font-mono text-xs text-slate-600 dark:text-slate-400 whitespace-nowrap">
                    {shortenHash(tx.from, 7, 4)}
                  </td>
                  <td className="py-2.5 px-4 font-mono tabular-nums text-xs text-right text-slate-900 dark:text-slate-100 whitespace-nowrap">
                    {tx.amount.toLocaleString()} {tx.asset}
                  </td>
                  <td className="py-2.5 px-5 font-mono tabular-nums text-xs text-right text-slate-500 dark:text-slate-400 whitespace-nowrap">
                    {tx.fee} VKT
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
};
