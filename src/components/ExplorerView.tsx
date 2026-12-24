import React, { useMemo, useState } from 'react';
import { CheckCircle2, Search, ShieldAlert, ShieldCheck } from 'lucide-react';
import { shortenHash } from '../protocol/crypto';
import { auditChainIntegrity } from '../protocol/engine';
import type { ChainAuditReport, ChainState, DagEpoch, Transaction, TxType } from '../protocol/types';

interface ExplorerViewProps {
  state: ChainState;
  onSelectEpoch: (epoch: DagEpoch) => void;
  onSelectTx: (tx: Transaction) => void;
}

const TX_FILTERS: Array<{ id: 'all' | TxType; label: string }> = [
  { id: 'all', label: 'All' },
  { id: 'transfer', label: 'Transfers' },
  { id: 'swap', label: 'Swaps' },
  { id: 'stake', label: 'Staking' },
  { id: 'governance', label: 'Governance' },
  { id: 'liquidity', label: 'Liquidity' },
];

export const ExplorerView: React.FC<ExplorerViewProps> = ({
  state,
  onSelectEpoch,
  onSelectTx,
}) => {
  const [subTab, setSubTab] = useState<'transactions' | 'epochs'>('transactions');
  const [typeFilter, setTypeFilter] = useState<'all' | TxType>('all');
  const [query, setQuery] = useState('');
  const [auditReport, setAuditReport] = useState<ChainAuditReport | null>(null);

  const filteredTxs = useMemo(() => {
    const q = query.trim().toLowerCase();
    const all = [...state.pendingTxs, ...state.transactions];
    return all.filter((tx) => {
      if (typeFilter !== 'all' && tx.type !== typeFilter) return false;
      if (!q) return true;
      return (
        tx.hash.toLowerCase().includes(q) ||
        tx.id.toLowerCase().includes(q) ||
        tx.from.toLowerCase().includes(q) ||
        tx.to.toLowerCase().includes(q) ||
        (tx.memo?.toLowerCase().includes(q) ?? false) ||
        String(tx.epochHeight).includes(q)
      );
    });
  }, [state.pendingTxs, state.transactions, typeFilter, query]);

  const filteredEpochs = useMemo(() => {
    const q = query.trim().toLowerCase();
    return [...state.epochs].reverse().filter((ep) => {
      if (!q) return true;
      return (
        ep.hash.toLowerCase().includes(q) ||
        ep.merkleRoot.toLowerCase().includes(q) ||
        String(ep.height).includes(q)
      );
    });
  }, [state.epochs, query]);

  const runAudit = () => {
    setAuditReport(auditChainIntegrity(state));
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-end justify-between gap-4">
        <div>
          <h1 className="text-2xl font-bold tracking-tight text-slate-900 dark:text-slate-100">
            BlockDAG Explorer
          </h1>
          <p className="text-sm text-slate-600 dark:text-slate-400 mt-1">
            Search any transaction, address, memo, or epoch height and independently audit the entire DAG window.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <button
            type="button"
            onClick={runAudit}
            className="px-3.5 py-2 text-xs font-medium bg-white dark:bg-slate-900 border border-slate-300 dark:border-slate-700 hover:bg-slate-50 dark:hover:bg-slate-800 text-slate-900 dark:text-slate-100 rounded-lg inline-flex items-center gap-1.5 whitespace-nowrap cursor-pointer"
          >
            <ShieldCheck className="w-3.5 h-3.5" />
            Verify Full Chain
          </button>

          <div
            className="flex items-center gap-1 p-1 bg-slate-100 dark:bg-slate-800 rounded-lg"
            role="group"
            aria-label="Explorer ledger view"
          >
            <button
              type="button"
              onClick={() => setSubTab('transactions')}
              className={`px-3 py-1.5 text-xs font-medium rounded-md whitespace-nowrap cursor-pointer ${
                subTab === 'transactions'
                  ? 'bg-white dark:bg-slate-900 text-slate-900 dark:text-slate-100 shadow-xs'
                  : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-100'
              }`}
            >
              Transactions ({state.transactions.length + state.pendingTxs.length})
            </button>
            <button
              type="button"
              onClick={() => setSubTab('epochs')}
              className={`px-3 py-1.5 text-xs font-medium rounded-md whitespace-nowrap cursor-pointer ${
                subTab === 'epochs'
                  ? 'bg-white dark:bg-slate-900 text-slate-900 dark:text-slate-100 shadow-xs'
                  : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-100'
              }`}
            >
              DAG Epochs ({state.epochs.length})
            </button>
          </div>
        </div>
      </div>

      {auditReport && (
        <div
          role="status"
          className={`flex flex-wrap items-center justify-between gap-3 px-4 py-3 rounded-xl border text-xs ${
            auditReport.ok
              ? 'bg-emerald-50 dark:bg-emerald-950/40 border-emerald-200 dark:border-emerald-900 text-emerald-900 dark:text-emerald-200'
              : 'bg-red-50 dark:bg-red-950/40 border-red-200 dark:border-red-900 text-red-900 dark:text-red-200'
          }`}
        >
          <div className="flex items-center gap-2 font-medium">
            {auditReport.ok ? (
              <CheckCircle2 className="w-4 h-4 shrink-0" />
            ) : (
              <ShieldAlert className="w-4 h-4 shrink-0" />
            )}
            <span>
              {auditReport.ok
                ? 'Full cryptographic audit passed — zero hash, Merkle, Verkle, or DAG link anomalies.'
                : `Audit flagged ${auditReport.anomalies.length} integrity anomalies: ${auditReport.anomalies[0]}`}
            </span>
          </div>
          <div className="font-mono tabular-nums">
            {auditReport.epochsChecked} epochs · {auditReport.transactionsVerified} txs ·{' '}
            {auditReport.merkleRootsMatched} Merkle roots · {auditReport.dagLinksVerified} DAG links
          </div>
        </div>
      )}

      {/* Search & filter bar */}
      <div className="flex flex-col md:flex-row md:items-center justify-between gap-3">
        <div className="relative w-full md:max-w-md">
          <Search className="w-4 h-4 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none" />
          <label htmlFor="explorer-search" className="sr-only">
            Search transactions and epochs
          </label>
          <input
            id="explorer-search"
            type="text"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder="Search by SHA-256 hash, vkt1 address, memo, or epoch..."
            className="w-full pl-9 pr-3 py-2 text-sm bg-white dark:bg-slate-900 border border-slate-300 dark:border-slate-700 rounded-lg text-slate-900 dark:text-slate-100 placeholder:text-slate-400"
          />
        </div>

        {subTab === 'transactions' && (
          <div className="flex items-center gap-1 overflow-x-auto pb-1 md:pb-0">
            {TX_FILTERS.map((f) => (
              <button
                key={f.id}
                type="button"
                onClick={() => setTypeFilter(f.id)}
                className={`px-3 py-1.5 text-xs font-medium rounded-md whitespace-nowrap shrink-0 transition-colors cursor-pointer ${
                  typeFilter === f.id
                    ? 'bg-slate-900 dark:bg-blue-700 text-white'
                    : 'bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-700 text-slate-600 dark:text-slate-300 hover:bg-slate-50 dark:hover:bg-slate-800'
                }`}
              >
                {f.label}
              </button>
            ))}
          </div>
        )}
      </div>

      {/* Results table */}
      <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl overflow-hidden">
        {subTab === 'transactions' ? (
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse text-sm">
              <thead>
                <tr className="border-b border-slate-200 dark:border-slate-800 text-xs font-medium text-slate-500 dark:text-slate-400 bg-slate-50/70 dark:bg-slate-800/40">
                  <th className="py-3 px-5">Hash</th>
                  <th className="py-3 px-4">Type</th>
                  <th className="py-3 px-4">Status</th>
                  <th className="py-3 px-4">Epoch / Lane</th>
                  <th className="py-3 px-4">Memo / Route</th>
                  <th className="py-3 px-5 text-right">Amount</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-200 dark:divide-slate-800">
                {filteredTxs.length === 0 ? (
                  <tr>
                    <td colSpan={6} className="py-10 px-5 text-center text-sm text-slate-500 dark:text-slate-400">
                      No transactions match your search or filter.
                    </td>
                  </tr>
                ) : (
                  filteredTxs.slice(0, 60).map((tx) => (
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
                      <td
                        className={`py-2.5 px-4 text-xs whitespace-nowrap capitalize ${
                          tx.status === 'finalized'
                            ? 'text-emerald-700 dark:text-emerald-400'
                            : 'text-amber-700 dark:text-amber-400'
                        }`}
                      >
                        {tx.status}
                      </td>
                      <td className="py-2.5 px-4 font-mono tabular-nums text-xs text-slate-600 dark:text-slate-400 whitespace-nowrap">
                        #{tx.epochHeight} · L{tx.lane + 1}
                        {tx.serializedReason ? ' (serial)' : ''}
                      </td>
                      <td className="py-2.5 px-4 text-xs text-slate-600 dark:text-slate-400 max-w-[220px] truncate">
                        {tx.memo ?? `${shortenHash(tx.from, 6, 3)} → ${shortenHash(tx.to, 6, 3)}`}
                      </td>
                      <td className="py-2.5 px-5 font-mono tabular-nums text-xs text-right text-slate-900 dark:text-slate-100 whitespace-nowrap">
                        {tx.amount.toLocaleString()} {tx.asset}
                      </td>
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse text-sm">
              <thead>
                <tr className="border-b border-slate-200 dark:border-slate-800 text-xs font-medium text-slate-500 dark:text-slate-400 bg-slate-50/70 dark:bg-slate-800/40">
                  <th className="py-3 px-5">Epoch</th>
                  <th className="py-3 px-4">Hash</th>
                  <th className="py-3 px-4">Parents</th>
                  <th className="py-3 px-4 text-right">Txs</th>
                  <th className="py-3 px-4 text-right">Finality</th>
                  <th className="py-3 px-4 text-right">Quorum</th>
                  <th className="py-3 px-5 text-right">Burned</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-200 dark:divide-slate-800">
                {filteredEpochs.map((ep) => (
                  <tr
                    key={ep.height}
                    onClick={() => onSelectEpoch(ep)}
                    className="hover:bg-slate-50 dark:hover:bg-slate-800/50 transition-colors cursor-pointer"
                  >
                    <td className="py-2.5 px-5 font-mono tabular-nums text-xs font-semibold text-blue-700 dark:text-blue-400 whitespace-nowrap">
                      #{ep.height}
                    </td>
                    <td className="py-2.5 px-4 font-mono text-xs text-slate-700 dark:text-slate-300 whitespace-nowrap">
                      {shortenHash(ep.hash, 10, 6)}
                    </td>
                    <td className="py-2.5 px-4 text-xs text-slate-600 dark:text-slate-400 whitespace-nowrap">
                      {ep.parentHashes.length} DAG tips
                    </td>
                    <td className="py-2.5 px-4 font-mono tabular-nums text-xs text-right text-slate-900 dark:text-slate-100">
                      {ep.txIds.length}
                    </td>
                    <td className="py-2.5 px-4 font-mono tabular-nums text-xs text-right text-emerald-700 dark:text-emerald-400">
                      {ep.finalityMs} ms
                    </td>
                    <td className="py-2.5 px-4 font-mono tabular-nums text-xs text-right text-slate-700 dark:text-slate-300">
                      {ep.quorumWeightPct.toFixed(1)}%
                    </td>
                    <td className="py-2.5 px-5 font-mono tabular-nums text-xs text-right text-slate-600 dark:text-slate-400">
                      {ep.burnedVkt.toFixed(4)} VKT
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  );
};
