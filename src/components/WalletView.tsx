import React, { useEffect, useMemo, useState } from 'react';
import { Check, Copy, Plus } from 'lucide-react';
import { shortenHash } from '../protocol/crypto';
import { estimateFee } from '../protocol/engine';
import type { ChainState, Transaction } from '../protocol/types';

interface WalletViewProps {
  state: ChainState;
  onSwitchAccount: (address: string) => void;
  onCreateAccount: (label: string) => string | null;
  onSubmitTransfer: (input: {
    to: string;
    amount: number;
    asset: 'VKT' | 'vUSD' | 'vBTC';
    memo?: string;
    priorityMultiplier: number;
    customStateKey?: string;
  }) => string | null;
  onSelectTx: (tx: Transaction) => void;
  onParallelBurst: () => void;
  onContendedBurst: () => void;
}

export const WalletView: React.FC<WalletViewProps> = ({
  state,
  onSwitchAccount,
  onCreateAccount,
  onSubmitTransfer,
  onSelectTx,
  onParallelBurst,
  onContendedBurst,
}) => {
  const activeAccount = state.accounts[state.activeAccountAddress];
  const allAccounts = Object.values(state.accounts);
  const otherAccounts = allAccounts.filter((a) => a.address !== activeAccount?.address);

  const [recipient, setRecipient] = useState(otherAccounts[0]?.address ?? '');
  const [asset, setAsset] = useState<'VKT' | 'vUSD' | 'vBTC'>('VKT');
  const [amount, setAmount] = useState('');
  const [memo, setMemo] = useState('');
  const [customStateKey, setCustomStateKey] = useState('');
  const [priority, setPriority] = useState(1);
  const [formError, setFormError] = useState<string | null>(null);
  const [formSuccess, setFormSuccess] = useState<string | null>(null);

  const [newLabel, setNewLabel] = useState('');
  const [accountError, setAccountError] = useState<string | null>(null);
  const [showNewAccount, setShowNewAccount] = useState(false);
  const [copied, setCopied] = useState(false);

  // Keep recipient pointing at another account if the user switches active accounts
  useEffect(() => {
    if (activeAccount && recipient === activeAccount.address) {
      const nextOther = allAccounts.find((a) => a.address !== activeAccount.address);
      if (nextOther) setRecipient(nextOther.address);
    }
  }, [activeAccount, allAccounts, recipient]);

  const feeEstimate = estimateFee(state.params, state.pendingTxs.length, priority);

  const accountTxs = useMemo(() => {
    if (!activeAccount) return [];
    const all = [...state.pendingTxs, ...state.transactions];
    return all
      .filter((tx) => tx.from === activeAccount.address || tx.to === activeAccount.address)
      .slice(0, 20);
  }, [activeAccount, state.pendingTxs, state.transactions]);

  const handleCopy = () => {
    if (!activeAccount) return;
    navigator.clipboard?.writeText(activeAccount.address).catch(() => {});
    setCopied(true);
    setTimeout(() => setCopied(false), 1500);
  };

  const handleSend = (e: React.FormEvent) => {
    e.preventDefault();
    setFormError(null);
    setFormSuccess(null);
    const num = Number(amount);
    const err = onSubmitTransfer({
      to: recipient,
      amount: num,
      asset,
      memo,
      priorityMultiplier: priority,
      customStateKey,
    });
    if (err) {
      setFormError(err);
      return;
    }
    setFormSuccess(`Submitted ${num} ${asset} to next DAG epoch queue.`);
    setAmount('');
    setMemo('');
    setCustomStateKey('');
  };

  const handleCreate = (e: React.FormEvent) => {
    e.preventDefault();
    setAccountError(null);
    const err = onCreateAccount(newLabel);
    if (err) {
      setAccountError(err);
      return;
    }
    setNewLabel('');
    setShowNewAccount(false);
  };

  if (!activeAccount) return null;

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-end justify-between gap-4">
        <div>
          <h1 className="text-2xl font-bold tracking-tight text-slate-900 dark:text-slate-100">
            Wallet & Transfers
          </h1>
          <p className="text-sm text-slate-600 dark:text-slate-400 mt-1">
            Manage cryptographic vkt1 accounts, declare state-key footprints for parallel execution, and send assets.
          </p>
        </div>

        <button
          type="button"
          onClick={() => setShowNewAccount((v) => !v)}
          className="px-4 py-2 text-xs font-medium bg-white dark:bg-slate-900 border border-slate-300 dark:border-slate-700 hover:bg-slate-50 dark:hover:bg-slate-800 text-slate-900 dark:text-slate-100 rounded-lg inline-flex items-center gap-1.5 whitespace-nowrap cursor-pointer"
        >
          <Plus className="w-3.5 h-3.5" />
          New Account
        </button>
      </div>

      {showNewAccount && (
        <form
          onSubmit={handleCreate}
          className="flex flex-col sm:flex-row sm:items-end gap-3 p-4 bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl"
        >
          <div className="flex-1">
            <label
              htmlFor="new-account-label"
              className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1"
            >
              Account Label
            </label>
            <input
              id="new-account-label"
              type="text"
              value={newLabel}
              onChange={(e) => setNewLabel(e.target.value)}
              placeholder="e.g. Treasury Desk"
              className="w-full px-3 py-2 text-sm bg-white dark:bg-slate-950 border border-slate-300 dark:border-slate-700 rounded-lg text-slate-900 dark:text-slate-100"
            />
          </div>
          <div className="flex items-center gap-2">
            <button
              type="submit"
              className="px-4 py-2 text-xs font-medium bg-blue-700 hover:bg-blue-800 text-white rounded-lg whitespace-nowrap cursor-pointer"
            >
              Derive Keypair
            </button>
            <button
              type="button"
              onClick={() => {
                setShowNewAccount(false);
                setAccountError(null);
              }}
              className="px-4 py-2 text-xs font-medium border border-slate-300 dark:border-slate-700 text-slate-700 dark:text-slate-300 rounded-lg whitespace-nowrap cursor-pointer"
            >
              Cancel
            </button>
          </div>
          {accountError && (
            <div role="alert" className="sm:col-span-full w-full text-xs text-red-700 dark:text-red-300">
              {accountError}
            </div>
          )}
        </form>
      )}

      {/* Account switcher & balances */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6 items-start">
        <div className="lg:col-span-5 space-y-6">
          <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-5 space-y-4">
            <div>
              <label
                htmlFor="active-account-select"
                className="block text-xs font-medium text-slate-500 dark:text-slate-400 mb-1.5"
              >
                Active Wallet
              </label>
              <select
                id="active-account-select"
                value={activeAccount.address}
                onChange={(e) => onSwitchAccount(e.target.value)}
                className="w-full px-3 py-2 text-sm bg-slate-50 dark:bg-slate-800 border border-slate-300 dark:border-slate-700 rounded-lg text-slate-900 dark:text-slate-100"
              >
                {allAccounts.map((acc) => (
                  <option key={acc.address} value={acc.address}>
                    {acc.label} ({shortenHash(acc.address, 8, 4)})
                  </option>
                ))}
              </select>
            </div>

            <div className="flex items-center justify-between gap-2 text-xs font-mono text-slate-600 dark:text-slate-400 bg-slate-50 dark:bg-slate-800/60 border border-slate-200 dark:border-slate-700 rounded-lg px-3 py-2">
              <span className="truncate">{activeAccount.address}</span>
              <button
                type="button"
                onClick={handleCopy}
                aria-label="Copy wallet address"
                className="text-slate-500 hover:text-slate-900 dark:hover:text-slate-100 shrink-0 cursor-pointer"
              >
                {copied ? <Check className="w-3.5 h-3.5 text-emerald-600" /> : <Copy className="w-3.5 h-3.5" />}
              </button>
            </div>

            <div className="divide-y divide-slate-200 dark:divide-slate-800 pt-1">
              <div className="flex items-center justify-between py-2.5">
                <span className="text-sm text-slate-600 dark:text-slate-400">VKT (Liquid)</span>
                <span className="font-mono tabular-nums text-base font-semibold text-slate-900 dark:text-slate-100">
                  {activeAccount.balances.VKT.toLocaleString(undefined, { maximumFractionDigits: 4 })} VKT
                </span>
              </div>
              <div className="flex items-center justify-between py-2.5">
                <span className="text-sm text-slate-600 dark:text-slate-400">VKT (Staked)</span>
                <span className="font-mono tabular-nums text-sm text-slate-900 dark:text-slate-100">
                  {activeAccount.stakedVkt.toLocaleString(undefined, { maximumFractionDigits: 2 })} VKT
                </span>
              </div>
              <div className="flex items-center justify-between py-2.5">
                <span className="text-sm text-slate-600 dark:text-slate-400">vUSD</span>
                <span className="font-mono tabular-nums text-sm text-slate-900 dark:text-slate-100">
                  {activeAccount.balances.vUSD.toLocaleString(undefined, { maximumFractionDigits: 2 })} vUSD
                </span>
              </div>
              <div className="flex items-center justify-between py-2.5">
                <span className="text-sm text-slate-600 dark:text-slate-400">vBTC</span>
                <span className="font-mono tabular-nums text-sm text-slate-900 dark:text-slate-100">
                  {activeAccount.balances.vBTC.toFixed(4)} vBTC
                </span>
              </div>
              <div className="flex items-center justify-between py-2.5">
                <span className="text-sm text-slate-600 dark:text-slate-400">Account Nonce</span>
                <span className="font-mono tabular-nums text-xs text-slate-600 dark:text-slate-400">
                  {activeAccount.nonce}
                </span>
              </div>
            </div>
          </div>

          <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-5 space-y-3">
            <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
              Parallel Execution Stress Tests
            </h2>
            <p className="text-xs text-slate-500 dark:text-slate-400">
              Compare how Vektor spreads disjoint state-key transactions across lanes while safely serializing hot-key conflicts.
            </p>
            <div className="flex flex-wrap gap-2 pt-1">
              <button
                type="button"
                onClick={onParallelBurst}
                className="px-3.5 py-2 text-xs font-medium border border-slate-300 dark:border-slate-700 hover:bg-slate-50 dark:hover:bg-slate-800 text-slate-900 dark:text-slate-100 rounded-lg cursor-pointer"
              >
                Queue 25 Parallel Txs
              </button>
              <button
                type="button"
                onClick={onContendedBurst}
                className="px-3.5 py-2 text-xs font-medium border border-slate-300 dark:border-slate-700 hover:bg-slate-50 dark:hover:bg-slate-800 text-slate-900 dark:text-slate-100 rounded-lg cursor-pointer"
              >
                Queue Hot-Key Burst
              </button>
            </div>
          </div>
        </div>

        {/* Send form */}
        <form
          onSubmit={handleSend}
          className="lg:col-span-7 bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-6 space-y-4"
        >
          <div>
            <h2 className="text-base font-semibold text-slate-900 dark:text-slate-100">
              Send Assets
            </h2>
            <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
              Signed client-side with SHA-256 hash commitment and routed through parallel DAG lanes.
            </p>
          </div>

          <div className="space-y-1.5">
            <div className="flex items-center justify-between">
              <label
                htmlFor="send-recipient"
                className="text-xs font-medium text-slate-700 dark:text-slate-300"
              >
                Recipient Address
              </label>
              {otherAccounts.length > 0 && (
                <div className="flex items-center gap-2 text-xs">
                  {otherAccounts.slice(0, 2).map((acc) => (
                    <button
                      key={acc.address}
                      type="button"
                      onClick={() => setRecipient(acc.address)}
                      className="text-blue-700 dark:text-blue-400 hover:underline cursor-pointer"
                    >
                      Use {acc.label.split(' ')[0]}
                    </button>
                  ))}
                </div>
              )}
            </div>
            <input
              id="send-recipient"
              type="text"
              value={recipient}
              onChange={(e) => setRecipient(e.target.value)}
              placeholder="vkt1..."
              className="w-full px-3 py-2 text-sm font-mono bg-white dark:bg-slate-950 border border-slate-300 dark:border-slate-700 rounded-lg text-slate-900 dark:text-slate-100"
            />
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
            <div className="sm:col-span-2">
              <label
                htmlFor="send-amount"
                className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1"
              >
                Amount
              </label>
              <input
                id="send-amount"
                type="number"
                step="any"
                min="0"
                value={amount}
                onChange={(e) => setAmount(e.target.value)}
                placeholder="0.00"
                className="w-full px-3 py-2 text-sm font-mono tabular-nums bg-white dark:bg-slate-950 border border-slate-300 dark:border-slate-700 rounded-lg text-slate-900 dark:text-slate-100"
              />
            </div>
            <div>
              <label
                htmlFor="send-asset"
                className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1"
              >
                Asset
              </label>
              <select
                id="send-asset"
                value={asset}
                onChange={(e) => setAsset(e.target.value as 'VKT' | 'vUSD' | 'vBTC')}
                className="w-full px-3 py-2 text-sm bg-white dark:bg-slate-950 border border-slate-300 dark:border-slate-700 rounded-lg text-slate-900 dark:text-slate-100"
              >
                <option value="VKT">VKT</option>
                <option value="vUSD">vUSD</option>
                <option value="vBTC">vBTC</option>
              </select>
            </div>
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
            <div>
              <label
                htmlFor="send-memo"
                className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1"
              >
                Memo (optional)
              </label>
              <input
                id="send-memo"
                type="text"
                value={memo}
                onChange={(e) => setMemo(e.target.value)}
                placeholder="Invoice reference"
                className="w-full px-3 py-2 text-sm bg-white dark:bg-slate-950 border border-slate-300 dark:border-slate-700 rounded-lg text-slate-900 dark:text-slate-100"
              />
            </div>
            <div>
              <label
                htmlFor="send-state-key"
                className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1"
              >
                Custom State Key (optional)
              </label>
              <input
                id="send-state-key"
                type="text"
                value={customStateKey}
                onChange={(e) => setCustomStateKey(e.target.value)}
                placeholder="e.g. desk-alpha"
                className="w-full px-3 py-2 text-sm font-mono bg-white dark:bg-slate-950 border border-slate-300 dark:border-slate-700 rounded-lg text-slate-900 dark:text-slate-100"
              />
            </div>
          </div>

          <div className="flex flex-wrap items-center justify-between gap-3 pt-2 border-t border-slate-200 dark:border-slate-800 text-xs">
            <div className="flex items-center gap-2">
              <span className="text-slate-500 dark:text-slate-400">Priority:</span>
              {[1, 2, 4].map((mult) => (
                <button
                  key={mult}
                  type="button"
                  onClick={() => setPriority(mult)}
                  className={`px-2.5 py-1 rounded-md font-medium cursor-pointer ${
                    priority === mult
                      ? 'bg-slate-900 dark:bg-blue-700 text-white'
                      : 'bg-slate-100 dark:bg-slate-800 text-slate-700 dark:text-slate-300'
                  }`}
                >
                  {mult === 1 ? 'Standard' : `${mult}x`}
                </button>
              ))}
            </div>
            <div className="font-mono tabular-nums text-slate-700 dark:text-slate-300">
              Fee: {feeEstimate} VKT ({Math.round(state.params.feeBurnRatio * 100)}% burned)
            </div>
          </div>

          {formError && (
            <div
              role="alert"
              className="text-xs text-red-800 dark:text-red-300 bg-red-50 dark:bg-red-950/40 border border-red-200 dark:border-red-900 rounded-lg px-3 py-2"
            >
              {formError}
            </div>
          )}

          {formSuccess && (
            <div className="text-xs text-emerald-800 dark:text-emerald-300 bg-emerald-50 dark:bg-emerald-950/40 border border-emerald-200 dark:border-emerald-900 rounded-lg px-3 py-2">
              {formSuccess}
            </div>
          )}

          <button
            type="submit"
            className="w-full sm:w-auto px-5 py-2.5 text-sm font-medium bg-blue-700 hover:bg-blue-800 text-white rounded-lg transition-colors cursor-pointer"
          >
            Sign & Broadcast Transaction
          </button>
        </form>
      </div>

      {/* Active account history */}
      <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl overflow-hidden">
        <div className="px-5 py-4 border-b border-slate-200 dark:border-slate-800">
          <h2 className="text-base font-semibold text-slate-900 dark:text-slate-100">
            Account Activity ({activeAccount.label})
          </h2>
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse text-sm">
            <thead>
              <tr className="border-b border-slate-200 dark:border-slate-800 text-xs font-medium text-slate-500 dark:text-slate-400 bg-slate-50/70 dark:bg-slate-800/40">
                <th className="py-2.5 px-5">Hash</th>
                <th className="py-2.5 px-4">Direction</th>
                <th className="py-2.5 px-4">Type</th>
                <th className="py-2.5 px-4">Status</th>
                <th className="py-2.5 px-5 text-right">Amount</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-200 dark:divide-slate-800">
              {accountTxs.length === 0 ? (
                <tr>
                  <td colSpan={5} className="py-8 px-5 text-center text-xs text-slate-500 dark:text-slate-400">
                    No activity recorded yet for this account.
                  </td>
                </tr>
              ) : (
                accountTxs.map((tx) => {
                  const isOutgoing = tx.from === activeAccount.address;
                  return (
                    <tr
                      key={tx.id}
                      onClick={() => onSelectTx(tx)}
                      className="hover:bg-slate-50 dark:hover:bg-slate-800/50 transition-colors cursor-pointer"
                    >
                      <td className="py-2.5 px-5 font-mono text-xs text-blue-700 dark:text-blue-400">
                        {shortenHash(tx.hash, 8, 6)}
                      </td>
                      <td className="py-2.5 px-4 text-xs text-slate-700 dark:text-slate-300">
                        {isOutgoing ? 'Outgoing' : 'Incoming'}
                      </td>
                      <td className="py-2.5 px-4 text-xs text-slate-600 dark:text-slate-400 capitalize">
                        {tx.type.replace('_', ' ')}
                      </td>
                      <td
                        className={`py-2.5 px-4 text-xs capitalize ${
                          tx.status === 'finalized'
                            ? 'text-emerald-700 dark:text-emerald-400'
                            : 'text-amber-700 dark:text-amber-400'
                        }`}
                      >
                        {tx.status}
                      </td>
                      <td className="py-2.5 px-5 font-mono tabular-nums text-xs text-right text-slate-900 dark:text-slate-100">
                        {isOutgoing ? '-' : '+'}
                        {tx.amount.toLocaleString()} {tx.asset}
                      </td>
                    </tr>
                  );
                })
              )}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
};
