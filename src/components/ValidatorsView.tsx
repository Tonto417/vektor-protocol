import React, { useState } from 'react';
import { calculateVotingPower, estimateStakingAprPct } from '../protocol/engine';
import type { ChainState } from '../protocol/types';

interface ValidatorsViewProps {
  state: ChainState;
  onStake: (validatorId: string, amount: number) => string | null;
  onUnstake: (validatorId: string, amount: number) => string | null;
  onClaimRewards: () => string | null;
  onRegisterValidator: (input: {
    name: string;
    region: string;
    commissionPct: number;
    selfStake: number;
  }) => string | null;
}

export const ValidatorsView: React.FC<ValidatorsViewProps> = ({
  state,
  onStake,
  onUnstake,
  onClaimRewards,
  onRegisterValidator,
}) => {
  const account = state.accounts[state.activeAccountAddress];
  const [selectedValId, setSelectedValId] = useState<string>(state.validators[0]?.id ?? '');
  const selectedVal = state.validators.find((v) => v.id === selectedValId) ?? state.validators[0] ?? null;
  const [stakeAmount, setStakeAmount] = useState('250');
  const [actionMode, setActionMode] = useState<'delegate' | 'undelegate'>('delegate');
  const [feedback, setFeedback] = useState<{ type: 'error' | 'success'; text: string } | null>(null);

  const [showRegister, setShowRegister] = useState(false);
  const [valName, setValName] = useState('');
  const [valRegion, setValRegion] = useState('');
  const [valCommission, setValCommission] = useState('5');
  const [valSelfStake, setValSelfStake] = useState('1000');

  const totalStake = state.validators.reduce((s, v) => s + v.selfStake + v.delegatedStake, 0);
  const myVotingPower = account ? calculateVotingPower(account.stakedVkt, state.params.votingMode) : 0;
  const stakingApr = estimateStakingAprPct(state);

  const handleStakeAction = (e: React.FormEvent) => {
    e.preventDefault();
    if (!selectedVal) return;
    setFeedback(null);
    const num = Number(stakeAmount);
    const err =
      actionMode === 'delegate'
        ? onStake(selectedVal.id, num)
        : onUnstake(selectedVal.id, num);
    if (err) {
      setFeedback({ type: 'error', text: err });
      return;
    }
    setFeedback({
      type: 'success',
      text:
        actionMode === 'delegate'
          ? `Delegated ${num} VKT to ${selectedVal.name}.`
          : `Undelegated ${num} VKT from ${selectedVal.name}.`,
    });
  };

  const handleClaim = () => {
    setFeedback(null);
    const err = onClaimRewards();
    if (err) {
      setFeedback({ type: 'error', text: err });
      return;
    }
    setFeedback({ type: 'success', text: 'Pending staking rewards claimed to active wallet.' });
  };

  const handleRegister = (e: React.FormEvent) => {
    e.preventDefault();
    setFeedback(null);
    const err = onRegisterValidator({
      name: valName,
      region: valRegion,
      commissionPct: Number(valCommission),
      selfStake: Number(valSelfStake),
    });
    if (err) {
      setFeedback({ type: 'error', text: err });
      return;
    }
    setFeedback({ type: 'success', text: `Registered validator ${valName} into active consensus committee.` });
    setValName('');
    setValRegion('');
    setShowRegister(false);
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-end justify-between gap-4">
        <div>
          <h1 className="text-2xl font-bold tracking-tight text-slate-900 dark:text-slate-100">
            Staking & Validators
          </h1>
          <p className="text-sm text-slate-600 dark:text-slate-400 mt-1">
            Delegate VKT to secure sub-second BFT finality and earn epoch rewards. Voting power uses{' '}
            <span className="font-medium text-slate-900 dark:text-slate-100">
              {state.params.votingMode === 'quadratic' ? 'quadratic dampening (√stake)' : 'linear stake weighting'}
            </span>
            .
          </p>
        </div>

        <button
          type="button"
          onClick={() => setShowRegister((v) => !v)}
          className="px-4 py-2 text-xs font-medium bg-white dark:bg-slate-900 border border-slate-300 dark:border-slate-700 hover:bg-slate-50 dark:hover:bg-slate-800 text-slate-900 dark:text-slate-100 rounded-lg whitespace-nowrap cursor-pointer"
        >
          Register Validator
        </button>
      </div>

      {/* Staking summary strip */}
      <div className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-4 border border-slate-200 dark:border-slate-800 rounded-xl bg-white dark:bg-slate-900 divide-y sm:divide-y-0 sm:divide-x divide-slate-200 dark:divide-slate-800">
        <div className="p-4">
          <div className="text-xs text-slate-500 dark:text-slate-400">Total Network Stake</div>
          <div className="font-mono tabular-nums text-lg font-semibold text-slate-900 dark:text-slate-100 mt-1">
            {Math.round(totalStake).toLocaleString()} VKT
          </div>
          <div className="text-xs text-emerald-700 dark:text-emerald-400 mt-0.5 font-mono tabular-nums">
            ~{stakingApr.toFixed(2)}% est. APR
          </div>
        </div>
        <div className="p-4">
          <div className="text-xs text-slate-500 dark:text-slate-400">Your Staked VKT</div>
          <div className="font-mono tabular-nums text-lg font-semibold text-slate-900 dark:text-slate-100 mt-1">
            {(account?.stakedVkt ?? 0).toLocaleString()} VKT
          </div>
        </div>
        <div className="p-4">
          <div className="text-xs text-slate-500 dark:text-slate-400">Governance Voting Power</div>
          <div className="font-mono tabular-nums text-lg font-semibold text-slate-900 dark:text-slate-100 mt-1">
            {myVotingPower.toLocaleString()} VP
          </div>
        </div>
        <div className="p-4 flex items-center justify-between gap-2">
          <div>
            <div className="text-xs text-slate-500 dark:text-slate-400">Pending Rewards</div>
            <div className="font-mono tabular-nums text-lg font-semibold text-emerald-700 dark:text-emerald-400 mt-1">
              {(account?.pendingRewards ?? 0).toFixed(4)} VKT
            </div>
          </div>
          <button
            type="button"
            onClick={handleClaim}
            className="px-3 py-1.5 text-xs font-medium bg-slate-900 dark:bg-blue-700 text-white rounded-lg hover:bg-slate-800 dark:hover:bg-blue-800 whitespace-nowrap cursor-pointer"
          >
            Claim
          </button>
        </div>
      </div>

      {showRegister && (
        <form
          onSubmit={handleRegister}
          className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-5 space-y-4"
        >
          <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
            Launch New Validator Node (Min 1,000 VKT bond)
          </h2>
          <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3">
            <div>
              <label htmlFor="val-name" className="block text-xs text-slate-600 dark:text-slate-400 mb-1">
                Node Name
              </label>
              <input
                id="val-name"
                type="text"
                value={valName}
                onChange={(e) => setValName(e.target.value)}
                placeholder="Alpine Quorum"
                className="w-full px-3 py-2 text-sm bg-white dark:bg-slate-950 border border-slate-300 dark:border-slate-700 rounded-lg text-slate-900 dark:text-slate-100"
              />
            </div>
            <div>
              <label htmlFor="val-region" className="block text-xs text-slate-600 dark:text-slate-400 mb-1">
                Region
              </label>
              <input
                id="val-region"
                type="text"
                value={valRegion}
                onChange={(e) => setValRegion(e.target.value)}
                placeholder="Geneva, CH"
                className="w-full px-3 py-2 text-sm bg-white dark:bg-slate-950 border border-slate-300 dark:border-slate-700 rounded-lg text-slate-900 dark:text-slate-100"
              />
            </div>
            <div>
              <label htmlFor="val-comm" className="block text-xs text-slate-600 dark:text-slate-400 mb-1">
                Commission (%)
              </label>
              <input
                id="val-comm"
                type="number"
                step="0.5"
                min="0"
                max="25"
                value={valCommission}
                onChange={(e) => setValCommission(e.target.value)}
                className="w-full px-3 py-2 text-sm font-mono bg-white dark:bg-slate-950 border border-slate-300 dark:border-slate-700 rounded-lg text-slate-900 dark:text-slate-100"
              />
            </div>
            <div>
              <label htmlFor="val-stake" className="block text-xs text-slate-600 dark:text-slate-400 mb-1">
                Self-Stake (VKT)
              </label>
              <input
                id="val-stake"
                type="number"
                min="1000"
                value={valSelfStake}
                onChange={(e) => setValSelfStake(e.target.value)}
                className="w-full px-3 py-2 text-sm font-mono bg-white dark:bg-slate-950 border border-slate-300 dark:border-slate-700 rounded-lg text-slate-900 dark:text-slate-100"
              />
            </div>
          </div>
          <div className="flex gap-2">
            <button
              type="submit"
              className="px-4 py-2 text-xs font-medium bg-blue-700 hover:bg-blue-800 text-white rounded-lg cursor-pointer"
            >
              Bond & Register
            </button>
            <button
              type="button"
              onClick={() => setShowRegister(false)}
              className="px-4 py-2 text-xs font-medium border border-slate-300 dark:border-slate-700 text-slate-700 dark:text-slate-300 rounded-lg cursor-pointer"
            >
              Cancel
            </button>
          </div>
        </form>
      )}

      {feedback && (
        <div
          role={feedback.type === 'error' ? 'alert' : 'status'}
          className={`text-xs px-4 py-2.5 rounded-lg border ${
            feedback.type === 'error'
              ? 'bg-red-50 dark:bg-red-950/40 border-red-200 dark:border-red-900 text-red-800 dark:text-red-300'
              : 'bg-emerald-50 dark:bg-emerald-950/40 border-emerald-200 dark:border-emerald-900 text-emerald-800 dark:text-emerald-300'
          }`}
        >
          {feedback.text}
        </div>
      )}

      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6 items-start">
        <div className="lg:col-span-8 bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl overflow-hidden">
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse text-sm">
              <thead>
                <tr className="border-b border-slate-200 dark:border-slate-800 text-xs font-medium text-slate-500 dark:text-slate-400 bg-slate-50/70 dark:bg-slate-800/40">
                  <th className="py-3 px-5">Validator</th>
                  <th className="py-3 px-3">Region</th>
                  <th className="py-3 px-3 text-right">Total Stake</th>
                  <th className="py-3 px-3 text-right">Fee</th>
                  <th className="py-3 px-3 text-right">Uptime</th>
                  <th className="py-3 px-5 text-right">Your Stake</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-200 dark:divide-slate-800">
                {state.validators.map((val) => {
                  const valTotal = val.selfStake + val.delegatedStake;
                  const myDel = account?.delegations[val.id] ?? 0;
                  const isSel = selectedVal?.id === val.id;
                  return (
                    <tr
                      key={val.id}
                      onClick={() => setSelectedValId(val.id)}
                      className={`transition-colors cursor-pointer ${
                        isSel
                          ? 'bg-blue-50/70 dark:bg-blue-950/25'
                          : 'hover:bg-slate-50 dark:hover:bg-slate-800/50'
                      }`}
                    >
                      <td className="py-3 px-5 font-medium text-slate-900 dark:text-slate-100 whitespace-nowrap">
                        {val.name}
                      </td>
                      <td className="py-3 px-3 text-xs text-slate-600 dark:text-slate-400 whitespace-nowrap">
                        {val.region}
                      </td>
                      <td className="py-3 px-3 font-mono tabular-nums text-xs text-right text-slate-900 dark:text-slate-100 whitespace-nowrap">
                        {Math.round(valTotal).toLocaleString()}
                      </td>
                      <td className="py-3 px-3 font-mono tabular-nums text-xs text-right text-slate-600 dark:text-slate-400">
                        {val.commissionPct}%
                      </td>
                      <td className="py-3 px-3 font-mono tabular-nums text-xs text-right text-emerald-700 dark:text-emerald-400">
                        {val.uptimePct}%
                      </td>
                      <td className="py-3 px-5 font-mono tabular-nums text-xs text-right text-slate-900 dark:text-slate-100">
                        {myDel > 0 ? myDel.toLocaleString() : '—'}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        </div>

        <form
          onSubmit={handleStakeAction}
          className="lg:col-span-4 bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-5 space-y-4"
        >
          <div>
            <h2 className="text-base font-semibold text-slate-900 dark:text-slate-100">
              {selectedVal?.name ?? 'Select Validator'}
            </h2>
            <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
              Delegated: {(account?.delegations[selectedVal?.id ?? ''] ?? 0).toLocaleString()} VKT
            </p>
          </div>

          <div className="flex items-center gap-1 p-1 bg-slate-100 dark:bg-slate-800 rounded-lg">
            <button
              type="button"
              onClick={() => setActionMode('delegate')}
              className={`flex-1 py-1.5 text-xs font-medium rounded-md cursor-pointer ${
                actionMode === 'delegate'
                  ? 'bg-white dark:bg-slate-900 text-slate-900 dark:text-slate-100 shadow-xs'
                  : 'text-slate-600 dark:text-slate-400'
              }`}
            >
              Delegate
            </button>
            <button
              type="button"
              onClick={() => setActionMode('undelegate')}
              className={`flex-1 py-1.5 text-xs font-medium rounded-md cursor-pointer ${
                actionMode === 'undelegate'
                  ? 'bg-white dark:bg-slate-900 text-slate-900 dark:text-slate-100 shadow-xs'
                  : 'text-slate-600 dark:text-slate-400'
              }`}
            >
              Undelegate
            </button>
          </div>

          <div>
            <label htmlFor="stake-amount-input" className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1">
              Amount (VKT)
            </label>
            <input
              id="stake-amount-input"
              type="number"
              min="0"
              step="any"
              value={stakeAmount}
              onChange={(e) => setStakeAmount(e.target.value)}
              className="w-full px-3 py-2 text-sm font-mono tabular-nums bg-white dark:bg-slate-950 border border-slate-300 dark:border-slate-700 rounded-lg text-slate-900 dark:text-slate-100"
            />
            <div className="text-xs text-slate-500 dark:text-slate-400 mt-1 font-mono tabular-nums">
              Available: {(account?.balances.VKT ?? 0).toLocaleString(undefined, { maximumFractionDigits: 2 })} VKT
            </div>
          </div>

          <button
            type="submit"
            className="w-full px-4 py-2.5 text-sm font-medium bg-blue-700 hover:bg-blue-800 text-white rounded-lg transition-colors cursor-pointer"
          >
            {actionMode === 'delegate' ? 'Confirm Delegation' : 'Confirm Undelegation'}
          </button>
        </form>
      </div>
    </div>
  );
};
