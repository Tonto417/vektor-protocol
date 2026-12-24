import React, { useEffect, useRef, useState } from 'react';
import { Download, RotateCcw, ShieldCheck, Upload } from 'lucide-react';
import {
  PARAM_BOUNDS,
  getAccountVotingPower,
  getTotalNetworkVotingPower,
  roundAmount,
} from '../protocol/engine';
import type { ChainState, ProposalParamKey } from '../protocol/types';
import type { IdentityCredentialPublic } from '../../server/identityTypes';
import { IdentityDefensePanel } from './IdentityDefensePanel';

interface GovernanceViewProps {
  state: ChainState;
  onCreateProposal: (input: {
    title: string;
    summary: string;
    paramKey: ProposalParamKey;
    proposedValue: number | string;
  }) => string | null;
  onVote: (proposalId: string, choice: 'for' | 'against' | 'abstain') => string | null;
  onSimulateCommittee: (proposalId: string) => string | null;
  onExecute: (proposalId: string) => string | null;
  onExportJson: () => void;
  onImportJson: (raw: string) => string | null;
  onResetGenesis: () => void;
}

export const GovernanceView: React.FC<GovernanceViewProps> = ({
  state,
  onCreateProposal,
  onVote,
  onSimulateCommittee,
  onExecute,
  onExportJson,
  onImportJson,
  onResetGenesis,
}) => {
  const account = state.accounts[state.activeAccountAddress];
  const myVp = account ? getAccountVotingPower(account, state.params.votingMode) : 0;
  const totalVp = getTotalNetworkVotingPower(state);
  const fileInputRef = useRef<HTMLInputElement | null>(null);

  const [govTab, setGovTab] = useState<'proposals' | 'identity'>('proposals');
  const [activeCred, setActiveCred] = useState<IdentityCredentialPublic | null>(null);
  const [showForm, setShowForm] = useState(false);
  const [title, setTitle] = useState('');
  const [summary, setSummary] = useState('');
  const [paramKey, setParamKey] = useState<ProposalParamKey>('parallelLanes');
  const [proposedValue, setProposedValue] = useState<string>('16');
  const [feedback, setFeedback] = useState<{ type: 'error' | 'success'; text: string } | null>(null);
  const [confirmReset, setConfirmReset] = useState(false);

  useEffect(() => {
    let active = true;
    fetch('/api/identity/state')
      .then((res) => (res.ok ? res.json() : null))
      .then((data) => {
        if (!active || !data?.credentials) return;
        const found =
          (data.credentials as IdentityCredentialPublic[]).find(
            (c) => c.status === 'active' && c.linkedAddresses.includes(state.activeAccountAddress)
          ) ?? null;
        setActiveCred(found);
      })
      .catch(() => {
        // Non-blocking status fetch
      });
    return () => {
      active = false;
    };
  }, [state.activeAccountAddress]);

  const handleParamChange = (key: ProposalParamKey) => {
    setParamKey(key);
    if (key === 'votingMode') {
      setProposedValue(state.params.votingMode === 'quadratic' ? 'linear' : 'quadratic');
    } else {
      setProposedValue(String(state.params[key]));
    }
  };

  const handleSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    setFeedback(null);
    const err = onCreateProposal({
      title,
      summary,
      paramKey,
      proposedValue: paramKey === 'votingMode' ? proposedValue : Number(proposedValue),
    });
    if (err) {
      setFeedback({ type: 'error', text: err });
      return;
    }
    setFeedback({ type: 'success', text: 'Proposal published on-chain for voting.' });
    setTitle('');
    setSummary('');
    setShowForm(false);
  };

  const handleVote = (id: string, choice: 'for' | 'against' | 'abstain') => {
    setFeedback(null);
    const err = onVote(id, choice);
    if (err) {
      setFeedback({ type: 'error', text: err });
      return;
    }
    setFeedback({ type: 'success', text: `Cast ${choice.toUpperCase()} vote on ${id} (${myVp} VP).` });
  };

  const handleCommittee = (id: string) => {
    setFeedback(null);
    const err = onSimulateCommittee(id);
    if (err) {
      setFeedback({ type: 'error', text: err });
      return;
    }
    setFeedback({ type: 'success', text: `Validator committee recorded votes on ${id}.` });
  };

  const handleExecute = (id: string) => {
    setFeedback(null);
    const err = onExecute(id);
    if (err) {
      setFeedback({ type: 'error', text: err });
      return;
    }
    setFeedback({ type: 'success', text: `Executed ${id}. Live network parameters updated immediately.` });
  };

  const handleFileChange = (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;
    const reader = new FileReader();
    reader.onload = () => {
      const err = onImportJson(String(reader.result ?? ''));
      if (err) setFeedback({ type: 'error', text: err });
      else setFeedback({ type: 'success', text: `Imported chain snapshot from ${file.name}.` });
    };
    reader.readAsText(file);
    e.target.value = '';
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-col xl:flex-row xl:items-end justify-between gap-4">
        <div className="max-w-2xl">
          <h1 className="text-2xl font-bold tracking-tight text-slate-900 dark:text-slate-100">
            On-Chain Protocol Governance
          </h1>
          <p className="text-sm text-slate-600 dark:text-slate-400 mt-1">
            Modify Vektor&apos;s live execution lanes, finality cadence, fee floor, burn rate, and batch window with enforced quorum rules.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2 shrink-0">
          {govTab === 'proposals' && (
            <>
              <button
                type="button"
                onClick={() => setShowForm((v) => !v)}
                className="px-4 py-2 text-xs font-medium bg-blue-700 hover:bg-blue-800 text-white rounded-lg whitespace-nowrap cursor-pointer"
              >
                New Proposal
              </button>
              <button
                type="button"
                onClick={onExportJson}
                className="px-3.5 py-2 text-xs font-medium bg-white dark:bg-slate-900 border border-slate-300 dark:border-slate-700 hover:bg-slate-50 dark:hover:bg-slate-800 text-slate-800 dark:text-slate-200 rounded-lg inline-flex items-center gap-1.5 whitespace-nowrap cursor-pointer"
              >
                <Download className="w-3.5 h-3.5" />
                Export
              </button>
              <button
                type="button"
                onClick={() => fileInputRef.current?.click()}
                className="px-3.5 py-2 text-xs font-medium bg-white dark:bg-slate-900 border border-slate-300 dark:border-slate-700 hover:bg-slate-50 dark:hover:bg-slate-800 text-slate-800 dark:text-slate-200 rounded-lg inline-flex items-center gap-1.5 whitespace-nowrap cursor-pointer"
              >
                <Upload className="w-3.5 h-3.5" />
                Import
              </button>
              <input
                ref={fileInputRef}
                type="file"
                accept="application/json"
                onChange={handleFileChange}
                className="hidden"
              />
              <button
                type="button"
                onClick={() => {
                  if (!confirmReset) {
                    setConfirmReset(true);
                    window.setTimeout(() => setConfirmReset(false), 4000);
                    return;
                  }
                  setConfirmReset(false);
                  onResetGenesis();
                }}
                className={`px-3.5 py-2 text-xs font-medium border rounded-lg inline-flex items-center gap-1.5 whitespace-nowrap cursor-pointer ${
                  confirmReset
                    ? 'bg-red-700 hover:bg-red-800 border-red-700 text-white'
                    : 'bg-white dark:bg-slate-900 border-slate-300 dark:border-slate-700 hover:bg-slate-50 dark:hover:bg-slate-800 text-slate-800 dark:text-slate-200'
                }`}
              >
                <RotateCcw className="w-3.5 h-3.5" />
                {confirmReset ? 'Confirm Reset' : 'Reset Genesis'}
              </button>
            </>
          )}
        </div>
      </div>

      {/* Sub-navigation: Proposals vs Sybil-Resistant Identity */}
      <div className="inline-flex items-center gap-1 p-1 bg-slate-100 dark:bg-slate-800 rounded-lg" role="tablist" aria-label="Governance sections">
        <button
          type="button"
          role="tab"
          aria-selected={govTab === 'proposals'}
          onClick={() => setGovTab('proposals')}
          className={`px-3.5 py-1.5 text-xs font-medium rounded-md whitespace-nowrap cursor-pointer ${
            govTab === 'proposals'
              ? 'bg-white dark:bg-slate-900 text-slate-900 dark:text-slate-100 shadow-xs'
              : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-100'
          }`}
        >
          Proposals &amp; Parameters
        </button>
        <button
          type="button"
          role="tab"
          aria-selected={govTab === 'identity'}
          onClick={() => setGovTab('identity')}
          className={`px-3.5 py-1.5 text-xs font-medium rounded-md inline-flex items-center gap-1.5 whitespace-nowrap cursor-pointer ${
            govTab === 'identity'
              ? 'bg-white dark:bg-slate-900 text-slate-900 dark:text-slate-100 shadow-xs'
              : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-100'
          }`}
        >
          <ShieldCheck className="w-3.5 h-3.5" />
          Identity &amp; Sybil Defense
        </button>
      </div>

      {govTab === 'identity' ? (
        <IdentityDefensePanel
          activeWalletAddress={state.activeAccountAddress}
          activeWalletLabel={account?.label ?? 'Primary Wallet'}
          activeWalletBalanceVkt={account?.balances.VKT ?? 0}
          onSnapshotLoaded={setActiveCred}
        />
      ) : (
        <>
          {/* Sybil Shield live status strip */}
          <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl px-5 py-3.5 flex flex-wrap items-center justify-between gap-3">
            <div className="flex items-center gap-2.5 text-xs">
              <ShieldCheck
                className={`w-4 h-4 shrink-0 ${
                  activeCred
                    ? 'text-emerald-700 dark:text-emerald-400'
                    : 'text-amber-600 dark:text-amber-400'
                }`}
              />
              <span className="text-slate-700 dark:text-slate-300">
                {activeCred ? (
                  <>
                    Sybil Shield active for <strong>{account?.label ?? 'wallet'}</strong>:{' '}
                    <span className="font-mono capitalize">
                      {activeCred.tier.replace('_', ' ')} (trust {activeCred.trustScore}/100)
                    </span>
                  </>
                ) : (
                  <>
                    Active wallet is <strong>unverified</strong> for Sybil-resistant quadratic voting. Bind a device key and unique identity nullifier to unlock shielded ballots.
                  </>
                )}
              </span>
            </div>
            <button
              type="button"
              onClick={() => setGovTab('identity')}
              className="text-xs font-medium text-blue-700 dark:text-blue-400 hover:underline whitespace-nowrap cursor-pointer"
            >
              {activeCred ? 'Manage Identity & Sybil Shield' : 'Verify Identity Now'}
            </button>
          </div>

          {/* Active protocol parameters */}
          <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl overflow-hidden">
            <div className="px-5 py-3.5 border-b border-slate-200 dark:border-slate-800 flex flex-wrap justify-between items-center gap-2">
              <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                Active Protocol Parameters
              </h2>
              <span className="text-xs font-mono tabular-nums text-slate-500 dark:text-slate-400">
                Your Voting Power: {myVp} VP ({state.params.votingMode})
              </span>
            </div>

        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-px bg-slate-200 dark:bg-slate-800">
          {(Object.keys(PARAM_BOUNDS) as Array<Exclude<ProposalParamKey, 'votingMode'>>).map((key) => {
            const meta = PARAM_BOUNDS[key];
            const val = state.params[key];
            const displayVal =
              key === 'feeBurnRatio'
                ? `${Math.round(Number(val) * 100)}%`
                : meta.unit === '%'
                ? `${val}%`
                : `${val} ${meta.unit}`;
            return (
              <div key={key} className="p-4 bg-white dark:bg-slate-900">
                <div className="text-xs text-slate-500 dark:text-slate-400">{meta.label}</div>
                <div className="font-mono tabular-nums text-lg font-semibold text-slate-900 dark:text-slate-100 mt-1">
                  {displayVal}
                </div>
                <p className="text-xs text-slate-500 dark:text-slate-400 mt-1">{meta.description}</p>
              </div>
            );
          })}
          <div className="p-4 bg-white dark:bg-slate-900">
            <div className="text-xs text-slate-500 dark:text-slate-400">Voting Weight Mode</div>
            <div className="font-mono text-lg font-semibold text-slate-900 dark:text-slate-100 mt-1 capitalize">
              {state.params.votingMode}
            </div>
            <p className="text-xs text-slate-500 dark:text-slate-400 mt-1">
              {state.params.votingMode === 'quadratic'
                ? 'Quadratic dampening (√stake) prevents single-whale protocol capture.'
                : 'Linear weighting allocates exactly 1 voting power per staked VKT.'}
            </p>
          </div>
          <div className="p-4 bg-white dark:bg-slate-900">
            <div className="text-xs text-slate-500 dark:text-slate-400">Network Voting Power</div>
            <div className="font-mono tabular-nums text-lg font-semibold text-slate-900 dark:text-slate-100 mt-1">
              {Math.round(totalVp).toLocaleString()} VP
            </div>
            <p className="text-xs text-slate-500 dark:text-slate-400 mt-1">
              Unique staked weight without double-counting delegations.
            </p>
          </div>
        </div>
      </div>

      {showForm && (
        <form
          onSubmit={handleSubmit}
          className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-6 space-y-4"
        >
          <h2 className="text-base font-semibold text-slate-900 dark:text-slate-100">
            Create Protocol Improvement Proposal
          </h2>
          <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
            <div>
              <label htmlFor="prop-title" className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1">
                Proposal Title
              </label>
              <input
                id="prop-title"
                type="text"
                value={title}
                onChange={(e) => setTitle(e.target.value)}
                placeholder="Expand Parallel Execution Lanes to 16"
                className="w-full px-3 py-2 text-sm bg-white dark:bg-slate-950 border border-slate-300 dark:border-slate-700 rounded-lg text-slate-900 dark:text-slate-100"
              />
            </div>

            <div className="grid grid-cols-2 gap-3">
              <div>
                <label htmlFor="prop-param" className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1">
                  Target Parameter
                </label>
                <select
                  id="prop-param"
                  value={paramKey}
                  onChange={(e) => handleParamChange(e.target.value as ProposalParamKey)}
                  className="w-full px-3 py-2 text-sm bg-white dark:bg-slate-950 border border-slate-300 dark:border-slate-700 rounded-lg text-slate-900 dark:text-slate-100"
                >
                  <option value="parallelLanes">Parallel Lanes</option>
                  <option value="epochIntervalMs">Epoch Interval</option>
                  <option value="baseFeeVkt">Base Fee Floor</option>
                  <option value="feeBurnRatio">Fee Burn Ratio</option>
                  <option value="batchWindowEpochs">Batch Window</option>
                  <option value="quorumThresholdPct">Quorum Threshold</option>
                  <option value="votingMode">Voting Mode</option>
                </select>
              </div>

              <div>
                <label htmlFor="prop-value" className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1">
                  New Value
                </label>
                {paramKey === 'votingMode' ? (
                  <select
                    id="prop-value"
                    value={proposedValue}
                    onChange={(e) => setProposedValue(e.target.value)}
                    className="w-full px-3 py-2 text-sm bg-white dark:bg-slate-950 border border-slate-300 dark:border-slate-700 rounded-lg text-slate-900 dark:text-slate-100"
                  >
                    <option value="quadratic">Quadratic</option>
                    <option value="linear">Linear</option>
                  </select>
                ) : (
                  <input
                    id="prop-value"
                    type="number"
                    step={PARAM_BOUNDS[paramKey].step}
                    min={PARAM_BOUNDS[paramKey].min}
                    max={PARAM_BOUNDS[paramKey].max}
                    value={proposedValue}
                    onChange={(e) => setProposedValue(e.target.value)}
                    className="w-full px-3 py-2 text-sm font-mono bg-white dark:bg-slate-950 border border-slate-300 dark:border-slate-700 rounded-lg text-slate-900 dark:text-slate-100"
                  />
                )}
              </div>
            </div>
          </div>

          <div>
            <label htmlFor="prop-summary" className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1">
              Rationale & Expected Effect
            </label>
            <textarea
              id="prop-summary"
              rows={2}
              value={summary}
              onChange={(e) => setSummary(e.target.value)}
              placeholder="Explain why this change improves throughput, security, or fee stability..."
              className="w-full px-3 py-2 text-sm bg-white dark:bg-slate-950 border border-slate-300 dark:border-slate-700 rounded-lg text-slate-900 dark:text-slate-100"
            />
          </div>

          <div className="flex gap-2">
            <button
              type="submit"
              className="px-4 py-2 text-xs font-medium bg-blue-700 hover:bg-blue-800 text-white rounded-lg cursor-pointer"
            >
              Submit Proposal
            </button>
            <button
              type="button"
              onClick={() => setShowForm(false)}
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

      {/* Proposals list */}
      <div className="space-y-4">
        {state.proposals.map((prop) => {
          const totalCast = prop.forWeight + prop.againstWeight + prop.abstainWeight;
          const forPct = totalCast > 0 ? Math.round((prop.forWeight / totalCast) * 100) : 0;
          const rawParticipationPct = (totalCast / totalVp) * 100;
          const participationPct = Math.min(100, roundAmount(rawParticipationPct, 1));
          const quorumMet = rawParticipationPct >= state.params.quorumThresholdPct;
          const userVote = prop.votes[state.activeAccountAddress];

          return (
            <article
              key={prop.id}
              className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-5 space-y-4"
            >
              <div className="flex flex-wrap items-start justify-between gap-3">
                <div className="space-y-1 max-w-2xl">
                  <div className="flex items-center gap-2 text-xs text-slate-500 dark:text-slate-400">
                    <span className="font-mono font-semibold text-slate-900 dark:text-slate-100">
                      {prop.id}
                    </span>
                    <span aria-hidden="true">·</span>
                    <span className="capitalize">{prop.status}</span>
                    <span aria-hidden="true">·</span>
                    <span className="font-mono">
                      {prop.paramKey}: {String(prop.currentValue)} → {String(prop.proposedValue)}
                    </span>
                  </div>
                  <h3 className="text-base font-semibold text-slate-900 dark:text-slate-100">
                    {prop.title}
                  </h3>
                  <p className="text-xs text-slate-600 dark:text-slate-400">{prop.summary}</p>
                </div>

                <div className="flex flex-wrap items-center gap-2">
                  {prop.status === 'active' && (
                    <>
                      <button
                        type="button"
                        onClick={() => handleVote(prop.id, 'for')}
                        className="px-3 py-1.5 text-xs font-medium bg-emerald-700 hover:bg-emerald-800 text-white rounded-lg cursor-pointer"
                      >
                        Vote For
                      </button>
                      <button
                        type="button"
                        onClick={() => handleVote(prop.id, 'against')}
                        className="px-3 py-1.5 text-xs font-medium border border-slate-300 dark:border-slate-700 hover:bg-slate-50 dark:hover:bg-slate-800 text-slate-800 dark:text-slate-200 rounded-lg cursor-pointer"
                      >
                        Against
                      </button>
                      {!quorumMet && (
                        <button
                          type="button"
                          onClick={() => handleCommittee(prop.id)}
                          className="px-3 py-1.5 text-xs font-medium border border-blue-200 dark:border-blue-800 bg-blue-50 dark:bg-blue-950/40 text-blue-800 dark:text-blue-300 hover:bg-blue-100 dark:hover:bg-blue-950/70 rounded-lg whitespace-nowrap cursor-pointer"
                        >
                          Committee Vote
                        </button>
                      )}
                      <button
                        type="button"
                        onClick={() => handleExecute(prop.id)}
                        className="px-3 py-1.5 text-xs font-medium bg-slate-900 dark:bg-blue-700 hover:bg-slate-800 dark:hover:bg-blue-800 text-white rounded-lg cursor-pointer"
                      >
                        Execute
                      </button>
                    </>
                  )}
                  {prop.status === 'executed' && (
                    <span className="text-xs font-medium text-emerald-700 dark:text-emerald-400">
                      Applied live on-chain
                    </span>
                  )}
                </div>
              </div>

              <div className="space-y-1.5">
                <div className="relative w-full h-2 bg-slate-100 dark:bg-slate-800 rounded-full overflow-hidden flex">
                  <div className="h-full bg-emerald-600" style={{ width: `${forPct}%` }} />
                  <div
                    className="h-full bg-red-500"
                    style={{
                      width: `${totalCast > 0 ? Math.round((prop.againstWeight / totalCast) * 100) : 0}%`,
                    }}
                  />
                </div>
                <div className="flex flex-wrap items-center justify-between gap-2 text-xs font-mono tabular-nums text-slate-600 dark:text-slate-400">
                  <span>
                    For: {prop.forWeight.toLocaleString()} VP ({forPct}%) · Against:{' '}
                    {prop.againstWeight.toLocaleString()} VP
                    {prop.abstainWeight > 0
                      ? ` · Abstain: ${prop.abstainWeight.toLocaleString()} VP`
                      : ''}
                  </span>
                  <span className={quorumMet ? 'text-emerald-700 dark:text-emerald-400' : ''}>
                    Quorum: {participationPct.toFixed(1)}% / {state.params.quorumThresholdPct}%
                    {quorumMet ? ' (met)' : ''}
                    {userVote ? ` · Your vote: ${userVote.choice}` : ''}
                  </span>
                </div>
              </div>
            </article>
          );
        })}
      </div>
        </>
      )}
    </div>
  );
};
