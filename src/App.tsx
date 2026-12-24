import React, { useCallback, useEffect, useState } from 'react';
import {
  Activity,
  ArrowLeftRight,
  Compass,
  Layers,
  Menu,
  Moon,
  Network,
  Pause,
  Play,
  Scale,
  Server,
  StepForward,
  Sun,
  Wallet,
  X,
} from 'lucide-react';
import {
  addPoolLiquidity,
  castGovernanceVote,
  claimRewards,
  createContendedBurst,
  createGenesisState,
  createGovernanceProposal,
  createNewAccount,
  createParallelBurst,
  executeGovernanceProposal,
  finalizeNextEpoch,
  registerValidator,
  removePoolLiquidity,
  simulateCommitteeVotes,
  stakeToValidator,
  submitSwapOrder,
  submitTransfer,
  unstakeFromValidator,
} from './protocol/engine';
import { shortenHash } from './protocol/crypto';
import type { ChainState, DagEpoch, ProposalParamKey, Transaction } from './protocol/types';
import { OverviewView } from './components/OverviewView';
import { ExplorerView } from './components/ExplorerView';
import { WalletView } from './components/WalletView';
import { DefiView } from './components/DefiView';
import { ValidatorsView } from './components/ValidatorsView';
import { GovernanceView } from './components/GovernanceView';
import { ConsensusView } from './components/ConsensusView';
import { UnifiedLedgerView } from './components/UnifiedLedgerView';
import { ProofDrawer } from './components/ProofDrawer';
import { signAndSubmitLedgerTx } from './protocol/txSigner';
import type { UnifiedLedgerSnapshot } from '../server/ledgerTypes';
import type { ClusterSnapshot } from '../server/types';

const STORAGE_KEY = 'vektor_protocol_state_v1';
const THEME_KEY = 'vektor_protocol_theme_v1';

type NavTab =
  | 'overview'
  | 'consensus'
  | 'ledger'
  | 'explorer'
  | 'wallet'
  | 'defi'
  | 'validators'
  | 'governance';

const NAV_ITEMS: Array<{ id: NavTab; label: string; icon: React.ComponentType<{ className?: string }> }> = [
  { id: 'overview', label: 'Overview', icon: Activity },
  { id: 'consensus', label: 'Consensus & Mesh', icon: Network },
  { id: 'ledger', label: 'BFT Ledger', icon: Layers },
  { id: 'explorer', label: 'BlockDAG Explorer', icon: Compass },
  { id: 'wallet', label: 'Wallet & Send', icon: Wallet },
  { id: 'defi', label: 'DeFi Exchange', icon: ArrowLeftRight },
  { id: 'validators', label: 'Validators', icon: Server },
  { id: 'governance', label: 'Governance', icon: Scale },
];

function isValidChainState(candidate: unknown): candidate is ChainState {
  if (!candidate || typeof candidate !== 'object') return false;
  const s = candidate as ChainState;
  return (
    s.version === 1 &&
    typeof s.activeAccountAddress === 'string' &&
    Boolean(s.accounts && typeof s.accounts === 'object' && s.accounts[s.activeAccountAddress]) &&
    Boolean(s.params && typeof s.params === 'object') &&
    Boolean(s.pools && typeof s.pools === 'object') &&
    Array.isArray(s.epochs) &&
    s.epochs.length > 0 &&
    Array.isArray(s.validators) &&
    Array.isArray(s.transactions) &&
    Array.isArray(s.proposals) &&
    Array.isArray(s.batchReports) &&
    Array.isArray(s.pendingTxs) &&
    Array.isArray(s.pendingSwaps)
  );
}

function loadInitialState(): ChainState {
  try {
    const raw = localStorage.getItem(STORAGE_KEY);
    if (raw) {
      const parsed: unknown = JSON.parse(raw);
      if (isValidChainState(parsed)) {
        return parsed;
      }
    }
  } catch {
    // Fallback to clean genesis state
  }
  return createGenesisState();
}

function loadInitialDarkMode(): boolean {
  try {
    return localStorage.getItem(THEME_KEY) === 'dark';
  } catch {
    return false;
  }
}

export default function App() {
  const [chain, setChain] = useState<ChainState>(() => loadInitialState());
  const [activeTab, setActiveTab] = useState<NavTab>('overview');
  const [isRunning, setIsRunning] = useState(true);
  const [darkMode, setDarkMode] = useState<boolean>(() => loadInitialDarkMode());
  const [mobileMenuOpen, setMobileMenuOpen] = useState(false);

  const [selectedTx, setSelectedTx] = useState<Transaction | null>(null);
  const [selectedEpoch, setSelectedEpoch] = useState<DagEpoch | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [ledgerSnapshot, setLedgerSnapshot] = useState<UnifiedLedgerSnapshot | null>(null);
  const [clusterSnapshot, setClusterSnapshot] = useState<ClusterSnapshot | null>(null);
  const [wsConnected, setWsConnected] = useState(false);

  const showNotice = useCallback((text: string) => {
    setNotice(text);
  }, []);

  const syncAuthoritativeLedger = useCallback((snap: UnifiedLedgerSnapshot) => {
    setLedgerSnapshot(snap);
    setChain((prev) => {
      const nextAccounts = { ...prev.accounts };
      for (const [addr, serverAcc] of Object.entries(snap.accounts)) {
        if (nextAccounts[addr]) {
          nextAccounts[addr] = {
            ...nextAccounts[addr],
            balances: { ...serverAcc.balances },
            stakedVkt: serverAcc.stakedVkt,
            nonce: serverAcc.nonce,
          };
        }
      }
      return {
        ...prev,
        accounts: nextAccounts,
        params: {
          ...prev.params,
          ...snap.params,
        },
      };
    });
  }, []);

  // Single live WebSocket connection streaming authoritative BFT ledger + consensus snapshots
  useEffect(() => {
    let closed = false;
    let ws: WebSocket | null = null;
    let retryTimer: number | null = null;

    const connect = () => {
      if (closed) return;
      const proto = window.location.protocol === 'https:' ? 'wss:' : 'ws:';
      ws = new WebSocket(`${proto}//${window.location.host}/ws/consensus`);
      ws.onopen = () => setWsConnected(true);
      ws.onmessage = (evt) => {
        try {
          const msg = JSON.parse(String(evt.data));
          if (msg.snapshot) setClusterSnapshot(msg.snapshot as ClusterSnapshot);
          if (msg.ledgerSnapshot) syncAuthoritativeLedger(msg.ledgerSnapshot as UnifiedLedgerSnapshot);
        } catch {
          // Ignore malformed frames
        }
      };
      ws.onclose = () => {
        setWsConnected(false);
        if (!closed) retryTimer = window.setTimeout(connect, 2500);
      };
    };
    connect();

    return () => {
      closed = true;
      if (retryTimer) window.clearTimeout(retryTimer);
      ws?.close();
    };
  }, [syncAuthoritativeLedger]);

  useEffect(() => {
    if (!notice) return;
    const id = window.setTimeout(() => setNotice(null), 3200);
    return () => window.clearTimeout(id);
  }, [notice]);

  // Persist chain state locally so balances, proposals, and explorer proofs survive reload
  useEffect(() => {
    try {
      localStorage.setItem(STORAGE_KEY, JSON.stringify(chain));
    } catch {
      // Ignore storage quota errors
    }
  }, [chain]);

  // Sync Tailwind v4 class-based dark mode
  useEffect(() => {
    const root = document.documentElement;
    if (darkMode) root.classList.add('dark');
    else root.classList.remove('dark');
    try {
      localStorage.setItem(THEME_KEY, darkMode ? 'dark' : 'light');
    } catch {
      // Ignore storage errors
    }
  }, [darkMode]);

  // Auto-finalize DAG epochs at a readable cadence (scaled gracefully for visual clarity)
  useEffect(() => {
    if (!isRunning) return;
    const intervalMs = Math.max(1800, Math.min(4500, chain.params.epochIntervalMs * 5));
    const timer = window.setInterval(() => {
      setChain((prev) => finalizeNextEpoch(prev));
    }, intervalMs);
    return () => window.clearInterval(timer);
  }, [isRunning, chain.params.epochIntervalMs]);

  const activeAccount = chain.accounts[chain.activeAccountAddress];
  const currentNav = NAV_ITEMS.find((n) => n.id === activeTab) ?? NAV_ITEMS[0];

  const handleStepEpoch = () => {
    setChain((prev) => finalizeNextEpoch(prev));
    showNotice('Sealed next DAG epoch with quorum finality.');
  };

  const handleParallelBurst = () => {
    setChain((prev) => finalizeNextEpoch(createParallelBurst(prev, 25)));
    showNotice('Executed 25 disjoint transactions in parallel across all active lanes.');
  };

  const handleContendedBurst = () => {
    setChain((prev) => finalizeNextEpoch(createContendedBurst(prev, 16)));
    showNotice('Serialized 16 contended hot-key swaps safely onto a single execution lane.');
  };

  const handleExportSnapshot = () => {
    const blob = new Blob([JSON.stringify(chain, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `vektor-snapshot-epoch-${chain.epochs[chain.epochs.length - 1]?.height ?? 0}.json`;
    a.click();
    URL.revokeObjectURL(url);
    showNotice('Exported chain state snapshot as JSON.');
  };

  const handleImportSnapshot = (raw: string): string | null => {
    try {
      const parsed: unknown = JSON.parse(raw);
      if (!isValidChainState(parsed)) {
        return 'Invalid snapshot file: missing or malformed Vektor chain state fields.';
      }
      setChain(parsed);
      setSelectedTx(null);
      setSelectedEpoch(null);
      showNotice(`Restored chain snapshot at Epoch #${parsed.epochs[parsed.epochs.length - 1]?.height ?? 0}.`);
      return null;
    } catch {
      return 'Snapshot file is not valid JSON.';
    }
  };

  const handleResetGenesis = () => {
    const fresh = createGenesisState();
    setChain(fresh);
    setSelectedTx(null);
    setSelectedEpoch(null);
    showNotice('Chain reset to genesis state.');
  };

  const openTab = (tab: NavTab) => {
    setActiveTab(tab);
    setMobileMenuOpen(false);
  };

  return (
    <div
      className="min-h-screen bg-[#f6f7f9] dark:bg-[#0b0f17] text-slate-900 dark:text-slate-100 flex"
      data-epoch-height={chain.epochs[chain.epochs.length - 1]?.height ?? 0}
    >
      {/* Mobile sidebar backdrop */}
      {mobileMenuOpen && (
        <div
          className="fixed inset-0 z-30 bg-slate-950/40 lg:hidden"
          onClick={() => setMobileMenuOpen(false)}
          aria-hidden="true"
        />
      )}

      {/* Sidebar */}
      <aside
        className={`fixed lg:sticky top-0 left-0 z-40 h-screen w-64 shrink-0 bg-white dark:bg-slate-900 border-r border-slate-200 dark:border-slate-800 flex flex-col transition-transform lg:translate-x-0 ${
          mobileMenuOpen ? 'translate-x-0' : '-translate-x-full'
        }`}
      >
        <div className="h-16 px-5 flex items-center justify-between border-b border-slate-200 dark:border-slate-800">
          <button
            type="button"
            onClick={() => openTab('overview')}
            className="flex items-center gap-2.5 text-left cursor-pointer"
          >
            <svg
              width="24"
              height="24"
              viewBox="0 0 24 24"
              fill="none"
              aria-hidden="true"
              className="shrink-0"
            >
              <rect width="24" height="24" rx="6" className="fill-blue-700" />
              <path
                d="M6.5 7.5L12 17L17.5 7.5"
                stroke="#ffffff"
                strokeWidth="2.4"
                strokeLinecap="round"
                strokeLinejoin="round"
              />
              <path
                d="M9.75 7.5L12 11.4L14.25 7.5"
                stroke="#93c5fd"
                strokeWidth="1.8"
                strokeLinecap="round"
                strokeLinejoin="round"
              />
            </svg>
            <span className="font-display font-bold text-lg tracking-tight text-slate-900 dark:text-slate-100 whitespace-nowrap">
              Vektor
            </span>
          </button>

          <button
            type="button"
            onClick={() => setMobileMenuOpen(false)}
            aria-label="Close navigation"
            className="lg:hidden p-1.5 rounded-lg text-slate-500 hover:bg-slate-100 dark:hover:bg-slate-800 cursor-pointer"
          >
            <X className="w-4 h-4" />
          </button>
        </div>

        <nav aria-label="Primary navigation" className="flex-1 p-3 space-y-1 overflow-y-auto">
          {NAV_ITEMS.map((item) => {
            const Icon = item.icon;
            const active = activeTab === item.id;
            return (
              <button
                key={item.id}
                type="button"
                onClick={() => openTab(item.id)}
                aria-current={active ? 'page' : undefined}
                className={`w-full flex items-center gap-3 px-3 py-2.5 text-sm font-medium rounded-lg transition-colors whitespace-nowrap cursor-pointer ${
                  active
                    ? 'bg-blue-50 dark:bg-blue-950/50 text-blue-700 dark:text-blue-300'
                    : 'text-slate-600 dark:text-slate-400 hover:bg-slate-100 dark:hover:bg-slate-800/70 hover:text-slate-900 dark:hover:text-slate-100'
                }`}
              >
                <Icon className="w-4 h-4 shrink-0" />
                <span>{item.label}</span>
              </button>
            );
          })}
        </nav>

        <div className="p-4 border-t border-slate-200 dark:border-slate-800 space-y-3">
          {activeAccount && (
            <button
              type="button"
              onClick={() => openTab('wallet')}
              className="w-full text-left px-3 py-2.5 rounded-lg bg-slate-50 dark:bg-slate-800/60 border border-slate-200 dark:border-slate-700 hover:bg-slate-100 dark:hover:bg-slate-800 transition-colors cursor-pointer"
            >
              <div className="text-xs font-medium text-slate-900 dark:text-slate-100 truncate">
                {activeAccount.label}
              </div>
              <div className="text-xs font-mono text-slate-500 dark:text-slate-400 mt-0.5 truncate">
                {shortenHash(activeAccount.address, 8, 5)}
              </div>
              <div className="text-xs font-mono tabular-nums font-semibold text-slate-900 dark:text-slate-100 mt-1">
                {activeAccount.balances.VKT.toLocaleString(undefined, { maximumFractionDigits: 2 })} VKT
              </div>
            </button>
          )}

          <button
            type="button"
            onClick={() => setDarkMode((d) => !d)}
            className="w-full flex items-center justify-between px-3 py-2 text-xs font-medium text-slate-600 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800 rounded-lg transition-colors cursor-pointer"
          >
            <span>{darkMode ? 'Light Appearance' : 'Dark Appearance'}</span>
            {darkMode ? <Sun className="w-4 h-4" /> : <Moon className="w-4 h-4" />}
          </button>
        </div>
      </aside>

      {/* Main Content Area */}
      <div className="flex-1 min-w-0 flex flex-col">
        {/* Clean single-row top bar */}
        <header className="h-16 sticky top-0 z-20 bg-white/95 dark:bg-slate-900/95 backdrop-blur border-b border-slate-200 dark:border-slate-800 px-4 sm:px-6 flex items-center justify-between gap-4">
          <div className="flex items-center gap-3 min-w-0">
            <button
              type="button"
              onClick={() => setMobileMenuOpen(true)}
              aria-label="Open navigation"
              className="lg:hidden p-2 rounded-lg text-slate-600 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800 cursor-pointer"
            >
              <Menu className="w-5 h-5" />
            </button>

            <div className="flex items-center gap-2 text-sm min-w-0">
              <span className="text-slate-500 dark:text-slate-400 hidden sm:inline">Vektor</span>
              <span className="text-slate-300 dark:text-slate-600 hidden sm:inline">/</span>
              <span className="font-semibold text-slate-900 dark:text-slate-100 truncate">
                {currentNav.label}
              </span>
            </div>
          </div>

          <div className="flex items-center gap-2 shrink-0">
            <button
              type="button"
              onClick={() => setIsRunning((r) => !r)}
              aria-label={isRunning ? 'Pause automatic epochs' : 'Resume automatic epochs'}
              className="px-3 py-2 text-xs font-medium bg-white dark:bg-slate-900 border border-slate-300 dark:border-slate-700 hover:bg-slate-50 dark:hover:bg-slate-800 text-slate-800 dark:text-slate-200 rounded-lg inline-flex items-center gap-1.5 whitespace-nowrap cursor-pointer"
            >
              {isRunning ? <Pause className="w-3.5 h-3.5" /> : <Play className="w-3.5 h-3.5" />}
              <span className="hidden sm:inline">{isRunning ? 'Pause' : 'Resume'}</span>
            </button>

            <button
              type="button"
              onClick={handleStepEpoch}
              aria-label="Finalize next epoch now"
              className="p-2 text-xs font-medium bg-white dark:bg-slate-900 border border-slate-300 dark:border-slate-700 hover:bg-slate-50 dark:hover:bg-slate-800 text-slate-800 dark:text-slate-200 rounded-lg whitespace-nowrap cursor-pointer"
            >
              <StepForward className="w-3.5 h-3.5" />
            </button>

            <button
              type="button"
              onClick={() => openTab('wallet')}
              className="px-4 py-2 text-xs font-medium bg-blue-700 hover:bg-blue-800 text-white rounded-lg whitespace-nowrap shrink-0 transition-colors cursor-pointer"
            >
              Send VKT
            </button>
          </div>
        </header>

        <main className="flex-1 p-4 sm:p-6 lg:p-8 max-w-[1320px] w-full mx-auto">
          {notice && (
            <div
              role="status"
              className="mb-5 px-4 py-2.5 text-xs font-medium rounded-lg bg-slate-900 dark:bg-slate-100 text-white dark:text-slate-900 flex items-center justify-between gap-3"
            >
              <span>{notice}</span>
              <button
                type="button"
                onClick={() => setNotice(null)}
                aria-label="Dismiss notification"
                className="opacity-75 hover:opacity-100 cursor-pointer"
              >
                <X className="w-3.5 h-3.5" />
              </button>
            </div>
          )}

          {activeTab === 'overview' && (
            <OverviewView
              state={chain}
              darkMode={darkMode}
              onSelectEpoch={(ep) => {
                setSelectedTx(null);
                setSelectedEpoch(ep);
              }}
              onSelectTx={(tx) => {
                setSelectedEpoch(null);
                setSelectedTx(tx);
              }}
              onParallelBurst={handleParallelBurst}
              onContendedBurst={handleContendedBurst}
              onNavigate={(t) => openTab(t as NavTab)}
              selectedEpochHeight={selectedEpoch?.height ?? null}
            />
          )}

          {activeTab === 'consensus' && <ConsensusView />}

          {activeTab === 'ledger' && (
            <UnifiedLedgerView
              activeWalletAddress={chain.activeAccountAddress}
              ledgerSnapshot={ledgerSnapshot}
              clusterSnapshot={clusterSnapshot}
              wsConnected={wsConnected}
              onLedgerUpdated={syncAuthoritativeLedger}
              onClusterUpdated={setClusterSnapshot}
            />
          )}

          {activeTab === 'explorer' && (
            <ExplorerView
              state={chain}
              onSelectEpoch={(ep) => {
                setSelectedTx(null);
                setSelectedEpoch(ep);
              }}
              onSelectTx={(tx) => {
                setSelectedEpoch(null);
                setSelectedTx(tx);
              }}
            />
          )}

          {activeTab === 'wallet' && (
            <WalletView
              state={chain}
              onSwitchAccount={(address) => {
                setChain((prev) => ({ ...prev, activeAccountAddress: address }));
                showNotice('Switched active wallet.');
              }}
              onCreateAccount={(label) => {
                const res = createNewAccount(chain, label);
                if (!res.ok) return res.error ?? 'Failed to create account.';
                setChain(res.state);
                showNotice(`Created new wallet ${res.data?.label}.`);
                return null;
              }}
              onSubmitTransfer={(input) => {
                const res = submitTransfer(chain, input);
                if (!res.ok) return res.error ?? 'Transfer failed.';
                const fromAddress = chain.activeAccountAddress;
                void signAndSubmitLedgerTx({
                  kind: 'transfer',
                  fromAddress,
                  data: {
                    toAddress: input.to,
                    asset: input.asset,
                    amount: input.amount,
                    memo: input.memo,
                  },
                }).then((signed) => {
                  if (!signed.ok) {
                    showNotice(`BFT ledger rejected transfer: ${signed.error}`);
                    return;
                  }
                  if (signed.ledgerSnapshot) syncAuthoritativeLedger(signed.ledgerSnapshot);
                  if (signed.clusterSnapshot) setClusterSnapshot(signed.clusterSnapshot);
                  showNotice(
                    signed.status === 'finalized'
                      ? `Signed ${input.amount} ${input.asset} finalized in Ed25519 QC block #${signed.blockHeight}.`
                      : `Signed ${input.amount} ${input.asset} queued in BFT mempool (awaiting quorum).`
                  );
                });
                return null;
              }}
              onSelectTx={(tx) => {
                setSelectedEpoch(null);
                setSelectedTx(tx);
              }}
              onParallelBurst={handleParallelBurst}
              onContendedBurst={handleContendedBurst}
            />
          )}

          {activeTab === 'defi' && (
            <DefiView
              state={chain}
              onSwap={(input) => {
                const res = submitSwapOrder(chain, input);
                if (!res.ok) return { error: res.error ?? 'Swap failed.' };
                const fromAddress = chain.activeAccountAddress;
                const side = input.tokenIn === 'VKT' ? 'sell_base' : 'buy_base';
                void signAndSubmitLedgerTx({
                  kind: 'swap',
                  fromAddress,
                  data: {
                    poolId: input.poolId === 'vkt-vbtc' ? 'vkt-vbtc' : 'vkt-vusd',
                    side,
                    amountIn: input.amountIn,
                    minOut: 0,
                  },
                }).then((signed) => {
                  if (!signed.ok) {
                    showNotice(`BFT ledger rejected swap: ${signed.error}`);
                    return;
                  }
                  if (signed.ledgerSnapshot) syncAuthoritativeLedger(signed.ledgerSnapshot);
                  if (signed.clusterSnapshot) setClusterSnapshot(signed.clusterSnapshot);
                  showNotice(
                    signed.status === 'finalized'
                      ? `Signed CoW swap settled in Ed25519 QC block #${signed.blockHeight} (uniform price).`
                      : 'Signed CoW swap queued in BFT mempool (awaiting quorum).'
                  );
                });
                return { summary: `Signing & submitting ${input.amountIn.toLocaleString()} ${input.tokenIn} CoW swap to BFT mempool…` };
              }}
              onAddLiquidity={(poolId, amountA) => {
                const res = addPoolLiquidity(chain, poolId, amountA);
                if (!res.ok) return res.error ?? 'Failed to add liquidity.';
                setChain(res.state);
                showNotice('Added liquidity and minted LP shares.');
                return null;
              }}
              onRemoveLiquidity={(poolId, lpShares) => {
                const res = removePoolLiquidity(chain, poolId, lpShares);
                if (!res.ok) return res.error ?? 'Failed to remove liquidity.';
                setChain(res.state);
                showNotice('Withdrew proportional liquidity reserves.');
                return null;
              }}
            />
          )}

          {activeTab === 'validators' && (
            <ValidatorsView
              state={chain}
              onStake={(validatorId, amount) => {
                const res = stakeToValidator(chain, validatorId, amount);
                if (!res.ok) return res.error ?? 'Delegation failed.';
                setChain(res.state);
                showNotice(`Delegated ${amount} VKT.`);
                return null;
              }}
              onUnstake={(validatorId, amount) => {
                const res = unstakeFromValidator(chain, validatorId, amount);
                if (!res.ok) return res.error ?? 'Undelegation failed.';
                setChain(res.state);
                showNotice(`Undelegated ${amount} VKT.`);
                return null;
              }}
              onClaimRewards={() => {
                const res = claimRewards(chain);
                if (!res.ok) return res.error ?? 'Claim failed.';
                setChain(res.state);
                showNotice('Staking rewards claimed.');
                return null;
              }}
              onRegisterValidator={(input) => {
                const res = registerValidator(chain, input);
                if (!res.ok) return res.error ?? 'Registration failed.';
                setChain(res.state);
                showNotice(`Validator ${input.name} joined the active committee.`);
                return null;
              }}
            />
          )}

          {activeTab === 'governance' && (
            <GovernanceView
              state={chain}
              onCreateProposal={(input) => {
                const res = createGovernanceProposal(chain, input as {
                  title: string;
                  summary: string;
                  paramKey: ProposalParamKey;
                  proposedValue: number | string;
                });
                if (!res.ok) return res.error ?? 'Proposal failed.';
                setChain(res.state);
                showNotice(`Submitted governance proposal ${res.data?.id}.`);
                return null;
              }}
              onVote={(proposalId, choice) => {
                const fromAddress = chain.activeAccountAddress;
                const targetPropId = ledgerSnapshot?.proposals.some((p) => p.id === proposalId)
                  ? proposalId
                  : ledgerSnapshot?.proposals[0]?.id ?? proposalId;
                void signAndSubmitLedgerTx({
                  kind: 'gov_vote',
                  fromAddress,
                  data: { proposalId: targetPropId, choice },
                }).then((signed) => {
                  if (!signed.ok) {
                    showNotice(`Vote blocked: ${signed.error}`);
                    return;
                  }
                  if (signed.ledgerSnapshot) syncAuthoritativeLedger(signed.ledgerSnapshot);
                  if (signed.clusterSnapshot) setClusterSnapshot(signed.clusterSnapshot);
                  const res = castGovernanceVote(chain, proposalId, choice);
                  if (res.ok) setChain(res.state);
                  showNotice(
                    signed.status === 'finalized'
                      ? `Nullifier-verified ${choice.toUpperCase()} vote committed in Ed25519 QC block #${signed.blockHeight}.`
                      : `Signed ${choice.toUpperCase()} vote queued in BFT mempool.`
                  );
                });
                return null;
              }}
              onSimulateCommittee={(proposalId) => {
                const res = simulateCommitteeVotes(chain, proposalId);
                if (!res.ok) return res.error ?? 'Committee vote failed.';
                setChain(res.state);
                showNotice(`Validator committee voted on ${proposalId}.`);
                return null;
              }}
              onExecute={(proposalId) => {
                const res = executeGovernanceProposal(chain, proposalId);
                if (!res.ok) return res.error ?? 'Execution failed.';
                setChain(res.state);
                showNotice(`Proposal ${proposalId} executed on-chain.`);
                return null;
              }}
              onExportJson={handleExportSnapshot}
              onImportJson={handleImportSnapshot}
              onResetGenesis={handleResetGenesis}
            />
          )}
        </main>
      </div>

      <ProofDrawer
        selectedTx={selectedTx}
        selectedEpoch={selectedEpoch}
        allTransactions={[...chain.pendingTxs, ...chain.transactions]}
        allEpochs={chain.epochs}
        onClose={() => {
          setSelectedTx(null);
          setSelectedEpoch(null);
        }}
        onSelectTx={(tx) => {
          setSelectedEpoch(null);
          setSelectedTx(tx);
        }}
        onSelectEpoch={(ep) => {
          setSelectedTx(null);
          setSelectedEpoch(ep);
        }}
      />
    </div>
  );
}
