import React, { useMemo, useState } from 'react';
import { ArrowDownUp } from 'lucide-react';
import { computeUniformBatchClearing, quoteSwap } from '../protocol/engine';
import type { ChainState } from '../protocol/types';

interface DefiViewProps {
  state: ChainState;
  onSwap: (input: {
    poolId: string;
    tokenIn: 'VKT' | 'vUSD' | 'vBTC';
    amountIn: number;
    slippagePct: number;
  }) => { error?: string; summary?: string };
  onAddLiquidity: (poolId: string, amountA: number) => string | null;
  onRemoveLiquidity: (poolId: string, lpShares: number) => string | null;
}

export const DefiView: React.FC<DefiViewProps> = ({
  state,
  onSwap,
  onAddLiquidity,
  onRemoveLiquidity,
}) => {
  const poolList = Object.values(state.pools);
  const [poolId, setPoolId] = useState(poolList[0]?.id ?? 'vkt-vusd');
  const [mode, setMode] = useState<'swap' | 'add' | 'remove'>('swap');
  const [direction, setDirection] = useState<'aToB' | 'bToA'>('aToB');
  const [amountIn, setAmountIn] = useState('');
  const [slippagePct, setSlippagePct] = useState(1.0);
  const [lpAmountA, setLpAmountA] = useState('');
  const [lpWithdraw, setLpWithdraw] = useState('');
  const [error, setError] = useState<string | null>(null);
  const [success, setSuccess] = useState<string | null>(null);

  const pool = state.pools[poolId] ?? poolList[0];
  const account = state.accounts[state.activeAccountAddress];
  const tokenIn = direction === 'aToB' ? pool.tokenA : pool.tokenB;
  const parsedAmount = Number(amountIn);
  const quote = useMemo(
    () => quoteSwap(pool, tokenIn, Number.isFinite(parsedAmount) && parsedAmount > 0 ? parsedAmount : 0),
    [pool, tokenIn, parsedAmount]
  );

  // Live mathematical proof of order invariance and x*y=k conservation on the selected pool
  const mevDemo = useMemo(() => {
    const sampleA = {
      id: 'demo-a',
      poolId: pool.id,
      trader: state.activeAccountAddress,
      tokenIn: pool.tokenA,
      tokenOut: pool.tokenB,
      amountIn: 5000,
      minAmountOut: 0,
      submittedAt: 1,
    };
    const sampleB = {
      id: 'demo-b',
      poolId: pool.id,
      trader: state.activeAccountAddress,
      tokenIn: pool.tokenB,
      tokenOut: pool.tokenA,
      amountIn: pool.tokenB === 'vUSD' ? 18000 : 0.2,
      minAmountOut: 0,
      submittedAt: 2,
    };
    const ab = computeUniformBatchClearing(pool, [sampleA, sampleB], 0, 0);
    const ba = computeUniformBatchClearing(pool, [sampleB, sampleA], 0, 0);
    return {
      priceForward: ab.report.uniformPrice,
      priceReverse: ba.report.uniformPrice,
      invariantDriftPpm: ab.report.invariantDriftPpm,
      coincidenceMatchedUsd: ab.report.coincidenceMatchedUsd,
      seqMevUsd: ab.report.mevExtractedSequentialUsd,
      batchMevUsd: ab.report.mevExtractedBatchUsd,
    };
  }, [pool, state.activeAccountAddress]);

  const handleSwapSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    setSuccess(null);
    const result = onSwap({
      poolId: pool.id,
      tokenIn,
      amountIn: Number(amountIn),
      slippagePct,
    });
    if (result.error) {
      setError(result.error);
      return;
    }
    setSuccess(
      result.summary ??
        `Cleared ${amountIn} ${tokenIn} → ${quote.amountOut.toLocaleString()} ${quote.tokenOut} at uniform batch price.`
    );
    setAmountIn('');
  };

  const handleAddSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    setSuccess(null);
    const err = onAddLiquidity(pool.id, Number(lpAmountA));
    if (err) {
      setError(err);
      return;
    }
    setSuccess(`Added ${lpAmountA} ${pool.tokenA} paired liquidity to ${pool.pair}.`);
    setLpAmountA('');
  };

  const handleRemoveSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    setSuccess(null);
    const shares = Number(lpWithdraw);
    const err = onRemoveLiquidity(pool.id, shares);
    if (err) {
      setError(err);
      return;
    }
    setSuccess(`Withdrew ${shares.toLocaleString()} LP shares from ${pool.pair}.`);
    setLpWithdraw('');
  };

  const neededB =
    Number.isFinite(Number(lpAmountA)) && Number(lpAmountA) > 0
      ? ((Number(lpAmountA) * pool.reserveB) / pool.reserveA).toFixed(pool.tokenB === 'vBTC' ? 6 : 2)
      : '0';

  const userLp = pool.userLpShares[state.activeAccountAddress] ?? 0;
  const parsedWithdraw = Number(lpWithdraw);
  const withdrawRatio =
    Number.isFinite(parsedWithdraw) && parsedWithdraw > 0
      ? Math.min(1, parsedWithdraw / Math.max(1e-9, pool.totalLpShares))
      : 0;
  const estWithdrawA = (pool.reserveA * withdrawRatio).toFixed(2);
  const estWithdrawB = (pool.reserveB * withdrawRatio).toFixed(pool.tokenB === 'vBTC' ? 6 : 2);

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-end justify-between gap-4">
        <div>
          <h1 className="text-2xl font-bold tracking-tight text-slate-900 dark:text-slate-100">
            Batch Clearing DeFi Exchange
          </h1>
          <p className="text-sm text-slate-600 dark:text-slate-400 mt-1">
            Exact closed-form Coincidence-of-Wants batch clearing on a constant-product AMM — zero sandwich MEV and strict x · y = k conservation.
          </p>
        </div>

        <div className="flex items-center gap-1 p-1 bg-slate-100 dark:bg-slate-800 rounded-lg">
          {poolList.map((p) => (
            <button
              key={p.id}
              type="button"
              onClick={() => {
                setPoolId(p.id);
                setDirection('aToB');
                setError(null);
                setSuccess(null);
              }}
              className={`px-3 py-1.5 text-xs font-medium rounded-md whitespace-nowrap cursor-pointer ${
                poolId === p.id
                  ? 'bg-white dark:bg-slate-900 text-slate-900 dark:text-slate-100 shadow-xs'
                  : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-100'
              }`}
            >
              {p.pair}
            </button>
          ))}
        </div>
      </div>

      {/* Pool reserves strip */}
      <div className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-4 border border-slate-200 dark:border-slate-800 rounded-xl bg-white dark:bg-slate-900 divide-y sm:divide-y-0 sm:divide-x divide-slate-200 dark:divide-slate-800">
        <div className="p-4">
          <div className="text-xs text-slate-500 dark:text-slate-400">Pool Reserves ({pool.tokenA})</div>
          <div className="font-mono tabular-nums text-lg font-semibold text-slate-900 dark:text-slate-100 mt-1">
            {Math.round(pool.reserveA).toLocaleString()} {pool.tokenA}
          </div>
        </div>
        <div className="p-4">
          <div className="text-xs text-slate-500 dark:text-slate-400">Pool Reserves ({pool.tokenB})</div>
          <div className="font-mono tabular-nums text-lg font-semibold text-slate-900 dark:text-slate-100 mt-1">
            {pool.reserveB.toLocaleString(undefined, { maximumFractionDigits: pool.tokenB === 'vBTC' ? 4 : 0 })}{' '}
            {pool.tokenB}
          </div>
        </div>
        <div className="p-4">
          <div className="text-xs text-slate-500 dark:text-slate-400">Uniform Clearing Price</div>
          <div className="font-mono tabular-nums text-lg font-semibold text-slate-900 dark:text-slate-100 mt-1">
            {pool.lastClearingPrice.toLocaleString(undefined, {
              maximumFractionDigits: pool.tokenB === 'vBTC' ? 6 : 4,
            })}{' '}
            {pool.tokenB}
          </div>
        </div>
        <div className="p-4">
          <div className="text-xs text-slate-500 dark:text-slate-400">MEV Saved (Cumulative)</div>
          <div className="font-mono tabular-nums text-lg font-semibold text-emerald-700 dark:text-emerald-400 mt-1">
            ${Math.round(pool.cumulativeMevSavedUsd).toLocaleString()}
          </div>
        </div>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6 items-start">
        {/* Trade / Add / Remove Liquidity panel */}
        <div className="lg:col-span-6 bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-6 space-y-5">
          <div className="flex items-center gap-1 p-1 bg-slate-100 dark:bg-slate-800 rounded-lg w-fit">
            {(
              [
                { id: 'swap', label: 'Swap' },
                { id: 'add', label: 'Add Liquidity' },
                { id: 'remove', label: 'Remove' },
              ] as const
            ).map((tab) => (
              <button
                key={tab.id}
                type="button"
                onClick={() => {
                  setMode(tab.id);
                  setError(null);
                  setSuccess(null);
                }}
                className={`px-3.5 py-1.5 text-xs font-medium rounded-md whitespace-nowrap cursor-pointer ${
                  mode === tab.id
                    ? 'bg-white dark:bg-slate-900 text-slate-900 dark:text-slate-100 shadow-xs'
                    : 'text-slate-600 dark:text-slate-400'
                }`}
              >
                {tab.label}
              </button>
            ))}
          </div>

          {mode === 'swap' && (
            <form onSubmit={handleSwapSubmit} className="space-y-4">
              <div>
                <div className="flex justify-between text-xs mb-1">
                  <label htmlFor="swap-amount-in" className="font-medium text-slate-700 dark:text-slate-300">
                    Pay ({tokenIn})
                  </label>
                  <span className="font-mono tabular-nums text-slate-500 dark:text-slate-400">
                    Balance: {account?.balances[tokenIn].toLocaleString(undefined, { maximumFractionDigits: 4 })}
                  </span>
                </div>
                <input
                  id="swap-amount-in"
                  type="number"
                  step="any"
                  min="0"
                  value={amountIn}
                  onChange={(e) => setAmountIn(e.target.value)}
                  placeholder="0.00"
                  className="w-full px-3 py-2.5 text-base font-mono tabular-nums bg-white dark:bg-slate-950 border border-slate-300 dark:border-slate-700 rounded-lg text-slate-900 dark:text-slate-100"
                />
              </div>

              <div className="flex justify-center">
                <button
                  type="button"
                  onClick={() => setDirection((d) => (d === 'aToB' ? 'bToA' : 'aToB'))}
                  aria-label="Reverse swap direction"
                  className="p-2 rounded-lg border border-slate-300 dark:border-slate-700 hover:bg-slate-50 dark:hover:bg-slate-800 text-slate-700 dark:text-slate-300 cursor-pointer"
                >
                  <ArrowDownUp className="w-4 h-4" />
                </button>
              </div>

              <div>
                <div className="flex justify-between text-xs mb-1">
                  <span className="font-medium text-slate-700 dark:text-slate-300">
                    Estimated Receive ({quote.tokenOut})
                  </span>
                  <span className="text-slate-500 dark:text-slate-400">{pool.feeBps / 100}% LP fee</span>
                </div>
                <div className="w-full px-3 py-2.5 text-base font-mono tabular-nums bg-slate-50 dark:bg-slate-800/60 border border-slate-200 dark:border-slate-700 rounded-lg text-slate-900 dark:text-slate-100">
                  {quote.amountOut.toLocaleString(undefined, { maximumFractionDigits: 6 })} {quote.tokenOut}
                </div>
              </div>

              <div className="space-y-1.5 text-xs pt-2 border-t border-slate-200 dark:border-slate-800">
                <div className="flex justify-between">
                  <span className="text-slate-500 dark:text-slate-400">Spot / Effective Price</span>
                  <span className="font-mono tabular-nums text-slate-800 dark:text-slate-200">
                    {quote.spotPrice.toFixed(pool.tokenB === 'vBTC' ? 6 : 4)} /{' '}
                    {(quote.effectivePrice || quote.spotPrice).toFixed(pool.tokenB === 'vBTC' ? 6 : 4)}
                  </span>
                </div>
                <div className="flex justify-between">
                  <span className="text-slate-500 dark:text-slate-400">Price Impact</span>
                  <span className="font-mono tabular-nums text-slate-800 dark:text-slate-200">
                    {quote.priceImpactPct.toFixed(3)}%
                  </span>
                </div>
                <div className="flex justify-between items-center">
                  <span className="text-slate-500 dark:text-slate-400">Max Slippage</span>
                  <div className="flex gap-1">
                    {[0.5, 1.0, 2.0].map((s) => (
                      <button
                        key={s}
                        type="button"
                        onClick={() => setSlippagePct(s)}
                        className={`px-2 py-0.5 rounded text-xs cursor-pointer ${
                          slippagePct === s
                            ? 'bg-slate-900 dark:bg-blue-700 text-white'
                            : 'bg-slate-100 dark:bg-slate-800 text-slate-600 dark:text-slate-300'
                        }`}
                      >
                        {s}%
                      </button>
                    ))}
                  </div>
                </div>
              </div>

              {error && (
                <div role="alert" className="text-xs text-red-700 dark:text-red-300 bg-red-50 dark:bg-red-950/40 border border-red-200 dark:border-red-900 rounded-lg px-3 py-2">
                  {error}
                </div>
              )}
              {success && (
                <div className="text-xs text-emerald-700 dark:text-emerald-300 bg-emerald-50 dark:bg-emerald-950/40 border border-emerald-200 dark:border-emerald-900 rounded-lg px-3 py-2">
                  {success}
                </div>
              )}

              <button
                type="submit"
                className="w-full px-4 py-2.5 text-sm font-medium bg-blue-700 hover:bg-blue-800 text-white rounded-lg transition-colors cursor-pointer"
              >
                Execute Batch Swap
              </button>
            </form>
          )}

          {mode === 'add' && (
            <form onSubmit={handleAddSubmit} className="space-y-4">
              <div>
                <div className="flex justify-between text-xs mb-1">
                  <label htmlFor="lp-amount-a" className="font-medium text-slate-700 dark:text-slate-300">
                    Deposit {pool.tokenA}
                  </label>
                  <span className="font-mono tabular-nums text-slate-500 dark:text-slate-400">
                    Balance: {account?.balances.VKT.toLocaleString(undefined, { maximumFractionDigits: 2 })}
                  </span>
                </div>
                <input
                  id="lp-amount-a"
                  type="number"
                  step="any"
                  min="0"
                  value={lpAmountA}
                  onChange={(e) => setLpAmountA(e.target.value)}
                  placeholder="100"
                  className="w-full px-3 py-2.5 text-base font-mono tabular-nums bg-white dark:bg-slate-950 border border-slate-300 dark:border-slate-700 rounded-lg text-slate-900 dark:text-slate-100"
                />
              </div>

              <div className="space-y-1.5 text-xs pt-2 border-t border-slate-200 dark:border-slate-800">
                <div className="flex justify-between">
                  <span className="text-slate-500 dark:text-slate-400">Required Paired {pool.tokenB}</span>
                  <span className="font-mono tabular-nums text-slate-900 dark:text-slate-100">
                    {neededB} {pool.tokenB}
                  </span>
                </div>
                <div className="flex justify-between">
                  <span className="text-slate-500 dark:text-slate-400">Your Current LP Shares</span>
                  <span className="font-mono tabular-nums text-slate-900 dark:text-slate-100">
                    {userLp.toLocaleString()} LP
                  </span>
                </div>
              </div>

              {error && (
                <div role="alert" className="text-xs text-red-700 dark:text-red-300 bg-red-50 dark:bg-red-950/40 border border-red-200 dark:border-red-900 rounded-lg px-3 py-2">
                  {error}
                </div>
              )}
              {success && (
                <div className="text-xs text-emerald-700 dark:text-emerald-300 bg-emerald-50 dark:bg-emerald-950/40 border border-emerald-200 dark:border-emerald-900 rounded-lg px-3 py-2">
                  {success}
                </div>
              )}

              <button
                type="submit"
                className="w-full px-4 py-2.5 text-sm font-medium bg-blue-700 hover:bg-blue-800 text-white rounded-lg transition-colors cursor-pointer"
              >
                Supply Liquidity
              </button>
            </form>
          )}

          {mode === 'remove' && (
            <form onSubmit={handleRemoveSubmit} className="space-y-4">
              <div>
                <div className="flex justify-between text-xs mb-1">
                  <label htmlFor="lp-withdraw" className="font-medium text-slate-700 dark:text-slate-300">
                    LP Shares to Burn
                  </label>
                  <button
                    type="button"
                    onClick={() => setLpWithdraw(String(userLp))}
                    className="font-mono tabular-nums text-blue-700 dark:text-blue-400 hover:underline cursor-pointer"
                  >
                    Max: {userLp.toLocaleString()} LP
                  </button>
                </div>
                <input
                  id="lp-withdraw"
                  type="number"
                  step="any"
                  min="0"
                  value={lpWithdraw}
                  onChange={(e) => setLpWithdraw(e.target.value)}
                  placeholder="0"
                  className="w-full px-3 py-2.5 text-base font-mono tabular-nums bg-white dark:bg-slate-950 border border-slate-300 dark:border-slate-700 rounded-lg text-slate-900 dark:text-slate-100"
                />
              </div>

              <div className="space-y-1.5 text-xs pt-2 border-t border-slate-200 dark:border-slate-800">
                <div className="flex justify-between">
                  <span className="text-slate-500 dark:text-slate-400">Estimated {pool.tokenA} Returned</span>
                  <span className="font-mono tabular-nums text-slate-900 dark:text-slate-100">
                    {Number(estWithdrawA).toLocaleString()} {pool.tokenA}
                  </span>
                </div>
                <div className="flex justify-between">
                  <span className="text-slate-500 dark:text-slate-400">Estimated {pool.tokenB} Returned</span>
                  <span className="font-mono tabular-nums text-slate-900 dark:text-slate-100">
                    {estWithdrawB} {pool.tokenB}
                  </span>
                </div>
              </div>

              {error && (
                <div role="alert" className="text-xs text-red-700 dark:text-red-300 bg-red-50 dark:bg-red-950/40 border border-red-200 dark:border-red-900 rounded-lg px-3 py-2">
                  {error}
                </div>
              )}
              {success && (
                <div className="text-xs text-emerald-700 dark:text-emerald-300 bg-emerald-50 dark:bg-emerald-950/40 border border-emerald-200 dark:border-emerald-900 rounded-lg px-3 py-2">
                  {success}
                </div>
              )}

              <button
                type="submit"
                className="w-full px-4 py-2.5 text-sm font-medium bg-slate-900 dark:bg-blue-700 hover:bg-slate-800 dark:hover:bg-blue-800 text-white rounded-lg transition-colors cursor-pointer"
              >
                Withdraw Liquidity
              </button>
            </form>
          )}
        </div>

        {/* MEV Shield Proof Comparator */}
        <div className="lg:col-span-6 space-y-6">
          <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-6 space-y-4">
            <div>
              <h2 className="text-base font-semibold text-slate-900 dark:text-slate-100">
                Order-Invariance Proof (Zero Sandwich MEV)
              </h2>
              <p className="text-xs text-slate-500 dark:text-slate-400 mt-1">
                Exact closed-form batch clearing sets P = (R<sub>B</sub> + net<sub>B</sub>) / (R<sub>A</sub> + net<sub>A</sub>) across the live {pool.pair} reserves, conserving x · y = k identically.
              </p>
            </div>

            <div className="grid grid-cols-2 gap-3 text-xs">
              <div className="p-3.5 rounded-lg bg-slate-50 dark:bg-slate-800/60 border border-slate-200 dark:border-slate-700">
                <div className="text-slate-500 dark:text-slate-400">Order [Buy, Sell]</div>
                <div className="font-mono tabular-nums text-base font-semibold text-slate-900 dark:text-slate-100 mt-1">
                  {mevDemo.priceForward}
                </div>
              </div>
              <div className="p-3.5 rounded-lg bg-slate-50 dark:bg-slate-800/60 border border-slate-200 dark:border-slate-700">
                <div className="text-slate-500 dark:text-slate-400">Order [Sell, Buy]</div>
                <div className="font-mono tabular-nums text-base font-semibold text-slate-900 dark:text-slate-100 mt-1">
                  {mevDemo.priceReverse}
                </div>
              </div>
            </div>

            <div className="divide-y divide-slate-200 dark:divide-slate-800 text-xs">
              <div className="flex justify-between py-2">
                <span className="text-slate-600 dark:text-slate-400">Coincidence-of-Wants Netted Peer-to-Peer</span>
                <span className="font-mono tabular-nums text-slate-900 dark:text-slate-100 font-medium">
                  ${mevDemo.coincidenceMatchedUsd.toLocaleString()}
                </span>
              </div>
              <div className="flex justify-between py-2">
                <span className="text-slate-600 dark:text-slate-400">Constant-Product Invariant Drift</span>
                <span className="font-mono tabular-nums text-emerald-700 dark:text-emerald-400 font-medium">
                  {mevDemo.invariantDriftPpm} ppm
                </span>
              </div>
              <div className="flex justify-between py-2">
                <span className="text-slate-600 dark:text-slate-400">Sequential Mempool Sandwich Exposure</span>
                <span className="font-mono tabular-nums text-red-700 dark:text-red-400 font-medium">
                  ${mevDemo.seqMevUsd.toFixed(2)} extracted
                </span>
              </div>
              <div className="flex justify-between py-2">
                <span className="text-slate-600 dark:text-slate-400">Vektor {state.params.batchWindowEpochs}-Epoch Batch Clearing</span>
                <span className="font-mono tabular-nums text-emerald-700 dark:text-emerald-400 font-medium">
                  ${mevDemo.batchMevUsd.toFixed(2)} extracted
                </span>
              </div>
            </div>
          </div>

          <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl overflow-hidden">
            <div className="px-5 py-3.5 border-b border-slate-200 dark:border-slate-800">
              <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                Recent Batch Clearing Audits
              </h2>
            </div>
            <div className="overflow-x-auto">
              <table className="w-full text-left border-collapse text-xs">
                <thead>
                  <tr className="border-b border-slate-200 dark:border-slate-800 text-slate-500 dark:text-slate-400 bg-slate-50/70 dark:bg-slate-800/40">
                    <th className="py-2 px-4">Epoch</th>
                    <th className="py-2 px-3">Pool</th>
                    <th className="py-2 px-3 text-right">Clearing Price</th>
                    <th className="py-2 px-3 text-right">Drift</th>
                    <th className="py-2 px-4 text-right">MEV Saved</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-200 dark:divide-slate-800 font-mono tabular-nums">
                  {state.batchReports.slice(0, 6).map((r, i) => (
                    <tr key={`${r.epochHeight}-${r.poolId}-${i}`}>
                      <td className="py-2 px-4 text-slate-900 dark:text-slate-100">#{r.epochHeight}</td>
                      <td className="py-2 px-3 font-sans text-slate-600 dark:text-slate-400">
                        {state.pools[r.poolId]?.pair ?? r.poolId}
                      </td>
                      <td className="py-2 px-3 text-right text-slate-900 dark:text-slate-100">
                        {r.uniformPrice}
                      </td>
                      <td className="py-2 px-3 text-right text-slate-600 dark:text-slate-400">
                        {r.invariantDriftPpm ?? 0} ppm
                      </td>
                      <td className="py-2 px-4 text-right text-emerald-700 dark:text-emerald-400">
                        ${r.mevExtractedSequentialUsd.toFixed(2)}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        </div>
      </div>
    </div>
  );
};
