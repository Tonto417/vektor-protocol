import React, { useEffect, useMemo, useState } from 'react';
import { CheckCircle2, ShieldAlert, X } from 'lucide-react';
import { buildMerkleProof, shortenHash, sha256, verifyMerkleProof } from '../protocol/crypto';
import type { DagEpoch, Transaction } from '../protocol/types';

interface ProofDrawerProps {
  selectedTx: Transaction | null;
  selectedEpoch: DagEpoch | null;
  allTransactions: Transaction[];
  allEpochs: DagEpoch[];
  onClose: () => void;
  onSelectTx: (tx: Transaction) => void;
  onSelectEpoch: (epoch: DagEpoch) => void;
}

export const ProofDrawer: React.FC<ProofDrawerProps> = ({
  selectedTx,
  selectedEpoch,
  allTransactions,
  allEpochs,
  onClose,
  onSelectTx,
  onSelectEpoch,
}) => {
  const [tampered, setTampered] = useState(false);
  const [verifiedStatus, setVerifiedStatus] = useState<'idle' | 'valid' | 'invalid'>('idle');

  // Reset proof verification state whenever the inspected transaction or epoch changes
  useEffect(() => {
    setTampered(false);
    setVerifiedStatus('idle');
  }, [selectedTx?.id, selectedEpoch?.height]);

  useEffect(() => {
    if (!selectedTx && !selectedEpoch) return;
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') onClose();
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [selectedTx, selectedEpoch, onClose]);

  const epochForTx = useMemo(() => {
    if (selectedEpoch) return selectedEpoch;
    if (!selectedTx) return null;
    return allEpochs.find((e) => e.height === selectedTx.epochHeight) ?? null;
  }, [selectedEpoch, selectedTx, allEpochs]);

  const txListInEpoch = useMemo(() => {
    if (!epochForTx) return [];
    const byId = new Map(allTransactions.map((t) => [t.id, t]));
    return epochForTx.txIds
      .map((id) => byId.get(id))
      .filter((t): t is Transaction => Boolean(t));
  }, [epochForTx, allTransactions]);

  const merkleProof = useMemo(() => {
    if (!selectedTx || !epochForTx) return null;
    const leaves = txListInEpoch.map((t) => t.hash);
    if (!leaves.includes(selectedTx.hash)) return null;
    return buildMerkleProof(leaves, selectedTx.hash);
  }, [selectedTx, epochForTx, txListInEpoch]);

  if (!selectedTx && !selectedEpoch) return null;

  const runVerification = (simulateTamper: boolean) => {
    if (!merkleProof || !epochForTx) return;
    setTampered(simulateTamper);
    const proofToCheck = simulateTamper
      ? { ...merkleProof, leafHash: sha256(`${merkleProof.leafHash}:tampered`) }
      : merkleProof;
    const isValid = verifyMerkleProof(proofToCheck, epochForTx.merkleRoot);
    setVerifiedStatus(isValid ? 'valid' : 'invalid');
  };

  return (
    <div
      className="fixed inset-0 z-50 flex justify-end bg-slate-950/35 backdrop-blur-[1px]"
      role="dialog"
      aria-modal="true"
      aria-label="Cryptographic Proof Inspector"
    >
      <div className="w-full max-w-lg bg-white dark:bg-slate-900 border-l border-slate-200 dark:border-slate-800 h-full overflow-y-auto flex flex-col">
        <div className="flex items-center justify-between px-6 py-4 border-b border-slate-200 dark:border-slate-800 sticky top-0 bg-white dark:bg-slate-900 z-10">
          <div>
            <h2 className="text-base font-semibold text-slate-900 dark:text-slate-100">
              {selectedTx ? 'Transaction Proof Inspector' : `Epoch #${selectedEpoch?.height} Inspector`}
            </h2>
            <p className="text-xs text-slate-500 dark:text-slate-400">
              Deterministic SHA-256 & Merkle inclusion verification
            </p>
          </div>
          <button
            type="button"
            onClick={onClose}
            aria-label="Close inspector"
            className="p-2 rounded-lg text-slate-500 hover:text-slate-900 dark:hover:text-slate-100 hover:bg-slate-100 dark:hover:bg-slate-800 transition-colors cursor-pointer"
          >
            <X className="w-4 h-4" />
          </button>
        </div>

        <div className="p-6 space-y-6 text-sm">
          {selectedTx && (
            <>
              {merkleProof && epochForTx && (
                <div className="space-y-3 pb-5 border-b border-slate-200 dark:border-slate-800">
                  <div className="flex items-center justify-between gap-2">
                    <h3 className="text-xs font-semibold text-slate-900 dark:text-slate-100">
                      Merkle Inclusion Proof
                    </h3>
                    <span className="text-xs text-slate-500 dark:text-slate-400 font-mono tabular-nums">
                      {merkleProof.steps.length} sibling hashes
                    </span>
                  </div>

                  <div className="text-xs font-mono space-y-1.5 bg-slate-50 dark:bg-slate-800/60 border border-slate-200 dark:border-slate-700 rounded-lg p-3">
                    <div className="flex justify-between gap-2">
                      <span className="text-slate-500 dark:text-slate-400 font-sans">Root</span>
                      <span className="text-slate-900 dark:text-slate-100">
                        {shortenHash(epochForTx.merkleRoot, 10, 8)}
                      </span>
                    </div>
                    {merkleProof.steps.map((step, i) => (
                      <div key={`${step.hash}-${i}`} className="flex justify-between gap-2 text-slate-600 dark:text-slate-300">
                        <span className="font-sans text-slate-500 dark:text-slate-400">
                          Step {i + 1} ({step.position})
                        </span>
                        <span>{shortenHash(step.hash, 10, 8)}</span>
                      </div>
                    ))}
                  </div>

                  <div className="flex flex-wrap items-center gap-2">
                    <button
                      type="button"
                      onClick={() => runVerification(false)}
                      className="px-4 py-2 text-xs font-medium bg-blue-700 hover:bg-blue-800 text-white rounded-lg transition-colors whitespace-nowrap cursor-pointer"
                    >
                      Verify Proof
                    </button>
                    <button
                      type="button"
                      onClick={() => runVerification(true)}
                      className="px-4 py-2 text-xs font-medium border border-slate-300 dark:border-slate-700 hover:bg-slate-50 dark:hover:bg-slate-800 text-slate-700 dark:text-slate-200 rounded-lg transition-colors whitespace-nowrap cursor-pointer"
                    >
                      Simulate Tamper
                    </button>
                  </div>

                  {verifiedStatus !== 'idle' && (
                    <div
                      role="status"
                      className={`flex items-center gap-2 text-xs px-3 py-2.5 rounded-lg border ${
                        verifiedStatus === 'valid'
                          ? 'bg-emerald-50 dark:bg-emerald-950/40 border-emerald-200 dark:border-emerald-900 text-emerald-800 dark:text-emerald-300'
                          : 'bg-red-50 dark:bg-red-950/40 border-red-200 dark:border-red-900 text-red-800 dark:text-red-300'
                      }`}
                    >
                      {verifiedStatus === 'valid' ? (
                        <>
                          <CheckCircle2 className="w-4 h-4 shrink-0" />
                          <span>Cryptographic match: recomputed root matches Epoch #{epochForTx.height}.</span>
                        </>
                      ) : (
                        <>
                          <ShieldAlert className="w-4 h-4 shrink-0" />
                          <span>
                            {tampered
                              ? 'Tamper detected: altered leaf fails Merkle root verification.'
                              : 'Verification failed: root mismatch.'}
                          </span>
                        </>
                      )}
                    </div>
                  )}
                </div>
              )}

              <div className="space-y-3">
                <div className="flex items-center justify-between">
                  <span className="text-xs text-slate-500 dark:text-slate-400">Transaction ID</span>
                  <span className="font-mono text-xs text-slate-900 dark:text-slate-100">{selectedTx.id}</span>
                </div>
                <div className="flex items-center justify-between">
                  <span className="text-xs text-slate-500 dark:text-slate-400">Type / Status</span>
                  <span className="text-xs font-medium text-slate-900 dark:text-slate-100 capitalize">
                    {selectedTx.type.replace('_', ' ')} · {selectedTx.status}
                  </span>
                </div>
                <div className="flex items-center justify-between">
                  <span className="text-xs text-slate-500 dark:text-slate-400">Amount</span>
                  <span className="font-mono tabular-nums font-medium text-slate-900 dark:text-slate-100">
                    {selectedTx.amount.toLocaleString()} {selectedTx.asset}
                  </span>
                </div>
                <div className="flex items-center justify-between">
                  <span className="text-xs text-slate-500 dark:text-slate-400">Network Fee / Burned</span>
                  <span className="font-mono tabular-nums text-xs text-slate-700 dark:text-slate-300">
                    {selectedTx.fee} VKT / {selectedTx.burnedFee} VKT burned
                  </span>
                </div>
                <div className="flex items-center justify-between">
                  <span className="text-xs text-slate-500 dark:text-slate-400">Parallel Lane</span>
                  {epochForTx ? (
                    <button
                      type="button"
                      onClick={() => onSelectEpoch(epochForTx)}
                      className="font-mono text-xs text-blue-700 dark:text-blue-400 hover:underline cursor-pointer"
                    >
                      Lane {selectedTx.lane + 1} · Epoch #{selectedTx.epochHeight}
                    </button>
                  ) : (
                    <span className="font-mono text-xs text-slate-900 dark:text-slate-100">
                      Lane {selectedTx.lane + 1} · Epoch #{selectedTx.epochHeight}
                    </span>
                  )}
                </div>
                {selectedTx.serializedReason && (
                  <p className="text-xs text-amber-700 dark:text-amber-400 bg-amber-50 dark:bg-amber-950/40 border border-amber-200 dark:border-amber-900 rounded-lg px-3 py-2">
                    {selectedTx.serializedReason}
                  </p>
                )}
                {selectedTx.memo && (
                  <div className="pt-1">
                    <span className="text-xs text-slate-500 dark:text-slate-400 block mb-1">Memo</span>
                    <span className="text-xs text-slate-800 dark:text-slate-200">{selectedTx.memo}</span>
                  </div>
                )}
              </div>

              <div className="pt-4 border-t border-slate-200 dark:border-slate-800 space-y-3">
                <h3 className="text-xs font-semibold text-slate-900 dark:text-slate-100">
                  Cryptographic Footprint
                </h3>
                <div className="space-y-2 text-xs font-mono">
                  <div>
                    <div className="text-slate-500 dark:text-slate-400 font-sans mb-0.5">SHA-256 Hash</div>
                    <div className="break-all bg-slate-50 dark:bg-slate-800/70 border border-slate-200 dark:border-slate-700 rounded-md px-2.5 py-2 text-slate-800 dark:text-slate-200">
                      {selectedTx.hash}
                    </div>
                  </div>
                  <div>
                    <div className="text-slate-500 dark:text-slate-400 font-sans mb-0.5">From</div>
                    <div className="break-all text-slate-700 dark:text-slate-300">{selectedTx.from}</div>
                  </div>
                  <div>
                    <div className="text-slate-500 dark:text-slate-400 font-sans mb-0.5">To</div>
                    <div className="break-all text-slate-700 dark:text-slate-300">{selectedTx.to}</div>
                  </div>
                  <div>
                    <div className="text-slate-500 dark:text-slate-400 font-sans mb-0.5">Signature</div>
                    <div className="break-all text-slate-600 dark:text-slate-400">{selectedTx.signature}</div>
                  </div>
                </div>
              </div>

              <div className="pt-4 border-t border-slate-200 dark:border-slate-800 space-y-2">
                <h3 className="text-xs font-semibold text-slate-900 dark:text-slate-100">
                  Declared Read/Write State Keys
                </h3>
                <div className="space-y-1">
                  {selectedTx.stateKeys.map((key) => (
                    <div key={key} className="font-mono text-xs text-slate-700 dark:text-slate-300 break-all">
                      {key}
                    </div>
                  ))}
                </div>
              </div>
            </>
          )}

          {epochForTx && !selectedTx && (
            <div className="space-y-5">
              <div className="space-y-2.5">
                <div className="flex justify-between">
                  <span className="text-xs text-slate-500 dark:text-slate-400">Epoch Height</span>
                  <span className="font-mono tabular-nums text-xs font-semibold text-slate-900 dark:text-slate-100">
                    #{epochForTx.height}
                  </span>
                </div>
                <div className="flex justify-between">
                  <span className="text-xs text-slate-500 dark:text-slate-400">Finality Latency</span>
                  <span className="font-mono tabular-nums text-xs text-emerald-700 dark:text-emerald-400">
                    {epochForTx.finalityMs} ms (BFT quorum)
                  </span>
                </div>
                <div className="flex justify-between">
                  <span className="text-xs text-slate-500 dark:text-slate-400">Quorum Weight</span>
                  <span className="font-mono tabular-nums text-xs text-slate-900 dark:text-slate-100">
                    {epochForTx.quorumWeightPct.toFixed(1)}% · {epochForTx.signerCount} signers
                  </span>
                </div>
                <div className="flex justify-between">
                  <span className="text-xs text-slate-500 dark:text-slate-400">Fee Burned / Issued</span>
                  <span className="font-mono tabular-nums text-xs text-slate-900 dark:text-slate-100">
                    {epochForTx.burnedVkt} / {epochForTx.issuedVkt} VKT
                  </span>
                </div>
                <div className="flex justify-between">
                  <span className="text-xs text-slate-500 dark:text-slate-400">Hot-Key Conflicts Serialized</span>
                  <span className="font-mono tabular-nums text-xs text-slate-900 dark:text-slate-100">
                    {epochForTx.conflictCount}
                  </span>
                </div>
              </div>

              <div className="pt-4 border-t border-slate-200 dark:border-slate-800 space-y-2 text-xs font-mono">
                <div>
                  <span className="font-sans text-slate-500 dark:text-slate-400 block mb-0.5">Epoch Hash</span>
                  <div className="break-all bg-slate-50 dark:bg-slate-800/70 border border-slate-200 dark:border-slate-700 rounded p-2">
                    {epochForTx.hash}
                  </div>
                </div>
                <div>
                  <span className="font-sans text-slate-500 dark:text-slate-400 block mb-0.5">Merkle Root</span>
                  <div className="break-all text-slate-700 dark:text-slate-300">{epochForTx.merkleRoot}</div>
                </div>
                <div>
                  <span className="font-sans text-slate-500 dark:text-slate-400 block mb-0.5">Verkle State Root</span>
                  <div className="break-all text-slate-700 dark:text-slate-300">{epochForTx.verkleStateRoot}</div>
                </div>
                <div>
                  <span className="font-sans text-slate-500 dark:text-slate-400 block mb-0.5">
                    Parent DAG Hashes ({epochForTx.parentHashes.length})
                  </span>
                  <div className="space-y-1">
                    {epochForTx.parentHashes.map((p) => {
                      const parentEp = allEpochs.find((e) => e.hash === p);
                      return parentEp ? (
                        <button
                          key={p}
                          type="button"
                          onClick={() => onSelectEpoch(parentEp)}
                          className="block text-left break-all text-blue-700 dark:text-blue-400 hover:underline cursor-pointer"
                        >
                          #{parentEp.height} · {shortenHash(p, 14, 10)}
                        </button>
                      ) : (
                        <div key={p} className="break-all text-slate-500 dark:text-slate-400">
                          {p}
                        </div>
                      );
                    })}
                  </div>
                </div>
              </div>

              <div className="pt-4 border-t border-slate-200 dark:border-slate-800 space-y-2">
                <h3 className="text-xs font-semibold text-slate-900 dark:text-slate-100">
                  Parallel Lane Distribution
                </h3>
                <div className="grid grid-cols-2 gap-2">
                  {epochForTx.laneUtilization.map((count, idx) => (
                    <div
                      key={idx}
                      className="flex items-center justify-between text-xs font-mono tabular-nums px-2.5 py-1.5 bg-slate-50 dark:bg-slate-800/60 border border-slate-200 dark:border-slate-700 rounded"
                    >
                      <span className="text-slate-500 dark:text-slate-400 font-sans">Lane {idx + 1}</span>
                      <span className="text-slate-900 dark:text-slate-100">{count} tx</span>
                    </div>
                  ))}
                </div>
              </div>

              <div className="pt-4 border-t border-slate-200 dark:border-slate-800 space-y-2">
                <h3 className="text-xs font-semibold text-slate-900 dark:text-slate-100">
                  Included Transactions ({txListInEpoch.length})
                </h3>
                {txListInEpoch.length === 0 ? (
                  <p className="text-xs text-slate-500 dark:text-slate-400">
                    Older transactions pruned from hot browser window.
                  </p>
                ) : (
                  <div className="divide-y divide-slate-200 dark:divide-slate-800 border border-slate-200 dark:border-slate-800 rounded-lg overflow-hidden">
                    {txListInEpoch.map((tx) => (
                      <button
                        key={tx.id}
                        type="button"
                        onClick={() => onSelectTx(tx)}
                        className="w-full flex items-center justify-between gap-2 px-3 py-2 text-left text-xs hover:bg-slate-50 dark:hover:bg-slate-800/60 transition-colors cursor-pointer"
                      >
                        <div className="min-w-0">
                          <div className="font-mono text-slate-900 dark:text-slate-100 truncate">
                            {shortenHash(tx.hash, 8, 6)}
                          </div>
                          <div className="text-slate-500 dark:text-slate-400 capitalize">
                            {tx.type.replace('_', ' ')} · Lane {tx.lane + 1}
                          </div>
                        </div>
                        <span className="font-mono tabular-nums text-slate-700 dark:text-slate-300 shrink-0">
                          {tx.amount.toLocaleString()} {tx.asset}
                        </span>
                      </button>
                    ))}
                  </div>
                )}
              </div>
            </div>
          )}
        </div>
      </div>
    </div>
  );
};
