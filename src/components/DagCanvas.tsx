import React, { useEffect, useRef, useState } from 'react';
import type { DagEpoch, ProtocolParams } from '../protocol/types';
import { shortenHash } from '../protocol/crypto';

interface DagCanvasProps {
  epochs: DagEpoch[];
  params: ProtocolParams;
  darkMode: boolean;
  onSelectEpoch: (epoch: DagEpoch) => void;
  selectedEpochHeight?: number | null;
}

interface NodeRect {
  epoch: DagEpoch;
  x: number;
  y: number;
  w: number;
  h: number;
}

export const DagCanvas: React.FC<DagCanvasProps> = ({
  epochs,
  params,
  darkMode,
  onSelectEpoch,
  selectedEpochHeight,
}) => {
  const canvasRef = useRef<HTMLCanvasElement | null>(null);
  const containerRef = useRef<HTMLDivElement | null>(null);
  const nodesRef = useRef<NodeRect[]>([]);
  const [hoveredEpoch, setHoveredEpoch] = useState<DagEpoch | null>(null);
  const [viewMode, setViewMode] = useState<'dag' | 'legacy'>('dag');

  useEffect(() => {
    const canvas = canvasRef.current;
    const container = containerRef.current;
    if (!canvas || !container) return;

    let animFrame = 0;
    const startTime = performance.now();
    const reduceMotion =
      typeof window !== 'undefined' &&
      window.matchMedia?.('(prefers-reduced-motion: reduce)').matches;

    const draw = (now: number) => {
      const rect = container.getBoundingClientRect();
      const width = Math.max(300, Math.floor(rect.width));
      const isCompact = width < 560;
      const isMedium = width >= 560 && width < 1020;
      const maxVisible = isCompact ? 3 : isMedium ? 6 : 8;
      const visibleEpochs = epochs.slice(-maxVisible);

      const height = 280;
      const dpr = Math.min(2, window.devicePixelRatio || 1);

      if (canvas.width !== width * dpr || canvas.height !== height * dpr) {
        canvas.width = width * dpr;
        canvas.height = height * dpr;
        canvas.style.width = `${width}px`;
        canvas.style.height = `${height}px`;
      }

      const ctx = canvas.getContext('2d');
      if (!ctx) return;

      ctx.save();
      ctx.scale(dpr, dpr);

      // Clear background
      const bg = darkMode ? '#0f1623' : '#fbfcfd';
      const gridColor = darkMode ? 'rgba(148,163,184,0.08)' : 'rgba(15,23,42,0.045)';
      const nodeBg = darkMode ? '#162032' : '#ffffff';
      const nodeBorder = darkMode ? '#2b3a55' : '#dbe3ed';
      const inkPrimary = darkMode ? '#f1f5f9' : '#0f172a';
      const inkMuted = darkMode ? '#94a3b8' : '#64748b';
      const accent = darkMode ? '#3b82f6' : '#1d4ed8';
      const accentSoft = darkMode ? 'rgba(59,130,246,0.22)' : 'rgba(29,78,216,0.12)';
      const nominal = darkMode ? '#22c55e' : '#15803d';
      const warn = darkMode ? '#f59e0b' : '#b45309';

      ctx.fillStyle = bg;
      ctx.fillRect(0, 0, width, height);

      // Subtle architectural grid
      ctx.strokeStyle = gridColor;
      ctx.lineWidth = 1;
      for (let gx = 32; gx < width; gx += 48) {
        ctx.beginPath();
        ctx.moveTo(gx, 0);
        ctx.lineTo(gx, height);
        ctx.stroke();
      }
      for (let gy = 32; gy < height; gy += 48) {
        ctx.beginPath();
        ctx.moveTo(0, gy);
        ctx.lineTo(width, gy);
        ctx.stroke();
      }

      const t = (now - startTime) * 0.001;
      const paddingX = isCompact ? 16 : 28;
      const usableW = Math.max(200, width - paddingX * 2);
      const count = visibleEpochs.length;
      const minGap = isCompact ? 16 : 18;
      const maxNodeW = isCompact ? 102 : 112;
      const nodeW = Math.min(
        maxNodeW,
        Math.max(82, Math.floor((usableW - (count - 1) * minGap) / Math.max(1, count)))
      );
      const nodeH = viewMode === 'dag' ? 84 : 68;
      const gapX = count > 1 ? Math.max(minGap, (usableW - count * nodeW) / (count - 1)) : 0;

      const nodeMap = new Map<string, NodeRect>();
      const rects: NodeRect[] = [];

      visibleEpochs.forEach((ep, idx) => {
        const x = paddingX + idx * (nodeW + gapX);
        // Alternating DAG rows visualize parallel concurrent confirmation tips
        const yOffset =
          viewMode === 'dag'
            ? idx % 3 === 0
              ? 44
              : idx % 3 === 1
              ? 142
              : 88
            : 108;
        const nr: NodeRect = { epoch: ep, x, y: yOffset, w: nodeW, h: nodeH };
        rects.push(nr);
        nodeMap.set(ep.hash, nr);
      });

      nodesRef.current = rects;

      // Draw connecting DAG edges (or single sequential chain line)
      if (viewMode === 'dag') {
        rects.forEach((nr, idx) => {
          nr.epoch.parentHashes.forEach((pHash, pIdx) => {
            const parent = nodeMap.get(pHash);
            if (!parent && idx > 0) {
              return;
            }
            const src = parent ?? (idx > 0 ? rects[idx - 1] : null);
            if (!src) return;

            const x1 = src.x + src.w;
            const y1 = src.y + src.h / 2;
            const x2 = nr.x;
            const y2 = nr.y + nr.h / 2;
            const cpX = (x1 + x2) / 2;

            ctx.beginPath();
            ctx.moveTo(x1, y1);
            ctx.bezierCurveTo(cpX, y1, cpX, y2, x2, y2);
            ctx.strokeStyle = pIdx === 0 ? (darkMode ? '#334155' : '#cbd5e1') : accentSoft;
            ctx.lineWidth = pIdx === 0 ? 1.5 : 2;
            ctx.stroke();

            if (!reduceMotion) {
              // Subtle traveling packet representing sub-second quorum attestation
              const progress = (t * 0.65 + idx * 0.21 + pIdx * 0.37) % 1;
              const u = 1 - progress;
              const px =
                u * u * u * x1 +
                3 * u * u * progress * cpX +
                3 * u * progress * progress * cpX +
                progress * progress * progress * x2;
              const py =
                u * u * u * y1 +
                3 * u * u * progress * y1 +
                3 * u * progress * progress * y2 +
                progress * progress * progress * y2;

              ctx.beginPath();
              ctx.arc(px, py, 2.5, 0, Math.PI * 2);
              ctx.fillStyle = accent;
              ctx.fill();
            }
          });
        });
      } else {
        // Legacy sequential single-lane visualization
        for (let i = 1; i < rects.length; i++) {
          const src = rects[i - 1];
          const dst = rects[i];
          ctx.beginPath();
          ctx.moveTo(src.x + src.w, src.y + src.h / 2);
          ctx.lineTo(dst.x, dst.y + dst.h / 2);
          ctx.strokeStyle = darkMode ? '#475569' : '#94a3b8';
          ctx.lineWidth = 2;
          ctx.stroke();
        }

        // Draw explanatory latency banner
        ctx.font = '500 12px "DM Sans", sans-serif';
        ctx.fillStyle = warn;
        ctx.fillText(
          isCompact
            ? 'Sequential chains process 1 block queue at a time.'
            : 'Legacy sequential chains execute one block and one transaction queue at a time (~12s to 60m finality).',
          paddingX,
          232
        );
      }

      // Draw epoch nodes
      rects.forEach((nr) => {
        const { epoch, x, y, w, h } = nr;
        const isSelected = selectedEpochHeight === epoch.height;
        const isHovered = hoveredEpoch?.height === epoch.height;
        const r = 8;

        ctx.beginPath();
        ctx.moveTo(x + r, y);
        ctx.lineTo(x + w - r, y);
        ctx.quadraticCurveTo(x + w, y, x + w, y + r);
        ctx.lineTo(x + w, y + h - r);
        ctx.quadraticCurveTo(x + w, y + h, x + w - r, y + h);
        ctx.lineTo(x + r, y + h);
        ctx.quadraticCurveTo(x, y + h, x, y + h - r);
        ctx.lineTo(x, y + r);
        ctx.quadraticCurveTo(x, y, x + r, y);
        ctx.closePath();

        ctx.fillStyle = isSelected ? (darkMode ? '#1e293b' : '#eff6ff') : nodeBg;
        ctx.fill();
        ctx.strokeStyle = isSelected || isHovered ? accent : nodeBorder;
        ctx.lineWidth = isSelected || isHovered ? 2 : 1;
        ctx.stroke();

        // Top epoch height label
        ctx.font = '600 11px "IBM Plex Mono", monospace';
        ctx.fillStyle = isSelected ? accent : inkPrimary;
        ctx.fillText(`#${epoch.height}`, x + 10, y + 18);

        // Tx count right-aligned
        ctx.font = '500 10px "IBM Plex Mono", monospace';
        ctx.fillStyle = inkMuted;
        const txLabel = `${epoch.txIds.length}tx`;
        const tw = ctx.measureText(txLabel).width;
        ctx.fillText(txLabel, x + w - tw - 10, y + 18);

        if (viewMode === 'dag') {
          // Parallel lane utilization micro-bars inside each node
          const laneCount = Math.min(params.parallelLanes, Math.max(1, epoch.laneUtilization.length));
          const maxBarW = w - 20;
          const barGap = 2;
          const barW = Math.max(2, (maxBarW - barGap * (laneCount - 1)) / laneCount);
          const maxLoad = Math.max(1, ...epoch.laneUtilization);
          const peakLaneIdx = epoch.laneUtilization.indexOf(maxLoad);

          for (let li = 0; li < laneCount; li++) {
            const load = epoch.laneUtilization[li] ?? 0;
            const bx = x + 10 + li * (barW + barGap);
            const barMaxH = 22;
            const byBottom = y + 54;
            // Track
            ctx.fillStyle = darkMode ? '#1e293b' : '#eef2f6';
            ctx.fillRect(bx, byBottom - barMaxH, barW, barMaxH);
            // Active fill
            if (load > 0) {
              const fillH = Math.max(4, Math.round((load / maxLoad) * barMaxH));
              ctx.fillStyle = epoch.conflictCount > 0 && li === peakLaneIdx ? warn : accent;
              ctx.fillRect(bx, byBottom - fillH, barW, fillH);
            }
          }

          // Finality timing footer
          ctx.font = '500 10px "IBM Plex Mono", monospace';
          ctx.fillStyle = nominal;
          const finalityText = `${epoch.finalityMs}ms`;
          ctx.fillText(finalityText, x + 10, y + 72);

          if (epoch.conflictCount > 0 && !isCompact) {
            ctx.fillStyle = warn;
            const finalityW = ctx.measureText(finalityText).width;
            const fullText = `${epoch.conflictCount} serial`;
            const fullW = ctx.measureText(fullText).width;
            const availW = w - 20 - finalityW - 6;
            if (availW >= fullW) {
              ctx.fillText(fullText, x + w - fullW - 10, y + 72);
            } else {
              const shortText = `${epoch.conflictCount}s`;
              const shortW = ctx.measureText(shortText).width;
              if (availW >= shortW) {
                ctx.fillText(shortText, x + w - shortW - 10, y + 72);
              }
            }
          }
        } else {
          // Single-lane bar for legacy mode
          ctx.fillStyle = darkMode ? '#334155' : '#e2e8f0';
          ctx.fillRect(x + 10, y + 32, w - 20, 12);
          ctx.fillStyle = '#94a3b8';
          ctx.fillRect(x + 10, y + 32, Math.max(8, (w - 20) * 0.6), 12);

          ctx.font = '500 10px "IBM Plex Mono", monospace';
          ctx.fillStyle = inkMuted;
          ctx.fillText('1 lane · ~12s+', x + 10, y + 58);
        }
      });

      // Top-left legend text
      ctx.font = '500 11px "DM Sans", sans-serif';
      ctx.fillStyle = inkMuted;
      const captionText =
        viewMode === 'dag'
          ? isCompact
            ? `Latest ${visibleEpochs.length} DAG epochs · tap to inspect proof`
            : `Showing ${visibleEpochs.length} finalized DAG epochs · ${params.parallelLanes} parallel lanes · click any epoch to inspect cryptographic proof`
          : isCompact
          ? 'Legacy sequential confirmation model'
          : 'Comparison view: Legacy sequential block confirmation model';
      ctx.fillText(captionText, paddingX, 22);

      ctx.restore();
      if (!reduceMotion) {
        animFrame = requestAnimationFrame(draw);
      }
    };

    animFrame = requestAnimationFrame(draw);
    return () => cancelAnimationFrame(animFrame);
  }, [epochs, params.parallelLanes, darkMode, hoveredEpoch, selectedEpochHeight, viewMode]);

  const handlePointer = (event: React.MouseEvent<HTMLCanvasElement>, isClick: boolean) => {
    const canvas = canvasRef.current;
    if (!canvas) return;
    const rect = canvas.getBoundingClientRect();
    const mx = event.clientX - rect.left;
    const my = event.clientY - rect.top;

    const hit = nodesRef.current.find(
      (n) => mx >= n.x && mx <= n.x + n.w && my >= n.y && my <= n.y + n.h
    );
    if (isClick && hit) {
      onSelectEpoch(hit.epoch);
    } else {
      setHoveredEpoch(hit?.epoch ?? null);
    }
  };

  return (
    <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl overflow-hidden">
      <div className="flex flex-wrap items-center justify-between gap-3 px-5 py-4 border-b border-slate-200 dark:border-slate-800">
        <div>
          <h2 className="text-base font-semibold text-slate-900 dark:text-slate-100">
            Live Parallel BlockDAG Topology
          </h2>
          <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
            Multi-parent epochs finalize concurrently across {params.parallelLanes} conflict-free state lanes.
          </p>
        </div>

        <div
          className="flex items-center gap-1 p-1 bg-slate-100 dark:bg-slate-800 rounded-lg"
          role="group"
          aria-label="Topology view mode"
        >
          <button
            type="button"
            onClick={() => setViewMode('dag')}
            className={`px-3 py-1.5 text-xs font-medium rounded-md whitespace-nowrap shrink-0 transition-colors cursor-pointer ${
              viewMode === 'dag'
                ? 'bg-white dark:bg-slate-900 text-slate-900 dark:text-slate-100 shadow-xs'
                : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-100'
            }`}
          >
            Vektor BlockDAG
          </button>
          <button
            type="button"
            onClick={() => setViewMode('legacy')}
            className={`px-3 py-1.5 text-xs font-medium rounded-md whitespace-nowrap shrink-0 transition-colors cursor-pointer ${
              viewMode === 'legacy'
                ? 'bg-white dark:bg-slate-900 text-slate-900 dark:text-slate-100 shadow-xs'
                : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-100'
            }`}
          >
            Legacy Sequential
          </button>
        </div>
      </div>

      <div ref={containerRef} className="relative w-full h-[280px]">
        <canvas
          ref={canvasRef}
          data-testid="dag-canvas"
          onClick={(e) => handlePointer(e, true)}
          onMouseMove={(e) => handlePointer(e, false)}
          onMouseLeave={() => setHoveredEpoch(null)}
          className={`w-full h-full block ${hoveredEpoch ? 'cursor-pointer' : 'cursor-default'}`}
        />

        {hoveredEpoch && (
          <div className="pointer-events-none absolute right-4 bottom-3 bg-slate-900/95 text-white text-xs px-3 py-2 rounded-lg shadow-sm border border-slate-700 font-mono tabular-nums">
            <div className="font-semibold">
              Epoch #{hoveredEpoch.height} · {shortenHash(hoveredEpoch.hash, 8, 6)}
            </div>
            <div className="text-slate-300 mt-0.5">
              {hoveredEpoch.txIds.length} txs · {hoveredEpoch.finalityMs}ms finality ·{' '}
              {hoveredEpoch.quorumWeightPct.toFixed(1)}% quorum
            </div>
          </div>
        )}
      </div>
    </div>
  );
};
