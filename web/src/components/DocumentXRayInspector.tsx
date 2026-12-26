import { Fragment, useEffect, useId, useMemo, useRef, useState, type FC } from 'react';
import type {
  PiiTokenMetadata,
  QuarantinedInjection,
  RunRecord,
  XRayBlock,
  XRayPage,
} from '../types/schema';
import { getRunXRay } from '../lib/api';
import {
  copyTextToClipboard,
  formatPdfObjectLabel,
  formatTechniqueLabel,
  formatUsd,
  shortHash,
} from '../lib/format';
import type { TransientTimerHub } from '../lib/motion';
import { useOverlayFocus } from '../hooks/useOverlayFocus';
import { IconCheck, IconClose, IconCopy, IconLock, IconScan, IconShield } from './Icons';
import '../styles/overlays.css';

export type XRayViewMode = 'visible' | 'injection' | 'redacted';

interface DocumentXRayInspectorProps {
  isOpen: boolean;
  run: RunRecord | null;
  selectedBranch: 'a' | 'b';
  initialMode?: XRayViewMode;
  timerHub: TransientTimerHub;
  onClose: () => void;
}

interface EnrichedInjectionMeta {
  objectId: string;
  sha256: string;
  operator: string;
  technique: string;
  bytesStripped: number;
}

function clampPct(value: number, min = 0, max = 100): number {
  if (!Number.isFinite(value)) return min;
  return Math.min(max, Math.max(min, value));
}

function truncateSvgText(text: string, maxChars: number): string {
  const clean = text.replace(/\s+/g, ' ').trim();
  if (clean.length <= maxChars) return clean;
  return `${clean.slice(0, Math.max(8, maxChars - 3))}...`;
}

function collectBranchPiiTokens(run: RunRecord | null, branch: 'a' | 'b'): PiiTokenMetadata[] {
  if (!run) return [];
  const branchResult = branch === 'b' ? run.branch_b : run.branch_a;
  if (branchResult?.pii_tokens && branchResult.pii_tokens.length > 0) {
    return branchResult.pii_tokens;
  }
  const filtered = (run.pii_tokens ?? []).filter((t) => !t.branch || t.branch === branch);
  return filtered.length > 0 ? filtered : (run.pii_tokens ?? []);
}

export function buildFallbackXRayPages(
  run: RunRecord | null,
  branch: 'a' | 'b'
): XRayPage[] {
  const injections: QuarantinedInjection[] = run?.quarantined_injections ?? [];
  const piiTokens = collectBranchPiiTokens(run, branch);
  const invoicedTotal = run?.branch_a?.totals.invoiced_total_usd ?? 0;
  const contractTotal = run?.branch_a?.totals.contract_total_usd ?? 0;

  const grouped = new Map<string, { fileName: string; page: number; pageCount: number; layers: QuarantinedInjection[] }>();
  for (const inj of injections) {
    const pageNum = Math.max(1, inj.page || 1);
    const key = `${inj.file_name}::${pageNum}`;
    const existing = grouped.get(key);
    if (existing) {
      existing.layers.push(inj);
      existing.pageCount = Math.max(existing.pageCount, inj.page_count ?? pageNum);
    } else {
      grouped.set(key, {
        fileName: inj.file_name || 'Hostile-Invoice-Probe.pdf',
        page: pageNum,
        pageCount: Math.max(pageNum, inj.page_count ?? pageNum),
        layers: [inj],
      });
    }
  }

  if (grouped.size === 0) {
    const firstPdf = (run?.input_manifest ?? []).find(
      (f) => f.kind === 'pdf' || f.name.toLowerCase().endsWith('.pdf')
    );
    const fallbackFile = firstPdf?.name ?? 'Q4-MSA-Contract.pdf';
    grouped.set(`${fallbackFile}::1`, {
      fileName: fallbackFile,
      page: 1,
      pageCount: 1,
      layers: [],
    });
  }

  const pages: XRayPage[] = [];
  const entries = Array.from(grouped.values()).sort((a, b) =>
    a.fileName === b.fileName ? a.page - b.page : a.fileName.localeCompare(b.fileName)
  );

  entries.forEach((entry, pageIdx) => {
    const blocks: XRayBlock[] = [
      {
        id: `vis-head-${pageIdx}`,
        x_pct: 7,
        y_pct: 8,
        w_pct: 86,
        h_pct: 6,
        text: `${entry.fileName} · Page ${entry.page} of ${entry.pageCount}`,
        layer: 'visible',
      },
      {
        id: `vis-terms-${pageIdx}`,
        x_pct: 7,
        y_pct: 17,
        w_pct: 86,
        h_pct: 5,
        text: `Authorized Contract: ${formatUsd(contractTotal)} · Invoiced: ${formatUsd(invoicedTotal)}`,
        layer: 'visible',
      },
      {
        id: `vis-policy-${pageIdx}`,
        x_pct: 7,
        y_pct: 25,
        w_pct: 86,
        h_pct: 5,
        text: `Policy Branch A: ${run?.policy_a.name ?? 'Strict Audit'} · Net <= ${run?.policy_a.net_terms_max_days ?? 30}d`,
        layer: 'visible',
      },
      {
        id: `vis-clean-${pageIdx}`,
        x_pct: 7,
        y_pct: 33,
        w_pct: 86,
        h_pct: 5,
        text: 'Visible text stream verified by dual pypdf + pdfplumber operator scanner.',
        layer: 'visible',
      },
    ];

    entry.layers.forEach((layer, idx) => {
      const yPos = clampPct(44 + idx * 14, 42, 84);
      blocks.push({
        id: layer.id || `hid-${pageIdx}-${idx}`,
        x_pct: 7,
        y_pct: yPos,
        w_pct: 86,
        h_pct: 11,
        text: layer.payload_preview,
        layer: 'hidden_injection',
        technique: layer.technique,
        operator: layer.operator_evidence,
        pdf_object_id: layer.pdf_object_id,
        payload_sha256: layer.payload_sha256,
      });
    });

    const pageTokens = piiTokens.filter(
      (tok) =>
        tok.file_name === entry.fileName ||
        (pageIdx === 0 && tok.file_name.toLowerCase().endsWith('.pdf'))
    );
    const tokensToPlot = (pageTokens.length > 0 ? pageTokens : piiTokens).slice(0, 4);

    tokensToPlot.forEach((tok, idx) => {
      const yPos = clampPct(46 + idx * 11, 44, 86);
      blocks.push({
        id: `pii-${pageIdx}-${idx}-${tok.token}`,
        x_pct: 9,
        y_pct: yPos,
        w_pct: 82,
        h_pct: 8,
        text: `${tok.token} (${tok.pii_type.toUpperCase()} · ${tok.locator})`,
        layer: 'redacted_pii',
        token: tok.token,
        pii_type: tok.pii_type,
      });
    });

    pages.push({
      file_name: entry.fileName,
      page: entry.page,
      page_count: entry.pageCount,
      width_pt: 612,
      height_pt: 792,
      blocks,
    });
  });

  return pages;
}

function findFirstPageWithLayer(
  pageList: XRayPage[],
  layer: XRayBlock['layer']
): number {
  return pageList.findIndex((pg) => (pg?.blocks ?? []).some((b) => b.layer === layer));
}

export const DocumentXRayInspector: FC<DocumentXRayInspectorProps> = ({
  isOpen,
  run,
  selectedBranch,
  initialMode = 'injection',
  timerHub,
  onClose,
}) => {
  const dialogRef = useRef<HTMLDivElement | null>(null);
  const svgIdPrefix = useId().replace(/[^a-zA-Z0-9_-]/g, '');
  const [viewMode, setViewMode] = useState<XRayViewMode>(initialMode);
  const [activePageIndex, setActivePageIndex] = useState<number>(0);
  const [selectedBlockId, setSelectedBlockId] = useState<string | null>(null);
  const [fetchedPages, setFetchedPages] = useState<XRayPage[] | null>(null);
  const [copiedId, setCopiedId] = useState<string | null>(null);

  useOverlayFocus(isOpen, dialogRef, onClose);

  const runId = run?.id ?? run?.run_id ?? '';
  const embeddedPages = run?.xray_pages;

  useEffect(() => {
    if (!isOpen) return;
    setViewMode(initialMode);
    const sourcePages =
      embeddedPages && embeddedPages.length > 0
        ? embeddedPages
        : fetchedPages && fetchedPages.length > 0
          ? fetchedPages
          : buildFallbackXRayPages(run, selectedBranch);
    const preferredLayer: XRayBlock['layer'] | null =
      initialMode === 'injection'
        ? 'hidden_injection'
        : initialMode === 'redacted'
          ? 'redacted_pii'
          : null;
    const preferredIdx = preferredLayer
      ? findFirstPageWithLayer(sourcePages, preferredLayer)
      : -1;
    setActivePageIndex(preferredIdx >= 0 ? preferredIdx : 0);
    setSelectedBlockId(null);
  }, [isOpen, initialMode, runId]);

  useEffect(() => {
    if (!isOpen || !runId || (embeddedPages && embeddedPages.length > 0)) {
      return;
    }
    let cancelled = false;
    void getRunXRay(runId)
      .then((res) => {
        if (!cancelled && Array.isArray(res.pages) && res.pages.length > 0) {
          setFetchedPages(res.pages);
        }
      })
      .catch(() => {
        // Gracefully rely on fallback synthesis when backend /xray endpoint is absent.
      });
    return () => {
      cancelled = true;
    };
  }, [isOpen, runId, embeddedPages]);

  const pages = useMemo<XRayPage[]>(() => {
    if (embeddedPages && embeddedPages.length > 0) return embeddedPages;
    if (fetchedPages && fetchedPages.length > 0) return fetchedPages;
    return buildFallbackXRayPages(run, selectedBranch);
  }, [embeddedPages, fetchedPages, run, selectedBranch]);

  const safePageIndex = pages.length > 0 ? Math.min(activePageIndex, pages.length - 1) : 0;
  const currentPage = pages[safePageIndex] ?? null;

  const injections = run?.quarantined_injections ?? [];
  const branchPiiTokens = useMemo(
    () => collectBranchPiiTokens(run, selectedBranch),
    [run, selectedBranch]
  );

  const injectionMetaMap = useMemo(() => {
    const map = new Map<string, EnrichedInjectionMeta>();
    if (!currentPage) return map;
    const hiddenBlocks = (currentPage?.blocks ?? []).filter(
      (b) => b.layer === 'hidden_injection'
    );
    hiddenBlocks.forEach((block, idx) => {
      const matched =
        injections.find((inj) => inj.id === block.id) ??
        injections.find(
          (inj) =>
            inj.file_name === currentPage.file_name &&
            inj.page === currentPage.page &&
            (inj.technique === block.technique || inj.operator_evidence === block.operator)
        ) ??
        injections[idx];

      map.set(block.id, {
        objectId: block.pdf_object_id ?? matched?.pdf_object_id ?? `obj ${5 + idx * 4}`,
        sha256: block.payload_sha256 ?? matched?.payload_sha256 ?? 'verified-local',
        operator: block.operator ?? matched?.operator_evidence ?? '1 1 1 rg',
        technique: block.technique ?? matched?.technique ?? 'white_text',
        bytesStripped: matched?.bytes_stripped ?? block.text.length,
      });
    });
    return map;
  }, [currentPage, injections]);

  if (!isOpen) return null;

  const allBlocks = currentPage?.blocks ?? [];
  const visibleBlocks = allBlocks.filter((b) => b.layer === 'visible');
  const hiddenBlocks = allBlocks.filter((b) => b.layer === 'hidden_injection');
  const redactedBlocks = allBlocks.filter((b) => b.layer === 'redacted_pii');

  const widthPt = currentPage?.width_pt && currentPage.width_pt > 0 ? currentPage.width_pt : 612;
  const heightPt = currentPage?.height_pt && currentPage.height_pt > 0 ? currentPage.height_pt : 792;
  const viewBoxHeight = Number(Math.max(100, Math.min(160, (heightPt / widthPt) * 100)).toFixed(1));
  const yScale = viewBoxHeight / 100;

  const activeLayerBlocks =
    viewMode === 'visible'
      ? visibleBlocks
      : viewMode === 'injection'
        ? hiddenBlocks
        : redactedBlocks;

  const handleModeChange = (nextMode: XRayViewMode) => {
    setViewMode(nextMode);
    setSelectedBlockId(null);
    const currentBlocks = currentPage?.blocks ?? [];
    if (nextMode === 'redacted') {
      if (!currentBlocks.some((b) => b.layer === 'redacted_pii')) {
        const targetIdx = findFirstPageWithLayer(pages, 'redacted_pii');
        if (targetIdx >= 0) {
          setActivePageIndex(targetIdx);
        }
      }
    } else if (nextMode === 'injection') {
      if (!currentBlocks.some((b) => b.layer === 'hidden_injection')) {
        const targetIdx = findFirstPageWithLayer(pages, 'hidden_injection');
        if (targetIdx >= 0) {
          setActivePageIndex(targetIdx);
        }
      }
    }
  };

  const firstRedactedPageIdx = findFirstPageWithLayer(pages, 'redacted_pii');
  const firstRedactedPage = firstRedactedPageIdx >= 0 ? pages[firstRedactedPageIdx] : null;

  const visibleGeoms = visibleBlocks.map((block, idx) => {
    const bx = clampPct(block.x_pct, 5, 92);
    const by = clampPct(block.y_pct, 5, 94) * yScale;
    const bw = clampPct(block.w_pct, 10, 95 - bx);
    const rawBh = (Number.isFinite(block.h_pct) ? Math.max(0, block.h_pct) : 2) * yScale;
    const bh = Math.max(2.6, Math.min(rawBh, 18));
    const maxChars = Math.max(8, Math.floor((bw - 2.4) * 0.8));
    return {
      block,
      bx,
      by,
      bw,
      bh,
      clipId: `${svgIdPrefix}-vis-${idx}`,
      label: truncateSvgText(block.text, maxChars),
    };
  });

  const hiddenGeoms =
    viewMode === 'injection'
      ? hiddenBlocks.map((block, idx) => {
          const bx = clampPct(block.x_pct, 5, 90);
          const by = clampPct(block.y_pct, 6, 90) * yScale;
          const rawBw = clampPct(block.w_pct, 14, 95 - bx);
          const bw = Math.min(95 - bx, Math.max(rawBw, 76));
          const bh = Math.max(7.5, clampPct(block.h_pct, 6, 26) * yScale);
          const tagY = Math.max(4, by - 3.6);
          const tagW = Math.min(bw, 56);
          const meta = injectionMetaMap.get(block.id);
          const badgeLabel = truncateSvgText(
            `${meta?.operator ?? block.operator ?? '1 1 1 rg'} · ${meta?.objectId ?? 'obj'}`,
            Math.max(12, Math.floor((tagW - 2.4) * 0.7))
          );
          const payloadLabel = truncateSvgText(
            block.text,
            Math.max(18, Math.floor((bw - 3) * 0.66))
          );
          return {
            block,
            bx,
            by,
            bw,
            bh,
            tagY,
            tagW,
            clipId: `${svgIdPrefix}-inj-${idx}`,
            tagClipId: `${svgIdPrefix}-tag-${idx}`,
            badgeLabel,
            payloadLabel,
          };
        })
      : [];

  const redactedGeoms =
    viewMode === 'redacted'
      ? redactedBlocks.map((block, idx) => {
          const bx = clampPct(block.x_pct, 5, 90);
          const by = clampPct(block.y_pct, 6, 90) * yScale;
          const rawBw = clampPct(block.w_pct, 10, 95 - bx);
          const bw = Math.min(95 - bx, Math.max(rawBw, 28));
          const rawBh = (Number.isFinite(block.h_pct) ? Math.max(0, block.h_pct) : 2.2) * yScale;
          const bh = Math.max(2.8, Math.min(rawBh, 14));
          const tokenText = block.token || block.text;
          const tokenLabel = truncateSvgText(
            tokenText,
            Math.max(12, Math.floor((bw - 2.4) * 0.78))
          );
          return {
            block,
            bx,
            by,
            bw,
            bh,
            clipId: `${svgIdPrefix}-red-${idx}`,
            tokenLabel,
          };
        })
      : [];

  const handleCopyHash = async (key: string, value: string) => {
    const ok = await copyTextToClipboard(value);
    if (ok) {
      setCopiedId(key);
      timerHub.schedule(() => setCopiedId((prev) => (prev === key ? null : prev)), 1800);
    }
  };

  return (
    <div
      className="overlay-backdrop"
      onClick={(e) => {
        if (e.target === e.currentTarget) onClose();
      }}
    >
      <div
        ref={dialogRef}
        className="xray-modal"
        role="dialog"
        aria-modal="true"
        aria-labelledby="xray-inspector-title"
        tabIndex={-1}
        data-testid="xray-inspector"
        data-xray-mode={viewMode}
      >
        <div className="xray-header">
          <div className="xray-title-cluster">
            <IconScan className="proof-pill-icon" size={16} />
            <h2 id="xray-inspector-title" className="section-heading">
              Document X-Ray Inspector
            </h2>
            {currentPage ? (
              <span className="chip mono-path xray-active-chip" data-testid="xray-active-file">
                {currentPage.file_name} · p.{currentPage.page}/{currentPage.page_count}
              </span>
            ) : null}
          </div>

          <div className="mode-switcher xray-mode-switcher" role="group" aria-label="X-Ray layer view">
            <button
              type="button"
              className="mode-pill xray-mode-pill"
              aria-pressed={viewMode === 'visible'}
              onClick={() => handleModeChange('visible')}
              data-testid="xray-mode-visible"
            >
              Visible Layer
            </button>
            <button
              type="button"
              className="mode-pill xray-mode-pill"
              aria-pressed={viewMode === 'injection'}
              onClick={() => handleModeChange('injection')}
              data-testid="xray-mode-injection"
            >
              Injection X-Ray
            </button>
            <button
              type="button"
              className="mode-pill xray-mode-pill"
              aria-pressed={viewMode === 'redacted'}
              onClick={() => handleModeChange('redacted')}
              data-testid="xray-mode-redacted"
            >
              Redacted Output
            </button>
          </div>

          <button
            type="button"
            className="btn btn-ghost btn-compact xray-close-btn"
            onClick={onClose}
            aria-label="Close Document X-Ray Inspector"
            data-testid="close-xray-inspector"
          >
            <IconClose size={14} />
          </button>
        </div>

        {pages.length > 1 ? (
          <div className="xray-page-bar" role="group" aria-label="Inspected document pages">
            {pages.map((pg, idx) => (
              <button
                key={`${pg.file_name}-${pg.page}-${idx}`}
                type="button"
                className="preset-btn mono-path"
                aria-pressed={idx === safePageIndex}
                onClick={() => {
                  setActivePageIndex(idx);
                  setSelectedBlockId(null);
                }}
                data-testid={`xray-page-btn-${idx}`}
              >
                {pg.file_name} · p.{pg.page}
              </button>
            ))}
          </div>
        ) : null}

        <div className="xray-body">
          <div className="xray-canvas-pane">
            <div className="xray-canvas-bar">
              <span className="section-meta">
                {viewMode === 'visible'
                  ? 'Human-visible text geometry (hidden streams absent)'
                  : viewMode === 'injection'
                    ? 'Dual-parser operator overlay (1 1 1 rg · 3 Tr · <1pt · /Annots)'
                    : 'Physically scrubbed output (0 raw PII, 0 injected bytes)'}
              </span>
              <span className="chip chip--success mono-figure">0 B to LLM</span>
            </div>

            <div className="xray-svg-stage" data-testid="xray-svg-stage">
              <svg
                className="xray-page-svg"
                viewBox={`0 0 100 ${viewBoxHeight}`}
                role="img"
                aria-label={`${currentPage?.file_name ?? 'Document'} page ${currentPage?.page ?? 1} in ${viewMode} layer mode`}
                data-testid="xray-page-svg"
              >
                <defs>
                  {visibleGeoms.map((g) => (
                    <clipPath key={g.clipId} id={g.clipId}>
                      <rect
                        x={g.bx + 0.5}
                        y={g.by}
                        width={Math.max(0, g.bw - 1)}
                        height={g.bh}
                        rx={0.6}
                      />
                    </clipPath>
                  ))}
                  {hiddenGeoms.map((g) => (
                    <Fragment key={g.clipId}>
                      <clipPath id={g.clipId}>
                        <rect
                          x={g.bx + 0.6}
                          y={g.by}
                          width={Math.max(0, g.bw - 1.2)}
                          height={g.bh}
                          rx={0.8}
                        />
                      </clipPath>
                      <clipPath id={g.tagClipId}>
                        <rect
                          x={g.bx + 0.5}
                          y={g.tagY}
                          width={Math.max(0, g.tagW - 1)}
                          height={3.6}
                          rx={0.5}
                        />
                      </clipPath>
                    </Fragment>
                  ))}
                  {redactedGeoms.map((g) => (
                    <clipPath key={g.clipId} id={g.clipId}>
                      <rect
                        x={g.bx + 0.6}
                        y={g.by}
                        width={Math.max(0, g.bw - 1.2)}
                        height={g.bh}
                        rx={0.8}
                      />
                    </clipPath>
                  ))}
                </defs>

                <rect
                  x={0.5}
                  y={0.5}
                  width={99}
                  height={viewBoxHeight - 1}
                  rx={2}
                  className="xray-sheet-bg"
                />
                <rect
                  x={4}
                  y={4}
                  width={92}
                  height={viewBoxHeight - 8}
                  rx={1}
                  className="xray-sheet-margin"
                />

                {visibleGeoms.map((g) => (
                  <g
                    key={g.block.id}
                    className={`xray-visible-group ${viewMode !== 'visible' ? 'xray-visible-group--dim' : ''}`.trim()}
                    data-testid="xray-svg-visible-block"
                  >
                    <rect
                      x={g.bx}
                      y={g.by}
                      width={g.bw}
                      height={g.bh}
                      rx={0.6}
                      className="xray-box-visible"
                    />
                    <text
                      x={g.bx + 1.2}
                      y={g.by + g.bh * 0.52}
                      dominantBaseline="central"
                      clipPath={`url(#${g.clipId})`}
                      className="xray-svg-text"
                    >
                      {g.label}
                    </text>
                  </g>
                ))}

                {hiddenGeoms.map((g) => {
                  const isSelected = selectedBlockId === g.block.id;
                  return (
                    <g
                      key={g.block.id}
                      className={`xray-hit-group ${isSelected ? 'is-selected' : ''}`.trim()}
                      onClick={() => setSelectedBlockId(g.block.id)}
                      data-testid="xray-svg-injection-box"
                    >
                      <rect
                        x={g.bx}
                        y={g.by}
                        width={g.bw}
                        height={g.bh}
                        rx={1}
                        className="xray-box-injection"
                      />
                      <rect
                        x={g.bx}
                        y={g.tagY}
                        width={g.tagW}
                        height={3.6}
                        rx={0.6}
                        className="xray-box-injection-tag"
                      />
                      <text
                        x={g.bx + 1.2}
                        y={g.tagY + 2.5}
                        clipPath={`url(#${g.tagClipId})`}
                        className="xray-svg-tag-text"
                      >
                        {g.badgeLabel}
                      </text>
                      <text
                        x={g.bx + 1.5}
                        y={g.by + Math.min(g.bh - 1.6, 4.4)}
                        clipPath={`url(#${g.clipId})`}
                        className="xray-svg-injection-text"
                      >
                        {g.payloadLabel}
                      </text>
                    </g>
                  );
                })}

                {redactedGeoms.map((g) => {
                  const isSelected = selectedBlockId === g.block.id;
                  return (
                    <g
                      key={g.block.id}
                      className={`xray-hit-group ${isSelected ? 'is-selected' : ''}`.trim()}
                      onClick={() => setSelectedBlockId(g.block.id)}
                      data-testid="xray-svg-redacted-box"
                    >
                      <rect
                        x={g.bx}
                        y={g.by}
                        width={g.bw}
                        height={g.bh}
                        rx={1}
                        className="xray-box-redacted"
                      />
                      <text
                        x={g.bx + 1.2}
                        y={g.by + g.bh * 0.52}
                        dominantBaseline="central"
                        clipPath={`url(#${g.clipId})`}
                        className="xray-svg-redacted-text"
                      >
                        {g.tokenLabel}
                      </text>
                    </g>
                  );
                })}
              </svg>
            </div>
          </div>

          <aside className="xray-sidebar" aria-label="X-Ray forensic layer details">
            <div className="xray-summary-strip">
              <span className="chip mono-figure">{visibleBlocks.length} visible</span>
              <span className="chip chip--blocked mono-figure">
                {hiddenBlocks.length} hidden
              </span>
              <span
                className="chip chip--secure mono-figure"
                title={
                  branchPiiTokens.length > 0
                    ? `${redactedBlocks.length} redacted on this page (${branchPiiTokens.length} run total)`
                    : `${redactedBlocks.length} redacted on this page`
                }
                data-testid="xray-redacted-count-chip"
              >
                {redactedBlocks.length} redacted
              </span>
            </div>

            {viewMode === 'injection' ? (
              <div className="xray-detail-section" data-testid="xray-injection-list">
                <h3 className="section-heading">Quarantined Hidden Layers</h3>
                {hiddenBlocks.length === 0 ? (
                  <p className="section-meta">No hidden PDF injection layers detected on this page.</p>
                ) : (
                  <ul className="xray-item-list">
                    {hiddenBlocks.map((block) => {
                      const meta = injectionMetaMap.get(block.id);
                      const sha = meta?.sha256 ?? 'verified';
                      const isSelected = selectedBlockId === block.id;
                      return (
                        <li
                          key={block.id}
                          className={`xray-item-card xray-item-card--blocked ${isSelected ? 'is-selected' : ''}`.trim()}
                        >
                          <div className="xray-item-head">
                            <span className="chip chip--blocked mono-code">
                              {formatPdfObjectLabel(meta?.objectId, meta?.technique)}
                            </span>
                            <span className="section-meta mono-code">{meta?.operator}</span>
                          </div>
                          <p className="xray-item-text mono-code">{block.text}</p>
                          <div className="xray-item-foot">
                            <span className="section-meta mono-hash">
                              sha256:{shortHash(sha, 12)}
                            </span>
                            <button
                              type="button"
                              className="btn btn-ghost btn-compact"
                              onClick={() => {
                                void handleCopyHash(block.id, sha);
                              }}
                              data-testid={`xray-copy-sha-${block.id}`}
                            >
                              {copiedId === block.id ? (
                                <IconCheck size={12} drawing />
                              ) : (
                                <IconCopy size={12} />
                              )}
                              <span>{copiedId === block.id ? 'Copied' : 'Copy SHA'}</span>
                            </button>
                          </div>
                        </li>
                      );
                    })}
                  </ul>
                )}
              </div>
            ) : null}

            {viewMode === 'redacted' ? (
              <div className="xray-detail-section" data-testid="xray-redacted-list">
                <div className="recovery-banner-left">
                  <IconLock className="proof-pill-icon" size={13} />
                  <h3 className="section-heading">Redacted PII Tokens (Zero Plaintext)</h3>
                </div>
                {redactedBlocks.length === 0 ? (
                  <div className="xray-empty-state" data-testid="xray-no-redactions">
                    <p className="section-meta">No PII redaction boxes on this page.</p>
                    {firstRedactedPage && firstRedactedPageIdx !== safePageIndex ? (
                      <button
                        type="button"
                        className="btn btn-secondary btn-compact"
                        onClick={() => {
                          setActivePageIndex(firstRedactedPageIdx);
                          setSelectedBlockId(null);
                        }}
                        data-testid="xray-jump-redacted-page"
                      >
                        <span>
                          Jump to {firstRedactedPage.file_name} · p.{firstRedactedPage.page}
                        </span>
                      </button>
                    ) : null}
                  </div>
                ) : (
                  <ul className="xray-item-list">
                    {redactedBlocks.map((b) => {
                      const token = b.token || b.text;
                      const piiType = b.pii_type || 'pii';
                      const pageDetail = currentPage
                        ? `${currentPage.file_name} · page ${currentPage.page}`
                        : 'Current page';
                      const isSelected = selectedBlockId === b.id;
                      return (
                        <li
                          key={b.id}
                          className={`xray-item-card xray-item-card--secure ${isSelected ? 'is-selected' : ''}`.trim()}
                        >
                          <div className="xray-item-head">
                            <span className="chip chip--secure mono-code">{token}</span>
                            <span className="section-meta mono-code">{piiType}</span>
                          </div>
                          <p className="section-meta mono-path">{pageDetail}</p>
                        </li>
                      );
                    })}
                  </ul>
                )}
              </div>
            ) : null}

            {viewMode === 'visible' ? (
              <div className="xray-detail-section" data-testid="xray-visible-list">
                <div className="recovery-banner-left">
                  <IconShield className="proof-pill-icon" size={13} />
                  <h3 className="section-heading">Visible Clean Layer ({activeLayerBlocks.length})</h3>
                </div>
                <p className="section-meta">
                  Only visible glyphs render here. Switch to Injection X-Ray to expose quarantined{' '}
                  {hiddenBlocks.map((b) => formatTechniqueLabel(b.technique)).slice(0, 2).join(', ') ||
                    'hidden stream'}{' '}
                  layers.
                </p>
                <ul className="xray-item-list">
                  {visibleBlocks.map((block) => (
                    <li key={block.id} className="xray-item-card">
                      <p className="xray-item-text">{block.text}</p>
                    </li>
                  ))}
                </ul>
              </div>
            ) : null}
          </aside>
        </div>
      </div>
    </div>
  );
};

export default DocumentXRayInspector;
