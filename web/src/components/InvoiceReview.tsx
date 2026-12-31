import { useMemo, useState } from 'react';
import type { DiffFinding, ReviewItem } from '../types/schema';
import { buildExportUrl } from '../lib/api';
import { IconDownload } from './Icons';

const money = new Intl.NumberFormat('en-US', { style: 'currency', currency: 'USD' });
const usd = (cents: number) => money.format(cents / 100);
const PAGE = 8;

function policyText(rule: string) {
  return rule.replace('waive_missing_receipt_under_usd <', 'Waive below')
    .replace('variance_tolerance_usd <=', 'Allow up to')
    .replace('net_terms_max_days <=', 'Allow up to')
    .replace('unique_invoice_id_per_supplier == 1', 'One invoice ID per supplier');
}

export function InvoiceReview({ runId, items, findings }: {
  runId: string;
  items: ReviewItem[];
  findings: DiffFinding[];
}) {
  const [open, setOpen] = useState(false);
  const [supplier, setSupplier] = useState('');
  const [query, setQuery] = useState('');
  const [start, setStart] = useState(0);
  const suppliers = useMemo(() => [...new Set(items.map(r => r.supplier))].sort(), [items]);
  const matches = useMemo(() => suppliers.filter(s => s.toLowerCase().includes(query.trim().toLowerCase())), [suppliers, query]);
  const selected = useMemo(() => supplier ? items.filter(r => r.supplier === supplier) : items, [supplier, items]);
  const delta = useMemo(() => selected.reduce((sum, r) => sum + r.a - r.b, 0), [selected]);
  const download = buildExportUrl(runId, 'review', 'a') + (supplier ? '&source=' + items.findIndex(item => item.supplier === supplier) : '');
  if (!items.length) return <div className="section-meta">No changed invoice or contract amounts or decisions.</div>;
  return <section className="invoice-review" data-testid="invoice-review" aria-label="Changed invoices">
    <div className="review-bar">
      <button type="button" className="btn btn-secondary btn-compact" aria-expanded={open}
        data-testid="review-toggle" onClick={() => setOpen(!open)}>
        {open ? 'Close review' : 'Review ' + selected.length.toLocaleString('en-US') + ' changes'}
      </button>
      <strong className="mono-figure" data-testid="review-total">A − B {usd(delta)}</strong>
      <a className="btn btn-ghost btn-compact" href={download} download data-testid="review-export">
        <IconDownload size={13} />Review CSV
      </a>
    </div>
    {open && <>
      <div className="review-bar">
        {suppliers.length > 80 && <input type="search" className="text-input" aria-label="Find a supplier"
          placeholder="Find a supplier" value={query} onChange={e => {
            setQuery(e.target.value); setSupplier(''); setStart(0);
          }} />}
        <select aria-label="Filter review by supplier" value={supplier} data-testid="review-supplier"
          className="text-input" onChange={e => {setSupplier(e.target.value); setStart(0);}}>
          <option value="">All suppliers ({suppliers.length})</option>
          {matches.slice(0, 80).map(name => <option key={name} value={name}>{name}</option>)}
        </select>
        {query && !matches.length && <span>No matching supplier. All rows shown.</span>}
        {matches.length > 80 && <span>First 80 of {matches.length} names. Narrow your search.</span>}
        <span>Largest absolute change first · {selected.length} rows</span>
      </div>
      <div className="review-list">
        {selected.slice(start, start + PAGE).map(item => <details key={item.file + ':' + item.row} data-testid="review-item">
          <summary>
            <strong className="mono-figure">{usd(item.a - item.b)}</strong>
            <span>{item.supplier} · {item.invoice}</span>
            <small>{item.file}{item.row ? ' · row ' + item.row : ''}</small>
          </summary>
          <div className="review-receipt">
            <b>Exposure A {usd(item.a)} · B {usd(item.b)}</b>
            {item.reasons.map(i => {
              const fact = findings[i];
              if (!fact) return <div key={i} role="alert">Source unavailable. Run comparison again.</div>;
              return <div key={fact.id}>
                <strong>{fact.category.replaceAll('_', ' ')} · A {fact.branch_a_status} → B {fact.branch_b_status}</strong>
                <div>A {policyText(fact.reasoning.branch_a_rule)} · B {policyText(fact.reasoning.branch_b_rule)}</div>
                <div>{fact.reasoning.formula}</div>
                <small>{fact.reasoning.file_name} · {fact.reasoning.locator}</small>
                <div className="mono-id">SHA-256 {fact.reasoning.input_sha256}</div>
              </div>;
            })}
          </div>
        </details>)}
      </div>
      <div className="review-bar">
        <button type="button" className="btn btn-secondary btn-compact" disabled={!start}
          onClick={() => setStart(start - PAGE)}>Previous</button>
        <span aria-live="polite">{start + 1}–{Math.min(start + PAGE, selected.length)} of {selected.length}</span>
        <button type="button" className="btn btn-secondary btn-compact" data-testid="review-next"
          disabled={start + PAGE >= selected.length} onClick={() => setStart(start + PAGE)}>Next</button>
      </div>
      <p>CSV includes all matching pages. Overlapping charges count once. Tax is separate. A zero change can still require approval.</p>
    </>}
  </section>;
}
