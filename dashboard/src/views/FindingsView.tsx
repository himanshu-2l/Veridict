import React, { useEffect, useMemo, useState } from 'react';
import { Search, Wrench, X } from 'lucide-react';
import clsx from 'clsx';
import type { Finding, PatchApplyResult, Severity } from '../api';
import { SeverityBadge, StatusBadge } from '../components/Badges';
import { FindingDrawer } from '../components/FindingDrawer';

interface FindingsViewProps {
  findings: Finding[];
  initialLayerFilter?: string;
  initialPenaltyFilter?: number | null;
  onClearInitialFilters?: () => void;
  onPatchApplied: (result: PatchApplyResult) => void;
}

const SEVERITIES: Array<'ALL' | Severity> = ['ALL', 'CRITICAL', 'HIGH', 'MEDIUM', 'LOW'];

export const FindingsView: React.FC<FindingsViewProps> = ({
  findings,
  initialLayerFilter = 'ALL',
  initialPenaltyFilter = null,
  onClearInitialFilters,
  onPatchApplied,
}) => {
  const [search, setSearch] = useState('');
  const [severityFilter, setSeverityFilter] = useState<'ALL' | Severity>('ALL');
  const [layerFilter, setLayerFilter] = useState<string>(initialLayerFilter);
  const [statusFilter, setStatusFilter] = useState<'ALL' | 'OPEN' | 'RESOLVED'>('ALL');
  const [penaltyFilter, setPenaltyFilter] = useState<number | null>(initialPenaltyFilter);
  const [selectedFinding, setSelectedFinding] = useState<Finding | null>(null);

  useEffect(() => {
    setLayerFilter(initialLayerFilter);
  }, [initialLayerFilter]);

  useEffect(() => {
    setPenaltyFilter(initialPenaltyFilter);
  }, [initialPenaltyFilter]);

  const layers = useMemo(() => {
    const s = new Set<string>();
    findings.forEach((f) => s.add(f.layer || 'static/code'));
    return ['ALL', ...Array.from(s).sort()];
  }, [findings]);

  const filtered = useMemo(() => {
    const q = search.trim().toLowerCase();
    return findings.filter((f) => {
      if (severityFilter !== 'ALL' && f.severity !== severityFilter) return false;
      if (layerFilter !== 'ALL' && f.layer !== layerFilter) return false;
      if (statusFilter !== 'ALL' && f.status !== statusFilter) return false;
      if (penaltyFilter !== null) {
        if (penaltyFilter >= 250 && f.dpdp.max_penalty_inr_crore < 250) return false;
        if (penaltyFilter === 200 && f.dpdp.max_penalty_inr_crore !== 200) return false;
        if (penaltyFilter <= 50 && (f.dpdp.max_penalty_inr_crore === 0 || f.dpdp.max_penalty_inr_crore > 50))
          return false;
      }
      if (q) {
        const hay = `${f.check_id} ${f.title} ${f.evidence.file} ${f.dpdp.act_section || ''}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });
  }, [findings, search, severityFilter, layerFilter, statusFilter, penaltyFilter]);

  return (
    <div className="space-y-4">
      {/* Filter Bar */}
      <div className="bg-white border border-[#E4E4E7] rounded-md p-3.5 flex flex-wrap items-center gap-3">
        <div className="relative flex-1 min-w-[220px]">
          <Search className="w-3.5 h-3.5 text-[#71717A] absolute left-3 top-1/2 -translate-y-1/2" />
          <input
            type="text"
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            placeholder="Search check ID, file path, DPDP section..."
            className="w-full pl-8 pr-3 py-1.5 text-xs bg-[#FAFAFA] border border-[#E4E4E7] rounded focus:outline-none focus:border-[#0F172A]"
          />
        </div>

        {/* Severity Segmented Filter */}
        <div className="inline-flex rounded border border-[#E4E4E7] bg-[#F4F4F5] p-0.5">
          {SEVERITIES.map((sev) => (
            <button
              key={sev}
              onClick={() => setSeverityFilter(sev)}
              className={clsx(
                'px-2.5 py-1 text-[11px] font-mono font-medium rounded-sm transition-colors',
                severityFilter === sev
                  ? 'bg-white text-[#09090B] border border-[#E4E4E7]'
                  : 'text-[#52525B] hover:text-[#09090B]'
              )}
            >
              {sev}
            </button>
          ))}
        </div>

        {/* Layer Select */}
        <select
          value={layerFilter}
          onChange={(e) => setLayerFilter(e.target.value)}
          className="text-xs font-mono bg-[#FAFAFA] border border-[#E4E4E7] rounded px-2.5 py-1.5 text-[#09090B] focus:outline-none focus:border-[#0F172A]"
        >
          {layers.map((l) => (
            <option key={l} value={l}>
              {l === 'ALL' ? 'All Layers' : l}
            </option>
          ))}
        </select>

        {/* Status Toggle */}
        <div className="inline-flex rounded border border-[#E4E4E7] bg-[#F4F4F5] p-0.5">
          {(['ALL', 'OPEN', 'RESOLVED'] as const).map((st) => (
            <button
              key={st}
              onClick={() => setStatusFilter(st)}
              className={clsx(
                'px-2.5 py-1 text-[11px] font-mono font-medium rounded-sm',
                statusFilter === st
                  ? 'bg-white text-[#09090B] border border-[#E4E4E7]'
                  : 'text-[#52525B] hover:text-[#09090B]'
              )}
            >
              {st}
            </button>
          ))}
        </div>

        {penaltyFilter !== null && (
          <button
            onClick={() => {
              setPenaltyFilter(null);
              onClearInitialFilters?.();
            }}
            className="inline-flex items-center gap-1 px-2 py-1 text-[11px] font-mono rounded bg-[#FEF2F2] text-[#B91C1C] border border-[#FECACA]"
          >
            Band: ₹{penaltyFilter} Cr <X className="w-3 h-3" />
          </button>
        )}
      </div>

      {/* Dense 7-Column Findings Table */}
      <div className="bg-white border border-[#E4E4E7] rounded-md overflow-hidden">
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead>
              <tr className="bg-[#F4F4F5] border-b border-[#E4E4E7] text-[#52525B] uppercase tracking-wider text-[11px]">
                <th className="py-2.5 px-4 font-semibold">Severity</th>
                <th className="py-2.5 px-3 font-semibold">Check ID</th>
                <th className="py-2.5 px-3 font-semibold">Finding &amp; Layer</th>
                <th className="py-2.5 px-3 font-semibold">Evidence (file:line)</th>
                <th className="py-2.5 px-3 font-semibold">DPDP Provision</th>
                <th className="py-2.5 px-3 font-semibold">Penalty Band</th>
                <th className="py-2.5 px-4 font-semibold text-right">Status / Action</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[#E4E4E7]">
              {filtered.map((f) => (
                <tr
                  key={f.id}
                  onClick={() => setSelectedFinding(f)}
                  className="hover:bg-[#FAFAFA] cursor-pointer transition-colors"
                >
                  <td className="py-3 px-4 whitespace-nowrap">
                    <SeverityBadge severity={f.severity} />
                  </td>
                  <td className="py-3 px-3 font-mono font-semibold text-[#09090B] whitespace-nowrap">
                    {f.check_id}
                  </td>
                  <td className="py-3 px-3 max-w-xs">
                    <div className="font-medium text-[#09090B] truncate">{f.title}</div>
                    <div className="text-[11px] font-mono text-[#71717A] mt-0.5">{f.layer}</div>
                  </td>
                  <td className="py-3 px-3 font-mono text-[11px] text-[#52525B] whitespace-nowrap">
                    {f.evidence.file}:{f.evidence.line}
                  </td>
                  <td className="py-3 px-3 whitespace-nowrap">
                    <div className="font-mono text-[#09090B]">{f.dpdp.act_section || 'Section 8'}</div>
                    <div className="text-[11px] font-mono text-[#71717A]">
                      {f.dpdp.rule_ref || 'Rules 2025'}
                    </div>
                  </td>
                  <td className="py-3 px-3 font-mono font-semibold text-[#B91C1C] tabular-nums whitespace-nowrap">
                    {f.dpdp.penalty_band || `Up to ₹${f.dpdp.max_penalty_inr_crore} Cr`}
                  </td>
                  <td className="py-3 px-4 text-right whitespace-nowrap">
                    <div className="inline-flex items-center gap-2">
                      {f.remediation.patch_available && (
                        <span className="inline-flex items-center gap-1 px-1.5 py-0.5 rounded bg-[#F4F4F5] border border-[#E4E4E7] font-mono text-[10px] text-[#09090B]">
                          <Wrench className="w-2.5 h-2.5" /> Fix
                        </span>
                      )}
                      <StatusBadge status={f.status} />
                    </div>
                  </td>
                </tr>
              ))}
              {filtered.length === 0 && (
                <tr>
                  <td colSpan={7} className="py-10 text-center text-[#71717A]">
                    No findings match current filter criteria.
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      </div>

      <FindingDrawer
        finding={selectedFinding}
        onClose={() => setSelectedFinding(null)}
        onPatchApplied={onPatchApplied}
      />
    </div>
  );
};
