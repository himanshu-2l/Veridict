import React, { useEffect, useState } from 'react';
import { CheckCircle2, FileCode2, X } from 'lucide-react';
import clsx from 'clsx';
import {
  applyPatch,
  previewPatch,
  type Finding,
  type PatchApplyResult,
  type PatchPreviewResult,
} from '../api';
import { SeverityBadge, StatusBadge } from './Badges';

interface FindingDrawerProps {
  finding: Finding | null;
  onClose: () => void;
  onPatchApplied: (result: PatchApplyResult) => void;
}

export const FindingDrawer: React.FC<FindingDrawerProps> = ({
  finding,
  onClose,
  onPatchApplied,
}) => {
  const [patchPreview, setPatchPreview] = useState<PatchPreviewResult | null>(null);
  const [loadingPreview, setLoadingPreview] = useState(false);
  const [applyingPatch, setApplyingPatch] = useState(false);
  const [patchError, setPatchError] = useState<string | null>(null);

  useEffect(() => {
    if (!finding?.remediation.patch_available || !finding.remediation.patch_id) {
      setPatchPreview(null);
      setPatchError(null);
      return;
    }
    let cancelled = false;
    setLoadingPreview(true);
    setPatchError(null);
    previewPatch(finding.remediation.patch_id)
      .then((res) => {
        if (!cancelled) setPatchPreview(res);
      })
      .catch((err) => {
        if (!cancelled) setPatchError(err instanceof Error ? err.message : 'Preview failed');
      })
      .finally(() => {
        if (!cancelled) setLoadingPreview(false);
      });
    return () => {
      cancelled = true;
    };
  }, [finding]);

  if (!finding) return null;

  const handleApplyPatch = async () => {
    const patchId = finding.remediation.patch_id;
    if (!patchId) return;
    setApplyingPatch(true);
    setPatchError(null);
    try {
      const res = await applyPatch(patchId);
      onPatchApplied(res);
      onClose();
    } catch (err) {
      setPatchError(err instanceof Error ? err.message : 'Failed to apply patch');
    } finally {
      setApplyingPatch(false);
    }
  };

  return (
    <div className="fixed inset-0 z-50 flex justify-end bg-black/20">
      <div className="w-full max-w-[540px] bg-white h-full border-l border-[#E4E4E7] flex flex-col overflow-hidden">
        {/* Header */}
        <div className="px-6 py-4 border-b border-[#E4E4E7] flex items-start justify-between gap-4">
          <div>
            <div className="flex items-center gap-2">
              <span className="font-mono text-xs font-semibold text-[#09090B]">
                {finding.check_id}
              </span>
              <SeverityBadge severity={finding.severity} />
              <StatusBadge status={finding.status} />
            </div>
            <h3 className="mt-1.5 text-base font-semibold text-[#09090B]">{finding.title}</h3>
            <p className="mt-1 text-xs text-[#52525B]">{finding.severity_reason}</p>
          </div>
          <button
            onClick={onClose}
            className="p-1 rounded hover:bg-[#F4F4F5] text-[#52525B]"
            aria-label="Close drawer"
          >
            <X className="w-4 h-4" />
          </button>
        </div>

        {/* Body */}
        <div className="flex-1 overflow-y-auto p-6 space-y-5">
          {/* Code Evidence Block (#0F172A surface) */}
          <div>
            <div className="flex items-center justify-between mb-1.5">
              <span className="text-[11px] font-semibold uppercase tracking-wider text-[#71717A] flex items-center gap-1.5">
                <FileCode2 className="w-3.5 h-3.5" /> Code Evidence (Masked)
              </span>
              <span className="font-mono text-[11px] text-[#52525B]">
                {finding.evidence.file}:{finding.evidence.line}
              </span>
            </div>
            <div className="bg-[#0F172A] text-slate-100 rounded p-3.5 font-mono text-xs overflow-x-auto">
              <div className="flex gap-3">
                <span className="text-slate-500 select-none tabular-nums">
                  {finding.evidence.line}
                </span>
                <pre className="whitespace-pre-wrap break-all m-0">
                  {finding.evidence.snippet || '// Pattern matched at file boundary'}
                </pre>
              </div>
            </div>
          </div>

          {/* DPDP Legal Mapping Card */}
          <div className="border border-[#E4E4E7] rounded-md p-4 bg-[#FAFAFA] space-y-2.5">
            <div className="flex items-center justify-between">
              <span className="text-[11px] font-semibold uppercase tracking-wider text-[#71717A]">
                DPDP Statutory Mapping
              </span>
              <span className="px-2 py-0.5 rounded border border-[#E4E4E7] bg-white font-mono text-[11px] text-[#09090B] capitalize">
                {finding.dpdp.certainty}
              </span>
            </div>
            <div className="grid grid-cols-2 gap-3 text-xs">
              <div>
                <div className="text-[#71717A]">Act Section</div>
                <div className="font-mono font-semibold text-[#09090B] mt-0.5">
                  {finding.dpdp.act_section || 'Section 8'}
                </div>
              </div>
              <div>
                <div className="text-[#71717A]">DPDP Rules 2025</div>
                <div className="font-mono font-semibold text-[#09090B] mt-0.5">
                  {finding.dpdp.rule_ref || 'Rule 6'}
                </div>
              </div>
            </div>
            <div className="text-xs text-[#52525B] leading-relaxed">
              {finding.dpdp.obligation}
            </div>
            <div className="pt-1 border-t border-[#E4E4E7] flex items-center justify-between text-xs">
              <span className="text-[#71717A]">Statutory Ceiling</span>
              <span className="font-mono font-semibold text-[#B91C1C] tabular-nums">
                {finding.dpdp.penalty_band}
              </span>
            </div>
          </div>

          {/* Dynamic Proof Box */}
          {finding.dynamic_proof && finding.dynamic_proof.status !== 'NOT_RUN' && (
            <div className="border border-[#E4E4E7] rounded-md p-4 space-y-2">
              <div className="flex items-center justify-between">
                <span className="text-[11px] font-semibold uppercase tracking-wider text-[#71717A]">
                  Live Runtime Verification ({finding.dynamic_proof.test_id})
                </span>
                <StatusBadge status={finding.dynamic_proof.status} />
              </div>
              <p className="font-mono text-[11px] text-[#52525B] leading-relaxed break-words">
                {finding.dynamic_proof.detail}
              </p>
            </div>
          )}

          {/* Remediation & Unified Diff Preview */}
          <div className="border border-[#E4E4E7] rounded-md p-4 space-y-3">
            <div className="flex items-center justify-between">
              <span className="text-[11px] font-semibold uppercase tracking-wider text-[#71717A]">
                Remediation Guidance
              </span>
              {finding.remediation.patch_id && (
                <span className="font-mono text-[11px] text-[#09090B] font-medium">
                  {finding.remediation.patch_id}
                </span>
              )}
            </div>
            <p className="text-xs text-[#52525B] leading-relaxed">
              {finding.remediation.summary}
            </p>

            {loadingPreview && (
              <div className="text-xs font-mono text-[#71717A]">Loading unified diff...</div>
            )}

            {patchPreview?.diff && (
              <div className="bg-[#0F172A] rounded p-3 font-mono text-[11px] overflow-x-auto max-h-60 overflow-y-auto">
                {patchPreview.diff.split('\n').map((line, i) => {
                  const cls =
                    line.startsWith('+') && !line.startsWith('+++')
                      ? 'bg-emerald-950/70 text-emerald-300'
                      : line.startsWith('-') && !line.startsWith('---')
                      ? 'bg-rose-950/70 text-rose-300'
                      : 'text-slate-300';
                  return (
                    <div key={i} className={clsx('px-1 whitespace-pre', cls)}>
                      {line || ' '}
                    </div>
                  );
                })}
              </div>
            )}

            {patchError && (
              <div className="text-xs font-mono text-[#B91C1C] bg-[#FEF2F2] border border-[#FECACA] rounded p-2">
                {patchError}
              </div>
            )}

            {finding.remediation.patch_available && finding.remediation.patch_id && (
              <button
                onClick={handleApplyPatch}
                disabled={applyingPatch}
                className="w-full py-2 px-3 rounded bg-[#0F172A] hover:bg-[#1E293B] disabled:opacity-60 text-white text-xs font-medium inline-flex items-center justify-center gap-2 transition-colors"
              >
                <CheckCircle2 className="w-3.5 h-3.5" />
                {applyingPatch ? 'Applying Patch & Re-Scanning...' : 'Apply Patch & Re-Scan'}
              </button>
            )}
          </div>
        </div>
      </div>
    </div>
  );
};
