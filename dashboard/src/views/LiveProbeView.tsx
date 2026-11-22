import React, { useMemo, useState } from 'react';
import {
  CheckCircle2,
  Loader2,
  Lock,
  Play,
  RotateCcw,
  Wrench,
  X,
} from 'lucide-react';
import clsx from 'clsx';
import {
  applyPatch,
  previewPatch,
  type LiveProbeResult,
  type PatchApplyResult,
  type PatchPreviewResult,
  type ScanResult,
} from '../api';
import { GradeBadge, StatusBadge } from '../components/Badges';

interface LiveProbeViewProps {
  scan: ScanResult;
  baselineScore: number;
  liveProbes: LiveProbeResult[];
  probesPassing: number;
  probesTotal: number;
  onRunProbes: () => Promise<void>;
  onResetTarget: () => Promise<void>;
  onPatchApplied: (res: PatchApplyResult) => void;
}

const DEFAULT_PROBE_SLOTS: LiveProbeResult[] = [
  {
    test_id: 'DYN-CON-004',
    check_id: 'CON-004',
    name: 'Consent Bypass Test',
    status: 'FAIL',
    http_status: 0,
    masked_evidence: 'Not run yet. Click Run All 6 Live Probes to test POST /api/partner-sync.',
    dpdp_ref: 'Section 6(1) & Rule 3',
    patch_id: 'PATCH-CONSENT-GATE',
  },
  {
    test_id: 'DYN-CON-005',
    check_id: 'CON-005',
    name: 'Consent Withdrawal Enforcement',
    status: 'FAIL',
    http_status: 0,
    masked_evidence: 'Not run yet. Tests POST /api/consent/withdraw followed by partner sync.',
    dpdp_ref: 'Section 6(4) & Rule 4',
    patch_id: 'PATCH-CONSENT-GATE',
  },
  {
    test_id: 'DYN-RET-003',
    check_id: 'RET-003',
    name: 'Erasure (DSAR) Verification',
    status: 'FAIL',
    http_status: 0,
    masked_evidence: 'Not run yet. Tests DELETE /api/users/{id} followed by GET /api/users/{id}.',
    dpdp_ref: 'Section 8(7) & Section 12(3)',
    patch_id: null,
  },
  {
    test_id: 'DYN-CHD-002',
    check_id: 'CHD-002',
    name: 'Under-18 Minor Onboarding Gate',
    status: 'FAIL',
    http_status: 0,
    masked_evidence: 'Not run yet. Tests POST /api/auth/register with dob=2012-05-10.',
    dpdp_ref: 'Section 9(1) & Rules 10-12',
    patch_id: 'PATCH-AGE-GATE',
  },
  {
    test_id: 'DYN-SEC-005',
    check_id: 'SEC-005',
    name: 'Cross-User IDOR & Excess PII',
    status: 'FAIL',
    http_status: 0,
    masked_evidence: 'Not run yet. Tests GET /api/users/1 without Authorization header.',
    dpdp_ref: 'Section 8(5) & Rule 6(1)(b)',
    patch_id: null,
  },
  {
    test_id: 'DYN-LOG-002',
    check_id: 'LOG-002',
    name: 'Live Log PII Leak Check',
    status: 'FAIL',
    http_status: 0,
    masked_evidence: 'Not run yet. Triggers POST /api/kyc/verify and inspects backend logs.',
    dpdp_ref: 'Section 8(5) & Rule 6(1)(a)',
    patch_id: 'PATCH-LOG-MASK',
  },
];

export const LiveProbeView: React.FC<LiveProbeViewProps> = ({
  scan,
  baselineScore,
  liveProbes,
  probesPassing,
  probesTotal,
  onRunProbes,
  onResetTarget,
  onPatchApplied,
}) => {
  const [probing, setProbing] = useState(false);
  const [resetting, setResetting] = useState(false);
  const [lastDelta, setLastDelta] = useState<PatchApplyResult | null>(null);
  const [activePreview, setActivePreview] = useState<PatchPreviewResult | null>(null);
  const [applying, setApplying] = useState(false);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);

  const hasLiveResults = liveProbes.length > 0;
  const displayedProbes = useMemo(
    () => (hasLiveResults ? liveProbes : DEFAULT_PROBE_SLOTS),
    [hasLiveResults, liveProbes]
  );

  const handleRunAll = async () => {
    setProbing(true);
    setErrorMsg(null);
    try {
      await onRunProbes();
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : 'Live probe request failed');
    } finally {
      setProbing(false);
    }
  };

  const handleReset = async () => {
    setResetting(true);
    setErrorMsg(null);
    try {
      await onResetTarget();
      setLastDelta(null);
      setActivePreview(null);
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : 'Target reset failed');
    } finally {
      setResetting(false);
    }
  };

  const handleOpenPreview = async (patchId: string) => {
    setErrorMsg(null);
    try {
      const prev = await previewPatch(patchId);
      setActivePreview(prev);
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : 'Failed to load diff preview');
    }
  };

  const handleApplyFix = async () => {
    if (!activePreview) return;
    setApplying(true);
    setErrorMsg(null);
    try {
      const res = await applyPatch(activePreview.patch_id);
      setLastDelta(res);
      onPatchApplied(res);
      setActivePreview(null);
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : 'Failed to apply patch');
    } finally {
      setApplying(false);
    }
  };

  const scoreJump = scan.compliance_score - baselineScore;

  return (
    <div className="space-y-5">
      {/* Top Control Strip */}
      <div className="bg-white border border-[#E4E4E7] rounded-md px-5 py-3.5 flex flex-wrap items-center justify-between gap-4">
        <div className="flex items-center gap-3">
          <span className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded bg-[#ECFDF5] text-[#047857] border border-[#A7F3D0] font-mono text-xs font-medium">
            <Lock className="w-3 h-3" />
            http://localhost:8000 · Local-Only Safety Guard
          </span>
          <span className="text-xs font-mono text-[#71717A] tabular-nums">
            {hasLiveResults ? `${probesPassing} / ${probesTotal} Passing` : 'Awaiting probe execution'}
          </span>
        </div>

        <div className="flex items-center gap-2.5">
          <button
            onClick={handleReset}
            disabled={resetting || probing}
            className="px-3 py-1.5 rounded border border-zinc-300 bg-white hover:bg-[#F4F4F5] disabled:opacity-50 text-xs font-medium text-[#09090B] inline-flex items-center gap-1.5"
          >
            <RotateCcw className={clsx('w-3.5 h-3.5', resetting && 'animate-spin')} />
            {resetting ? 'Resetting...' : 'Reset Target App'}
          </button>
          <button
            onClick={handleRunAll}
            disabled={probing || resetting}
            className="px-3.5 py-1.5 rounded bg-[#0F172A] hover:bg-[#1E293B] disabled:opacity-50 text-xs font-medium text-white inline-flex items-center gap-1.5"
          >
            <Play className="w-3.5 h-3.5" />
            {probing ? 'Running 6 Live Probes...' : 'Run All 6 Live Probes'}
          </button>
        </div>
      </div>

      {/* Before-vs-After Score Delta Banner */}
      {(scoreJump > 0 || lastDelta) && (
        <div className="bg-[#ECFDF5] border border-[#A7F3D0] rounded-md px-5 py-3.5 flex flex-wrap items-center justify-between gap-4">
          <div className="flex items-center gap-3">
            <CheckCircle2 className="w-4 h-4 text-[#047857]" />
            <div>
              <div className="text-xs font-semibold text-[#047857]">
                Red-to-Green Verification Updated
                {lastDelta ? ` (${lastDelta.patch_id} applied)` : ''}
              </div>
              <div className="text-xs font-mono text-[#065F46] tabular-nums mt-0.5">
                Score: {baselineScore} → {scan.compliance_score} (+{scoreJump}) · Criticals remaining:{' '}
                {scan.summary.critical} · Live Probes: {probesPassing}/{probesTotal} Passing
              </div>
            </div>
          </div>
          <GradeBadge grade={scan.grade} />
        </div>
      )}

      {errorMsg && (
        <div className="p-3 rounded bg-[#FEF2F2] border border-[#FECACA] text-xs font-mono text-[#B91C1C]">
          {errorMsg}
        </div>
      )}

      {/* 2x3 Grid of 6 Live Runtime Probe Cards */}
      <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-3 gap-4">
        {displayedProbes.map((probe) => {
          const isPass = hasLiveResults && probe.status === 'PASS';
          return (
            <div
              key={probe.test_id}
              className="bg-white border border-[#E4E4E7] rounded-md p-5 flex flex-col justify-between gap-4"
            >
              <div className="space-y-3">
                <div className="flex items-start justify-between gap-2">
                  <div>
                    <div className="flex items-center gap-2 font-mono text-xs">
                      <span className="font-semibold text-[#09090B]">{probe.check_id}</span>
                      <span className="text-[#71717A]">{probe.test_id}</span>
                    </div>
                    <h3 className="mt-1 text-sm font-semibold text-[#09090B]">{probe.name}</h3>
                  </div>
                  <StatusBadge status={hasLiveResults ? probe.status : 'NOT_RUN'} />
                </div>

                <div className="flex items-center justify-between text-[11px] font-mono text-[#52525B]">
                  <span>{probe.dpdp_ref}</span>
                  {probe.http_status > 0 && (
                    <span className="px-1.5 py-0.5 rounded bg-[#F4F4F5] border border-[#E4E4E7] tabular-nums">
                      HTTP {probe.http_status}
                    </span>
                  )}
                </div>

                <div className="bg-[#0F172A] text-slate-200 rounded p-3 font-mono text-[11px] leading-relaxed break-words min-h-[76px]">
                  {probe.masked_evidence}
                </div>
              </div>

              <div className="pt-2 border-t border-[#E4E4E7] flex items-center justify-between">
                {probe.patch_id ? (
                  <>
                    <span className="font-mono text-[11px] text-[#71717A]">{probe.patch_id}</span>
                    <button
                      onClick={() => handleOpenPreview(probe.patch_id!)}
                      disabled={isPass}
                      className={clsx(
                        'px-2.5 py-1.5 rounded text-xs font-medium inline-flex items-center gap-1.5 transition-colors',
                        isPass
                          ? 'bg-[#ECFDF5] text-[#047857] border border-[#A7F3D0] cursor-default'
                          : 'bg-[#0F172A] hover:bg-[#1E293B] text-white'
                      )}
                    >
                      <Wrench className="w-3 h-3" />
                      {isPass ? 'Remediated' : 'Preview & Apply Fix'}
                    </button>
                  </>
                ) : (
                  <span className="text-[11px] font-mono text-[#71717A]">
                    Manual auth / hard-delete check
                  </span>
                )}
              </div>
            </div>
          );
        })}
      </div>

      {/* Unified .diff Modal */}
      {activePreview && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/30 p-4">
          <div className="w-full max-w-2xl bg-white border border-[#E4E4E7] rounded-md overflow-hidden">
            <div className="px-5 py-4 border-b border-[#E4E4E7] flex items-center justify-between">
              <div>
                <div className="font-mono text-xs font-semibold text-[#09090B]">
                  {activePreview.patch_id} · {activePreview.target_file}
                </div>
                <div className="text-xs text-[#52525B] mt-0.5">{activePreview.description}</div>
              </div>
              <button
                onClick={() => setActivePreview(null)}
                className="p-1 rounded hover:bg-[#F4F4F5] text-[#52525B]"
                aria-label="Close modal"
              >
                <X className="w-4 h-4" />
              </button>
            </div>

            <div className="p-5 space-y-4">
              {activePreview.diff ? (
                <div className="bg-[#0F172A] rounded p-3.5 font-mono text-[11px] overflow-x-auto max-h-80 overflow-y-auto">
                  {activePreview.diff.split('\n').map((line, i) => {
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
              ) : (
                <div className="p-3 rounded bg-[#F4F4F5] border border-[#E4E4E7] text-xs font-mono text-[#52525B]">
                  Patch already applied on target file.
                </div>
              )}

              <div className="flex items-center justify-end gap-2.5">
                <button
                  onClick={() => setActivePreview(null)}
                  className="px-3 py-1.5 rounded border border-zinc-300 bg-white hover:bg-[#F4F4F5] text-xs font-medium text-[#09090B]"
                >
                  Cancel
                </button>
                <button
                  onClick={handleApplyFix}
                  disabled={applying || !activePreview.applicable}
                  className="px-3.5 py-1.5 rounded bg-[#0F172A] hover:bg-[#1E293B] disabled:opacity-50 text-xs font-medium text-white inline-flex items-center gap-1.5"
                >
                  {applying ? (
                    <Loader2 className="w-3.5 h-3.5 animate-spin" />
                  ) : (
                    <CheckCircle2 className="w-3.5 h-3.5" />
                  )}
                  {applying ? 'Applying & Reloading :8000...' : 'Apply Patch & Verify Live'}
                </button>
              </div>
            </div>
          </div>
        </div>
      )}
    </div>
  );
};
