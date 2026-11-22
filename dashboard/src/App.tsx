import React, { useCallback, useEffect, useMemo, useState } from 'react';
import {
  Activity,
  FileText,
  GitBranch,
  LayoutDashboard,
  Play,
  RefreshCw,
  ShieldAlert,
  Terminal,
} from 'lucide-react';
import clsx from 'clsx';
import {
  fetchLatestScan,
  resetTargetApp,
  triggerLiveProbe,
  triggerScan,
  type LatestScanEnvelope,
  type PatchApplyResult,
} from './api';
import { OverviewView } from './views/OverviewView';
import { FindingsView } from './views/FindingsView';
import { DataFlowView } from './views/DataFlowView';
import { LiveProbeView } from './views/LiveProbeView';
import { ReportsView } from './views/ReportsView';

type NavTab = 'overview' | 'findings' | 'dataflow' | 'probe_fix' | 'reports';

const NAV_ITEMS: Array<{ id: NavTab; label: string; icon: React.ComponentType<{ className?: string }> }> = [
  { id: 'overview', label: 'Overview', icon: LayoutDashboard },
  { id: 'findings', label: 'Findings', icon: ShieldAlert },
  { id: 'dataflow', label: 'Data Flow', icon: GitBranch },
  { id: 'probe_fix', label: 'Live Probe & Fix', icon: Activity },
  { id: 'reports', label: 'Reports & PBOM', icon: FileText },
];

export function App() {
  const [activeTab, setActiveTab] = useState<NavTab>('overview');
  const [envelope, setEnvelope] = useState<LatestScanEnvelope | null>(null);
  const [loading, setLoading] = useState<boolean>(true);
  const [busyAction, setBusyAction] = useState<'scan' | 'probe' | null>(null);
  const [error, setError] = useState<string | null>(null);

  const [findingsLayerFilter, setFindingsLayerFilter] = useState<string>('ALL');
  const [findingsPenaltyFilter, setFindingsPenaltyFilter] = useState<number | null>(null);

  const loadLatest = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const data = await fetchLatestScan();
      setEnvelope(data);
    } catch (err) {
      setError(
        err instanceof Error
          ? `Engine connection failed (${err.message}). Ensure engine API is running on http://localhost:8080.`
          : 'Unable to reach DPDP-Proof Engine API.'
      );
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    loadLatest();
  }, [loadLatest]);

  const handleRunFullAudit = async () => {
    setBusyAction('scan');
    setError(null);
    try {
      await triggerScan('./target-app');
      await loadLatest();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Scan failed');
    } finally {
      setBusyAction(null);
    }
  };

  const handleRunLiveProbe = async () => {
    setBusyAction('probe');
    setError(null);
    try {
      await triggerLiveProbe('http://localhost:8000');
      await loadLatest();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Live probe failed');
    } finally {
      setBusyAction(null);
    }
  };

  const handleResetTarget = async () => {
    setError(null);
    await resetTargetApp('./target-app');
    await loadLatest();
  };

  const handlePatchApplied = (res: PatchApplyResult) => {
    setEnvelope((prev) =>
      prev
        ? {
            ...prev,
            scan: res.scan_result,
            score_delta: res.scan_result.compliance_score - prev.baseline_score,
            live_probes: res.probes.length > 0 ? res.probes : prev.live_probes,
            probes_passing:
              res.probes.length > 0
                ? res.probes.filter((p) => p.status === 'PASS').length
                : prev.probes_passing,
          }
        : null
    );
  };

  const daysUntilEnforcement = useMemo(() => {
    const target = new Date('2027-05-13T00:00:00Z').getTime();
    const diff = Math.max(0, Math.ceil((target - Date.now()) / (1000 * 60 * 60 * 24)));
    return diff;
  }, []);

  const navigateToFindings = (filter?: { penaltyMaxCrore?: number; layer?: string }) => {
    setFindingsLayerFilter(filter?.layer || 'ALL');
    setFindingsPenaltyFilter(filter?.penaltyMaxCrore ?? null);
    setActiveTab('findings');
  };

  return (
    <div className="min-h-screen flex bg-[#FAFAFA] text-[#09090B]">
      {/* Fixed 220px Left Sidebar */}
      <aside className="w-[220px] shrink-0 bg-white border-r border-[#E4E4E7] flex flex-col justify-between sticky top-0 h-screen">
        <div>
          {/* Wordmark */}
          <div className="h-[56px] px-4 border-b border-[#E4E4E7] flex items-center gap-2.5">
            <svg
              width="18"
              height="18"
              viewBox="0 0 24 24"
              fill="none"
              stroke="#0F172A"
              strokeWidth="2"
              strokeLinecap="round"
              strokeLinejoin="round"
              aria-hidden="true"
            >
              <path d="M12 2L4 5v6c0 5.55 3.84 10.74 8 12 4.16-1.26 8-6.45 8-12V5l-8-3z" />
              <path d="M9 12l2 2 4-4" />
            </svg>
            <span className="font-semibold text-sm tracking-tight text-[#09090B]">
              DPDP-Proof
            </span>
            <span className="ml-auto font-mono text-[10px] px-1.5 py-0.5 rounded bg-[#F4F4F5] border border-[#E4E4E7] text-[#52525B]">
              v1.0
            </span>
          </div>

          {/* 5 Navigation Items */}
          <nav className="p-3 space-y-1">
            {NAV_ITEMS.map((item) => {
              const Icon = item.icon;
              const active = activeTab === item.id;
              return (
                <button
                  key={item.id}
                  onClick={() => setActiveTab(item.id)}
                  className={clsx(
                    'w-full flex items-center gap-2.5 px-3 py-2 rounded text-xs font-medium transition-colors text-left',
                    active
                      ? 'bg-[#F4F4F5] text-[#09090B] border border-[#E4E4E7]'
                      : 'text-[#52525B] hover:bg-[#F4F4F5]/70 hover:text-[#09090B] border border-transparent'
                  )}
                >
                  <Icon className="w-4 h-4 shrink-0" />
                  <span>{item.label}</span>
                </button>
              );
            })}
          </nav>
        </div>

        {/* Compact DPDP Countdown + Local-First Footer */}
        <div className="p-3 border-t border-[#E4E4E7] space-y-2">
          <div className="p-2.5 rounded bg-[#FAFAFA] border border-[#E4E4E7]">
            <div className="text-[10px] font-semibold uppercase tracking-wider text-[#71717A]">
              DPDP Stage 3 Deadline
            </div>
            <div className="mt-1 flex items-baseline justify-between font-mono">
              <span className="text-xs font-semibold text-[#09090B]">May 13, 2027</span>
              <span className="text-[11px] text-[#52525B] tabular-nums">
                {daysUntilEnforcement}d
              </span>
            </div>
          </div>
          <div className="px-1 flex items-center gap-2 text-[11px] font-mono text-[#52525B]">
            <span className="w-2 h-2 rounded-full bg-[#047857]" />
            <span>Local-First · Offline</span>
          </div>
        </div>
      </aside>

      {/* Main Content Column */}
      <div className="flex-1 flex flex-col min-w-0">
        {/* Top 56px Bar */}
        <header className="h-[56px] shrink-0 bg-white border-b border-[#E4E4E7] px-6 flex items-center justify-between gap-4 sticky top-0 z-30">
          <div className="flex items-center gap-3 min-w-0">
            <div className="inline-flex items-center gap-2 px-2.5 py-1 rounded bg-[#F4F4F5] border border-[#E4E4E7] text-xs font-mono text-[#09090B]">
              <Terminal className="w-3.5 h-3.5 text-[#52525B]" />
              <span>{envelope?.scan.target_name || 'target-app'} · KycPay FinTech</span>
            </div>
            {envelope?.scan && (
              <span className="hidden md:inline text-xs font-mono text-[#71717A] tabular-nums">
                Last scan: {new Date(envelope.scan.timestamp).toLocaleTimeString()} ·{' '}
                {envelope.scan.duration_seconds}s
              </span>
            )}
          </div>

          <div className="flex items-center gap-2.5">
            <button
              onClick={handleRunLiveProbe}
              disabled={busyAction !== null || loading}
              className="px-3 py-1.5 rounded border border-zinc-300 bg-white hover:bg-[#F4F4F5] disabled:opacity-50 text-xs font-medium text-[#09090B] inline-flex items-center gap-1.5 transition-colors"
            >
              <Play className="w-3.5 h-3.5" />
              {busyAction === 'probe' ? 'Probing...' : 'Run Live Probe'}
            </button>
            <button
              onClick={handleRunFullAudit}
              disabled={busyAction !== null || loading}
              className="px-3.5 py-1.5 rounded bg-[#0F172A] hover:bg-[#1E293B] disabled:opacity-50 text-xs font-medium text-white inline-flex items-center gap-1.5 transition-colors"
            >
              <RefreshCw className={clsx('w-3.5 h-3.5', busyAction === 'scan' && 'animate-spin')} />
              {busyAction === 'scan' ? 'Auditing...' : 'Run Full Audit'}
            </button>
          </div>
        </header>

        {/* Viewport Body */}
        <main className="flex-1 p-6 max-w-[1400px] w-full mx-auto">
          {error && (
            <div className="mb-5 p-4 rounded-md bg-[#FEF2F2] border border-[#FECACA] flex items-center justify-between gap-4">
              <span className="text-xs font-mono text-[#B91C1C]">{error}</span>
              <button
                onClick={loadLatest}
                className="px-2.5 py-1 rounded bg-white border border-[#FECACA] text-xs font-medium text-[#B91C1C] hover:bg-[#FEF2F2]"
              >
                Retry
              </button>
            </div>
          )}

          {loading && !envelope ? (
            <div className="bg-white border border-[#E4E4E7] rounded-md p-10 text-center text-xs font-mono text-[#71717A]">
              Loading live scan data from localhost:8080...
            </div>
          ) : !envelope ? (
            <div className="bg-white border border-[#E4E4E7] rounded-md p-10 text-center text-xs text-[#71717A]">
              No scan data loaded. Start the engine server on port 8080 and click Retry.
            </div>
          ) : (
            <>
              {activeTab === 'overview' && (
                <OverviewView
                  scan={envelope.scan}
                  scoreDelta={envelope.score_delta}
                  liveProbes={envelope.live_probes}
                  probesPassing={envelope.probes_passing}
                  probesTotal={envelope.probes_total}
                  browserTelemetry={envelope.browser_telemetry}
                  onNavigateFindings={navigateToFindings}
                />
              )}

              {activeTab === 'findings' && (
                <FindingsView
                  findings={envelope.scan.findings}
                  initialLayerFilter={findingsLayerFilter}
                  initialPenaltyFilter={findingsPenaltyFilter}
                  onClearInitialFilters={() => {
                    setFindingsLayerFilter('ALL');
                    setFindingsPenaltyFilter(null);
                  }}
                  onPatchApplied={handlePatchApplied}
                />
              )}

              {activeTab === 'dataflow' && (
                <DataFlowView
                  scan={envelope.scan}
                  onPatchApplied={handlePatchApplied}
                />
              )}

              {activeTab === 'probe_fix' && (
                <LiveProbeView
                  scan={envelope.scan}
                  baselineScore={envelope.baseline_score}
                  liveProbes={envelope.live_probes}
                  probesPassing={envelope.probes_passing}
                  probesTotal={envelope.probes_total}
                  onRunProbes={handleRunLiveProbe}
                  onResetTarget={handleResetTarget}
                  onPatchApplied={handlePatchApplied}
                />
              )}

              {activeTab === 'reports' && <ReportsView scan={envelope.scan} />}
            </>
          )}
        </main>
      </div>
    </div>
  );
}

export default App;
