import React, { useMemo } from 'react';
import { ArrowRight, Chrome, Layers, Scale, ShieldAlert } from 'lucide-react';
import type { BrowserTelemetry, LiveProbeResult, ScanResult } from '../api';
import { GradeBadge, StatusBadge } from '../components/Badges';

interface OverviewViewProps {
  scan: ScanResult;
  scoreDelta: number;
  liveProbes: LiveProbeResult[];
  probesPassing: number;
  probesTotal: number;
  browserTelemetry: BrowserTelemetry | null;
  onNavigateFindings: (filter?: { penaltyMaxCrore?: number; layer?: string }) => void;
}

export const OverviewView: React.FC<OverviewViewProps> = ({
  scan,
  scoreDelta,
  liveProbes,
  probesPassing,
  probesTotal,
  browserTelemetry,
  onNavigateFindings,
}) => {
  const layerBreakdown = useMemo(() => {
    const counts = new Map<string, { total: number; critical: number }>();
    for (const f of scan.findings) {
      const key = f.layer || 'static/code';
      const entry = counts.get(key) || { total: 0, critical: 0 };
      entry.total += 1;
      if (f.severity === 'CRITICAL') entry.critical += 1;
      counts.set(key, entry);
    }
    return Array.from(counts.entries())
      .map(([layer, stat]) => ({ layer, ...stat }))
      .sort((a, b) => b.total - a.total);
  }, [scan.findings]);

  const maxBandCount = Math.max(
    1,
    ...scan.summary.exposure_by_band.map((b) => b.findings_count)
  );

  return (
    <div className="space-y-6">
      {/* 4-Card Top Metric Strip */}
      <div className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-4 gap-4">
        {/* Card 1: Compliance Score */}
        <div className="bg-white border border-[#E4E4E7] rounded-md p-5">
          <div className="text-[11px] font-semibold uppercase tracking-wider text-[#71717A]">
            Compliance Score
          </div>
          <div className="mt-2.5 flex items-baseline gap-2.5">
            <span className="text-3xl font-bold tracking-tight text-[#09090B] tabular-nums">
              {scan.compliance_score}
              <span className="text-base font-medium text-[#71717A]"> / 100</span>
            </span>
            <GradeBadge grade={scan.grade} />
          </div>
          <div className="mt-2 flex items-center gap-2 text-xs text-[#52525B] tabular-nums">
            {scoreDelta > 0 ? (
              <span className="inline-flex items-center px-1.5 py-0.5 rounded bg-[#ECFDF5] text-[#047857] border border-[#A7F3D0] font-mono text-[11px] font-medium">
                +{scoreDelta} after fix
              </span>
            ) : (
              <span className="text-[#71717A]">Baseline rule-weighted index</span>
            )}
          </div>
        </div>

        {/* Card 2: Open Findings */}
        <div className="bg-white border border-[#E4E4E7] rounded-md p-5">
          <div className="text-[11px] font-semibold uppercase tracking-wider text-[#71717A]">
            Open Findings
          </div>
          <div className="mt-2.5 text-3xl font-bold tracking-tight text-[#09090B] font-mono tabular-nums">
            {scan.summary.total_findings}
          </div>
          <div className="mt-2 text-xs font-mono text-[#52525B] tabular-nums">
            <span className="text-[#B91C1C] font-semibold">{scan.summary.critical} Crit</span>
            {' · '}
            <span className="text-[#B45309] font-semibold">{scan.summary.high} High</span>
            {' · '}
            <span className="text-[#1D4ED8] font-medium">{scan.summary.medium} Med</span>
            {' · '}
            <span>{scan.summary.low} Low</span>
          </div>
        </div>

        {/* Card 3: Max Statutory Exposure */}
        <div className="bg-white border border-[#E4E4E7] rounded-md p-5">
          <div className="text-[11px] font-semibold uppercase tracking-wider text-[#71717A]">
            Max Statutory Exposure
          </div>
          <div className="mt-2.5 text-3xl font-bold tracking-tight text-[#B91C1C] font-mono tabular-nums">
            Up to ₹{scan.summary.max_statutory_exposure_inr_crore} Cr
          </div>
          <div className="mt-2 text-xs text-[#71717A]">
            DPDP Act 2023 Schedule ceiling
          </div>
        </div>

        {/* Card 4: Runtime Verification */}
        <div className="bg-white border border-[#E4E4E7] rounded-md p-5">
          <div className="text-[11px] font-semibold uppercase tracking-wider text-[#71717A]">
            Runtime Verification
          </div>
          <div className="mt-2.5 flex items-baseline gap-2">
            <span className="text-3xl font-bold tracking-tight text-[#09090B] font-mono tabular-nums">
              {probesPassing} / {probesTotal}
            </span>
            <span className="text-xs font-medium text-[#52525B]">Passing</span>
          </div>
          <div className="mt-2 text-xs text-[#71717A]">
            {liveProbes.length === 0
              ? 'Click Run Live Probe to test endpoints'
              : `${liveProbes.filter((p) => p.status === 'FAIL').length} active runtime failures`}
          </div>
        </div>
      </div>

      {/* Main 60/40 Grid */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-5">
        {/* Left 60% (7 cols): Statutory Penalty Exposure Ledger */}
        <div className="lg:col-span-7 bg-white border border-[#E4E4E7] rounded-md">
          <div className="px-5 py-4 border-b border-[#E4E4E7] flex items-center justify-between">
            <div className="flex items-center gap-2">
              <Scale className="w-4 h-4 text-[#52525B]" />
              <h2 className="text-sm font-semibold text-[#09090B]">
                Statutory Penalty Exposure Ledger
              </h2>
            </div>
            <span className="text-[11px] font-mono text-[#71717A]">
              Click a tier to filter findings
            </span>
          </div>
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead>
                <tr className="bg-[#F4F4F5] border-b border-[#E4E4E7] text-[#52525B] uppercase tracking-wider text-[11px]">
                  <th className="py-2.5 px-5 font-semibold">DPDP Schedule Tier</th>
                  <th className="py-2.5 px-3 font-semibold">Max Ceiling</th>
                  <th className="py-2.5 px-3 font-semibold">Findings</th>
                  <th className="py-2.5 px-5 font-semibold text-right">Action</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#E4E4E7]">
                {scan.summary.exposure_by_band.map((band) => {
                  const pct = Math.round((band.findings_count / maxBandCount) * 100);
                  return (
                    <tr
                      key={band.band}
                      onClick={() => onNavigateFindings({ penaltyMaxCrore: band.max_crore })}
                      className="hover:bg-[#FAFAFA] cursor-pointer transition-colors"
                    >
                      <td className="py-3.5 px-5">
                        <div className="font-medium text-[#09090B]">{band.band}</div>
                        <div className="mt-1.5 h-1.5 w-full bg-[#F4F4F5] rounded-sm overflow-hidden">
                          <div
                            className="h-full bg-[#B91C1C]"
                            style={{ width: `${pct}%` }}
                          />
                        </div>
                      </td>
                      <td className="py-3.5 px-3 font-mono font-semibold text-[#B91C1C] tabular-nums whitespace-nowrap">
                        Up to ₹{band.max_crore} Cr
                      </td>
                      <td className="py-3.5 px-3 font-mono font-semibold text-[#09090B] tabular-nums">
                        {band.findings_count}
                      </td>
                      <td className="py-3.5 px-5 text-right">
                        <span className="inline-flex items-center gap-1 text-xs font-medium text-[#52525B] hover:text-[#09090B]">
                          Filter <ArrowRight className="w-3.5 h-3.5" />
                        </span>
                      </td>
                    </tr>
                  );
                })}
                {scan.summary.exposure_by_band.length === 0 && (
                  <tr>
                    <td colSpan={4} className="py-8 px-5 text-center text-[#71717A]">
                      No statutory penalty exposures detected.
                    </td>
                  </tr>
                )}
              </tbody>
            </table>
          </div>
        </div>

        {/* Right 40% (5 cols): Cross-Layer Coverage + Browser Extension Sync */}
        <div className="lg:col-span-5 space-y-5">
          {/* Cross-Layer Coverage */}
          <div className="bg-white border border-[#E4E4E7] rounded-md">
            <div className="px-5 py-4 border-b border-[#E4E4E7] flex items-center justify-between">
              <div className="flex items-center gap-2">
                <Layers className="w-4 h-4 text-[#52525B]" />
                <h2 className="text-sm font-semibold text-[#09090B]">
                  Cross-Layer Coverage
                </h2>
              </div>
              <span className="text-[11px] font-mono text-[#71717A] tabular-nums">
                {layerBreakdown.length} layers
              </span>
            </div>
            <div className="divide-y divide-[#E4E4E7]">
              {layerBreakdown.map((item) => (
                <button
                  key={item.layer}
                  onClick={() => onNavigateFindings({ layer: item.layer })}
                  className="w-full px-5 py-3 flex items-center justify-between text-left hover:bg-[#FAFAFA] transition-colors"
                >
                  <div className="flex items-center gap-2.5">
                    <ShieldAlert className="w-3.5 h-3.5 text-[#71717A]" />
                    <span className="font-mono text-xs font-medium text-[#09090B]">
                      {item.layer}
                    </span>
                  </div>
                  <div className="flex items-center gap-3 font-mono text-xs tabular-nums">
                    {item.critical > 0 && (
                      <span className="px-1.5 py-0.5 rounded bg-[#FEF2F2] text-[#B91C1C] border border-[#FECACA] text-[11px]">
                        {item.critical} Crit
                      </span>
                    )}
                    <span className="font-semibold text-[#09090B] w-6 text-right">
                      {item.total}
                    </span>
                  </div>
                </button>
              ))}
            </div>
          </div>

          {/* Chrome Extension Probe Telemetry Card */}
          <div className="bg-white border border-[#E4E4E7] rounded-md p-5">
            <div className="flex items-center justify-between">
              <div className="flex items-center gap-2">
                <Chrome className="w-4 h-4 text-[#52525B]" />
                <h2 className="text-sm font-semibold text-[#09090B]">
                  Browser Extension Sync
                </h2>
              </div>
              <StatusBadge status={browserTelemetry ? 'SYNCED' : 'AWAITING'} />
            </div>

            {browserTelemetry ? (
              <div className="mt-3 space-y-2 text-xs text-[#52525B]">
                <div className="font-mono text-[11px] text-[#09090B] truncate">
                  {browserTelemetry.url}
                </div>
                <div className="grid grid-cols-2 gap-2 pt-1 font-mono text-[11px] tabular-nums">
                  <div className="p-2 rounded bg-[#F4F4F5] border border-[#E4E4E7]">
                    Pre-consent trackers: {browserTelemetry.pre_consent_trackers.length}
                  </div>
                  <div className="p-2 rounded bg-[#F4F4F5] border border-[#E4E4E7]">
                    Correlated findings: {browserTelemetry.correlated_findings}
                  </div>
                </div>
              </div>
            ) : (
              <p className="mt-3 text-xs text-[#71717A] leading-relaxed">
                Open the DPDP-Proof Chrome side-panel on{' '}
                <code className="font-mono text-[#09090B]">localhost:8000</code> and sync
                telemetry to correlate pre-consent trackers and Rule 3 banners directly to
                source findings.
              </p>
            )}
          </div>
        </div>
      </div>

      {/* Legal Disclaimer Footer */}
      <footer className="pt-2 border-t border-[#E4E4E7] text-xs text-[#71717A]">
        Automated technical compliance assessment aligned to DPDP Act, 2023 &amp; DPDP Rules,
        2025. Indicates engineering risk bands, not formal legal counsel.
      </footer>
    </div>
  );
};
