import React, { useState } from 'react';
import {
  ChevronDown,
  ChevronRight,
  Download,
  FileCode2,
  FileJson,
  FileText,
  ShieldCheck,
} from 'lucide-react';
import {
  fetchBreachDraftMarkdown,
  getConsentArtifactUrl,
  getReportDownloadUrl,
  getRule3NoticeUrl,
  type ScanResult,
} from '../api';
import { StatusBadge } from '../components/Badges';

interface ReportsViewProps {
  scan: ScanResult;
}

export const ReportsView: React.FC<ReportsViewProps> = ({ scan }) => {
  const [breachOpen, setBreachOpen] = useState(false);
  const [breachText, setBreachText] = useState<string | null>(null);
  const [loadingBreach, setLoadingBreach] = useState(false);
  const [breachError, setBreachError] = useState<string | null>(null);

  const toggleBreachPreview = async () => {
    const next = !breachOpen;
    setBreachOpen(next);
    if (next && breachText === null) {
      setLoadingBreach(true);
      setBreachError(null);
      try {
        const md = await fetchBreachDraftMarkdown();
        setBreachText(md);
      } catch (err) {
        setBreachError(err instanceof Error ? err.message : 'Unable to fetch Rule 7 draft');
      } finally {
        setLoadingBreach(false);
      }
    }
  };

  return (
    <div className="space-y-6">
      {/* 4 Clean Export Cards */}
      <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-4 gap-4">
        {/* Card 1: Compliance Report (HTML & PDF) */}
        <div className="bg-white border border-[#E4E4E7] rounded-md p-5 flex flex-col justify-between gap-4">
          <div>
            <div className="flex items-center gap-2 text-xs font-mono text-[#52525B]">
              <FileText className="w-4 h-4" />
              <span>HTML &amp; PDF</span>
            </div>
            <h3 className="mt-2 text-sm font-semibold text-[#09090B]">
              Executive Compliance Report
            </h3>
            <p className="mt-1 text-xs text-[#71717A] leading-relaxed">
              Audit report with Statutory Exposure Ledger, PBOM, masked evidence, and legal footer.
            </p>
          </div>
          <div className="flex items-center gap-2">
            <a
              href={getReportDownloadUrl('html')}
              target="_blank"
              rel="noreferrer"
              className="flex-1 py-1.5 px-2.5 rounded bg-[#0F172A] hover:bg-[#1E293B] text-white text-xs font-medium inline-flex items-center justify-center gap-1.5"
            >
              <Download className="w-3.5 h-3.5" /> HTML
            </a>
            <a
              href={getReportDownloadUrl('pdf')}
              download="dpdp_compliance_report.pdf"
              target="_blank"
              rel="noreferrer"
              className="flex-1 py-1.5 px-2.5 rounded border border-zinc-300 bg-white hover:bg-[#F4F4F5] text-[#09090B] text-xs font-medium inline-flex items-center justify-center gap-1.5"
            >
              <Download className="w-3.5 h-3.5" /> PDF
            </a>
          </div>
        </div>

        {/* Card 2: PBOM JSON */}
        <div className="bg-white border border-[#E4E4E7] rounded-md p-5 flex flex-col justify-between gap-4">
          <div>
            <div className="flex items-center gap-2 text-xs font-mono text-[#52525B]">
              <FileJson className="w-4 h-4" />
              <span>pbom.json</span>
            </div>
            <h3 className="mt-2 text-sm font-semibold text-[#09090B]">
              Personal Data Bill of Materials
            </h3>
            <p className="mt-1 text-xs text-[#71717A] leading-relaxed">
              Machine-readable inventory of {scan.pbom.data_elements.length} data elements, storage sinks, and third-party/AI flows.
            </p>
          </div>
          <a
            href={getReportDownloadUrl('pbom')}
            target="_blank"
            rel="noreferrer"
            className="w-full py-1.5 px-3 rounded border border-zinc-300 bg-white hover:bg-[#F4F4F5] text-[#09090B] text-xs font-medium inline-flex items-center justify-center gap-1.5"
          >
            <Download className="w-3.5 h-3.5" /> Download pbom.json
          </a>
        </div>

        {/* Card 3: GitHub Security SARIF */}
        <div className="bg-white border border-[#E4E4E7] rounded-md p-5 flex flex-col justify-between gap-4">
          <div>
            <div className="flex items-center gap-2 text-xs font-mono text-[#52525B]">
              <FileCode2 className="w-4 h-4" />
              <span>report.sarif (2.1.0)</span>
            </div>
            <h3 className="mt-2 text-sm font-semibold text-[#09090B]">
              GitHub Security SARIF
            </h3>
            <p className="mt-1 text-xs text-[#71717A] leading-relaxed">
              OASIS SARIF 2.1.0 artifact with CVSS security-severity and fingerprints for CI/CD PR gating.
            </p>
          </div>
          <a
            href={getReportDownloadUrl('sarif')}
            target="_blank"
            rel="noreferrer"
            className="w-full py-1.5 px-3 rounded border border-zinc-300 bg-white hover:bg-[#F4F4F5] text-[#09090B] text-xs font-medium inline-flex items-center justify-center gap-1.5"
          >
            <Download className="w-3.5 h-3.5" /> Download report.sarif
          </a>
        </div>

        {/* Card 4: Rule 7 Breach Draft */}
        <div className="bg-white border border-[#E4E4E7] rounded-md p-5 flex flex-col justify-between gap-4">
          <div>
            <div className="flex items-center gap-2 text-xs font-mono text-[#52525B]">
              <ShieldCheck className="w-4 h-4" />
              <span>Rule 7 Markdown</span>
            </div>
            <h3 className="mt-2 text-sm font-semibold text-[#09090B]">
              Rule 7 Breach Intimation Draft
            </h3>
            <p className="mt-1 text-xs text-[#71717A] leading-relaxed">
              Pre-filled DPDP Rules 2025 Rule 7 immediate &amp; 72-hour DPBI breach report draft.
            </p>
          </div>
          <div className="flex items-center gap-2">
            <a
              href={getReportDownloadUrl('breach')}
              target="_blank"
              rel="noreferrer"
              className="flex-1 py-1.5 px-2.5 rounded border border-zinc-300 bg-white hover:bg-[#F4F4F5] text-[#09090B] text-xs font-medium inline-flex items-center justify-center gap-1.5"
            >
              <Download className="w-3.5 h-3.5" /> .md
            </a>
            <button
              onClick={toggleBreachPreview}
              className="flex-1 py-1.5 px-2.5 rounded bg-[#0F172A] hover:bg-[#1E293B] text-white text-xs font-medium inline-flex items-center justify-center gap-1"
            >
              {breachOpen ? <ChevronDown className="w-3.5 h-3.5" /> : <ChevronRight className="w-3.5 h-3.5" />}
              Preview
            </button>
          </div>
        </div>
      </div>

      {/* Rule 3 Eighth Schedule Notice & Rule 4 Consent Artifact Generator */}
      <div className="bg-white border border-[#E4E4E7] rounded-md px-5 py-4 flex flex-wrap items-center justify-between gap-4">
        <div>
          <div className="text-xs font-mono uppercase tracking-wider text-[#52525B]">
            Auto-Generated Compliance Artifacts (From PBOM)
          </div>
          <div className="text-sm font-semibold text-[#09090B] mt-0.5">
            DPDP Rules 2025 — Rule 3 Vernacular Consent Notices (8th Schedule) &amp; Rule 4 Consent Ledger
          </div>
        </div>
        <div className="flex flex-wrap items-center gap-1.5">
          {[
            { code: 'en', label: 'EN' },
            { code: 'hi', label: 'हिन्दी (HI)' },
            { code: 'ta', label: 'தமிழ் (TA)' },
            { code: 'te', label: 'తెలుగు (TE)' },
            { code: 'bn', label: 'বাংলা (BN)' },
            { code: 'mr', label: 'मराठी (MR)' },
          ].map((lang) => (
            <a
              key={lang.code}
              href={getRule3NoticeUrl(lang.code)}
              target="_blank"
              rel="noreferrer"
              className="px-2.5 py-1 rounded border border-zinc-300 bg-white hover:bg-[#F4F4F5] text-xs font-medium text-[#09090B]"
            >
              {lang.label}
            </a>
          ))}
          <a
            href={getConsentArtifactUrl()}
            target="_blank"
            rel="noreferrer"
            className="ml-1 px-3 py-1 rounded bg-[#0F172A] hover:bg-[#1E293B] text-white text-xs font-medium inline-flex items-center gap-1.5"
          >
            <Download className="w-3 h-3" /> Rule 4 SHA-256 Artifact
          </a>
        </div>
      </div>

      {/* Collapsible Rule 7 Breach Draft Preview */}
      {breachOpen && (
        <div className="bg-white border border-[#E4E4E7] rounded-md overflow-hidden">
          <div className="px-5 py-3 border-b border-[#E4E4E7] flex items-center justify-between bg-[#F4F4F5]">
            <span className="text-xs font-semibold text-[#09090B] font-mono">
              breach_draft_rule7.md (Live Preview)
            </span>
          </div>
          <div className="p-5">
            {loadingBreach && <div className="text-xs font-mono text-[#71717A]">Generating draft...</div>}
            {breachError && <div className="text-xs font-mono text-[#B91C1C]">{breachError}</div>}
            {breachText && (
              <pre className="bg-[#0F172A] text-slate-100 rounded p-4 font-mono text-xs overflow-x-auto max-h-96 overflow-y-auto whitespace-pre-wrap">
                {breachText}
              </pre>
            )}
          </div>
        </div>
      )}

      {/* Interactive PBOM Table */}
      <div className="bg-white border border-[#E4E4E7] rounded-md overflow-hidden">
        <div className="px-5 py-4 border-b border-[#E4E4E7] flex items-center justify-between">
          <div>
            <h2 className="text-sm font-semibold text-[#09090B]">
              Personal Data Bill of Materials (PBOM) Inventory
            </h2>
            <p className="text-xs text-[#71717A]">
              Discovered personal data elements mapped to storage, third-party, and AI sinks.
            </p>
          </div>
          <span className="font-mono text-xs text-[#71717A] tabular-nums">
            {scan.pbom.data_elements.length} Elements · {scan.pbom.storage_sinks.length} Storage ·{' '}
            {scan.pbom.third_party_sinks.length + scan.pbom.ai_sinks.length} External/AI
          </span>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead>
              <tr className="bg-[#F4F4F5] border-b border-[#E4E4E7] text-[#52525B] uppercase tracking-wider text-[11px]">
                <th className="py-2.5 px-5 font-semibold">Data Element</th>
                <th className="py-2.5 px-3 font-semibold">PII Type</th>
                <th className="py-2.5 px-3 font-semibold">DPDP Classification</th>
                <th className="py-2.5 px-3 font-semibold">Source Locations</th>
                <th className="py-2.5 px-5 font-semibold">Triggered Checks</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[#E4E4E7]">
              {scan.pbom.data_elements.map((elem) => {
                const triggered = Array.from(
                  new Set(
                    scan.findings
                      .filter(
                        (f) =>
                          f.evidence.data_types.includes(elem.pii_type) ||
                          elem.locations.includes(f.evidence.file)
                      )
                      .map((f) => f.check_id)
                  )
                );
                return (
                  <tr key={elem.pii_type} className="hover:bg-[#FAFAFA]">
                    <td className="py-3 px-5 font-medium text-[#09090B]">{elem.name}</td>
                    <td className="py-3 px-3 font-mono text-[#09090B]">{elem.pii_type}</td>
                    <td className="py-3 px-3 text-[#52525B]">{elem.dpdp_category}</td>
                    <td className="py-3 px-3 font-mono text-[11px] text-[#52525B]">
                      {elem.locations.join(', ')}
                    </td>
                    <td className="py-3 px-5 font-mono text-[11px]">
                      <div className="flex flex-wrap gap-1">
                        {triggered.slice(0, 6).map((cid) => (
                          <span
                            key={cid}
                            className="px-1.5 py-0.5 rounded bg-[#F4F4F5] border border-[#E4E4E7] text-[#09090B]"
                          >
                            {cid}
                          </span>
                        ))}
                      </div>
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>

        {/* Sinks Posture Strip */}
        <div className="border-t border-[#E4E4E7] p-5 grid grid-cols-1 md:grid-cols-3 gap-4 bg-[#FAFAFA]">
          {scan.pbom.storage_sinks.map((s) => (
            <div key={s.name} className="bg-white border border-[#E4E4E7] rounded p-3.5 space-y-1.5">
              <div className="text-xs font-semibold text-[#09090B]">{s.name}</div>
              <div className="text-[11px] font-mono text-[#71717A]">{s.location}</div>
              <div className="pt-1 flex gap-1.5">
                <StatusBadge status={s.encrypted ? 'PASS' : 'FAIL'} />
                <span className="text-[11px] font-mono text-[#52525B]">
                  {s.encrypted ? 'Encrypted' : 'Plaintext'} · {s.has_ttl ? 'TTL Set' : 'No TTL'}
                </span>
              </div>
            </div>
          ))}
          {scan.pbom.third_party_sinks.map((tp) => (
            <div key={tp.name} className="bg-white border border-[#E4E4E7] rounded p-3.5 space-y-1.5">
              <div className="text-xs font-semibold text-[#09090B]">{tp.name}</div>
              <div className="text-[11px] font-mono text-[#71717A] truncate">{tp.endpoint}</div>
              <div className="pt-1 flex items-center gap-2">
                <StatusBadge status={tp.consent_gated ? 'PASS' : 'FAIL'} />
                <span className="text-[11px] font-mono text-[#52525B]">
                  {tp.consent_gated ? 'Consent-Gated' : 'Ungated Transfer'}
                </span>
              </div>
            </div>
          ))}
          {scan.pbom.ai_sinks.map((ai) => (
            <div key={ai.name} className="bg-white border border-[#E4E4E7] rounded p-3.5 space-y-1.5">
              <div className="text-xs font-semibold text-[#09090B]">{ai.name}</div>
              <div className="text-[11px] font-mono text-[#71717A]">
                {ai.service_type} ({ai.model})
              </div>
              <div className="pt-1 flex items-center gap-2">
                <StatusBadge status={ai.redacted ? 'PASS' : 'FAIL'} />
                <span className="text-[11px] font-mono text-[#52525B]">
                  {ai.redacted ? 'PII Redacted' : 'Raw PII Sent'}
                </span>
              </div>
            </div>
          ))}
        </div>
      </div>
    </div>
  );
};
