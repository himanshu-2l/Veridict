export type Severity = 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW';
export type FindingStatus = 'OPEN' | 'RESOLVED' | 'FALSE_POSITIVE' | 'SUPPRESSED';

export interface Evidence {
  file: string;
  line: number;
  snippet: string;
  data_types: string[];
  masked_sample?: string | null;
}

export interface DataFlow {
  source: string;
  sink: string;
}

export interface DynamicProof {
  test_id: string;
  status: string; // PASS | FAIL | NOT_RUN
  detail: string;
}

export interface DPDPMapping {
  act_section?: string | null;
  rule_ref?: string | null;
  obligation: string;
  certainty: 'settled' | 'interpretive';
  max_penalty_inr_crore: number;
  penalty_band: string;
}

export interface Remediation {
  summary: string;
  patch_available: boolean;
  patch_id?: string | null;
  diff: string;
}

export interface Finding {
  id: string;
  check_id: string;
  title: string;
  category: string;
  layer: string;
  source_engine: string;
  severity: Severity;
  severity_score: number;
  severity_reason: string;
  evidence: Evidence;
  data_flow: DataFlow;
  dynamic_proof: DynamicProof;
  dpdp: DPDPMapping;
  remediation: Remediation;
  status: FindingStatus;
}

export interface ExposureBand {
  band: string;
  max_crore: number;
  findings_count: number;
}

export interface ScanSummary {
  total_findings: number;
  critical: number;
  high: number;
  medium: number;
  low: number;
  max_statutory_exposure_inr_crore: number;
  exposure_by_band: ExposureBand[];
}

export interface DataElement {
  name: string;
  pii_type: string;
  locations: string[];
  dpdp_category: string;
}

export interface StorageSink {
  name: string;
  sink_type: string;
  location: string;
  encrypted: boolean;
  has_ttl: boolean;
  pii_types: string[];
}

export interface ThirdPartySink {
  name: string;
  service_type: string;
  endpoint: string;
  consent_gated: boolean;
  pii_types: string[];
}

export interface AISink {
  name: string;
  service_type: string;
  model: string;
  redacted: boolean;
  pii_types: string[];
}

export interface PBOM {
  data_elements: DataElement[];
  storage_sinks: StorageSink[];
  third_party_sinks: ThirdPartySink[];
  ai_sinks: AISink[];
}

export interface GraphNode {
  id: string;
  label: string;
  node_type: 'source' | 'data_element' | 'service' | 'sink';
  pii_types: string[];
  finding_ids: string[];
  metadata: Record<string, unknown>;
}

export interface GraphEdge {
  id: string;
  source: string;
  target: string;
  label: string;
  compliant: boolean;
  finding_id?: string | null;
  act_section?: string | null;
}

export interface Graph {
  nodes: GraphNode[];
  edges: GraphEdge[];
}

export interface ScanResult {
  scan_id: string;
  target_name: string;
  target_path: string;
  timestamp: string;
  duration_seconds: number;
  compliance_score: number;
  grade: string;
  summary: ScanSummary;
  pbom: PBOM;
  graph: Graph;
  findings: Finding[];
}

export interface LiveProbeResult {
  test_id: string;
  check_id: string;
  name: string;
  status: 'PASS' | 'FAIL';
  http_status: number;
  masked_evidence: string;
  dpdp_ref: string;
  patch_id?: string | null;
}

export interface BrowserTelemetry {
  url: string;
  pre_consent_cookies: string[];
  pre_consent_trackers: string[];
  accept_only_banner: boolean;
  missing_grievance_link: boolean;
  timestamp: string;
  correlated_findings: number;
}

export interface LatestScanEnvelope {
  scan: ScanResult;
  baseline_score: number;
  score_delta: number;
  live_probes: LiveProbeResult[];
  probes_passing: number;
  probes_total: number;
  browser_telemetry: BrowserTelemetry | null;
  available_patches: string[];
}

export interface PatchPreviewResult {
  patch_id: string;
  target_file: string;
  diff: string;
  applicable: boolean;
  description: string;
}

export interface PatchApplyResult {
  patch_id: string;
  applied: boolean;
  description: string;
  target_file: string;
  diff: string;
  before_score: number;
  after_score: number;
  score_delta: number;
  before_grade: string;
  after_grade: string;
  resolved_findings: string[];
  probes: LiveProbeResult[];
  scan_result: ScanResult;
}

const API_BASE = ((import.meta as unknown as { env?: Record<string, string> }).env?.VITE_API_URL || 'http://localhost:8080').replace(/\/$/, '');

async function apiRequest<T>(path: string, init?: RequestInit): Promise<T> {
  const res = await fetch(`${API_BASE}${path}`, {
    headers: { 'Content-Type': 'application/json', ...(init?.headers || {}) },
    ...init,
  });
  if (!res.ok) {
    let detail = `HTTP ${res.status}`;
    try {
      const body = await res.json();
      if (body?.detail) detail = String(body.detail);
    } catch {
      // ignore non-json error bodies
    }
    throw new Error(detail);
  }
  return res.json() as Promise<T>;
}

export function fetchLatestScan(): Promise<LatestScanEnvelope> {
  return apiRequest<LatestScanEnvelope>('/api/scans/latest');
}

export function triggerScan(targetPath = './target-app'): Promise<ScanResult> {
  return apiRequest<ScanResult>('/api/scan', {
    method: 'POST',
    body: JSON.stringify({ target_path: targetPath }),
  });
}

export function triggerLiveProbe(targetUrl = 'http://localhost:8000'): Promise<{
  target_url: string;
  probes: LiveProbeResult[];
  passing: number;
  total: number;
  scan: ScanResult;
}> {
  return apiRequest('/api/probe', {
    method: 'POST',
    body: JSON.stringify({ target_url: targetUrl }),
  });
}

export function previewPatch(patchId: string): Promise<PatchPreviewResult> {
  return apiRequest<PatchPreviewResult>(`/api/patches/${encodeURIComponent(patchId)}/preview`);
}

export function applyPatch(patchId: string, targetPath = './target-app', probeUrl = 'http://localhost:8000'): Promise<PatchApplyResult> {
  return apiRequest<PatchApplyResult>(`/api/patches/${encodeURIComponent(patchId)}/apply`, {
    method: 'POST',
    body: JSON.stringify({
      target_path: targetPath,
      probe_url: probeUrl,
      run_probe: true,
      wait_reload_sec: 1.5,
    }),
  });
}

export function resetTargetApp(targetPath = './target-app'): Promise<{ reset: boolean; target_path: string; scan: ScanResult }> {
  return apiRequest('/api/target/reset', {
    method: 'POST',
    body: JSON.stringify({ target_path: targetPath, wait_reload_sec: 1.2 }),
  });
}

export function getReportDownloadUrl(format: 'pdf' | 'html' | 'sarif' | 'pbom' | 'breach' | 'json'): string {
  return `${API_BASE}/api/reports/${format}`;
}

export function getRule3NoticeUrl(lang: string): string {
  return `${API_BASE}/api/reports/notice-rule3?lang=${encodeURIComponent(lang)}`;
}

export function getConsentArtifactUrl(): string {
  return `${API_BASE}/api/reports/consent-artifact`;
}

export async function fetchBreachDraftMarkdown(): Promise<string> {
  const res = await fetch(`${API_BASE}/api/reports/breach`);
  if (!res.ok) {
    throw new Error(`HTTP ${res.status}`);
  }
  return res.text();
}
