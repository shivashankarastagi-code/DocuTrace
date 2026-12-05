export type Severity = 'info' | 'low' | 'medium' | 'high';

export type ModuleStatus = 'completed' | 'partial' | 'skipped' | 'failed';

export type FindingCategory =
  | 'malware'
  | 'integrity'
  | 'content'
  | 'metadata'
  | 'info'
  | 'scan_status';

export type MalwareRisk = 'no_known_threat' | 'unknown' | 'detected';

export type IntegrityConcern = 'none' | 'low' | 'medium' | 'high';

export type OverallStatus =
  | 'No known threat detected'
  | 'Suspicious elements found'
  | 'Known threat detected'
  | 'Analysis incomplete'
  | 'Unable to determine';

export type ConfidenceLevel = 'low' | 'medium' | 'high';

export interface Evidence {
  id: string;
  module: string;
  label: string;
  value: unknown;
  source: string;
  editable: boolean;
  verification: 'recorded' | 'validated' | 'n/a';
  can_prove: string;
  cannot_prove: string;
}

export interface Finding {
  id: string;
  module: string;
  category: FindingCategory;
  severity: Severity;
  title: string;
  detail: string;
  evidence_ids: string[];
  limitations: string;
}

export interface ModuleResult {
  module: string;
  status: ModuleStatus;
  evidence: Evidence[];
  findings: Finding[];
  warnings: string[];
  errors: string[];
}

export interface Assessment {
  malware_risk: MalwareRisk;
  integrity_concern: IntegrityConcern;
  overall_status: OverallStatus;
  confidence: ConfidenceLevel;
  confidence_notes: string[];
  recommended_steps: string[];
}

export interface FileContextDto {
  original_name: string;
  detected_format: string;
  sha256: string;
  size: number;
}

export interface AnalyzeResponse {
  report_id: string;
  analyzed_at: string;
  context: FileContextDto;
  results: ModuleResult[];
  assessment: Assessment;
}

export interface ClamavHealth {
  reachable: boolean;
  version: string | null;
  error: string | null;
}

export interface HealthResponse {
  status: string;
  max_upload_mb: number;
  max_upload_bytes: number;
  supported_extensions: string[];
  clamav: ClamavHealth;
  virustotal_configured: boolean;
  llm_configured: boolean;
  history_persisted: boolean;
}

export interface SessionHistoryItem {
  report_id: string;
  analyzed_at: string;
  data: AnalyzeResponse;
}

export type WorkspaceTab =
  | 'upload'
  | 'overview'
  | 'evidence'
  | 'metadata'
  | 'timestamps'
  | 'signatures'
  | 'malware'
  | 'reports';
