export type Severity = "info" | "low" | "medium" | "high" | "critical";

export type Remediation =
  | "none"
  | "review"
  | "surgical"
  | "restore_cms"
  | "quarantine";

export type FileKind =
  | "php"
  | "js"
  | "html"
  | "htaccess"
  | "userini"
  | "php_disguised"
  | "other";

export interface Finding {
  rule_id: string;
  title: string;
  severity: Severity;
  remediation: Remediation;
  line: number | null;
  snippet: string;
  detail: string;
  source: "heuristic" | "yara" | "ast" | "learning";
}

export interface RemovalRange {
  start: number;
  end: number;
  start_line: number;
  end_line: number;
  rule_ids: string[];
  confidence: "low" | "medium" | "high";
  removed_bytes: number;
  preview: string;
}

export interface RemovalPlan {
  ranges: RemovalRange[];
  lint_ok: boolean;
  lint_output: string;
  would_empty: boolean;
  confidence: "low" | "medium" | "high";
  removed_bytes: number;
}

export interface FileResult {
  path: string;
  logical_path: string;
  size: number;
  sha256: string;
  kind: FileKind;
  findings: Finding[];
  ast: {
    findings: Finding[];
    removal: RemovalPlan | null;
  } | null;
  recommended_action: Remediation;
  max_severity: Severity;
  error: string | null;
}

export interface ScanReport {
  root: string;
  started_at: string;
  finished_at: string;
  duration_seconds: number;
  files_scanned: number;
  files_skipped: number;
  bytes_scanned: number;
  findings_count: number;
  infected_files: number;
  highest_severity: Severity;
  results: FileResult[];
  clamav: {
    hits: number;
    files: Array<{ path: string; detail: string; rule_ids: string[] }>;
  };
}

export interface Incident {
  id: number;
  site: string;
  path: string;
  action: Remediation;
  severity: Severity;
  rule_ids: string[];
  engine: "a360" | "clamav";
  sha256: string;
  run_id: string;
  created_at: number;
}

export interface VaultEntry {
  incident_id: string;
  site: string;
  kind?: "file" | "db_row";
  table?: string;
  column?: string;
  path: string;
  logical_path: string;
  action: Remediation;
  rule_ids: string[];
  created_at: string;
  applied_at: string | null;
  restored_at: string | null;
  sha256_before: string;
  sha256_after: string | null;
  original_content: string;
  proposed_content: string | null;
  diff: string;
  quarantined?: boolean;
}

export interface WhitelistEntry {
  id: number;
  site: string;
  path: string;
  sha256: string;
  rule_ids: string[];
  note: string;
  created_at: number;
}

export interface LearnedHash {
  id: number;
  sha256: string;
  size: number;
  path: string;
  note: string;
  created_at: number;
}

export interface ComparisonRun {
  run_id: string;
  target: string;
  created_at: number;
  files: number;
  both_hits: number;
  only_a360: number;
  only_clam: number;
}

export interface ComparisonRow {
  run_id: string;
  created_at: number;
  target: string;
  site: string;
  path: string;
  sha256: string;
  antivirus360: boolean;
  clamav: boolean;
  our_rules: string[];
  clamav_detail: string;
}

export interface NotifySettings {
  admin_email: string;
  enabled: boolean;
}

export interface VirtualFile {
  site: string;
  path: string;
  logical_path: string;
  content: string;
  clamav_signature?: string | null;
}

export interface FlashMessage {
  type: "info" | "error";
  text: string;
}
