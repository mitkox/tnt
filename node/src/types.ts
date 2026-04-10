export interface ScanRequest {
  repo_root: string;
  git_ref: string;
  mode: "current" | "public-case";
  file_budget: number;
  use_docker_repl: boolean;
  rlm_timeout_seconds?: number;
  focus_paths: string[];
  public_case_id?: string;
  runtime_root?: string;
}

export interface Evidence {
  path: string;
  line?: number;
  summary: string;
  snippet?: string;
}

export interface FindingCandidate {
  id: string;
  seed_files: string[];
  summary: string;
  evidence: Evidence[];
  cwe_tags: string[];
  confidence: string;
  severity: string;
  verification_status: string;
  source: string;
  public_case_match?: string;
}

export interface TriagedFinding {
  candidate_id: string;
  decision: "dismissed" | "needs_human_review" | "public_case_reproducible";
  confidence: string;
  severity: string;
  rationale: string;
  normalized_cwe_tags: string[];
  public_case_id?: string;
  related_paths?: string[];
}

export interface ScanReport {
  run_id: string;
  request: ScanRequest;
  model_endpoints: Record<string, string>;
  candidates: FindingCandidate[];
  triaged_findings: TriagedFinding[];
  scan_failures: Array<Record<string, unknown>>;
  suppressed_items: string[];
  timings: Record<string, number>;
  token_usage: Record<string, unknown>;
  report_paths?: Record<string, string>;
}

export interface VerificationPayload {
  case_id: string;
  title: string;
  advisory_url: string;
  fix_commit: string;
  vulnerable_parent: string;
  worktree: string;
  expected_oracle: string;
  steps: Array<Record<string, unknown>>;
  decision: TriagedFinding["decision"];
  report_paths?: Record<string, string>;
}

export interface StatusSnapshot {
  queued: number;
  running: number;
  completed: number;
  failed: number;
  tokenUsage: Record<string, unknown>;
  lastRunId?: string;
  lastReportPath?: string;
  lastTriagePath?: string;
}
