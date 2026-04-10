import { access, readFile, writeFile } from "node:fs/promises";
import path from "node:path";

import { chatCompletionJson } from "./openai.js";
import {
  COYOTE_ENDPOINT,
  COYOTE_MODEL,
  ROADRUNNER_ENDPOINT,
  ROADRUNNER_MODEL,
  parseJson,
  runPythonHarness,
  runtimeRoot,
} from "./runtime.js";
import type {
  ScanReport,
  StatusSnapshot,
  TriagedFinding,
  VerificationPayload,
} from "./types.js";

export class HarnessState {
  private queued = 0;
  private running = 0;
  private completed = 0;
  private failed = 0;
  private tokenUsage: Record<string, unknown> = {};
  private lastRunId?: string;
  private lastReportPath?: string;
  private lastTriagePath?: string;

  snapshot(): StatusSnapshot {
    return {
      queued: this.queued,
      running: this.running,
      completed: this.completed,
      failed: this.failed,
      tokenUsage: this.tokenUsage,
      lastRunId: this.lastRunId,
      lastReportPath: this.lastReportPath,
      lastTriagePath: this.lastTriagePath,
    };
  }

  markQueued(): void {
    this.queued += 1;
  }

  markStarted(): void {
    this.queued = Math.max(0, this.queued - 1);
    this.running += 1;
  }

  markCompleted(runId: string, tokenUsage: Record<string, unknown>, reportPath?: string): void {
    this.running = Math.max(0, this.running - 1);
    this.completed += 1;
    this.lastRunId = runId;
    this.tokenUsage = tokenUsage;
    this.lastReportPath = reportPath;
  }

  markTriaged(reportPath?: string): void {
    this.lastTriagePath = reportPath;
  }

  markFailed(): void {
    this.running = Math.max(0, this.running - 1);
    this.failed += 1;
  }
}

export function formatStatus(snapshot: StatusSnapshot): string {
  return [
    `queued=${snapshot.queued}`,
    `running=${snapshot.running}`,
    `completed=${snapshot.completed}`,
    `failed=${snapshot.failed}`,
    snapshot.lastRunId ? `lastRun=${snapshot.lastRunId}` : undefined,
    snapshot.lastReportPath ? `report=${snapshot.lastReportPath}` : undefined,
    snapshot.lastTriagePath ? `triage=${snapshot.lastTriagePath}` : undefined,
  ]
    .filter(Boolean)
    .join(" ");
}

export async function startScan(params: {
  mode: "current" | "public-case";
  fileBudget?: number;
  publicCaseId?: string;
  useDockerRepl?: boolean;
  rlmTimeoutSeconds?: number;
  focusPaths?: string[];
}): Promise<ScanReport> {
  const args = [
    "--json",
    "scan",
    "--repo-root",
    process.cwd(),
    "--mode",
    params.mode,
    "--file-budget",
    String(params.fileBudget ?? 12),
    "--rlm-timeout",
    String(params.rlmTimeoutSeconds ?? 90),
    "--runtime-root",
    runtimeRoot(),
    "--roadrunner-endpoint",
    ROADRUNNER_ENDPOINT,
    "--roadrunner-model",
    ROADRUNNER_MODEL,
  ];
  if (params.publicCaseId) {
    args.push("--public-case-id", params.publicCaseId);
  }
  for (const focusPath of params.focusPaths ?? []) {
    args.push("--focus-path", focusPath);
  }
  if (params.useDockerRepl === false) {
    args.push("--use-local-repl");
  }
  const stdout = await runPythonHarness(args);
  return parseJson<ScanReport>(stdout);
}

export async function verifyCase(caseId: string): Promise<VerificationPayload> {
  const stdout = await runPythonHarness([
    "--json",
    "verify-public-case",
    "--repo-root",
    process.cwd(),
    "--case-id",
    caseId,
    "--runtime-root",
    runtimeRoot(),
  ]);
  return parseJson<VerificationPayload>(stdout);
}

function dedupeCandidates(report: ScanReport): ScanReport {
  const seen = new Map<string, typeof report.candidates[number]>();
  for (const candidate of report.candidates) {
    const key = `${candidate.summary.toLowerCase()}|${[...candidate.seed_files].sort().join(",")}`;
    const existing = seen.get(key);
    if (!existing) {
      seen.set(key, candidate);
      continue;
    }
    const rank = (value: string): number => ({ low: 1, medium: 2, high: 3 }[value] ?? 0);
    if (rank(candidate.confidence) > rank(existing.confidence)) {
      seen.set(key, candidate);
    }
  }
  return {
    ...report,
    candidates: [...seen.values()],
  };
}

function heuristicTriage(report: ScanReport): TriagedFinding[] {
  return report.candidates.map((candidate) => ({
    candidate_id: candidate.id,
    decision: candidate.public_case_match ? "public_case_reproducible" : "needs_human_review",
    confidence: candidate.confidence,
    severity: candidate.severity,
    rationale: candidate.public_case_match
      ? "Candidate maps to a checked-in public case and should be validated by the verifier workflow."
      : "Static evidence is present but a human reviewer should confirm impact and reproducibility.",
    normalized_cwe_tags: candidate.cwe_tags,
    public_case_id: candidate.public_case_match,
    related_paths: candidate.evidence.map((item) => item.path),
  }));
}

async function persistTriagedReport(report: ScanReport): Promise<void> {
  const jsonPath = report.report_paths?.json;
  const markdownPath = report.report_paths?.markdown;
  if (!jsonPath || !markdownPath) {
    return;
  }
  const focusPaths = report.request.focus_paths ?? [];
  const triagedFindings = report.triaged_findings ?? [];
  const scanFailures = report.scan_failures ?? [];
  const serialized = JSON.stringify(report, null, 2) + "\n";
  await writeFile(jsonPath, serialized, "utf-8");
  const markdown = [
    `# Security Harness Report: ${report.run_id}`,
    "",
    "## Summary",
    "",
    `- Mode: \`${report.request.mode}\``,
    `- Candidates: \`${report.candidates.length}\``,
    `- Triaged findings: \`${triagedFindings.length}\``,
    `- Roadrunner failures: \`${scanFailures.length}\``,
    "- No exploit content generated.",
    "",
    focusPaths.length > 0 ? "## Focus Paths" : "",
    focusPaths.length > 0 ? "" : "",
    ...focusPaths.map((focusPath) => `- \`${focusPath}\``),
    focusPaths.length > 0 ? "" : "",
    "## Triage",
    "",
    ...triagedFindings.map(
      (finding) =>
        `- \`${finding.candidate_id}\` -> \`${finding.decision}\` (${finding.severity}/${finding.confidence}): ${finding.rationale}`,
    ),
    "",
    scanFailures.length > 0 ? "## Roadrunner Failures" : "",
    scanFailures.length > 0 ? "" : "",
    ...scanFailures.map(
      (failure) =>
        `- \`${String(failure.path ?? "unknown")}\` via \`${String(failure.stage ?? "unknown")}\`: ${String(failure.error ?? "unknown error")}`,
    ),
    "",
  ].join("\n");
  await writeFile(markdownPath, `${markdown}\n`, "utf-8");
}

function normalizeReport(report: ScanReport): ScanReport {
  return {
    ...report,
    request: {
      ...report.request,
      focus_paths: report.request?.focus_paths ?? [],
    },
    candidates: report.candidates ?? [],
    triaged_findings: report.triaged_findings ?? [],
    scan_failures: report.scan_failures ?? [],
    suppressed_items: report.suppressed_items ?? [],
    timings: report.timings ?? {},
    token_usage: report.token_usage ?? {},
  };
}

async function pathExists(candidate: string): Promise<boolean> {
  try {
    await access(candidate);
    return true;
  } catch {
    return false;
  }
}

export async function resolveReportPath(reportRef: string): Promise<string> {
  const trimmed = reportRef.trim();
  if (trimmed.length === 0) {
    throw new Error("report_json_path cannot be empty");
  }
  const candidates = new Set<string>();
  if (path.isAbsolute(trimmed)) {
    candidates.add(trimmed);
  } else {
    candidates.add(path.resolve(process.cwd(), trimmed));
    const reportName = trimmed.endsWith(".json") ? trimmed : `${trimmed}.json`;
    candidates.add(path.join(runtimeRoot(), "reports", reportName));
    if (trimmed.endsWith(".json")) {
      candidates.add(path.join(runtimeRoot(), "reports", path.basename(trimmed)));
    }
  }
  for (const candidate of candidates) {
    if (await pathExists(candidate)) {
      return candidate;
    }
  }
  throw new Error(
    `Could not find report '${reportRef}'. Try an absolute path or a run id like 'scan-abc123'.`,
  );
}

export async function loadReport(reportJsonPath: string): Promise<ScanReport> {
  const resolvedPath = await resolveReportPath(reportJsonPath);
  return normalizeReport(JSON.parse(await readFile(resolvedPath, "utf-8")) as ScanReport);
}

export async function triageFindings(report: ScanReport): Promise<ScanReport> {
  const deduped = dedupeCandidates(report);
  if (deduped.candidates.length === 0 && deduped.scan_failures.length === 0) {
    return deduped;
  }
  const systemPrompt =
    "You are Will E Coyote, the defensive triage model for a source-code security harness. " +
    "You consume Roadrunner findings and convert them into maintainer-grade decisions. " +
    "Return JSON only with triaged_findings. Allowed decisions are dismissed, needs_human_review, and public_case_reproducible. " +
    "For each triaged finding include candidate_id, decision, confidence, severity, rationale, normalized_cwe_tags, related_paths, and optional public_case_id. " +
    "Dismiss weak or duplicate claims. Escalate only when the evidence supports it. " +
    "Do not generate exploit steps, payloads, shellcode, or zero-day disclosure detail.";
  const userPrompt = JSON.stringify(
    {
      request: deduped.request,
      candidates: deduped.candidates,
      scan_failures: deduped.scan_failures,
      instruction:
        "Normalize each candidate to CWE-style tags, dedupe by root cause, assign a decision, confidence, severity, related paths, and a short rationale. " +
        "If Roadrunner failed for a file, do not invent a vulnerability for that file solely from the failure.",
    },
    null,
    2,
  );
  let triaged: TriagedFinding[];
  try {
    const payload = await chatCompletionJson<{ triaged_findings?: TriagedFinding[] }>({
      endpoint: COYOTE_ENDPOINT,
      model: COYOTE_MODEL,
      systemPrompt,
      userPrompt,
    });
    triaged = payload.triaged_findings ?? heuristicTriage(deduped);
  } catch {
    triaged = heuristicTriage(deduped);
  }
  const updated: ScanReport = {
    ...deduped,
    triaged_findings: triaged,
  };
  await persistTriagedReport(updated);
  return updated;
}
