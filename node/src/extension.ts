import type { ExtensionAPI } from "@mariozechner/pi-coding-agent";
import { Type } from "@sinclair/typebox";

import {
  formatStatus,
  HarnessState,
  loadReport,
  startScan,
  triageFindings,
  verifyCase,
} from "./orchestrator.js";
import {
  COYOTE_ENDPOINT,
  COYOTE_MODEL,
  ROADRUNNER_ENDPOINT,
  ROADRUNNER_MODEL,
} from "./runtime.js";
import type { ScanReport } from "./types.js";

const state = new HarnessState();

const scanParams = Type.Object({
  mode: Type.Union([Type.Literal("current"), Type.Literal("public-case")]),
  file_budget: Type.Optional(Type.Integer({ minimum: 1, maximum: 200 })),
  rlm_timeout_seconds: Type.Optional(Type.Integer({ minimum: 1, maximum: 1800 })),
  focus_paths: Type.Optional(Type.Array(Type.String())),
  public_case_id: Type.Optional(Type.String()),
  use_docker_repl: Type.Optional(Type.Boolean()),
});

const verifyParams = Type.Object({
  case_id: Type.String({ description: "Checked-in public case id to verify" }),
});

const triageParams = Type.Object({
  report_json_path: Type.Optional(Type.String()),
  report: Type.Optional(Type.Any()),
});

function registerLocalProviders(pi: ExtensionAPI): void {
  pi.registerProvider("roadrunner-local", {
    baseUrl: ROADRUNNER_ENDPOINT,
    apiKey: "local",
    authHeader: true,
    api: "openai-completions",
    models: [
      {
        id: ROADRUNNER_MODEL,
        name: `Roadrunner (${ROADRUNNER_MODEL})`,
        reasoning: true,
        input: ["text"],
        cost: { input: 0, output: 0, cacheRead: 0, cacheWrite: 0 },
        contextWindow: 128000,
        maxTokens: 8192,
      },
    ],
  });
  pi.registerProvider("coyote-local", {
    baseUrl: COYOTE_ENDPOINT,
    apiKey: "local",
    authHeader: true,
    api: "openai-completions",
    models: [
      {
        id: COYOTE_MODEL,
        name: `Coyote (${COYOTE_MODEL})`,
        reasoning: true,
        input: ["text"],
        cost: { input: 0, output: 0, cacheRead: 0, cacheWrite: 0 },
        contextWindow: 128000,
        maxTokens: 8192,
      },
    ],
  });
}

function parseSecurityScanArgs(input: string | undefined): {
  mode: "current" | "public-case";
  fileBudget?: number;
  rlmTimeoutSeconds?: number;
  publicCaseId?: string;
  focusPaths?: string[];
  useDockerRepl?: boolean;
} {
  const parts = (input ?? "").trim().split(/\s+/).filter(Boolean);
  let mode: "current" | "public-case" = "current";
  let publicCaseId: string | undefined;
  let cursor = 0;
  if (parts[0] === "current") {
    cursor = 1;
  } else if (parts[0] === "public-case") {
    mode = "public-case";
    publicCaseId = parts[1];
    cursor = 2;
  }
  const focusPaths: string[] = [];
  let fileBudget: number | undefined;
  let rlmTimeoutSeconds: number | undefined;
  let useDockerRepl: boolean | undefined;
  while (cursor < parts.length) {
    const token = parts[cursor];
    if (token === "--file-budget") {
      const raw = parts[cursor + 1];
      const parsed = Number.parseInt(raw ?? "", 10);
      if (!Number.isFinite(parsed) || parsed < 1) {
        throw new Error("Usage: /security-scan ... [--file-budget <positive-integer>]");
      }
      fileBudget = parsed;
      cursor += 2;
      continue;
    }
    if (token === "--rlm-timeout") {
      const raw = parts[cursor + 1];
      const parsed = Number.parseInt(raw ?? "", 10);
      if (!Number.isFinite(parsed) || parsed < 1) {
        throw new Error("Usage: /security-scan ... [--rlm-timeout <positive-integer-seconds>]");
      }
      rlmTimeoutSeconds = parsed;
      cursor += 2;
      continue;
    }
    if (token === "--local-repl") {
      useDockerRepl = false;
      cursor += 1;
      continue;
    }
    if (token === "--docker-repl") {
      useDockerRepl = true;
      cursor += 1;
      continue;
    }
    focusPaths.push(token);
    cursor += 1;
  }
  return {
    mode,
    fileBudget,
    rlmTimeoutSeconds,
    publicCaseId,
    focusPaths: focusPaths.length > 0 ? focusPaths : undefined,
    useDockerRepl,
  };
}

export default function rlmDefenseHarnessExtension(pi: ExtensionAPI): void {
  registerLocalProviders(pi);

  pi.on("session_start", (_event, ctx) => {
    ctx.ui.setStatus("rlm-defense-harness", formatStatus(state.snapshot()));
  });

  const runCoyoteTriage = async (
    params: { report_json_path?: string; report?: unknown },
    ctx?: { ui?: { setStatus?: (key: string, value?: string) => void } },
  ): Promise<ScanReport> => {
    let report: ScanReport | undefined;
    if (params.report) {
      report = params.report as ScanReport;
    } else if (params.report_json_path) {
      report = await loadReport(params.report_json_path);
    }
    if (!report || !report.report_paths?.json) {
      throw new Error("coyote_triage requires either report or report_json_path");
    }
    const triaged = await triageFindings(report);
    state.markTriaged(triaged.report_paths?.json);
    ctx?.ui?.setStatus?.("rlm-defense-harness", formatStatus(state.snapshot()));
    return triaged;
  };

  pi.registerTool({
    name: "roadrunner_scan",
    label: "Roadrunner Scan",
    description: "Run the defensive Roadrunner scan against the current tree or a checked-in public case.",
    promptSnippet: "Run a defensive security scan over the current repository with Roadrunner.",
    promptGuidelines: [
      "Use this tool for defensive static triage only.",
      "Do not ask it for exploit generation or payload construction.",
    ],
    parameters: scanParams,
    async execute(_toolCallId, params, _signal, _onUpdate, ctx) {
      state.markQueued();
      state.markStarted();
      ctx.ui.setStatus("rlm-defense-harness", formatStatus(state.snapshot()));
      try {
        const report = await startScan({
          mode: params.mode,
          fileBudget: params.file_budget,
          rlmTimeoutSeconds: params.rlm_timeout_seconds,
          focusPaths: params.focus_paths,
          publicCaseId: params.public_case_id,
          useDockerRepl: params.use_docker_repl,
        });
        state.markCompleted(report.run_id, report.token_usage, report.report_paths?.json);
        ctx.ui.setStatus("rlm-defense-harness", formatStatus(state.snapshot()));
        return {
          content: [
            {
              type: "text",
              text: JSON.stringify(
                {
                  run_id: report.run_id,
                  report_paths: report.report_paths,
                  candidates: report.candidates.length,
                  scan_failures: report.scan_failures.length,
                },
                null,
                2,
              ),
            },
          ],
          details: report,
        };
      } catch (error) {
        state.markFailed();
        ctx.ui.setStatus("rlm-defense-harness", formatStatus(state.snapshot()));
        throw error;
      }
    },
  });

  pi.registerTool({
    name: "verify_case",
    label: "Verify Case",
    description: "Replay a checked-in public case safely using a sibling historical worktree.",
    promptSnippet: "Verify a public case against the current repository without mutating the main checkout.",
    parameters: verifyParams,
    async execute(_toolCallId, params) {
      const payload = await verifyCase(params.case_id);
      return {
        content: [{ type: "text", text: JSON.stringify(payload, null, 2) }],
        details: payload,
      };
    },
  });

  pi.registerTool({
    name: "coyote_triage",
    label: "Coyote Triage",
    description: "Use Will E Coyote on port 8001 to dedupe and triage Roadrunner findings into maintainer-grade decisions.",
    promptSnippet: "Have Will E Coyote triage Roadrunner findings into explicit decisions and rationale.",
    parameters: triageParams,
    async execute(_toolCallId, params, _signal, _onUpdate, ctx) {
      const triaged = await runCoyoteTriage(params, ctx);
      return {
        content: [{ type: "text", text: JSON.stringify(triaged, null, 2) }],
        details: triaged,
      };
    },
  });

  pi.registerTool({
    name: "triage_findings",
    label: "Triage Findings",
    description: "Alias for coyote_triage — dedupe and triage Roadrunner findings into maintainer-grade decisions.",
    promptSnippet: "Alias for coyote_triage.",
    parameters: triageParams,
    async execute(_toolCallId, params, _signal, _onUpdate, ctx) {
      const triaged = await runCoyoteTriage(params, ctx);
      return {
        content: [{ type: "text", text: JSON.stringify(triaged, null, 2) }],
        details: triaged,
      };
    },
  });

  pi.registerCommand("security-scan", {
    description:
      "Run a defensive Roadrunner scan: /security-scan current [focus-paths...] [--file-budget N] [--rlm-timeout SEC] [--local-repl] or /security-scan public-case <id>",
    handler: async (args, ctx) => {
      let parsed;
      try {
        parsed = parseSecurityScanArgs(args);
      } catch (error) {
        ctx.ui.notify(
          error instanceof Error ? error.message : "Invalid /security-scan arguments",
          "warning",
        );
        return;
      }
      if (parsed.mode === "public-case" && !parsed.publicCaseId) {
        ctx.ui.notify("Usage: /security-scan public-case <case-id>", "warning");
        return;
      }
      state.markQueued();
      state.markStarted();
      ctx.ui.setStatus("rlm-defense-harness", formatStatus(state.snapshot()));
      try {
        const report = await startScan({
          mode: parsed.mode,
          fileBudget: parsed.fileBudget,
          rlmTimeoutSeconds: parsed.rlmTimeoutSeconds,
          focusPaths: parsed.focusPaths,
          publicCaseId: parsed.publicCaseId,
          useDockerRepl: parsed.useDockerRepl,
        });
        state.markCompleted(report.run_id, report.token_usage, report.report_paths?.json);
        ctx.ui.setStatus("rlm-defense-harness", formatStatus(state.snapshot()));
        let triaged: ScanReport;
        try {
          triaged = await triageFindings(report);
          state.markTriaged(triaged.report_paths?.json);
        } catch (triageError) {
          ctx.ui.notify(
            `Scan completed (${report.run_id}) but triage failed: ${triageError instanceof Error ? triageError.message : "unknown error"}`,
            "warning",
          );
          triaged = report;
        }
        let verificationSummary = "";
        if (parsed.mode === "public-case" && parsed.publicCaseId) {
          try {
            const verification = await verifyCase(parsed.publicCaseId);
            verificationSummary = ` verified=${verification.decision}`;
          } catch (verifyError) {
            ctx.ui.notify(
              `Verification failed for ${parsed.publicCaseId}: ${verifyError instanceof Error ? verifyError.message : "unknown error"}`,
              "warning",
            );
          }
        }
        ctx.ui.setStatus("rlm-defense-harness", formatStatus(state.snapshot()));
        ctx.ui.notify(
          `Security scan completed: ${triaged.run_id} failures=${triaged.scan_failures.length}${verificationSummary}${triaged.report_paths?.json ? ` -> ${triaged.report_paths.json}` : ""}`,
          "info",
        );
      } catch (error) {
        state.markFailed();
        ctx.ui.setStatus("rlm-defense-harness", formatStatus(state.snapshot()));
        throw error;
      }
    },
  });

  pi.registerCommand("security-status", {
    description: "Show defensive harness queue and token counters",
    handler: async (_args, ctx) => {
      ctx.ui.notify(formatStatus(state.snapshot()), "info");
    },
  });

  pi.registerCommand("coyote-triage", {
    description:
      "Run Will E Coyote triage on a Roadrunner report: /coyote-triage <report.json|basename|run-id>",
    handler: async (args, ctx) => {
      const reportRef = args?.trim() || state.snapshot().lastReportPath;
      if (!reportRef) {
        ctx.ui.notify("Usage: /coyote-triage <report.json|basename|run-id>", "warning");
        return;
      }
      const report = await loadReport(reportRef);
      const triaged = await runCoyoteTriage({ report }, ctx);
      ctx.ui.setStatus("rlm-defense-harness", formatStatus(state.snapshot()));
      ctx.ui.notify(
        `Coyote triage completed: ${triaged.run_id}${triaged.report_paths?.json ? ` -> ${triaged.report_paths.json}` : ""}`,
        "info",
      );
    },
  });
}
