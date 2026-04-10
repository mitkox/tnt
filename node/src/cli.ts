import process from "node:process";

import { loadReport, resolveReportPath, triageFindings } from "./orchestrator.js";

interface ParsedArgs {
  command?: string;
  report?: string;
  json: boolean;
}

function usage(): string {
  return [
    "Usage:",
    "  npm run -s cli -- triage-report --report <report.json|basename|run-id> [--json]",
    "  npm run -s cli -- resolve-report --report <report.json|basename|run-id>",
  ].join("\n");
}

function parseArgs(argv: string[]): ParsedArgs {
  const parsed: ParsedArgs = { json: false };
  if (argv.length > 0) {
    parsed.command = argv[0];
  }
  for (let index = 1; index < argv.length; index += 1) {
    const token = argv[index];
    if (token === "--report") {
      parsed.report = argv[index + 1];
      index += 1;
      continue;
    }
    if (token === "--json") {
      parsed.json = true;
      continue;
    }
    throw new Error(`Unknown argument: ${token}`);
  }
  return parsed;
}

async function run(): Promise<void> {
  const args = parseArgs(process.argv.slice(2));
  if (!args.command || !args.report) {
    throw new Error(usage());
  }
  if (args.command === "resolve-report") {
    const resolvedPath = await resolveReportPath(args.report);
    console.log(resolvedPath);
    return;
  }
  if (args.command === "triage-report") {
    const resolvedPath = await resolveReportPath(args.report);
    const triaged = await triageFindings(await loadReport(resolvedPath));
    const summary = {
      run_id: triaged.run_id,
      report_path: triaged.report_paths?.json ?? resolvedPath,
      triaged_findings: triaged.triaged_findings.length,
      scan_failures: triaged.scan_failures.length,
    };
    if (args.json) {
      console.log(JSON.stringify(summary, null, 2));
    } else {
      console.log(
        `triage-report run_id=${summary.run_id} triaged_findings=${summary.triaged_findings} scan_failures=${summary.scan_failures} report=${summary.report_path}`,
      );
    }
    return;
  }
  throw new Error(usage());
}

void run().catch((error: unknown) => {
  const message = error instanceof Error ? error.message : String(error);
  console.error(message);
  process.exit(1);
});
