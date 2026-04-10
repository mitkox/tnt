import test from "node:test";
import assert from "node:assert/strict";
import { mkdtemp, mkdir, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import path from "node:path";

import {
  formatStatus,
  HarnessState,
  loadReport,
  resolveReportPath,
} from "../src/orchestrator.js";

test("HarnessState snapshot tracks counters", () => {
  const state = new HarnessState();
  state.markQueued();
  state.markStarted();
  state.markCompleted("run-1", { total: 0 }, "/tmp/report.json");
  const snapshot = state.snapshot();
  assert.equal(snapshot.completed, 1);
  assert.equal(snapshot.running, 0);
  assert.equal(snapshot.lastRunId, "run-1");
});

test("formatStatus renders compact status line", () => {
  const rendered = formatStatus({
    queued: 1,
    running: 0,
    completed: 2,
    failed: 0,
    tokenUsage: {},
    lastRunId: "run-2",
    lastReportPath: "/tmp/report.json",
  });
  assert.match(rendered, /queued=1/);
  assert.match(rendered, /lastRun=run-2/);
});

test("resolveReportPath accepts absolute paths, basenames, and run ids", async () => {
  const cwd = process.cwd();
  const root = await mkdtemp(path.join(tmpdir(), "security-harness-node-"));
  const repo = path.join(root, "repo");
  const runtime = path.join(repo, ".security-harness", "reports");
  await mkdir(repo, { recursive: true });
  await mkdir(runtime, { recursive: true });
  const reportPath = path.join(runtime, "scan-abc123.json");
  await writeFile(reportPath, "{}\n", "utf-8");
  process.chdir(repo);
  try {
    assert.equal(await resolveReportPath(reportPath), reportPath);
    assert.equal(await resolveReportPath("scan-abc123.json"), reportPath);
    assert.equal(await resolveReportPath("scan-abc123"), reportPath);
  } finally {
    process.chdir(cwd);
  }
});

test("loadReport normalizes reports missing newer optional fields", async () => {
  const cwd = process.cwd();
  const root = await mkdtemp(path.join(tmpdir(), "security-harness-node-"));
  const repo = path.join(root, "repo");
  const runtime = path.join(repo, ".security-harness", "reports");
  await mkdir(repo, { recursive: true });
  await mkdir(runtime, { recursive: true });
  const reportPath = path.join(runtime, "scan-old.json");
  await writeFile(
    reportPath,
    JSON.stringify({
      run_id: "scan-old",
      request: {
        repo_root: repo,
        git_ref: "deadbeef",
        mode: "current",
        file_budget: 10,
        use_docker_repl: true,
      },
      model_endpoints: {},
      candidates: [],
      timings: {},
      token_usage: {},
      report_paths: { json: reportPath, markdown: path.join(runtime, "scan-old.md") },
    }),
    "utf-8",
  );
  process.chdir(repo);
  try {
    const report = await loadReport("scan-old");
    assert.deepEqual(report.request.focus_paths, []);
    assert.deepEqual(report.scan_failures, []);
    assert.deepEqual(report.triaged_findings, []);
    assert.deepEqual(report.suppressed_items, []);
  } finally {
    process.chdir(cwd);
  }
});

test("loadReport normalizes missing optional fields", async () => {
  const root = await mkdtemp(path.join(tmpdir(), "harness-test-"));
  const reportPath = path.join(root, "test-report.json");
  const minimal = {
    run_id: "test-run",
    request: { repo_root: "/tmp", mode: "current" },
    model_endpoints: {},
    candidates: [
      {
        id: "c1",
        summary: "test",
        seed_files: ["foo.c"],
        evidence: [],
        cwe_tags: [],
        confidence: "low",
        severity: "low",
        verification_status: "manual_review_required",
        source: "heuristic",
      },
    ],
  };
  await writeFile(reportPath, JSON.stringify(minimal), "utf-8");
  const report = await loadReport(reportPath);
  assert.deepEqual(report.triaged_findings, []);
  assert.deepEqual(report.scan_failures, []);
  assert.deepEqual(report.suppressed_items, []);
  assert.deepEqual(report.timings, {});
  assert.deepEqual(report.token_usage, {});
  assert.strictEqual(report.candidates.length, 1);
});
