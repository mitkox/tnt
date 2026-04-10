import { execFile } from "node:child_process";
import { promisify } from "node:util";
import { fileURLToPath } from "node:url";
import path from "node:path";
import process from "node:process";

const execFileAsync = promisify(execFile);

const SOURCE_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../..");

export const ROADRUNNER_ENDPOINT =
  process.env.ROADRUNNER_ENDPOINT ?? "http://127.0.0.1:8000/v1";
export const COYOTE_ENDPOINT = process.env.COYOTE_ENDPOINT ?? "http://127.0.0.1:8001/v1";
export const ROADRUNNER_MODEL =
  process.env.ROADRUNNER_MODEL ?? "Qwen3.5-27B";
export const COYOTE_MODEL = process.env.COYOTE_MODEL ?? "GLM-5.1";

export function repoRoot(): string {
  return process.cwd();
}

export function harnessRoot(): string {
  return SOURCE_ROOT;
}

export function pythonProjectDir(): string {
  return path.join(harnessRoot(), "python");
}

export function runtimeRoot(): string {
  return process.env.HARNESS_RUNTIME_ROOT ?? path.join(repoRoot(), ".security-harness");
}

export async function runPythonHarness(args: string[]): Promise<string> {
  const { stdout, stderr } = await execFileAsync(
    "uv",
    ["run", "--directory", pythonProjectDir(), "security-harness", ...args],
    {
      cwd: repoRoot(),
      maxBuffer: 16 * 1024 * 1024,
    },
  );
  if (stderr.trim().length > 0) {
    // keep stderr attached to error paths rather than spamming success output
  }
  return stdout;
}

export function parseJson<T>(text: string): T {
  return JSON.parse(text) as T;
}
