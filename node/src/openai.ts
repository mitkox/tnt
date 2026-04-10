import process from "node:process";
import { COYOTE_ENDPOINT, COYOTE_MODEL } from "./runtime.js";

const DEFAULT_TIMEOUT_MS = 60_000;

export async function chatCompletionJson<T>({
  endpoint = COYOTE_ENDPOINT,
  model = COYOTE_MODEL,
  systemPrompt,
  userPrompt,
  timeoutMs = DEFAULT_TIMEOUT_MS,
}: {
  endpoint?: string;
  model?: string;
  systemPrompt: string;
  userPrompt: string;
  timeoutMs?: number;
}): Promise<T> {
  const apiKey = process.env.OPENAI_API_KEY || "local";
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  let response: Response;
  try {
    response = await fetch(`${endpoint}/chat/completions`, {
      method: "POST",
      headers: {
        "content-type": "application/json",
        authorization: `Bearer ${apiKey}`,
      },
      body: JSON.stringify({
        model,
        temperature: 0,
        messages: [
          { role: "system", content: systemPrompt },
          { role: "user", content: userPrompt },
        ],
      }),
      signal: controller.signal,
    });
  } catch (error) {
    clearTimeout(timer);
    if (error instanceof DOMException && error.name === "AbortError") {
      throw new Error(`chat completion timed out after ${timeoutMs}ms`);
    }
    throw error;
  } finally {
    clearTimeout(timer);
  }
  if (!response.ok) {
    throw new Error(`chat completion failed: ${response.status} ${response.statusText}`);
  }
  const payload = (await response.json()) as {
    choices?: Array<{ message?: { content?: string } }>;
  };
  const text = payload.choices?.[0]?.message?.content ?? "";
  const start = text.indexOf("{");
  const end = text.lastIndexOf("}");
  if (start === -1 || end === -1 || end < start) {
    throw new Error("model response did not contain a JSON object");
  }
  return JSON.parse(text.slice(start, end + 1)) as T;
}
