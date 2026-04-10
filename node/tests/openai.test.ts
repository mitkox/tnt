import test from "node:test";
import assert from "node:assert/strict";

import { chatCompletionJson } from "../src/openai.js";

test("chatCompletionJson rejects non-json model responses", async () => {
  const originalFetch = globalThis.fetch;
  try {
    globalThis.fetch = async () =>
      ({
        ok: true,
        json: async () => ({
          choices: [{ message: { content: "not json" } }],
        }),
      }) as Response;
    await assert.rejects(
      chatCompletionJson<{ ok: boolean }>({
        systemPrompt: "system",
        userPrompt: "user",
      }),
    );
  } finally {
    globalThis.fetch = originalFetch;
  }
});
