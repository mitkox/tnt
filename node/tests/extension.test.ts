import { describe, it } from "node:test";
import assert from "node:assert/strict";

// We can only test exported items. The extension default export is a function.
// Verify it can be imported without crashing.
describe("extension module", () => {
  it("exports a function as default", async () => {
    const mod = await import("../src/extension.js");
    assert.strictEqual(typeof mod.default, "function");
  });
});
