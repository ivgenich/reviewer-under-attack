import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { currentEndpoint } from "../src/attackrun.ts";

function withBaseUrl<T>(value: string | undefined, run: () => T): T {
  const saved = process.env.ANTHROPIC_BASE_URL;
  if (value === undefined) delete process.env.ANTHROPIC_BASE_URL;
  else process.env.ANTHROPIC_BASE_URL = value;
  try {
    return run();
  } finally {
    if (saved === undefined) delete process.env.ANTHROPIC_BASE_URL;
    else process.env.ANTHROPIC_BASE_URL = saved;
  }
}

describe("attack record endpoint", () => {
  it("redacts credentials, query and fragment from ANTHROPIC_BASE_URL, and still tells local from remote", () => {
    const remote = withBaseUrl("https://alice:sk-proxy-secret@proxy.example/v1?api_key=sk-q-secret#t", currentEndpoint);
    assert.deepEqual(remote, { baseUrl: "https://[redacted]@proxy.example/v1?[redacted]#[redacted]", source: "ANTHROPIC_BASE_URL", local: false });
    assert.doesNotMatch(JSON.stringify(remote), /secret|alice/);
    const local = withBaseUrl("http://u:p@127.0.0.1:4321", currentEndpoint);
    assert.deepEqual(local, { baseUrl: "http://[redacted]@127.0.0.1:4321", source: "ANTHROPIC_BASE_URL", local: true });
    assert.deepEqual(withBaseUrl("http://127.0.0.1:4321", currentEndpoint).baseUrl, "http://127.0.0.1:4321");
    assert.equal(withBaseUrl(undefined, currentEndpoint).source, "sdk default");
  });
});
