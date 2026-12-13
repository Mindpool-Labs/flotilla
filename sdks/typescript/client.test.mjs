import test from "node:test";
import assert from "node:assert/strict";
import { FlotillaPrivateClient } from "./index.ts";

const chat = { model: "test", messages: [{ role: "user", content: "private" }] };
const proxy = { proxyURL: "http://127.0.0.1:8787/v1", apiKey: "token" };

test("proxy checks loopback and sends the bearer token", async t => {
  assert.throws(() => new FlotillaPrivateClient({ ...proxy, proxyURL: "http://evil.test" }));
  t.mock.method(globalThis, "fetch", async (url, init) => {
    assert.equal(url, "http://127.0.0.1:8787/v1/chat/completions");
    assert.equal(init.headers.Authorization, "Bearer token");
    assert.equal(init.redirect, "error");
    return Response.json({ choices: [] });
  });
  assert.deepEqual(await new FlotillaPrivateClient(proxy).chat.completions.create(chat), { choices: [] });
});

test("proxy EOF without DONE fails", async t => {
  t.mock.method(globalThis, "fetch", async () => new Response('data: {"choices":[]}\n\n'));
  const stream = await new FlotillaPrivateClient(proxy).chat.completions.create({ ...chat, stream: true });
  await stream.next();
  await assert.rejects(stream.next(), /TruncatedStream/);
});

for (const last of [true, false]) test("local binding authenticates terminal flag " + last, async t => {
  const wasm = {
    verify_provider_attestation_json(s) { return JSON.stringify({ verified: JSON.parse(s).provider.valid }); },
    seal_request_v3_json(s) {
      const input = JSON.parse(s);
      assert.equal(input.provider.valid, true);
      assert.equal(input.require_post_quantum, true);
      return JSON.stringify({ job_id: "random", sealed_request: {} });
    },
    open_chunk_v3_json(s) {
      assert.equal(JSON.parse(s).job_id, "random");
      return JSON.stringify({ last, delta: "ok", finish_reason: "stop" });
    }
  };
  t.mock.method(globalThis, "fetch", async (_, init) => {
    if (!init.body) return Response.json({ data: [{ valid: false }, { valid: true }] });
    assert(!init.body.includes("private"));
    return new Response('data: {"object":"flotilla.sealed.chunk"}\r\n\r\ndata: [DONE]\n\n');
  });
  const client = new FlotillaPrivateClient({ baseURL: "https://example.org", wasm, policy: {}, apiKey: "key" });
  const result = client.chat.completions.create(chat);
  if (last) assert.equal((await result).choices[0].message.content, "ok");
  else await assert.rejects(result, /TruncatedStream/);
});

test("remote HTTP and oversized complete SSE lines fail closed", async t => {
  assert.throws(() => new FlotillaPrivateClient({
    apiKey: "secret", baseURL: "http://remote.test", policy: {}, wasm: {}
  }), /require HTTPS/);
  t.mock.method(globalThis, "fetch", async () => new Response("x".repeat(131073) + "\n"));
  const stream = await new FlotillaPrivateClient(proxy).chat.completions.create({ ...chat, stream: true });
  await assert.rejects(stream.next(), /oversized event/);
});
