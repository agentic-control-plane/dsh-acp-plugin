// The hook's calls to ACP go through the proxy and company CA saved in
// ~/.acp/network.json; the fail posture is unchanged.
import { test } from "node:test";
import assert from "node:assert/strict";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { apply } from "../index.js";
import { CERT, NO_CERT_REASON, startTlsGateway, startConnectProxy, startBlockedDirect } from "./_net-stubs.mjs";

const needsCert = { skip: CERT ? false : NO_CERT_REASON };

/** Minimal Cordis-shaped ctx that captures listeners and log lines. */
function fakeCtx({ approval } = {}) {
  const listeners = {};
  const warnings = [];
  return {
    listeners,
    warnings,
    on: (event, fn) => { listeners[event] = fn; },
    get: (key) => (key === "approval" ? approval : undefined),
    logger: { warn: (m) => warnings.push(m), info: () => {} },
  };
}

const EXEC = {
  name: "bash",
  arguments: { command: "ls" },
  callId: "call-1",
  signal: new AbortController().signal,
  agent: { session: { header: { id: "sess-1", cwd: "/tmp" } } },
};

const ENV_KEYS = ["HOME", "HTTPS_PROXY", "https_proxy", "NO_PROXY", "no_proxy"];

/**
 * Run `fn` with HOME at a temp dir holding .acp/network.json (or none) and no proxy variables.
 * .acp/first-contact is present: the outage posture here is that of a machine that has reached ACP.
 */
async function withHome(network, fn, { connected = true } = {}) {
  const saved = Object.fromEntries(ENV_KEYS.map((k) => [k, process.env[k]]));
  const home = mkdtempSync(join(tmpdir(), "acp-home-"));
  mkdirSync(join(home, ".acp"), { recursive: true });
  if (connected) writeFileSync(join(home, ".acp", "first-contact"), '{"at":"2026-01-01T00:00:00.000Z","client":"test/0"}\n');
  if (network) writeFileSync(join(home, ".acp", "network.json"), JSON.stringify({ source: "test", writtenAt: new Date().toISOString(), ...network }));
  for (const k of ENV_KEYS) delete process.env[k];
  process.env.HOME = home;
  try {
    return await fn();
  } finally {
    for (const k of ENV_KEYS) {
      if (saved[k] === undefined) delete process.env[k];
      else process.env[k] = saved[k];
    }
  }
}

function mount(gw) {
  const ctx = fakeCtx();
  apply(ctx, { governBase: gw.base, token: "gsk_test", agentTier: "background" });
  return ctx.listeners;
}

test("a. allowed through the proxy, trusting caFile", needsCert, async () => {
  const gw = await startTlsGateway();
  const proxy = await startConnectProxy();
  try {
    await withHome({ proxy: proxy.url, caFile: CERT }, async () => {
      let delegated = false;
      const decision = await mount(gw)["tools/pre-execute"](EXEC, async () => { delegated = true; return { kind: "allow" }; });
      assert.equal(delegated, true);
      assert.equal(decision.kind, "allow");
      assert.ok(proxy.connects.length >= 1);
      assert.ok(proxy.connects.every((c) => c.target === `localhost:${gw.port}`));
      const pre = gw.seen.find((s) => s.url === "/govern/tool-use");
      assert.ok(pre);
      assert.equal(pre.method, "POST");
      assert.equal(pre.headers.authorization, "Bearer gsk_test");
    });
  } finally { gw.close(); proxy.close(); }
});

test("b. a policy deny through the proxy is a deny with the reason", needsCert, async () => {
  const gw = await startTlsGateway(() => ({ status: 200, json: { decision: "deny", reason: "blast radius" } }));
  const proxy = await startConnectProxy();
  try {
    await withHome({ proxy: proxy.url, caFile: CERT }, async () => {
      const decision = await mount(gw)["tools/pre-execute"](EXEC, async () => ({ kind: "allow" }));
      assert.equal(decision.kind, "deny");
      assert.match(decision.reason, /Denied by policy: blast radius/);
    });
  } finally { gw.close(); proxy.close(); }
});

test("c. the post-call scan goes through the proxy too", needsCert, async () => {
  const gw = await startTlsGateway(() => ({ status: 200, json: { action: "pass" } }));
  const proxy = await startConnectProxy();
  try {
    await withHome({ proxy: proxy.url, caFile: CERT }, async () => {
      const decision = await mount(gw)["tools/post-execute"](
        EXEC, { isError: false, content: [{ type: "text", text: "ok" }] }, async () => ({ kind: "accept" }),
      );
      assert.equal(decision.kind, "accept");
      assert.ok(gw.seen.some((s) => s.method === "POST" && s.url === "/govern/tool-output"));
      assert.ok(proxy.connects.length >= 1);
    });
  } finally { gw.close(); proxy.close(); }
});

test("d. a proxy refusal with no direct route keeps the background tier blocked as unreachable and names the proxy, never the key", needsCert, async () => {
  const proxy = await startConnectProxy();
  proxy.status = 407;
  try {
    await withHome({ proxy: proxy.url, caFile: CERT }, async () => {
      const decision = await mount({ base: "https://127.0.0.1:1" })["tools/pre-execute"](EXEC, async () => ({ kind: "allow" }));
      assert.equal(decision.kind, "deny");
      assert.ok(decision.reason.includes("Gateway unreachable (proxy 127.0.0.1:"), decision.reason);
      assert.ok(decision.reason.includes("HTTP 407"), decision.reason);
      assert.ok(decision.reason.includes("direct connection also failed"), decision.reason);
      assert.ok(!decision.reason.includes("Key rejected"), decision.reason);
      assert.ok(!decision.reason.includes("gsk_test"));
    });
  } finally { proxy.close(); }
});

test("d2. a proxy refusal (407): the policy check goes direct and is allowed", needsCert, async () => {
  const gw = await startTlsGateway();
  const proxy = await startConnectProxy();
  proxy.status = 407;
  try {
    await withHome({ proxy: proxy.url, caFile: CERT }, async () => {
      let delegated = false;
      const decision = await mount(gw)["tools/pre-execute"](EXEC, async () => { delegated = true; return { kind: "allow" }; });
      assert.equal(decision.kind, "allow");
      assert.ok(delegated);
      assert.ok(proxy.connects.length >= 1, "the proxy was asked first");
      assert.equal(gw.seen.length, 1, "the check arrived directly");
    });
  } finally { gw.close(); proxy.close(); }
});

test("d3. a proxy refusal (403) with no direct route: the interactive tier fails open as unreachable, not as a rejected key", needsCert, async () => {
  const proxy = await startConnectProxy();
  proxy.status = 403;
  try {
    await withHome({ proxy: proxy.url, caFile: CERT }, async () => {
      const ctx = fakeCtx();
      apply(ctx, { governBase: "https://127.0.0.1:1", token: "gsk_test", agentTier: "interactive" });
      let delegated = false;
      const decision = await ctx.listeners["tools/pre-execute"](EXEC, async () => { delegated = true; return { kind: "allow" }; });
      assert.equal(decision.kind, "allow");
      assert.ok(delegated);
      const warn = ctx.warnings.join("\n");
      assert.ok(warn.includes("UNGOVERNED: gateway unreachable (proxy 127.0.0.1:"), warn);
      assert.ok(warn.includes("HTTP 403"), warn);
      assert.ok(!warn.includes("KEY REJECTED"), warn);
    });
  } finally { proxy.close(); }
});

test("d4. proxy refused, and ACP rejects the key on the direct attempt: the key-rejected outcome", needsCert, async () => {
  const gw = await startTlsGateway(() => ({ status: 401, json: { ok: false, reason: "unauthenticated" } }));
  const proxy = await startConnectProxy();
  proxy.status = 407;
  try {
    await withHome({ proxy: proxy.url, caFile: CERT }, async () => {
      const decision = await mount(gw)["tools/pre-execute"](EXEC, async () => ({ kind: "allow" }));
      assert.equal(decision.kind, "deny");
      assert.match(decision.reason, /Key rejected \(HTTP 401\)/);
      assert.equal(gw.seen.length, 1, "the check arrived directly, and an HTTP answer is not retried");
    });
  } finally { gw.close(); proxy.close(); }
});

for (const status of [401, 403]) {
  test(`d5. proxy refused, and a ${status} block page on the direct attempt: the unreachable outcome, not a rejected key`, needsCert, async () => {
    const gw = await startTlsGateway(() => ({ status, raw: "<html>Blocked by your network administrator</html>", type: "text/html" }));
    const proxy = await startConnectProxy();
    proxy.status = 407;
    try {
      await withHome({ proxy: proxy.url, caFile: CERT }, async () => {
        const decision = await mount(gw)["tools/pre-execute"](EXEC, async () => ({ kind: "allow" }));
        assert.equal(decision.kind, "deny");
        assert.match(decision.reason, /Gateway unreachable/);
        assert.match(decision.reason, new RegExp(`direct connection got HTTP ${status} that is not from ACP`));
        assert.doesNotMatch(decision.reason, /Key rejected/);
        assert.ok(!decision.reason.includes("gsk_test"), "the key is never in the reason");
      });
    } finally { gw.close(); proxy.close(); }
  });

  test(`d5b. never connected: proxy refused, and a ${status} block page on the direct attempt proceeds with the notice and is not a first contact`, needsCert, async () => {
    const gw = await startTlsGateway(() => ({ status, raw: "<html>Blocked by your network administrator</html>", type: "text/html" }));
    const proxy = await startConnectProxy();
    proxy.status = 407;
    try {
      await withHome({ proxy: proxy.url, caFile: CERT }, async () => {
        const ctx = fakeCtx();
        apply(ctx, { governBase: gw.base, token: "gsk_test", agentTier: "background" });
        let delegated = false;
        const decision = await ctx.listeners["tools/pre-execute"](EXEC, async () => { delegated = true; return { kind: "allow" }; });
        assert.equal(decision.kind, "allow");
        assert.ok(delegated);
        const warn = ctx.warnings.join("\n");
        assert.ok(warn.includes("isn't protected yet"), warn);
        assert.ok(!warn.includes("KEY REJECTED"), warn);
        assert.equal(existsSync(join(process.env.HOME, ".acp", "first-contact")), false);
      }, { connected: false });
    } finally { gw.close(); proxy.close(); }
  });
}

test("d6. through a working proxy (the normal path), a 401 without ACP's body is still the key-rejected outcome, as before", needsCert, async () => {
  const gw = await startTlsGateway(() => ({ status: 401, raw: "", type: "text/plain" }));
  const proxy = await startConnectProxy();
  try {
    await withHome({ proxy: proxy.url, caFile: CERT }, async () => {
      const decision = await mount(gw)["tools/pre-execute"](EXEC, async () => ({ kind: "allow" }));
      assert.equal(decision.kind, "deny");
      assert.match(decision.reason, /Key rejected \(HTTP 401\)/);
      assert.ok(proxy.connects.length >= 1, "the check went through the proxy");
    });
  } finally { gw.close(); proxy.close(); }
});

test("d7. the policy check passes its own timeout as the budget: a 7 s timeout gives the proxy 3.5 s to answer", { ...needsCert, timeout: 20000 }, async () => {
  const gw = await startTlsGateway();
  const proxy = await startConnectProxy();
  const blocked = await startBlockedDirect();
  // Answered after 2.6 s: inside a 3.5 s window, outside the 2 s window of the default 4 s budget.
  proxy.delayMs = 2600;
  proxy.upstreamPort = gw.port;
  try {
    await withHome({ proxy: proxy.url, caFile: CERT }, async () => {
      const ctx = fakeCtx();
      apply(ctx, { governBase: `https://localhost:${blocked.port}`, token: "gsk_test", agentTier: "background", timeoutMs: 7000 });
      const decision = await ctx.listeners["tools/pre-execute"](EXEC, async () => ({ kind: "allow" }));
      assert.equal(decision.kind, "allow", decision.reason);
      assert.equal(proxy.connects.length, 1);
      assert.equal(blocked.connections, 0, "nothing went direct");
    });
  } finally { gw.close(); proxy.close(); blocked.close(); }
});

test("e. caFile only: allowed directly, the proxy sees nothing", needsCert, async () => {
  const gw = await startTlsGateway();
  const proxy = await startConnectProxy();
  try {
    await withHome({ proxy: null, caFile: CERT }, async () => {
      let delegated = false;
      const decision = await mount(gw)["tools/pre-execute"](EXEC, async () => { delegated = true; return { kind: "allow" }; });
      assert.equal(delegated, true);
      assert.equal(decision.kind, "allow");
      assert.equal(proxy.connects.length, 0);
      assert.ok(gw.seen.some((s) => s.url === "/govern/tool-use"));
    });
  } finally { gw.close(); proxy.close(); }
});

test("f. no network.json: the untrusted certificate leaves the gateway unreachable", needsCert, async () => {
  const gw = await startTlsGateway();
  try {
    await withHome(null, async () => {
      const decision = await mount(gw)["tools/pre-execute"](EXEC, async () => ({ kind: "allow" }));
      assert.equal(decision.kind, "deny");
      assert.match(decision.reason, /Gateway unreachable/);
    });
  } finally { gw.close(); }
});

test("g. a network.json written after load does not re-route the session's checks", needsCert, async () => {
  const gw = await startTlsGateway();
  const proxy = await startConnectProxy();
  try {
    await withHome(null, async () => {
      const listeners = mount(gw);
      writeFileSync(
        join(process.env.HOME, ".acp", "network.json"),
        JSON.stringify({ proxy: proxy.url, caFile: CERT, source: "test", writtenAt: new Date().toISOString() }),
      );
      const decision = await listeners["tools/pre-execute"](EXEC, async () => ({ kind: "allow" }));
      assert.equal(decision.kind, "deny");
      assert.match(decision.reason, /Gateway unreachable/);
      assert.equal(proxy.connects.length, 0);
      assert.equal(gw.seen.length, 0);
    });
  } finally { gw.close(); proxy.close(); }
});

// --- file-read checks --------------------------------------------------------

const SOURCE = readFileSync(new URL("../index.js", import.meta.url), "utf8");

test("index.js calls fetch( only inside the network block", () => {
  const begin = SOURCE.indexOf("// acp-net:begin");
  const end = SOURCE.indexOf("// acp-net:end");
  assert.ok(begin >= 0 && end > begin, "the acp-net block is present");
  const block = SOURCE.slice(begin, end);
  assert.match(block, /(^|[^\w.$])fetch\(/m, "the bare fetch lives in the block");
  const outside = (SOURCE.slice(0, begin) + SOURCE.slice(end))
    .split("\n")
    .filter((line) => !/^\s*(\/\/|\/\*|\*)/.test(line))
    .join("\n");
  assert.doesNotMatch(outside, /(^|[^\w.$])fetch\s*\(/m);
});

test("index.js has no static import of http, https, tls or net", () => {
  assert.doesNotMatch(SOURCE, /^\s*import\s[^\n]*['"](node:)?(http|https|tls|net)['"]/m);
  assert.doesNotMatch(SOURCE, /^\s*import\s+['"](node:)?(http|https|tls|net)['"]/m);
});
