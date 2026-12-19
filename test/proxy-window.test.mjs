// Proxy timing and the failed-proxy memory (the acp-net block in index.js),
// against local sockets only: a TLS "gateway", a CONNECT proxy, a silent
// proxy, a blocked direct port and a closed port (see _net-stubs.mjs).

import { test, after } from "node:test";
import assert from "node:assert/strict";
import { existsSync, linkSync, mkdtempSync, readFileSync, readdirSync, rmSync, statSync, unlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import net from "node:net";
import { acpFetch, resolveNetwork } from "../index.js";
import { CERT, NO_CERT_REASON, startTlsGateway, startConnectProxy, startBlockedDirect, closedPort } from "./_net-stubs.mjs";

const needsTls = { skip: CERT ? false : NO_CERT_REASON, timeout: 20000 };
const SKIP_FILE = "proxy-skip.json";

const dirs = [];
after(() => { for (const d of dirs) rmSync(d, { recursive: true, force: true }); });
/** A temp dir standing in for ~/.acp, holding this network.json. */
function netDir(config) {
  const d = mkdtempSync(join(tmpdir(), "acp-window-case-"));
  dirs.push(d);
  writeFileSync(join(d, "network.json"), JSON.stringify({ source: "test", writtenAt: new Date(0).toISOString(), ...config }));
  return d;
}

/** One call the way the plugin makes it: an abort timer of `budgetMs`, passed as the budget too. */
async function call(url, dir, { budgetMs = 4000, now, net: fixed } = {}) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), budgetMs);
  const started = Date.now();
  try {
    const res = await acpFetch(url, {
      method: "POST",
      headers: { Authorization: "Bearer gsk_test", "Content-Type": "application/json" },
      body: "{}",
      signal: controller.signal,
    }, { ...(fixed ? { net: fixed } : { env: {}, dir }), budgetMs, ...(now ? { now: () => now } : {}) });
    return { res, ms: Date.now() - started };
  } finally {
    clearTimeout(timer);
  }
}

async function withStubs(handler, fn) {
  const gateway = await startTlsGateway(handler);
  const proxy = await startConnectProxy();
  const blocked = await startBlockedDirect();
  try { return await fn({ gateway, proxy, blocked, blockedUrl: `https://localhost:${blocked.port}/govern/tool-use` }); }
  finally { gateway.close(); proxy.close(); blocked.close(); }
}

async function withSilentProxy(fn) {
  const sockets = [];
  const server = net.createServer((s) => { sockets.push(s); s.on("error", () => {}); });
  await new Promise((r) => server.listen(0, "127.0.0.1", r));
  try { return await fn(server.address().port, sockets); }
  finally { for (const s of sockets) s.destroy(); server.close(); }
}

const T0 = 1_000_000_000_000;

test("w1. a proxy that answers CONNECT after 1.5 s is used: nothing goes direct", needsTls, async () => {
  await withStubs(undefined, async ({ gateway, proxy, blocked, blockedUrl }) => {
    proxy.delayMs = 1500;
    proxy.upstreamPort = gateway.port;
    const dir = netDir({ proxy: proxy.url, caFile: CERT });
    const { res, ms } = await call(blockedUrl, dir, { budgetMs: 4000 });
    assert.equal(res.status, 200);
    assert.equal((await res.json()).decision, "allow");
    assert.ok(ms >= 1400, `waited for the proxy (${ms} ms)`);
    assert.equal(proxy.connects.length, 1);
    assert.equal(blocked.connections, 0, "no direct connection");
    assert.equal(gateway.seen.length, 1);
  });
});

test("w2. a proxy that accepts the connection and never answers: direct after about half the budget, inside the budget", needsTls, async () => {
  await withStubs(undefined, async ({ gateway }) => {
    await withSilentProxy(async (port, sockets) => {
      const dir = netDir({ proxy: `http://127.0.0.1:${port}`, caFile: CERT });
      const { res, ms } = await call(`${gateway.base}/govern/tool-use`, dir, { budgetMs: 3000 });
      assert.equal(res.status, 200);
      assert.equal(sockets.length, 1, "the proxy was dialled");
      assert.equal(gateway.seen.length, 1, "the request went direct");
      assert.ok(ms >= 1400, `waited about half the budget (${ms} ms)`);
      assert.ok(ms < 3000, `inside the budget (${ms} ms)`);
    });
  });
});

test("w3. a proxy port with nothing listening: direct at once", needsTls, async () => {
  await withStubs(undefined, async ({ gateway }) => {
    const dir = netDir({ proxy: `http://127.0.0.1:${await closedPort()}`, caFile: CERT });
    const { res, ms } = await call(`${gateway.base}/govern/tool-use`, dir, { budgetMs: 4000 });
    assert.equal(res.status, 200);
    assert.equal(gateway.seen.length, 1);
    assert.ok(ms < 900, `no wait for the proxy (${ms} ms)`);
  });
});

test("w4. a CONNECT answered after the window is abandoned and the request goes direct", needsTls, async () => {
  await withStubs(undefined, async ({ gateway, proxy }) => {
    proxy.delayMs = 1800; // the window is 1 s of a 2 s budget
    const dir = netDir({ proxy: proxy.url, caFile: CERT });
    const { res, ms } = await call(`${gateway.base}/govern/tool-use`, dir, { budgetMs: 2000 });
    assert.equal(res.status, 200);
    assert.equal(gateway.seen.length, 1, "the request went direct");
    assert.ok(ms >= 900, `waited for the window (${ms} ms)`);
    assert.ok(ms < 1800, `gave up before the late answer (${ms} ms)`);
  });
});

test("w5. a proxy that refused once (502) is tried again on the next call when the direct attempt failed", needsTls, async () => {
  await withStubs(undefined, async ({ gateway, proxy, blocked, blockedUrl }) => {
    proxy.status = 502;
    proxy.upstreamPort = gateway.port;
    const dir = netDir({ proxy: proxy.url, caFile: CERT });
    await assert.rejects(call(blockedUrl, dir, { now: T0 }),
      /proxy 127\.0\.0\.1:\d+ refused the connection \(HTTP 502\); direct connection also failed/);
    assert.equal(blocked.connections, 1);
    assert.equal(existsSync(join(dir, SKIP_FILE)), false, "no skip after a failed direct attempt");
    proxy.status = 200;
    const { res } = await call(blockedUrl, dir, { now: T0 + 1000 });
    assert.equal(res.status, 200);
    assert.equal(proxy.connects.length, 2, "call 2 used the proxy");
    assert.equal(blocked.connections, 1, "call 2 did not go direct");
  });
});

test("w6. proxy dead, ACP answers directly: later calls inside 60 s make no proxy connection", needsTls, async () => {
  await withStubs(undefined, async ({ gateway, proxy }) => {
    proxy.status = 502;
    const dir = netDir({ proxy: proxy.url, caFile: CERT });
    const url = `${gateway.base}/govern/tool-use`;
    for (const at of [T0, T0 + 30_000, T0 + 59_000]) {
      const { res } = await call(url, dir, { now: at });
      assert.equal(res.status, 200);
    }
    assert.equal(proxy.connects.length, 1, "only the first call asked the proxy");
    assert.equal(gateway.seen.length, 3);
    if (process.platform !== "win32") assert.equal(statSync(join(dir, SKIP_FILE)).mode & 0o777, 0o600, "owner-only");
  });
});

test("w7. after 60 s the proxy is tried again", needsTls, async () => {
  await withStubs(undefined, async ({ gateway, proxy }) => {
    proxy.status = 502;
    const dir = netDir({ proxy: proxy.url, caFile: CERT });
    const url = `${gateway.base}/govern/tool-use`;
    await call(url, dir, { now: T0 });
    proxy.status = 200;
    const { res } = await call(url, dir, { now: T0 + 61_000 });
    assert.equal(res.status, 200);
    assert.equal(proxy.connects.length, 2);
  });
});

test("w8. while skipped, a failed direct attempt ends the skip: the next call tries the proxy", needsTls, async () => {
  await withStubs(undefined, async ({ gateway, proxy, blockedUrl }) => {
    proxy.status = 502;
    const dir = netDir({ proxy: proxy.url, caFile: CERT });
    await call(`${gateway.base}/govern/tool-use`, dir, { now: T0 });
    await assert.rejects(call(blockedUrl, dir, { now: T0 + 1000 }),
      /proxy 127\.0\.0\.1:\d+ failed recently and is skipped; direct connection also failed/);
    assert.equal(proxy.connects.length, 1, "the skipped proxy was not asked");
    await call(`${gateway.base}/govern/tool-use`, dir, { now: T0 + 2000 });
    assert.equal(proxy.connects.length, 2, "the proxy was tried again");
  });
});

test("w9. while skipped, a 503 HTML page is returned unchanged and ends the skip", needsTls, async () => {
  let page = false;
  const html = "<html><body>Service Unavailable</body></html>";
  await withStubs(() => (page ? { status: 503, raw: html, type: "text/html" } : { status: 200, json: { decision: "allow" } }), async ({ gateway, proxy }) => {
    proxy.status = 502;
    const dir = netDir({ proxy: proxy.url, caFile: CERT });
    const url = `${gateway.base}/govern/tool-use`;
    await call(url, dir, { now: T0 });
    page = true;
    const { res } = await call(url, dir, { now: T0 + 1000 });
    assert.equal(res.status, 503);
    assert.equal(await res.text(), html, "the caller gets the whole body");
    assert.equal(proxy.connects.length, 1);
    await call(url, dir, { now: T0 + 2000 });
    assert.equal(proxy.connects.length, 2, "the proxy was tried again");
  });
});

test("w10. a change to network.json ends the skip", needsTls, async () => {
  await withStubs(undefined, async ({ gateway, proxy }) => {
    proxy.status = 502;
    const dir = netDir({ proxy: proxy.url, caFile: CERT });
    const url = `${gateway.base}/govern/tool-use`;
    await call(url, dir, { now: T0 });
    writeFileSync(join(dir, "network.json"), JSON.stringify({ source: "installer re-run", proxy: proxy.url, caFile: CERT }));
    await call(url, dir, { now: T0 + 1000 });
    assert.equal(proxy.connects.length, 2);
  });
});

test("w11. after a proxy failure, ACP's 401 body is returned as the response (a rejected key) and starts the skip", needsTls, async () => {
  const body = { ok: false, reason: "unauthenticated", code: "key_revoked" };
  await withStubs(() => ({ status: 401, json: body }), async ({ gateway, proxy }) => {
    proxy.status = 502;
    const dir = netDir({ proxy: proxy.url, caFile: CERT });
    const { res } = await call(`${gateway.base}/govern/tool-use`, dir, { now: T0 });
    assert.equal(res.status, 401);
    assert.deepEqual(await res.json(), body, "the caller gets the whole body");
    await call(`${gateway.base}/govern/tool-use`, dir, { now: T0 + 1000 });
    assert.equal(proxy.connects.length, 1, "skipped: ACP answered directly");
  });
});

for (const status of [401, 403]) {
  test(`w12. after a proxy failure, a ${status} that is not ACP's (a block page) is a failed connection, not a rejected key`, needsTls, async () => {
    await withStubs(() => ({ status, raw: "<html>Access denied by policy</html>", type: "text/html" }), async ({ gateway, proxy }) => {
      proxy.status = 502;
      const dir = netDir({ proxy: proxy.url, caFile: CERT });
      await assert.rejects(call(`${gateway.base}/govern/tool-use`, dir, { now: T0 }), (err) => {
        assert.match(err.message, new RegExp(`refused the connection \\(HTTP 502\\); direct connection got HTTP ${status} that is not from ACP`));
        assert.doesNotMatch(err.message, /gsk_test/);
        return true;
      });
      assert.equal(existsSync(join(dir, SKIP_FILE)), false, "no skip");
    });
  });
}

test("w14. a hard link planted at proxy-skip.json is replaced, and the file it points to is left intact", needsTls, async () => {
  await withStubs(undefined, async ({ gateway, proxy }) => {
    proxy.status = 502;
    const dir = netDir({ proxy: proxy.url, caFile: CERT });
    const victim = join(dir, "victim.txt");
    writeFileSync(victim, "keep me");
    linkSync(victim, join(dir, SKIP_FILE));
    const { res } = await call(`${gateway.base}/govern/tool-use`, dir, { now: T0 });
    assert.equal(res.status, 200);
    assert.equal(readFileSync(victim, "utf8"), "keep me");
    assert.match(readFileSync(join(dir, SKIP_FILE), "utf8"), /"until"/, "the skip was recorded in a new file");
    assert.deepEqual(readdirSync(dir).filter((f) => f.endsWith(".tmp")), [], "no temp file left behind");
    await call(`${gateway.base}/govern/tool-use`, dir, { now: T0 + 1000 });
    assert.equal(proxy.connects.length, 1, "the skip is in force");
  });
});

for (const chunked of [false, true]) {
  test(`w15. an error body over 64 KB is not ACP's${chunked ? " (chunked, no length)" : ""}, and the caller still gets all of it`, needsTls, async () => {
    const big = JSON.stringify({ ok: false, reason: "unauthenticated", pad: "a".repeat(70 * 1024) });
    let status = 401;
    const headers = chunked ? { "transfer-encoding": "chunked" } : {};
    await withStubs(() => ({ status, raw: big, headers }), async ({ gateway, proxy }) => {
      proxy.status = 502;
      const dir = netDir({ proxy: proxy.url, caFile: CERT });
      await assert.rejects(call(`${gateway.base}/govern/tool-use`, dir, { now: T0 }), /direct connection got HTTP 401 that is not from ACP/);
      status = 503;
      const { res } = await call(`${gateway.base}/govern/tool-use`, dir, { now: T0 + 1000 });
      assert.equal(res.status, 503);
      assert.equal(await res.text(), big, "the whole body");
      assert.equal(existsSync(join(dir, SKIP_FILE)), false, "no skip");
    });
  });
}

test("w13. through a working proxy a 401 is still the response, whatever its body", needsTls, async () => {
  await withStubs(() => ({ status: 401, raw: "", type: "text/plain" }), async ({ gateway, proxy }) => {
    const dir = netDir({ proxy: proxy.url, caFile: CERT });
    const { res } = await call(`${gateway.base}/govern/tool-use`, dir);
    assert.equal(res.status, 401);
    assert.equal(proxy.connects.length, 1);
    assert.equal(existsSync(join(dir, SKIP_FILE)), false);
  });
});

// The plugin lives in the long-lived dsh process and resolves its network
// once at load. The skip is still read from the file on every call, so a
// skip started or ended by another process sharing ~/.acp takes effect at once.
test("w16. a network fixed at load still reads the skip file on every call", needsTls, async () => {
  await withStubs(undefined, async ({ gateway, proxy }) => {
    proxy.status = 502;
    const dir = netDir({ proxy: proxy.url, caFile: CERT });
    const fixed = resolveNetwork({}, dir);
    assert.equal(fixed.dir, dir, "the loaded network carries its ~/.acp dir");
    const url = `${gateway.base}/govern/tool-use`;
    await call(url, null, { net: fixed, now: T0 });
    await call(url, null, { net: fixed, now: T0 + 1000 });
    assert.equal(proxy.connects.length, 1, "skip in force");
    // Another process ends the skip: the next call asks the proxy again.
    unlinkSync(join(dir, SKIP_FILE));
    await call(url, null, { net: fixed, now: T0 + 2000 });
    assert.equal(proxy.connects.length, 2, "no stale in-process skip");
    // That call started a new skip; replace it with one written for another proxy.
    writeFileSync(join(dir, SKIP_FILE), JSON.stringify({ proxy: "10.0.0.1:3128", until: T0 + 30_000, network: "none" }));
    await call(url, null, { net: fixed, now: T0 + 3000 });
    assert.equal(proxy.connects.length, 3, "a skip for another proxy does not apply");
  });
});
