// The network route for calls to ACP: an HTTPS proxy (CONNECT tunnel) and a
// company CA file when configured, the bare platform fetch when not.
import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, readFileSync, writeFileSync, symlinkSync } from "node:fs";
import { execFileSync } from "node:child_process";
import net from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  parseProxy, noProxyMatch, readNetworkFile, resolveNetwork, routeFor, acpFetch, loadNetwork,
} from "../index.js";
import { CERT, NO_CERT_REASON, startTlsGateway, startConnectProxy } from "./_net-stubs.mjs";

const needsCert = { skip: CERT ? false : NO_CERT_REASON };

function emptyDir() {
  return mkdtempSync(join(tmpdir(), "acp-net-dir-"));
}

function dirWith(network) {
  const dir = emptyDir();
  writeFileSync(join(dir, "network.json"), JSON.stringify({ source: "test", writtenAt: new Date().toISOString(), ...network }));
  return dir;
}

function makeInit(extra = {}) {
  return {
    method: "POST",
    headers: { Authorization: "Bearer gsk_test", "Content-Type": "application/json" },
    body: JSON.stringify({ a: "é" }),
    ...extra,
  };
}

test("1. proxy and caFile from network.json: tunnelled, trusted, the request arrives intact", needsCert, async () => {
  const gw = await startTlsGateway(() => ({ status: 200, json: { decision: "allow" }, headers: { "x-acp-test": "yes" } }));
  const proxy = await startConnectProxy();
  try {
    const init = makeInit();
    const res = await acpFetch(`${gw.base}/govern/tool-use?x=1&y=two`, init, { env: {}, dir: dirWith({ proxy: proxy.url, caFile: CERT }) });
    assert.equal(res.status, 200);
    assert.equal(res.ok, true);
    assert.equal(res.headers.get("x-acp-test"), "yes");
    assert.equal((await res.json()).decision, "allow");
    assert.equal(proxy.connects.length, 1);
    assert.equal(proxy.connects[0].target, `localhost:${gw.port}`);
    assert.equal(proxy.connects[0].auth, undefined);
    assert.equal(gw.seen.length, 1);
    assert.equal(gw.seen[0].method, "POST");
    assert.equal(gw.seen[0].url, "/govern/tool-use?x=1&y=two");
    assert.equal(gw.seen[0].headers.authorization, "Bearer gsk_test");
    assert.equal(gw.seen[0].body, init.body);
  } finally { gw.close(); proxy.close(); }
});

test("2. HTTPS_PROXY wins over the file, sends Proxy-Authorization; a 4xx is a response", needsCert, async () => {
  const gw = await startTlsGateway(() => ({ status: 429, json: { decision: "deny" } }));
  const proxy = await startConnectProxy();
  try {
    const env = { HTTPS_PROXY: `http://us%40er:p%3Ass@127.0.0.1:${proxy.port}` };
    const res = await acpFetch(`${gw.base}/govern/tool-use`, makeInit(), { env, dir: dirWith({ proxy: "http://127.0.0.1:1", caFile: CERT }) });
    assert.equal(proxy.connects.length, 1);
    assert.equal(proxy.connects[0].auth, `Basic ${Buffer.from("us@er:p:ss").toString("base64")}`);
    assert.equal(res.status, 429);
    assert.equal(res.ok, false);
    assert.deepEqual(await res.json(), { decision: "deny" });
  } finally { gw.close(); proxy.close(); }
});

test("3. NO_PROXY skips the proxy but still trusts caFile", needsCert, async () => {
  const gw = await startTlsGateway();
  const proxy = await startConnectProxy();
  try {
    const env = { NO_PROXY: "example.com, localhost" };
    const res = await acpFetch(`${gw.base}/govern/tool-use`, makeInit(), { env, dir: dirWith({ proxy: proxy.url, caFile: CERT }) });
    assert.equal(res.status, 200);
    assert.equal(proxy.connects.length, 0);
    assert.equal(gw.seen.length, 1);
  } finally { gw.close(); proxy.close(); }
});

test("4. a proxy refusal (407) falls back to a direct connection", needsCert, async () => {
  const gw = await startTlsGateway();
  const proxy = await startConnectProxy();
  proxy.status = 407;
  try {
    const res = await acpFetch(`${gw.base}/govern/tool-use`, makeInit(), { env: {}, dir: dirWith({ proxy: proxy.url, caFile: CERT }) });
    assert.equal(res.status, 200);
    assert.equal(proxy.connects.length, 1, "the proxy was asked once");
    assert.equal(gw.seen.length, 1, "the request arrived directly");
  } finally { gw.close(); proxy.close(); }
});

test("4b. a proxy refusal (403) with no direct route names the proxy and both failures", needsCert, async () => {
  const proxy = await startConnectProxy();
  proxy.status = 403;
  try {
    await assert.rejects(
      acpFetch("https://127.0.0.1:1/govern/tool-use", makeInit(), { env: {}, dir: dirWith({ proxy: proxy.url, caFile: CERT }) }),
      (err) => {
        assert.match(err.message, /proxy 127\.0\.0\.1:\d+ refused the connection \(HTTP 403\); direct connection also failed/);
        assert.equal(err.httpStatus, undefined, "a proxy refusal is never an answer from ACP");
        assert.doesNotMatch(err.message, /gsk_test/);
        return true;
      },
    );
    assert.equal(proxy.connects.length, 1);
  } finally { proxy.close(); }
});

test("13. a caFile over the size cap is not read", needsCert, async () => {
  const gw = await startTlsGateway();
  try {
    // The real certificate, padded past 4 MB: trusted only if the file were read.
    const big = join(emptyDir(), "big.pem");
    writeFileSync(big, readFileSync(CERT, "utf8") + "\n".repeat(4 * 1024 * 1024 + 1));
    await assert.rejects(
      acpFetch(`${gw.base}/govern/tool-use`, makeInit(), { env: {}, dir: dirWith({ proxy: null, caFile: big }) }),
      /secure connection to localhost failed/,
    );
    // The same certificate at normal size is trusted, so the cap is what refused it.
    const res = await acpFetch(`${gw.base}/govern/tool-use`, makeInit(), { env: {}, dir: dirWith({ proxy: null, caFile: CERT }) });
    assert.equal(res.status, 200);
  } finally { gw.close(); }
});

test("14. a caFile that is a FIFO is never read: no hang, the CA is simply absent", { ...needsCert, skip: needsCert.skip || (process.platform === "win32" ? "no mkfifo" : false) }, async () => {
  const gw = await startTlsGateway();
  try {
    const fifo = join(emptyDir(), "ca.pem");
    execFileSync("mkfifo", [fifo]);
    // A blocking read would hang this test; the stat guard skips it instead.
    await assert.rejects(
      acpFetch(`${gw.base}/govern/tool-use`, makeInit(), { env: {}, dir: dirWith({ proxy: null, caFile: fifo }) }),
      /secure connection to localhost failed/,
    );
  } finally { gw.close(); }
});

test("15. loadNetwork: a throwing home directory reads as not configured", () => {
  const net = loadNetwork({}, () => { throw new Error("no home"); });
  assert.deepEqual({ ...net }, { proxy: null, noProxy: "", caFile: null, extraCaFile: null });
  assert.equal(routeFor("https://govern.agenticcontrolplane.com/govern/tool-use", net), null);
  // A working home directory still resolves network.json.
  const home = emptyDir();
  mkdirSync(join(home, ".acp"));
  writeFileSync(join(home, ".acp", "network.json"), JSON.stringify({ proxy: "http://127.0.0.1:8080", caFile: null }));
  assert.equal(loadNetwork({}, () => home).proxy?.label, "127.0.0.1:8080");
});

test("5. an unreachable proxy falls back to a direct connection", needsCert, async () => {
  const gw = await startTlsGateway();
  try {
    const res = await acpFetch(`${gw.base}/govern/tool-use`, makeInit(), { env: {}, dir: dirWith({ proxy: "http://127.0.0.1:1", caFile: CERT }) });
    assert.equal(res.status, 200);
    assert.equal(gw.seen.length, 1);
  } finally { gw.close(); }
});

test("6. init.signal aborts with an AbortError", needsCert, async () => {
  const gw = await startTlsGateway(() => null);
  const proxy = await startConnectProxy();
  try {
    const controller = new AbortController();
    setTimeout(() => controller.abort(), 150);
    await assert.rejects(
      acpFetch(`${gw.base}/govern/tool-use`, makeInit({ signal: controller.signal }), { env: {}, dir: dirWith({ proxy: proxy.url, caFile: CERT }) }),
      (err) => {
        assert.equal(err.name, "AbortError");
        return true;
      },
    );
  } finally { gw.close(); proxy.close(); }
});

test("7. without caFile the self-signed certificate is refused", needsCert, async () => {
  const gw = await startTlsGateway();
  const proxy = await startConnectProxy();
  try {
    await assert.rejects(
      acpFetch(`${gw.base}/govern/tool-use`, makeInit(), { env: {}, dir: dirWith({ proxy: proxy.url, caFile: null }) }),
      (err) => {
        assert.match(err.message, /secure connection to localhost failed \((DEPTH_ZERO_SELF_SIGNED_CERT|SELF_SIGNED_CERT_IN_CHAIN|UNABLE_TO_VERIFY_LEAF_SIGNATURE)\)/);
        return true;
      },
    );
    assert.equal(gw.seen.length, 0);
  } finally { gw.close(); proxy.close(); }
});

test("8. nothing configured is the bare fetch, with the same url and init", async () => {
  const realFetch = globalThis.fetch;
  const calls = [];
  globalThis.fetch = async (...args) => { calls.push(args); return new Response("{}", { status: 200 }); };
  const proxy = await startConnectProxy();
  try {
    // (a) no env, no network.json, an https:// URL
    const dir = emptyDir();
    const url = "https://govern.agenticcontrolplane.com/govern/tool-use";
    const init = makeInit();
    await acpFetch(url, init, { env: {}, dir });
    assert.equal(calls.length, 1);
    assert.equal(calls[0][0], url);
    assert.equal(calls[0][1], init);
    assert.equal(routeFor(url, resolveNetwork({}, dir)), null);

    // (b) a proxy is set, but an http:// URL is never routed
    const plain = "http://127.0.0.1:9/govern/tool-use";
    const init2 = makeInit();
    await acpFetch(plain, init2, { env: { HTTPS_PROXY: proxy.url }, dir });
    assert.equal(calls.length, 2);
    assert.equal(calls[1][0], plain);
    assert.equal(calls[1][1], init2);
    assert.equal(proxy.connects.length, 0);
  } finally {
    globalThis.fetch = realFetch;
    proxy.close();
  }
});

test("9. a 204 answer comes back as status 204", needsCert, async () => {
  const gw = await startTlsGateway(() => ({ status: 204 }));
  const proxy = await startConnectProxy();
  try {
    const res = await acpFetch(`${gw.base}/govern/tool-output`, makeInit(), { env: {}, dir: dirWith({ proxy: proxy.url, caFile: CERT }) });
    assert.equal(res.status, 204);
  } finally { gw.close(); proxy.close(); }
});

test("11. an unreachable or silent proxy with no caFile falls back to the bare fetch", async () => {
  const realFetch = globalThis.fetch;
  const calls = [];
  globalThis.fetch = async (...args) => { calls.push(args); return new Response("{}", { status: 200 }); };
  // Accepts the TCP connection and never answers the CONNECT.
  const held = [];
  const silent = net.createServer((s) => { held.push(s); });
  const silentPort = await new Promise((r) => silent.listen(0, "127.0.0.1", () => r(silent.address().port)));
  try {
    const url = "https://govern.agenticcontrolplane.com/govern/tool-use";
    const refused = makeInit();
    const res = await acpFetch(url, refused, { env: {}, dir: dirWith({ proxy: "http://127.0.0.1:1", caFile: null }) });
    assert.equal(res.status, 200);
    assert.equal(calls.length, 1);
    assert.equal(calls[0][0], url);
    assert.equal(calls[0][1], refused);

    const quiet = makeInit();
    const started = Date.now();
    await acpFetch(url, quiet, { env: {}, dir: dirWith({ proxy: `http://127.0.0.1:${silentPort}`, caFile: null }) });
    assert.equal(calls.length, 2);
    assert.equal(calls[1][1], quiet);
    assert.ok(Date.now() - started < 3000, "the silent proxy is given up on after about a second");
  } finally {
    globalThis.fetch = realFetch;
    for (const s of held) s.destroy();
    silent.close();
  }
});

test("12. a network resolved earlier is used as given, network.json is not re-read", async () => {
  const realFetch = globalThis.fetch;
  const calls = [];
  globalThis.fetch = async (...args) => { calls.push(args); return new Response("{}", { status: 200 }); };
  const proxy = await startConnectProxy();
  try {
    const dir = emptyDir();
    const fixed = resolveNetwork({}, dir);
    writeFileSync(join(dir, "network.json"), JSON.stringify({ proxy: proxy.url, caFile: null }));
    const url = "https://govern.agenticcontrolplane.com/govern/tool-use";
    const init = makeInit();
    await acpFetch(url, init, { net: fixed });
    assert.equal(calls.length, 1);
    assert.equal(calls[0][1], init);
    assert.equal(proxy.connects.length, 0);
  } finally {
    globalThis.fetch = realFetch;
    proxy.close();
  }
});

test("10. units: parseProxy, noProxyMatch, readNetworkFile", () => {
  assert.equal(parseProxy("https://p:1"), null);
  assert.equal(parseProxy("socks5://p:1"), null);
  assert.equal(parseProxy(""), null);
  assert.deepEqual(parseProxy("proxy.corp:8080"), { host: "proxy.corp", port: 8080, auth: null, label: "proxy.corp:8080" });
  const withAuth = parseProxy("http://u:secret@proxy.corp:3128");
  assert.equal(withAuth.label, "proxy.corp:3128");
  assert.ok(!withAuth.label.includes("secret"));

  assert.equal(noProxyMatch("govern.agenticcontrolplane.com", 443, ".agenticcontrolplane.com"), true);
  assert.equal(noProxyMatch("govern.agenticcontrolplane.com", 443, "agenticcontrolplane.com:8443"), false);
  assert.equal(noProxyMatch("govern.agenticcontrolplane.com", 443, "*"), true);
  assert.equal(noProxyMatch("notagenticcontrolplane.com", 443, "agenticcontrolplane.com"), false);

  const none = { proxy: null, caFile: null };
  assert.deepEqual(readNetworkFile(emptyDir()), none);

  const bad = emptyDir();
  writeFileSync(join(bad, "network.json"), "{ not json");
  assert.deepEqual(readNetworkFile(bad), none);

  const real = dirWith({ proxy: "http://proxy.corp:3128", caFile: "/etc/company-ca.pem" });
  const linked = emptyDir();
  symlinkSync(join(real, "network.json"), join(linked, "network.json"));
  assert.deepEqual(readNetworkFile(linked), none);
  assert.deepEqual(readNetworkFile(real), { proxy: "http://proxy.corp:3128", caFile: "/etc/company-ca.pem" });

  const relative = dirWith({ proxy: "http://proxy.corp:3128", caFile: "certs/company-ca.pem" });
  assert.deepEqual(readNetworkFile(relative), { proxy: "http://proxy.corp:3128", caFile: null });
});
