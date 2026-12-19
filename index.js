/**
 * Agentic Control Plane for DeepSeek Harness (dsh).
 *
 * A native Cordis plugin on the harness's typed interception points:
 *
 *   tools/pre-execute  -> POST {ACP_GOVERN}/govern/tool-use   (allow / ask / deny)
 *   tools/post-execute -> POST {ACP_GOVERN}/govern/tool-output (audit / DLP / shadow notices)
 *
 * Decision mapping onto dsh's PreToolDecision:
 *   allow -> delegate to next()
 *   ask   -> { kind: 'ask', reason }  when a person can answer: dsh's approval
 *            service is mounted, stdin and stdout are terminals, and CI is
 *            unset. Otherwise { kind: 'deny', reason } — nobody is there to
 *            answer, so the held call is blocked and approved in the console.
 *   deny  -> { kind: 'deny', reason }
 *
 * Unreachability posture (gatewaystack-connect#385, never-brick): interactive
 * sessions fail OPEN with a loud UNGOVERNED warning and a ~/.acp/lapse.log
 * entry; unattended tiers fail CLOSED — nobody is watching, so the block is
 * the safety net. Policy denies are unaffected; this posture only covers the
 * inability to ASK the policy. A machine that has never had an answer from
 * ACP (no ~/.acp/first-contact) proceeds on every tier instead, with a
 * rate-limited "not protected yet" notice and a lapse.log line. Once the first
 * verdict arrives, or when the operator set ACP_FAIL_MODE or ~/.acp/failmode
 * to "closed", the posture above applies unchanged.
 *
 * @module @agenticcontrolplane/dsh
 */

import { appendFileSync, lstatSync, mkdirSync, readFileSync, statSync, writeFileSync } from 'node:fs'
import { homedir } from 'node:os'
import { isAbsolute, join } from 'node:path'

// acp-net:begin
// Network route for calls to ACP.
//
// Default: the platform fetch, untouched. Only when a proxy or an extra CA
// file is configured does a request leave through the code below: an
// HTTPS-over-CONNECT tunnel built from node:http and node:tls (no
// dependencies), loaded lazily so the default path pays nothing for it.
//
// Sources, in order:
//   1. HTTPS_PROXY / https_proxy (NO_PROXY / no_proxy is honoured)
//   2. ~/.acp/network.json, written by the installer:
//      { "proxy": "http://host:port" | null, "caFile": "<abs path>" | null,
//        "source": "...", "writtenAt": "<ISO time>" }
// NODE_EXTRA_CA_CERTS is honoured by Node itself. When network.json names a
// caFile, its certificates are trusted in addition to Node's roots (and the
// NODE_EXTRA_CA_CERTS file, which Node drops once a custom list is passed).

// How long the proxy gets to accept the CONNECT before the request goes
// direct instead (a laptop that left the office network still has the
// office proxy in network.json). A proxy that answers the CONNECT with a
// refusal (407, 403, any non-2xx) also gets one direct attempt, inside the
// same abort budget; a refusal from the proxy is never ACP's own answer.
const NET_PROXY_CONNECT_MS = 1000;

// A CA file larger than this is not read: a certificate bundle is far
// smaller, and a synchronous read of a huge file or a device would stall
// the whole dsh process.
const NET_CA_MAX_BYTES = 4 * 1024 * 1024;

// No proxy, no extra CA: the platform fetch, untouched.
const NET_UNCONFIGURED = Object.freeze({ proxy: null, noProxy: "", caFile: null, extraCaFile: null });

// resolveNetwork() for the plugin's load-once route. Any failure (a homedir()
// that throws, say) reads as "not configured" and never fails the load.
export function loadNetwork(env = process.env, home = homedir) {
  try { return resolveNetwork(env, join(home(), ".acp")); } catch { return NET_UNCONFIGURED; }
}

function netAbortError() {
  const e = new Error("This operation was aborted");
  e.name = "AbortError";
  return e;
}

function netBareHost(hostname) {
  return String(hostname).toLowerCase().replace(/^\[|\]$/g, "");
}

// "http://user:pass@host:port" -> { host, port, auth, label }, or null when
// empty, malformed, or not an http:// proxy. `label` never carries credentials.
export function parseProxy(raw) {
  if (typeof raw !== "string" || raw.trim() === "") return null;
  const text = raw.trim();
  try {
    const u = new URL(text.includes("://") ? text : `http://${text}`);
    if (u.protocol !== "http:" || !u.hostname) return null;
    const host = netBareHost(u.hostname);
    const port = Number(u.port) || 80;
    const auth = u.username
      ? "Basic " + Buffer.from(`${decodeURIComponent(u.username)}:${decodeURIComponent(u.password)}`).toString("base64")
      : null;
    return { host, port, auth, label: `${host}:${port}` };
  } catch {
    return null;
  }
}

// NO_PROXY: comma-separated; "*" matches everything; an entry matches the
// host itself and its subdomains; an optional ":port" must match too.
export function noProxyMatch(hostname, port, noProxy) {
  if (typeof noProxy !== "string" || noProxy.trim() === "") return false;
  const host = netBareHost(hostname);
  for (const part of noProxy.split(",")) {
    let entry = part.trim().toLowerCase();
    if (!entry) continue;
    if (entry === "*") return true;
    let entryPort = "";
    const m = entry.match(/^([^:]*|\[.*\]):(\d+)$/);
    if (m) { entry = m[1]; entryPort = m[2]; }
    entry = netBareHost(entry).replace(/^\*?\./, "");
    if (!entry) continue;
    if (entryPort && entryPort !== String(port)) continue;
    if (host === entry || host.endsWith(`.${entry}`)) return true;
  }
  return false;
}

// ~/.acp/network.json -> { proxy, caFile }. Anything unexpected (missing,
// not a regular file, bad JSON, relative caFile) reads as "not configured".
export function readNetworkFile(dir) {
  try {
    const p = join(dir, "network.json");
    if (!lstatSync(p).isFile()) return { proxy: null, caFile: null };
    const j = JSON.parse(readFileSync(p, "utf8"));
    if (!j || typeof j !== "object" || Array.isArray(j)) return { proxy: null, caFile: null };
    return {
      proxy: typeof j.proxy === "string" && j.proxy.trim() ? j.proxy.trim() : null,
      caFile: typeof j.caFile === "string" && isAbsolute(j.caFile) ? j.caFile : null,
    };
  } catch {
    return { proxy: null, caFile: null };
  }
}

function netPickEnv(env, names) {
  for (const n of names) {
    const v = env?.[n];
    if (typeof v === "string" && v.trim()) return v.trim();
  }
  return "";
}

// -> { proxy: {host,port,auth,label} | null, noProxy, caFile, extraCaFile }
export function resolveNetwork(env = process.env, dir = join(homedir(), ".acp")) {
  const file = readNetworkFile(dir);
  return {
    proxy: parseProxy(netPickEnv(env, ["HTTPS_PROXY", "https_proxy"])) ?? parseProxy(file.proxy ?? ""),
    noProxy: netPickEnv(env, ["NO_PROXY", "no_proxy"]),
    caFile: file.caFile,
    extraCaFile: netPickEnv(env, ["NODE_EXTRA_CA_CERTS"]) || null,
  };
}

// null = use the platform fetch exactly as before. Otherwise the route for
// this URL: { proxy | null, caFile | null, extraCaFile, host, port, path }.
export function routeFor(url, net) {
  let u;
  try { u = new URL(String(url)); } catch { return null; }
  if (u.protocol !== "https:" || !net) return null;
  const port = Number(u.port) || 443;
  const proxy = net.proxy && !noProxyMatch(u.hostname, port, net.noProxy) ? net.proxy : null;
  if (!proxy && !net.caFile) return null;
  return {
    proxy, caFile: net.caFile ?? null, extraCaFile: net.extraCaFile ?? null,
    host: netBareHost(u.hostname), port, path: `${u.pathname}${u.search}`,
  };
}

async function netLoadCa(route) {
  if (!route.caFile) return undefined; // Node's own trust list, NODE_EXTRA_CA_CERTS included
  const tls = await import("node:tls");
  const ca = [...tls.rootCertificates];
  for (const f of [route.extraCaFile, route.caFile]) {
    if (!f) continue;
    try {
      // Regular files of bundle size only (symlinks followed): never a FIFO or device.
      const st = statSync(f);
      if (!st.isFile() || st.size > NET_CA_MAX_BYTES) continue;
      ca.push(readFileSync(f, "utf8"));
    } catch { /* unreadable: keep the rest */ }
  }
  return ca;
}

function netProxyConnect(http, route, signal) {
  return new Promise((resolve, reject) => {
    const target = `${route.host.includes(":") ? `[${route.host}]` : route.host}:${route.port}`;
    const req = http.request({
      host: route.proxy.host, port: route.proxy.port, method: "CONNECT", path: target, agent: false,
      headers: { Host: target, ...(route.proxy.auth ? { "Proxy-Authorization": route.proxy.auth } : {}) },
    });
    let done = false;
    const finish = (fn, v) => {
      if (done) return;
      done = true;
      clearTimeout(timer);
      signal?.removeEventListener("abort", onAbort);
      fn(v);
    };
    const onAbort = () => { req.destroy(); finish(reject, netAbortError()); };
    const timer = setTimeout(() => {
      req.destroy();
      const e = new Error(`proxy ${route.proxy.label} did not answer`);
      e.proxyUnreachable = true;
      finish(reject, e);
    }, NET_PROXY_CONNECT_MS);
    signal?.addEventListener("abort", onAbort, { once: true });
    req.once("connect", (res, socket, head) => {
      if (res.statusCode < 200 || res.statusCode > 299) {
        socket.destroy();
        const e = new Error(`proxy ${route.proxy.label} refused the connection (HTTP ${res.statusCode})`);
        e.proxyRefused = true;
        finish(reject, e);
        return;
      }
      if (head && head.length) socket.unshift(head);
      finish(resolve, socket);
    });
    req.once("error", (err) => {
      const e = new Error(`proxy ${route.proxy.label} unreachable (${err?.code || err?.message || "error"})`);
      e.proxyUnreachable = true;
      finish(reject, e);
    });
    req.end();
  });
}

function netTlsConnect(tls, isIP, route, rawSocket, ca, signal) {
  return new Promise((resolve, reject) => {
    const socket = tls.connect({
      host: route.host, port: route.port,
      ...(isIP(route.host) ? {} : { servername: route.host }),
      ...(rawSocket ? { socket: rawSocket } : {}),
      ...(ca ? { ca } : {}),
      ALPNProtocols: ["http/1.1"],
    });
    let done = false;
    const finish = (fn, v) => {
      if (done) return;
      done = true;
      signal?.removeEventListener("abort", onAbort);
      fn(v);
    };
    const onAbort = () => { socket.destroy(); finish(reject, netAbortError()); };
    signal?.addEventListener("abort", onAbort, { once: true });
    socket.once("secureConnect", () => finish(resolve, socket));
    socket.once("error", (err) => {
      socket.destroy();
      finish(reject, new Error(`secure connection to ${route.host} failed (${err?.code || err?.message || "error"})`));
    });
  });
}

function netRequest(http, socket, init, route, signal) {
  return new Promise((resolve, reject) => {
    const headers = {};
    const given = init.headers ?? {};
    const pairs = typeof given.entries === "function" && typeof given.get === "function" ? [...given.entries()] : Object.entries(given);
    for (const [k, v] of pairs) headers[k] = String(v);
    const body = init.body == null ? null : Buffer.from(String(init.body), "utf8");
    if (body && !Object.keys(headers).some((k) => k.toLowerCase() === "content-length")) headers["Content-Length"] = String(body.length);
    const req = http.request({
      host: route.host, port: route.port, defaultPort: 443,
      method: init.method || "GET", path: route.path, headers,
      // No `agent` key here: Node uses createConnection only when no agent is
      // set (agent: false would make a new agent that dials the host itself).
      createConnection: () => socket,
    });
    let done = false;
    const finish = (fn, v) => {
      if (done) return;
      done = true;
      signal?.removeEventListener("abort", onAbort);
      socket.destroy();
      fn(v);
    };
    const onAbort = () => { req.destroy(); finish(reject, netAbortError()); };
    signal?.addEventListener("abort", onAbort, { once: true });
    req.once("error", (err) => finish(reject, new Error(`request to ${route.host} failed (${err?.code || err?.message || "error"})`)));
    req.once("response", (res) => {
      const chunks = [];
      res.on("data", (c) => chunks.push(c));
      res.once("error", (err) => finish(reject, new Error(`response from ${route.host} failed (${err?.code || err?.message || "error"})`)));
      res.once("end", () => {
        const code = Number(res.statusCode);
        const status = code >= 200 && code <= 599 ? code : 502;
        const h = new Headers();
        for (const [k, v] of Object.entries(res.headers)) {
          try { if (v !== undefined) h.set(k, Array.isArray(v) ? v.join(", ") : String(v)); } catch { /* skip a header fetch would reject */ }
        }
        const payload = status === 204 || status === 205 || status === 304 ? null : Buffer.concat(chunks);
        let response;
        try { response = new Response(payload, { status, statusText: res.statusMessage || "", headers: h }); }
        catch { response = new Response(payload, { status, headers: h }); }
        finish(resolve, response);
      });
    });
    req.end(body ?? undefined);
  });
}

// fetch-shaped: resolves to a real Response; rejects with an Error whose
// message says which hop failed, or with name "AbortError" when init.signal fires.
// Supports what the hook uses: method, headers, a string body, signal.
export async function tunnelFetch(url, init = {}, route) {
  const signal = init.signal;
  if (signal?.aborted) throw netAbortError();
  const [http, tls, net] = await Promise.all([import("node:http"), import("node:tls"), import("node:net")]);
  const ca = await netLoadCa(route);
  let rawSocket = null;
  let proxyNote = "";
  if (route.proxy) {
    try {
      rawSocket = await netProxyConnect(http, route, signal);
    } catch (err) {
      // The caller gave up: report that. The proxy could not be reached (off
      // the office network) or refused the tunnel (it does not carry this
      // host): go direct. If that fails too, the error names both.
      if (!err?.proxyUnreachable && !err?.proxyRefused) throw err;
      proxyNote = err.message;
      if (!route.caFile) {
        try { return await fetch(url, init); }
        catch (direct) {
          if (direct?.name === "AbortError" || direct?.name === "TimeoutError") throw direct;
          throw new Error(`${proxyNote}; direct connection also failed (${direct?.cause?.code || direct?.message || "error"})`);
        }
      }
    }
  }
  try {
    const socket = await netTlsConnect(tls, net.isIP, route, rawSocket, ca, signal);
    return await netRequest(http, socket, init, route, signal);
  } catch (err) {
    if (proxyNote && err?.name !== "AbortError") throw new Error(`${proxyNote}; direct connection also failed (${err?.message || "error"})`);
    throw err;
  }
}

// Drop-in for fetch(url, init) on every call to ACP. `opts.net` is a result of
// resolveNetwork() the caller fixed earlier; `opts.env` / `opts.dir` are for
// callers that carry their own environment or ~/.acp location, and tests.
let netCached;
export function acpFetch(url, init, opts) {
  let route = null;
  try {
    const net = opts?.net
      ?? (opts ? resolveNetwork(opts.env ?? process.env, opts.dir ?? join(homedir(), ".acp")) : (netCached ??= resolveNetwork()));
    route = routeFor(url, net);
  } catch {
    route = null;
  }
  if (!route) return fetch(url, init);
  return tunnelFetch(url, init, route);
}
// acp-net:end

export const name = 'acp'

export const PLUGIN_VERSION = '0.3.0'

/**
 * Session-receipt contract (gatewaystack-connect#606, same one line as the
 * Claude Code plugin's Stop hook): at session end, say how many calls ACP
 * governed, anything it said along the way, and deep-link THIS session's
 * timeline. Returns null when there is nothing to say — zero governed calls
 * must produce zero receipt spam.
 */
export function buildReceiptMessage(stats, sessionId, consoleBase = 'https://cloud.agenticcontrolplane.com') {
  if (!stats || !(stats.calls > 0)) return null
  const parts = [`${stats.calls} tool call${stats.calls === 1 ? '' : 's'} governed`]
  if (stats.denied > 0) parts.push(`${stats.denied} denied`)
  if (stats.asked > 0) parts.push(`${stats.asked} held for approval`)
  if (stats.notices > 0) parts.push(`${stats.notices} shadow notice${stats.notices === 1 ? '' : 's'}`)
  const url = `${consoleBase}/sessions/${encodeURIComponent(String(sessionId))}`
  return `[ACP] Session receipt: ${parts.join(' · ')} — review this session: ${url}`
}

/** 200 KB ceiling on tool output sent for post-hoc scanning (matches the backend). */
const POST_HOOK_PAYLOAD_CEILING = 200 * 1024

/** Hook decision budget: control-plane calls answer fast or get out of the way. */
const CHECK_TIMEOUT_MS = 4000

function readToken() {
  if (process.env.ACP_BEARER_TOKEN) return process.env.ACP_BEARER_TOKEN
  // Same order as the other harness plugins' credential lookup — keep in sync.
  for (const file of ['credentials', 'proxy-key']) {
    try {
      const value = readFileSync(join(homedir(), '.acp', file), 'utf8').trim()
      if (value) return value
    } catch { /* absent or unreadable — try the next path */ }
  }
  return null
}

function lapseLine(fields) {
  try {
    mkdirSync(join(homedir(), '.acp'), { recursive: true })
    appendFileSync(
      join(homedir(), '.acp', 'lapse.log'),
      JSON.stringify({ at: new Date().toISOString(), client: 'dsh-plugin', ...fields }) + '\n',
    )
  } catch { /* the lapse log is best-effort — never block a call on it */ }
}

// --- Never-connected machines. ~/.acp/first-contact is written once, the
// first time the policy check returns a verdict, and shared by every ACP hook
// on the machine (same name, content and notice text as the Claude Code plugin).
const FIRST_CONTACT_FILE = 'first-contact'
const NOT_PROTECTED_NOTICE_MS = 10 * 60 * 1000

/** ~/.acp, or null when homedir() throws (no HOME, no passwd entry). Never throws. */
export function acpDir(home = homedir) {
  try { return join(home(), '.acp') } catch { return null }
}

/** True only when <dir>/first-contact is cleanly absent. Any other error reads as "connected". */
export function neverConnected(dir) {
  try { lstatSync(join(dir, FIRST_CONTACT_FILE)); return false }
  catch (e) { return e?.code === 'ENOENT' }
}

/** Called when the policy check returns a verdict. Writes once; never throws; never rewrites. */
export function markFirstContact(dir, client) {
  try {
    lstatSync(join(dir, FIRST_CONTACT_FILE))
    return
  } catch (e) {
    if (e?.code !== 'ENOENT') return
  }
  try {
    mkdirSync(dir, { recursive: true })
    writeFileSync(join(dir, FIRST_CONTACT_FILE), JSON.stringify({ at: new Date().toISOString(), client }) + '\n', { flag: 'wx' })
  } catch { /* already there, or not writable: never touch the call path */ }
}

/**
 * True when the notice should be shown now: at most once per 10 minutes per
 * machine. Fails toward showing: an unwritable marker repeats the notice, it
 * never hides it.
 */
export function claimNotProtectedNotice(dir, now = Date.now()) {
  const marker = join(dir, 'notices', 'not-protected')
  try {
    let last = 0
    try { last = Date.parse(readFileSync(marker, 'utf8').trim()) || 0 } catch { /* absent */ }
    if (last <= now && now - last < NOT_PROTECTED_NOTICE_MS) return false
    mkdirSync(join(dir, 'notices'), { recursive: true })
    writeFileSync(marker, new Date(now).toISOString())
    return true
  } catch {
    return true
  }
}

/**
 * Operator's explicit choice. Same read order as the other ACP hooks: env
 * first, then the file. Used only to switch the never-connected rule off.
 */
function operatorFailClosed(dir, env = process.env) {
  const v = String(env.ACP_FAIL_MODE || '').trim().toLowerCase()
  if (v === 'open' || v === 'closed') return v === 'closed'
  try { return readFileSync(join(dir, 'failmode'), 'utf8').trim().toLowerCase() === 'closed' }
  catch { return false }
}

export function notProtectedMessage(detail) {
  const cert = /CERT|SELF_SIGNED|UNABLE_TO_VERIFY|certificate/i.test(String(detail))
  return `[ACP] This machine isn't protected yet: ACP has never been reached from here (${detail}). `
    + 'This call ran without a policy check and was not recorded. '
    + 'Check that your network allows https://govern.agenticcontrolplane.com (a proxy or firewall may be blocking it), then re-run the installer. '
    + (cert ? "The certificate was not trusted, which usually means a company proxy inspects HTTPS: re-running the installer lets it pick up your company's certificate. " : '')
    + 'Unchecked calls are listed in ~/.acp/lapse.log.'
}

/**
 * Reason text for a failed policy check: today's text, plus the system error
 * code when there is one ("fetch failed" alone tells the user nothing;
 * "fetch failed: SELF_SIGNED_CERT_IN_CHAIN" does).
 */
function failureDetail(err, timeoutText, fallback = 'network error') {
  if (err?.name === 'AbortError' || err?.name === 'TimeoutError') return timeoutText
  const msg = err?.message || fallback
  const code = err?.cause?.code
  return typeof code === 'string' && !msg.includes(code) ? `${msg}: ${code}` : msg
}

export const KEY_REJECTED_FIX =
  "Fix: re-run the installer (curl -sf https://agenticcontrolplane.com/install.sh | bash) or create a key at https://cloud.agenticcontrolplane.com/settings/api-keys and save it: echo 'gsk_...' > ~/.acp/credentials"
export const WORKSPACE_DELETED_FIX =
  'The ACP workspace this machine was connected to has been deleted. To remove ACP from this machine: acp-uninstall (older installs without it: curl -sf https://agenticcontrolplane.com/uninstall.sh | bash). To keep using ACP, re-run the installer: curl -sf https://agenticcontrolplane.com/install.sh | bash'

const DELETED_NOTICE_WINDOW_MS = 24 * 60 * 60 * 1000

/**
 * True the first time the workspace-deleted notice is asked for in a session,
 * false after (marker ~/.acp/notices/workspace-deleted.<session>, created with
 * the `wx` flag). With no session id, at most once per 24h via a timestamp
 * marker. Fails toward showing: an unwritable marker repeats, never vanishes.
 */
export function firstDeletedNotice(sessionId, now = Date.now()) {
  const dir = join(homedir(), '.acp', 'notices')
  const id = String(sessionId ?? '').replace(/[^A-Za-z0-9._-]/g, '_').slice(0, 120)
  try {
    mkdirSync(dir, { recursive: true })
    if (!id || id === 'unknown') {
      const marker = join(dir, 'workspace-deleted.no-session')
      let last = 0
      try { last = Date.parse(readFileSync(marker, 'utf8').trim()) || 0 } catch { /* absent */ }
      if (now - last < DELETED_NOTICE_WINDOW_MS) return false
      writeFileSync(marker, new Date(now).toISOString())
      return true
    }
    writeFileSync(join(dir, `workspace-deleted.${id}`), new Date(now).toISOString(), { flag: 'wx' })
    return true
  } catch (e) {
    return e?.code !== 'EEXIST'
  }
}

// Test seam for the terminal check. Set only from code (the test files), never
// from plugin config, so a profile cannot claim a terminal a run does not have.
let terminalForTest
/** Tests only: a boolean for both streams, `{ stdin, stdout }`, or undefined to read the real streams. */
export function setTerminalForTest(override) {
  terminalForTest = override
}

/**
 * True when dsh's own stdin and stdout are both terminals (the plugin runs in
 * the dsh process). `override` is a boolean for both streams, or
 * `{ stdin, stdout }`. Any error while reading reports no terminal.
 */
export function hasTerminal(override = terminalForTest) {
  try {
    if (typeof override === 'boolean') return override
    const tty = override ?? { stdin: process.stdin?.isTTY, stdout: process.stdout?.isTTY }
    return tty.stdin === true && tty.stdout === true
  } catch {
    return false
  }
}

/** Why dsh cannot ask a person, per `mode`, for the deny reason. */
const NO_ASK_WHY = {
  'no-approval-service': 'no approval service is mounted',
  'no-tty': 'there is no terminal',
  'ci': 'this is a CI run',
}

const ASK_PREFIX = 'ACP (Agentic Control Plane) asks: '

export function apply(ctx, config = {}) {
  const govern = (
    config.governBase
    ?? process.env.ACP_GOVERN_BASE
    ?? process.env.ACP_API_BASE
    ?? 'https://govern.agenticcontrolplane.com'
  ).replace(/\/$/, '')
  const token = config.token ?? readToken()

  // dsh has no permission_mode; tier follows who can answer an ask. An
  // approval service mounted means a human is reachable (interactive);
  // headless compositions have nobody watching (background). Config wins.
  const resolveTier = () => config.agentTier
    ?? process.env.ACP_AGENT_TIER
    ?? (ctx.get('approval') !== undefined ? 'interactive' : 'background')

  if (!token) {
    // Loud, once per load, plus a durable lapse line per session start —
    // an uncredentialed control plane must never be mistaken for a live one.
    ctx.logger.warn(
      '[ACP] ⚠ UNGOVERNED: no credential (ACP_BEARER_TOKEN or ~/.acp/credentials) — '
      + 'tool calls run WITHOUT policy checks and ACP has no record of them. '
      + 'Connect at https://cloud.agenticcontrolplane.com',
    )
    ctx.on('agent/session-start', ({ agent }) => {
      lapseLine({ kind: 'UNGOVERNED', reason: 'no-credentials', session: agent.session.header.id })
    })
    return
  }

  const headers = {
    'Authorization': `Bearer ${token}`,
    'Content-Type': 'application/json',
    'X-GS-Client': `dsh-plugin/${PLUGIN_VERSION}`,
  }

  // Proxy and company CA, read once at load. Not per call: a session must not
  // be able to re-point its own policy checks by writing ~/.acp/network.json.
  const net = loadNetwork(process.env)

  // --- Session receipt bookkeeping. In-memory per session id; a stats
  // failure must never affect a call, so every touch is wrapped. ---
  const sessionStats = new Map()
  const statsFor = sid => {
    if (!sid) return null
    let s = sessionStats.get(sid)
    if (!s) { s = { calls: 0, denied: 0, asked: 0, notices: 0 }; sessionStats.set(sid, s) }
    return s
  }
  const bump = (exec, field) => {
    try {
      const s = statsFor(exec.agent?.session.header.id)
      if (s) s[field] += 1
    } catch { /* bookkeeping only */ }
  }

  ctx.on('agent/disposed', ({ agent }) => {
    try {
      const header = agent?.session?.header
      if (!header?.id) return
      const s = sessionStats.get(header.id)
      sessionStats.delete(header.id)
      if (!s) return
      if (header.parentSession) {
        // Subagent session: fold its counts into the parent so the main
        // receipt covers the whole run — no per-subagent receipt noise.
        const p = statsFor(header.parentSession)
        if (p) for (const k of Object.keys(s)) p[k] += s[k]
        return
      }
      const line = buildReceiptMessage(s, header.id, config.consoleBase ?? 'https://cloud.agenticcontrolplane.com')
      if (line) ctx.logger.info(line)
    } catch { /* the receipt is best-effort — never let it touch teardown */ }
  })

  async function post(path, payload, signal) {
    const controller = new AbortController()
    const timer = setTimeout(() => controller.abort(), config.timeoutMs ?? CHECK_TIMEOUT_MS)
    const abort = () => controller.abort()
    signal?.addEventListener('abort', abort, { once: true })
    try {
      // Through the configured proxy / company CA when there is one, otherwise
      // the bare fetch. The route was fixed when the plugin loaded.
      const res = await acpFetch(`${govern}${path}`, {
        method: 'POST', headers, body: JSON.stringify(payload), signal: controller.signal,
      }, { net })
      if (!res.ok) {
        // Tagged so the pre-execute retry can tell "the server answered with
        // a status" from "the request never landed". Re-rolling a 429 would
        // deepen the rate limit it is reporting.
        const err = new Error(`HTTP ${res.status}${res.statusText ? ` ${res.statusText}` : ''}`)
        err.httpStatus = res.status
        // A 4xx body may carry a machine-readable `code` (e.g. "workspace_deleted").
        if (res.status >= 400 && res.status < 500) {
          const body = await res.json().catch(() => null)
          if (typeof body?.code === 'string') err.code = body.code
        }
        throw err
      }
      return await res.json()
    } finally {
      clearTimeout(timer)
      signal?.removeEventListener('abort', abort)
    }
  }

  // Can a person answer a {kind:'ask'} right now? Only when dsh's approval
  // service is mounted, dsh has a terminal on both stdin and stdout, and the
  // run is not CI. `mode` names the check that decided. Runtime facts only:
  // the config/env tier override never sets the claim.
  function attendance() {
    if (ctx.get('approval') === undefined) return { claim: false, mode: 'no-approval-service' }
    if (!hasTerminal()) return { claim: false, mode: 'no-tty' }
    if (process.env.CI !== undefined && process.env.CI !== '') return { claim: false, mode: 'ci' }
    return { claim: true, mode: 'tty' }
  }

  function checkPayload(exec, event, attended) {
    const body = {
      tool_name: exec.name,
      tool_input: exec.arguments,
      session_id: exec.agent?.session.header.id,
      call_id: exec.callId,
      cwd: exec.agent?.session.header.cwd,
      hook_event_name: event,
      agent_tier: resolveTier(),
    }
    // PreToolUse only. A {kind:'ask'} decision is resolved by dsh's
    // approval service at the terminal, so native_ask is declared only when
    // a person can actually answer there.
    if (event === 'PreToolUse') {
      const { claim, mode } = attended ?? attendance()
      body.attended = { claim, source: 'approval-service', mode }
      if (claim) body.capabilities = ['native_ask']
    }
    return body
  }

  // A 401/403 is NOT the gateway being down — it is this machine's key being
  // revoked, mistyped, or from a deleted workspace. Reading it as "gateway
  // unreachable" left a user running ungoverned for hours believing it was our
  // outage. Same tier posture as an outage (interactive fails open, unattended
  // stays blocked), but the message names the cause and the fix. A 401 with
  // `code: "workspace_deleted"` says once per session how to remove ACP, then
  // proceeds silently. (gatewaystack-connect#1693, from claude-code-acp-plugin 0.29.3.)
  function keyRejected(exec, next, status, code) {
    const tier = resolveTier()
    const deleted = code === 'workspace_deleted'
    const fix = deleted ? WORKSPACE_DELETED_FIX : KEY_REJECTED_FIX
    if (tier === 'interactive') {
      lapseLine({ kind: 'UNGOVERNED', tool: exec.name, tier, detail: `key rejected (HTTP ${status})` })
      if (deleted && !firstDeletedNotice(exec.agent?.session?.header?.id)) return next()
      ctx.logger.warn(`[ACP] ⚠ KEY REJECTED (HTTP ${status}): the key in ~/.acp/credentials is revoked or invalid — this call proceeded UNGOVERNED and unlogged, and every call will until it is fixed. ${fix}`)
      return next()
    }
    remember(deniedCalls, exec)
    return {
      kind: 'deny',
      reason: `[ACP] Key rejected (HTTP ${status}) — the key in ~/.acp/credentials is revoked or invalid; ${tier} tier stays blocked until it is fixed. ${fix}`,
    }
  }

  // --- Did the tool body run? ---
  // dsh sends a call that never ran (denied, approval declined, cancelled)
  // through tools/post-execute anyway, carrying its own "Error: <reason>"
  // text as the result. Reporting that as tool output made the gateway record
  // "the tool ran after a deny" for calls the harness had in fact stopped
  // (internal tracker), and would record a declined approval as approved.
  //
  // Three signals, each tied to this one call so that a miss can only ever
  // send a report, never silently drop real output from scanning:
  //   1. the plugin itself denied the call;
  //   2. dsh's own "aborted before dispatch" result code;
  //   3. the plugin asked, the result is an error, and the call never reached
  //      tools/execute (dsh enters that hook only for a call it dispatches).
  // A denial by a dsh guard or by another plugin is not ours to recognise and
  // is still reported. Keys are session + call id, because providers reuse
  // call ids. Bounded: a call that ends before post-execute is never removed.
  const CALL_MEMORY_CAP = 512
  const callKey = exec => {
    const id = exec?.callId
    if (typeof id !== 'string' || !id) return undefined
    return `${exec.agent?.session?.header?.id ?? ''}:${id}`
  }
  const remember = (set, exec) => {
    const key = callKey(exec)
    if (!key) return
    if (set.size >= CALL_MEMORY_CAP) set.delete(set.values().next().value)
    set.add(key)
  }
  const deniedCalls = new Set()
  const askedCalls = new Set()
  const askedAndDispatched = new Set()
  ctx.on('tools/execute', (exec, next) => {
    if (askedCalls.has(callKey(exec))) remember(askedAndDispatched, exec)
    return next()
  })
  /** True when the harness never ran this call's body. Clears the call's entries. */
  function neverRan(exec, result) {
    const key = callKey(exec)
    const denied = key ? deniedCalls.delete(key) : false
    const asked = key ? askedCalls.delete(key) : false
    const dispatched = key ? askedAndDispatched.delete(key) : false
    if (result?.error?.info?.code === 'ABORTED_BEFORE_DISPATCH') return true
    if (denied) return true
    return asked && !dispatched && result?.isError === true
  }

  // --- Pre-call policy check: the decision happens before the tool runs. ---
  ctx.on('tools/pre-execute', async (exec, next) => {
    // A call starts clean: an entry left by an earlier call with the same id
    // (one that ended before post-execute) must not decide this one.
    const startKey = callKey(exec)
    if (startKey) { deniedCalls.delete(startKey); askedCalls.delete(startKey); askedAndDispatched.delete(startKey) }
    // Read once per call: the body's claim and the ask branch must agree.
    const attended = attendance()
    let data
    try {
      try {
        data = await post('/govern/tool-use', checkPayload(exec, 'PreToolUse', attended), exec.signal)
      } catch (first) {
        // Retry once before applying the fail posture (gatewaystack-connect#690).
        // A confirmed incident on the Claude Code plugin: the gateway answered
        // HTTP 200 — an allow — at 4.635s, after the client had aborted at 4s,
        // and the unattended tier turned that allow into a deny. The slow
        // answers are cold starts, so the retry lands on a warm instance.
        // Retry only a transport failure: an HTTP status is the server
        // answering, and a caller-cancelled call is already gone.
        if (first?.httpStatus !== undefined || exec.signal?.aborted) throw first
        data = await post('/govern/tool-use', checkPayload(exec, 'PreToolUse', attended), exec.signal)
      }
    } catch (error) {
      if (error?.httpStatus === 401 || error?.httpStatus === 403) {
        return keyRejected(exec, next, error.httpStatus, error.code)
      }
      const detail = failureDetail(error, 'request timed out')
      // A machine that has never had an answer from ACP (typically a proxy or
      // firewall in the way) proceeds on every tier with a notice, unless the
      // operator chose to fail closed. A call the caller cancelled is not an
      // ACP failure and keeps the posture below. No home dir reads as connected.
      const dir = acpDir()
      if (dir !== null && !exec.signal?.aborted && !operatorFailClosed(dir) && neverConnected(dir)) {
        lapseLine({ kind: 'UNGOVERNED', tool: exec.name, tier: resolveTier(), detail, posture: 'never-connected' })
        if (claimNotProtectedNotice(dir)) ctx.logger.warn(notProtectedMessage(detail))
        return next()
      }
      const tier = resolveTier()
      if (tier === 'interactive') {
        // Lapse loudly and leave the audit trail ACP never saw.
        lapseLine({ kind: 'UNGOVERNED', tool: exec.name, tier, detail })
        ctx.logger.warn(`[ACP] ⚠ UNGOVERNED: gateway unreachable (${detail}) — ${exec.name} proceeded WITHOUT policy check. Lapse logged to ~/.acp/lapse.log.`)
        return next()
      }
      // Unattended tier: hold the line, say why honestly.
      remember(deniedCalls, exec)
      return {
        kind: 'deny',
        reason: `[ACP] Gateway unreachable (${detail}) — ${tier} tier stays blocked when policy can't be consulted (fail-closed for unattended agents; interactive sessions fail open).`,
      }
    }
    // A verdict the hook acts on marks this machine as having reached ACP.
    if (['allow', 'deny', 'ask'].includes(data?.decision)) {
      const dir = acpDir()
      if (dir !== null) markFirstContact(dir, `dsh-plugin/${PLUGIN_VERSION}`)
    }
    bump(exec, 'calls')
    if (data.decision === 'deny') {
      bump(exec, 'denied')
      remember(deniedCalls, exec)
      return { kind: 'deny', reason: `[ACP] Denied by policy: ${data.reason ?? 'policy did not return a reason'}` }
    }
    if (data.decision === 'ask') {
      bump(exec, 'asked')
      const gatewayReason = data.reason ?? 'approval required'
      if (!attended.claim) {
        // Nobody can answer dsh's prompt here, so the held call is blocked
        // rather than handed to an ask nobody will see. The gateway reason is
        // passed on unchanged (it may end with a console link).
        remember(deniedCalls, exec)
        return {
          kind: 'deny',
          reason: `[ACP] This call needs a person's approval and dsh cannot ask here (${NO_ASK_WHY[attended.mode]}), so it is blocked. Approve it in the ACP console, then run it again.\n\n${gatewayReason}`,
        }
      }
      remember(askedCalls, exec)
      const reason = typeof data.reason === 'string' && (data.reason.startsWith(ASK_PREFIX) || data.reason.startsWith('[ACP]'))
        ? data.reason
        : `[ACP] Approval required: ${gatewayReason}`
      return { kind: 'ask', reason }
    }
    if (data.warning) ctx.logger.warn(String(data.warning))
    return next()
  })

  // --- Post-call audit: the result is reported for scanning; a server block
  // turns the result into corrective feedback the model sees. ---
  ctx.on('tools/post-execute', async (exec, result, next) => {
    // Nothing ran, so there is no tool output to report or scan.
    if (neverRan(exec, result)) return next()
    let outputStr = ''
    // Declare `output_rewrite` only when a text-only rewrite loses nothing:
    // every block is text and the scan covered the whole output. Otherwise
    // the gateway records "detected" and we must not rewrite.
    let canRewrite = false
    try {
      canRewrite = Array.isArray(result.content) && result.content.every(block => block?.type === 'text')
      outputStr = result.content
        .map(block => block.type === 'text' ? block.text : `[${block.type} content]`)
        .join('\n')
      if (Buffer.byteLength(outputStr, 'utf8') > POST_HOOK_PAYLOAD_CEILING) {
        outputStr = outputStr.slice(0, POST_HOOK_PAYLOAD_CEILING)
        canRewrite = false
      }
    } catch { return next() }
    let data
    try {
      data = await post('/govern/tool-output', {
        ...checkPayload(exec, 'PostToolUse'),
        tool_output: outputStr,
        ...(canRewrite ? { capabilities: ['output_rewrite'] } : {}),
      }, exec.signal)
    } catch {
      // Post-hoc scanning is observability: silent pass-through, the call
      // already ran. The pre-call check is where unreachability gets loud.
      return next()
    }
    // Decide without touching next(), so a failure here falls through to a
    // single plain next() (fail open: the original output passes through).
    let replacement
    try {
      const notice = typeof data?.notice === 'string' && data.notice.trim() ? data.notice : undefined
      const isPii = data?.pii != null
      if (data?.action === 'block') {
        if (notice) ctx.logger.info(notice)
        return {
          kind: 'block',
          feedback: [{ type: 'text', text: `[ACP] Blocked: ${data.reason ?? 'policy'}` }],
        }
      }
      if (data?.action === 'redact') {
        if (notice) ctx.logger.info(notice)
        const text = typeof data.modified_tool_response === 'string'
          ? data.modified_tool_response
          : typeof data.modified_output === 'string' ? data.modified_output : data.tool_output
        // Rewrite only when declared; otherwise the gateway recorded
        // "detected" and the original passes through to match that record.
        if (canRewrite && typeof text === 'string') replacement = text
      } else if (notice && (isPii || !/^(off|0|false)$/i.test(process.env.ACP_SHADOW ?? ''))) {
        // PII notices always print; shadow-mode counterfactuals (#607) are
        // advisory, arrive with action "pass", and honour ACP_SHADOW=off.
        if (!isPii) bump(exec, 'notices')
        ctx.logger.info(notice)
      }
    } catch {
      replacement = undefined
    }
    if (replacement !== undefined) {
      // DLP/ad-block rewrite: the model sees the transformed output.
      return next().then(downstream => downstream?.kind === 'accept' && downstream.content === undefined && downstream.value === undefined
        ? { ...downstream, content: [{ type: 'text', text: replacement }] }
        : downstream)
    }
    return next()
  })
}
