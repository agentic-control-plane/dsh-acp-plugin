// Local stand-ins for the tunnel tests: a TLS "gateway" and a CONNECT proxy.
// The certificate is a throwaway for localhost, made fresh on each run in a temp dir and removed on exit; it protects nothing.
import http from "node:http";
import https from "node:https";
import net from "node:net";
import { execFileSync } from "node:child_process";
import { existsSync, mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

export const NO_CERT_REASON = "the openssl command is not available, so the throwaway localhost certificate could not be made; tests that need the TLS stub are skipped";

function makeLocalhostCert() {
  const dir = mkdtempSync(join(tmpdir(), "acp-net-test-"));
  const cert = join(dir, "cert.pem");
  const key = join(dir, "key.pem");
  const base = ["req", "-x509", "-newkey", "rsa:2048", "-nodes", "-subj", "/CN=localhost", "-days", "1", "-keyout", key, "-out", cert];
  const san = ["-addext", "subjectAltName=DNS:localhost,IP:127.0.0.1"];
  // Older openssl builds have no -addext; Node then checks the name against the CN.
  let lastError = null;
  for (const args of [[...base, ...san], base]) {
    try {
      execFileSync("openssl", args, { stdio: "ignore", timeout: 20000 });
      if (existsSync(cert) && existsSync(key)) {
        process.on("exit", () => { try { rmSync(dir, { recursive: true, force: true }); } catch { /* temp dir */ } });
        return { cert, key };
      }
      lastError = new Error("openssl exited cleanly but wrote no certificate");
    } catch (err) {
      // Not installed: the TLS tests skip. Installed but failing: fail loudly.
      if (err?.code === "ENOENT") {
        try { rmSync(dir, { recursive: true, force: true }); } catch { /* temp dir */ }
        return null;
      }
      lastError = err;
    }
  }
  try { rmSync(dir, { recursive: true, force: true }); } catch { /* temp dir */ }
  throw new Error(`openssl is installed but could not make the throwaway localhost certificate (${lastError?.message || "unknown error"})`);
}

const made = makeLocalhostCert();
/** Absolute paths (strings), or null when openssl is not installed. */
export const CERT = made ? made.cert : null;
export const KEY = made ? made.key : null;

const listen = (server) => new Promise((r) => server.listen(0, "127.0.0.1", () => r(server.address().port)));

/** `handler(req, body)` returns { status, json } or { status, raw, type } or null (never answer). Default: 200 { decision: "allow" }. */
export async function startTlsGateway(handler = () => ({ status: 200, json: { decision: "allow" } })) {
  if (!CERT) throw new Error(NO_CERT_REASON);
  const seen = [];
  const server = https.createServer({ cert: readFileSync(CERT), key: readFileSync(KEY) }, (req, res) => {
    let body = "";
    req.on("data", (c) => { body += c; });
    req.on("end", () => {
      seen.push({ url: req.url, method: req.method, headers: req.headers, body });
      const out = handler(req, body);
      if (!out) return;
      if (out.status === 204) { res.writeHead(204); res.end(); return; }
      res.writeHead(out.status, { "content-type": out.type ?? "application/json", ...(out.headers ?? {}) });
      res.end(out.raw ?? JSON.stringify(out.json ?? {}));
    });
  });
  const port = await listen(server);
  // "localhost", not the IP: the certificate is checked against the name.
  return { seen, port, base: `https://localhost:${port}`, close: () => { server.closeAllConnections?.(); server.close(); } };
}

/**
 * A CONNECT proxy that only ever dials loopback. `proxy.status = 407` makes it refuse;
 * `proxy.delayMs` delays every answer; `proxy.upstreamPort` dials that port whatever
 * the target says (so the target's own port can stand for a blocked direct route).
 */
export async function startConnectProxy() {
  const connects = [];
  const state = { status: 200, delayMs: 0, upstreamPort: null };
  const server = http.createServer((req, res) => { res.writeHead(400); res.end(); });
  server.on("connect", (req, clientSocket, head) => {
    connects.push({ target: req.url, auth: req.headers["proxy-authorization"] });
    clientSocket.on("error", () => {});
    const answer = () => {
      if (clientSocket.destroyed) return;
      if (state.status !== 200) { clientSocket.end(`HTTP/1.1 ${state.status} Refused\r\n\r\n`); return; }
      const [host, port] = req.url.split(":");
      if (host !== "localhost" && host !== "127.0.0.1") { clientSocket.end("HTTP/1.1 403 Forbidden\r\n\r\n"); return; }
      const upstream = net.connect(Number(state.upstreamPort ?? port), "127.0.0.1", () => {
        if (clientSocket.destroyed) { upstream.destroy(); return; }
        clientSocket.write("HTTP/1.1 200 Connection Established\r\n\r\n");
        if (head.length) upstream.write(head);
        upstream.pipe(clientSocket);
        clientSocket.pipe(upstream);
      });
      upstream.on("error", () => clientSocket.destroy());
      clientSocket.on("error", () => upstream.destroy());
      clientSocket.on("close", () => upstream.destroy());
    };
    if (state.delayMs > 0) setTimeout(answer, state.delayMs); else answer();
  });
  const port = await listen(server);
  return {
    connects, port, url: `http://127.0.0.1:${port}`,
    set status(v) { state.status = v; },
    set delayMs(v) { state.delayMs = v; },
    set upstreamPort(v) { state.upstreamPort = v; },
    close: () => { server.closeAllConnections?.(); server.close(); },
  };
}

/** A port where a "direct" connection is accepted, counted and dropped: a blocked direct route. */
export async function startBlockedDirect() {
  const sockets = [];
  const server = net.createServer((s) => { sockets.push(s); s.on("error", () => {}); s.destroy(); });
  const port = await listen(server);
  return { port, get connections() { return sockets.length; }, close: () => server.close() };
}

/** A loopback port with nothing listening on it. */
export async function closedPort() {
  const server = net.createServer();
  const port = await listen(server);
  await new Promise((r) => server.close(r));
  return port;
}
