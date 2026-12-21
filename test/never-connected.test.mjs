// A machine that has never had an answer from ACP (no ~/.acp/first-contact)
// proceeds on every tier with a rate-limited "not protected yet" notice and a
// lapse.log line. After the first verdict, or when the operator chose to fail
// closed, the outage posture applies unchanged.
import { test, beforeEach, afterEach } from 'node:test'
import assert from 'node:assert/strict'
import { createServer } from 'node:http'
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readFileSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import {
  acpDir, apply, claimNotProtectedNotice, markFirstContact, neverConnected, notProtectedMessage, setTerminalForTest,
} from '../index.js'

delete process.env.CI
setTerminalForTest(true)

/** Minimal Cordis-shaped ctx that captures listeners and log lines. */
function fakeCtx({ approval } = {}) {
  const listeners = {}
  const warnings = []
  return {
    listeners,
    warnings,
    on: (event, fn) => { listeners[event] = fn },
    get: key => (key === 'approval' ? approval : undefined),
    logger: { warn: m => warnings.push(m), info: () => {} },
  }
}

/** Stub gateway answering every request with `status` and `json`. */
function answeringGateway(status, json) {
  const server = createServer((req, res) => {
    req.resume()
    req.on('end', () => {
      res.writeHead(status, { 'content-type': 'application/json' })
      res.end(JSON.stringify(json))
    })
  })
  return listen(server)
}

/** Stub gateway that accepts the request and never answers. */
function deadGateway() {
  return listen(createServer(req => { req.resume() }))
}

function listen(server) {
  return new Promise(resolve => server.listen(0, '127.0.0.1', () => {
    resolve({
      base: `http://127.0.0.1:${server.address().port}`,
      close: () => { server.closeAllConnections?.(); server.close() },
    })
  }))
}

const EXEC = {
  name: 'bash',
  arguments: { command: 'ls' },
  callId: 'call-1',
  signal: new AbortController().signal,
  agent: { session: { header: { id: 'sess-1', cwd: '/tmp' } } },
}

let home = ''
let saved
beforeEach(() => {
  saved = { HOME: process.env.HOME, ACP_FAIL_MODE: process.env.ACP_FAIL_MODE }
  delete process.env.ACP_FAIL_MODE
  home = mkdtempSync(join(tmpdir(), 'acp-dsh-never-'))
  process.env.HOME = home
})
afterEach(() => {
  for (const [k, v] of Object.entries(saved)) {
    if (v === undefined) delete process.env[k]
    else process.env[k] = v
  }
})

const acp = (...p) => join(home, '.acp', ...p)
const lapseLines = () => {
  try { return readFileSync(acp('lapse.log'), 'utf8').trim().split('\n').filter(Boolean).map(l => JSON.parse(l)) }
  catch { return [] }
}
const markConnected = () => {
  mkdirSync(acp(), { recursive: true })
  writeFileSync(acp('first-contact'), '{"at":"2026-01-01T00:00:00.000Z","client":"test/0"}\n')
}

/** One pre-execute against `base`; returns { decision, ran, warnings }. */
async function call(base, { agentTier = 'background', ctx = fakeCtx() } = {}) {
  apply(ctx, { governBase: base, token: 'gsk_test', agentTier, timeoutMs: 300 })
  let ran = false
  const decision = await ctx.listeners['tools/pre-execute'](EXEC, async () => { ran = true; return { kind: 'allow' } })
  return { decision, ran, warnings: ctx.warnings }
}

test('1-3. dead gateway, never connected: proceeds, notice at most once per 10 minutes, lapse line each call', async () => {
  const gw = await deadGateway()
  try {
    const first = await call(gw.base)
    assert.equal(first.ran, true)
    assert.equal(first.decision.kind, 'allow')
    assert.equal(first.warnings.length, 1)
    assert.ok(first.warnings[0].includes("This machine isn't protected yet"), first.warnings[0])
    let lines = lapseLines()
    assert.equal(lines.length, 1)
    assert.equal(lines[0].posture, 'never-connected')
    assert.equal(lines[0].kind, 'UNGOVERNED')
    assert.equal(lines[0].tier, 'background')
    assert.equal(first.warnings[0], notProtectedMessage(lines[0].detail))
    assert.equal(existsSync(acp('first-contact')), false)

    const second = await call(gw.base)
    assert.equal(second.ran, true)
    assert.equal(second.warnings.length, 0)
    lines = lapseLines()
    assert.equal(lines.length, 2)
    assert.equal(lines[1].posture, 'never-connected')

    writeFileSync(acp('notices', 'not-protected'), new Date(Date.now() - 11 * 60 * 1000).toISOString())
    const third = await call(gw.base)
    assert.equal(third.ran, true)
    assert.equal(third.warnings.length, 1)
    assert.ok(third.warnings[0].includes("This machine isn't protected yet"))
  } finally { gw.close() }
})

test('a refused connection names the system error code in the notice and lapse line', async () => {
  // Take a free port, then close it so the connection is refused.
  const gw = await answeringGateway(200, {})
  const base = gw.base
  gw.close()
  await new Promise(r => setTimeout(r, 20))
  const { decision, ran, warnings } = await call(base)
  assert.equal(ran, true)
  assert.equal(decision.kind, 'allow')
  const detail = lapseLines()[0].detail
  assert.match(detail, /: ECONNREFUSED$/)
  assert.equal(detail.split('ECONNREFUSED').length, 2, 'code appended once')
  assert.equal(warnings[0], notProtectedMessage(detail))
})

test('4. dead gateway, first-contact present: background tier stays blocked', async () => {
  markConnected()
  const gw = await deadGateway()
  try {
    const { decision, ran, warnings } = await call(gw.base)
    assert.equal(ran, false)
    assert.equal(decision.kind, 'deny')
    assert.match(decision.reason, /stays blocked/)
    assert.equal(warnings.length, 0)
    assert.equal(lapseLines().length, 0)
  } finally { gw.close() }
})

test('5. the first verdict writes first-contact once; afterwards an outage blocks the background tier', async () => {
  const ok = await answeringGateway(200, { decision: 'allow' })
  const dead = await deadGateway()
  try {
    const first = await call(ok.base)
    assert.equal(first.ran, true)
    assert.ok(existsSync(acp('first-contact')))
    const raw = readFileSync(acp('first-contact'))
    const text = raw.toString('utf8')
    assert.ok(text.endsWith('\n'))
    assert.equal(text.trim().split('\n').length, 1)
    const rec = JSON.parse(text)
    assert.ok(!Number.isNaN(Date.parse(rec.at)))
    assert.match(rec.client, /^dsh-plugin\/\d+\.\d+\.\d+/)

    const down = await call(dead.base)
    assert.equal(down.ran, false)
    assert.equal(down.decision.kind, 'deny')

    await call(ok.base)
    assert.deepEqual(readFileSync(acp('first-contact')), raw, 'never rewritten')
  } finally { ok.close(); dead.close() }
})

test('5b. a policy deny counts as an answer too; a body with no verdict does not', async () => {
  const empty = await answeringGateway(200, {})
  try {
    await call(empty.base)
    assert.equal(existsSync(acp('first-contact')), false)
  } finally { empty.close() }
  const deny = await answeringGateway(200, { decision: 'deny', reason: 'no' })
  try {
    const { decision } = await call(deny.base)
    assert.equal(decision.kind, 'deny')
    assert.ok(existsSync(acp('first-contact')))
  } finally { deny.close() }
})

test('6. a 401 keeps the key-rejected deny and is not a first contact', async () => {
  const gw = await answeringGateway(401, { error: 'invalid key' })
  try {
    const { decision, ran } = await call(gw.base)
    assert.equal(ran, false)
    assert.equal(decision.kind, 'deny')
    assert.match(decision.reason, /Key rejected \(HTTP 401\)/)
    assert.match(decision.reason, /~\/\.acp\/credentials/)
    assert.doesNotMatch(decision.reason, /unreachable/i)
    assert.equal(existsSync(acp('first-contact')), false)
  } finally { gw.close() }
})

test('7. a 503 on a never-connected machine proceeds with the notice', async () => {
  const gw = await answeringGateway(503, { error: 'down' })
  try {
    const { decision, ran, warnings } = await call(gw.base)
    assert.equal(ran, true)
    assert.equal(decision.kind, 'allow')
    assert.equal(warnings.length, 1)
    assert.equal(warnings[0], notProtectedMessage(lapseLines()[0].detail))
    assert.match(warnings[0], /HTTP 503/)
    assert.equal(existsSync(acp('first-contact')), false)
  } finally { gw.close() }
})

test('7b. a 404, 407 or 429 on a never-connected machine proceeds with the notice', async () => {
  for (const status of [404, 407, 429]) {
    home = mkdtempSync(join(tmpdir(), 'acp-dsh-never-'))
    process.env.HOME = home
    const gw = await answeringGateway(status, { error: 'x' })
    try {
      const { decision, ran, warnings } = await call(gw.base)
      assert.equal(ran, true, String(status))
      assert.equal(decision.kind, 'allow')
      assert.equal(warnings.length, 1)
      assert.match(warnings[0], /^\[ACP\] This machine isn't protected yet/)
      assert.equal(existsSync(acp('first-contact')), false)
      assert.equal(lapseLines()[0].posture, 'never-connected')
    } finally { gw.close() }
  }
})

test('7c. a 200 HTML page (captive portal) on a never-connected machine proceeds with the notice', async () => {
  const server = createServer((req, res) => {
    req.resume()
    req.on('end', () => {
      res.writeHead(200, { 'content-type': 'text/html' })
      res.end('<html><body>Sign in to the network</body></html>')
    })
  })
  const gw = await listen(server)
  try {
    const { decision, ran, warnings } = await call(gw.base)
    assert.equal(ran, true)
    assert.equal(decision.kind, 'allow')
    assert.equal(warnings.length, 1)
    assert.match(warnings[0], /^\[ACP\] This machine isn't protected yet/)
    assert.equal(existsSync(acp('first-contact')), false)
    assert.equal(lapseLines()[0].posture, 'never-connected')
  } finally { gw.close() }
})

test('7d. a 4xx carrying ACP deny on a never-connected machine is a verdict: applied, and first-contact written', async () => {
  for (const status of [429, 403]) {
    home = mkdtempSync(join(tmpdir(), 'acp-dsh-never-'))
    process.env.HOME = home
    const gw = await answeringGateway(status, { decision: 'deny', reason: 'rate limit reached' })
    try {
      const { decision, ran, warnings } = await call(gw.base)
      assert.equal(ran, false, String(status))
      assert.equal(decision.kind, 'deny')
      assert.equal(decision.reason, '[ACP] Denied by policy: rate limit reached')
      assert.equal(warnings.length, 0)
      assert.ok(existsSync(acp('first-contact')), String(status))
      assert.equal(lapseLines().length, 0)
    } finally { gw.close() }
  }
})

test('7e. a 4xx carrying ACP ask on a never-connected machine is a verdict: asked, and first-contact written', async () => {
  const gw = await answeringGateway(429, { decision: 'ask', reason: 'needs a person' })
  try {
    const { decision, ran } = await call(gw.base, { ctx: fakeCtx({ approval: {} }), agentTier: 'interactive' })
    assert.equal(ran, false)
    assert.equal(decision.kind, 'ask')
    assert.match(decision.reason, /needs a person/)
    assert.ok(existsSync(acp('first-contact')))
  } finally { gw.close() }
})

test('7f. a 4xx block page without a verdict is unchanged: 429 proceeds with the notice, 403 is key-rejected; no first-contact', async () => {
  const page = status => listen(createServer((req, res) => {
    req.resume()
    req.on('end', () => {
      res.writeHead(status, { 'content-type': 'text/html' })
      res.end('<html><body>Blocked by your network administrator</body></html>')
    })
  }))
  const g429 = await page(429)
  try {
    const { decision, ran, warnings } = await call(g429.base)
    assert.equal(ran, true)
    assert.equal(decision.kind, 'allow')
    assert.match(warnings[0], /^\[ACP\] This machine isn't protected yet/)
    assert.equal(lapseLines()[0].posture, 'never-connected')
    assert.equal(existsSync(acp('first-contact')), false)
  } finally { g429.close() }
  const g403 = await page(403)
  try {
    const { decision, ran } = await call(g403.base)
    assert.equal(ran, false)
    assert.match(decision.reason, /Key rejected \(HTTP 403\)/)
    assert.equal(existsSync(acp('first-contact')), false)
  } finally { g403.close() }
})

test('7g. never connected but ~/.acp is not writable: the background tier stays blocked as today', async t => {
  if (process.getuid?.() === 0) { t.diagnostic('root ignores directory permissions; covered by the lapse.log case'); return }
  mkdirSync(acp(), { recursive: true })
  writeFileSync(acp('lapse.log'), '')
  chmodSync(acp('lapse.log'), 0o666)
  chmodSync(acp(), 0o555)
  const gw = await deadGateway()
  try {
    const { decision, ran, warnings } = await call(gw.base)
    assert.equal(ran, false)
    assert.equal(decision.kind, 'deny')
    assert.match(decision.reason, /stays blocked/)
    assert.ok(!warnings.join('\n').includes("isn't protected yet"))
  } finally { chmodSync(acp(), 0o755); gw.close() }
})

test('7h. never connected but the lapse line cannot be written: the background tier stays blocked as today', async () => {
  mkdirSync(acp('lapse.log'), { recursive: true })
  const gw = await deadGateway()
  try {
    const { decision, ran } = await call(gw.base)
    assert.equal(ran, false)
    assert.match(decision.reason, /stays blocked/)
  } finally { gw.close() }
})

test('8c. an unreadable ~/.acp/failmode counts as closed; a missing one is open', async t => {
  if (process.getuid?.() === 0) { t.diagnostic('root reads any file'); return }
  mkdirSync(acp(), { recursive: true })
  writeFileSync(acp('failmode'), 'open\n')
  chmodSync(acp('failmode'), 0o000)
  const gw = await deadGateway()
  try {
    const { decision, ran } = await call(gw.base)
    assert.equal(ran, false)
    assert.equal(decision.kind, 'deny')
    assert.match(decision.reason, /stays blocked/)
    assert.equal(lapseLines().length, 0)
  } finally { chmodSync(acp('failmode'), 0o644) }
  try {
    const failmodeAsDir = mkdtempSync(join(tmpdir(), 'acp-dsh-never-'))
    home = failmodeAsDir
    process.env.HOME = home
    mkdirSync(acp('failmode'), { recursive: true })
    const { decision } = await call(gw.base)
    assert.equal(decision.kind, 'deny', 'a failmode that is a directory (EISDIR) is closed too')
  } finally { gw.close() }
})

test('8. the operator chose to fail closed: a never-connected background tier is denied', async () => {
  const gw = await deadGateway()
  try {
    mkdirSync(acp(), { recursive: true })
    writeFileSync(acp('failmode'), 'closed\n')
    const byFile = await call(gw.base)
    assert.equal(byFile.ran, false)
    assert.equal(byFile.decision.kind, 'deny')
    assert.match(byFile.decision.reason, /stays blocked/)

    writeFileSync(acp('failmode'), 'open\n')
    process.env.ACP_FAIL_MODE = 'closed'
    const byEnv = await call(gw.base)
    assert.equal(byEnv.ran, false)
    assert.equal(byEnv.decision.kind, 'deny')
    assert.match(byEnv.decision.reason, /stays blocked/)
    assert.equal(lapseLines().length, 0)
  } finally { gw.close() }
})

test('8b. an unknown ACP_FAIL_MODE is ignored and the file decides', async () => {
  const gw = await deadGateway()
  try {
    mkdirSync(acp(), { recursive: true })
    writeFileSync(acp('failmode'), 'closed\n')
    process.env.ACP_FAIL_MODE = 'sometimes'
    const { decision } = await call(gw.base)
    assert.equal(decision.kind, 'deny')
  } finally { gw.close() }
})

test('9. interactive tier, never connected: proceeds with the not-protected notice, not UNGOVERNED', async () => {
  const gw = await deadGateway()
  try {
    const { decision, ran, warnings } = await call(gw.base, { agentTier: 'interactive' })
    assert.equal(ran, true)
    assert.equal(decision.kind, 'allow')
    const all = warnings.join('\n')
    assert.ok(all.includes("isn't protected yet"), all)
    assert.ok(!all.includes('UNGOVERNED'), all)
  } finally { gw.close() }
})

test('10. first-contact as a directory reads as connected', async () => {
  mkdirSync(acp('first-contact'), { recursive: true })
  const gw = await deadGateway()
  try {
    const { decision, ran } = await call(gw.base)
    assert.equal(ran, false)
    assert.equal(decision.kind, 'deny')
  } finally { gw.close() }
})

test('10b. a first-contact check that errors other than ENOENT reads as connected', async () => {
  // ~/.acp is a file, so the lstat of ~/.acp/first-contact fails with ENOTDIR.
  writeFileSync(acp(), 'not a directory\n')
  assert.equal(neverConnected(acp()), false)
  const gw = await deadGateway()
  try {
    const { decision, ran } = await call(gw.base)
    assert.equal(ran, false)
    assert.equal(decision.kind, 'deny')
    assert.match(decision.reason, /stays blocked/)
  } finally { gw.close() }
})

test('a cancelled call keeps the outage posture on a never-connected machine', async () => {
  const gw = await deadGateway()
  try {
    const ctrl = new AbortController()
    const ctx = fakeCtx()
    apply(ctx, { governBase: gw.base, token: 'gsk_test', agentTier: 'background', timeoutMs: 300 })
    const pending = ctx.listeners['tools/pre-execute']({ ...EXEC, signal: ctrl.signal }, async () => ({ kind: 'allow' }))
    setTimeout(() => ctrl.abort(), 50)
    const decision = await pending
    assert.equal(decision.kind, 'deny')
  } finally { gw.close() }
})

// --- helpers ---------------------------------------------------------------

test('neverConnected is true only for a cleanly absent file', () => {
  assert.equal(neverConnected(acp()), true)
  markConnected()
  assert.equal(neverConnected(acp()), false)
})

test('acpDir never throws: a homedir() that throws gives null', () => {
  assert.equal(acpDir(() => '/h'), join('/h', '.acp'))
  assert.equal(acpDir(() => { throw new Error('no home') }), null)
})

test('markFirstContact writes one JSON line and never rewrites', () => {
  markFirstContact(acp(), 'dsh-plugin/9.9.9')
  const raw = readFileSync(acp('first-contact'), 'utf8')
  assert.deepEqual(Object.keys(JSON.parse(raw)), ['at', 'client'])
  assert.equal(JSON.parse(raw).client, 'dsh-plugin/9.9.9')
  markFirstContact(acp(), 'dsh-plugin/0.0.1')
  assert.equal(readFileSync(acp('first-contact'), 'utf8'), raw)
})

test('claimNotProtectedNotice: once per 10 minutes', () => {
  const t0 = Date.parse('2026-12-01T00:00:00Z')
  assert.equal(claimNotProtectedNotice(acp(), t0), true)
  assert.equal(claimNotProtectedNotice(acp(), t0 + 9 * 60 * 1000), false)
  assert.equal(claimNotProtectedNotice(acp(), t0 + 10 * 60 * 1000), true)
})

test('notProtectedMessage: exact text, with the certificate hint only for a certificate failure', () => {
  assert.equal(
    notProtectedMessage('fetch failed: ECONNREFUSED'),
    "[ACP] This machine isn't protected yet: ACP has never been reached from here (fetch failed: ECONNREFUSED). "
    + 'This call was not checked by ACP; it is listed in ~/.acp/lapse.log. '
    + 'Check that your network allows https://govern.agenticcontrolplane.com (a proxy or firewall may be blocking it), then re-run the installer.',
  )
  assert.equal(
    notProtectedMessage('fetch failed: SELF_SIGNED_CERT_IN_CHAIN'),
    "[ACP] This machine isn't protected yet: ACP has never been reached from here (fetch failed: SELF_SIGNED_CERT_IN_CHAIN). "
    + 'This call was not checked by ACP; it is listed in ~/.acp/lapse.log. '
    + 'Check that your network allows https://govern.agenticcontrolplane.com (a proxy or firewall may be blocking it), then re-run the installer. '
    + "The certificate was not trusted, which usually means a company proxy inspects HTTPS: re-running the installer lets it pick up your company's certificate.",
  )
})
