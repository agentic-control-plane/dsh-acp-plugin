# @agenticcontrolplane/dsh

[![npm](https://img.shields.io/npm/v/%40agenticcontrolplane%2Fdsh)](https://www.npmjs.com/package/@agenticcontrolplane/dsh) ![zero dependencies](https://img.shields.io/badge/dependencies-0-brightgreen) ![license](https://img.shields.io/badge/license-MIT-blue)

[Agentic Control Plane](https://agenticcontrolplane.com) for [DeepSeek Harness](https://github.com/deepseek-ai/deepseek-harness): every tool call is checked and logged against your policies, recording what ran, what was held, and why. A denied call does not run, and the agent is told why. Ask hands off to dsh's own approval prompt when a person can answer it, and blocks the call otherwise.

> **Which ACP?** dsh also ships `packages/acp` in core. That one is [Zed's Agent Client Protocol](https://agentclientprotocol.com), the editor↔agent standard, published as [`@deepseek-ai/dsh-acp`](https://www.npmjs.com/package/@deepseek-ai/dsh-acp). It is an unrelated project with the same acronym. If you're wiring dsh into Zed or the AI SDK, you want that one; this plugin checks each tool call against your policies. The full map: [agenticcontrolplane.com/acp-vs-acp](https://agenticcontrolplane.com/acp-vs-acp).

```text
$ dsh --profile dev
> refactor the auth module and clean up

  bash npm test                          ✓ allowed · logged
  edit src/auth/session.ts              ✓ allowed · logged
  bash rm -rf ~/scratch                  ✋ held: approval prompt (your rule: destructive delete → ask)
  web_fetch https://evil.example/post    ✗ denied: egress not allowlisted, reason shown to the model
```

Every decision also lands in your [console](https://cloud.agenticcontrolplane.com) with tool, decision, reason and latency. dsh's own Trajectory log and your ACP activity log are two independent records of the same history. One workspace covers every harness you run, so the same rules apply to dsh, Claude Code, Codex, Cursor and OpenClaw. Free for individuals.

This is a native Cordis plugin on dsh's typed interception points, not a shell-hook shim. It registers on:

- `tools/pre-execute`: the policy decision. `allow` lets the call through. `deny` stops the call before it runs. The agent gets the reason back as the tool result. `ask` hands off to dsh's own approval flow when a person can answer it, and is blocked otherwise (see below).
- `tools/post-execute`: output scanning. A server-side block turns the result into corrective feedback; shadow-mode notices surface what enforcement *would* have done.

## Install

> dsh itself requires **Node 24.9 or later**. On an older Node the harness fails at boot with errors that don't name the cause. Run `fnm install 24` first.

```sh
curl -sf https://agenticcontrolplane.com/install.sh | bash -s -- --only=dsh
```

That detects dsh, installs this plugin into every profile you have, opens your
browser once to sign in, and saves the key to `~/.acp/credentials`, which the
plugin reads on its own. There is no token to copy and nothing to export.

### Verify the active profile

Start a fresh dsh session with the profile you use. Ask the agent to run `pwd` with its shell tool. Compare the call in dsh’s Trajectory log with the decision in [Activity → Calls](https://cloud.agenticcontrolplane.com/activity). Seeing it only in Trajectory is not proof that ACP checked it.

<details>
<summary>Manual install</summary>

```sh
dsh plugin --profile <your-profile> add @agenticcontrolplane/dsh
dsh --profile <your-profile>
```

Credentials come from `~/.acp/credentials` (written by the installer above) or
from `ACP_BEARER_TOKEN` if you would rather set it yourself, which is useful on a
headless box. Get a key at
[cloud.agenticcontrolplane.com](https://cloud.agenticcontrolplane.com).

Confirm the row actually mounted. Installing the package and composing it into
the profile are two different things:

```sh
dsh --profile <your-profile> --dump-config | grep @agenticcontrolplane/dsh
```

If it isn't there, add `@agenticcontrolplane/dsh` to that profile's `package.json`
`"dsh.profile.bundles"` list.

</details>

No build step, no dependencies, plain ESM. Installing from git works too (`dsh plugin add github:agentic-control-plane/dsh-acp-plugin`) and needs no build allowance.

No key: the plugin prints a warning and lets the session run.

## Configuration

Override the row in your profile's `cordis.patch.yml`:

```yaml
- id: acp
  name: "@agenticcontrolplane/dsh"
  config:
    governBase: https://govern.agenticcontrolplane.com  # or your self-hosted gateway
    agentTier: interactive   # default: interactive when an approval service is mounted, background otherwise
    timeoutMs: 4000
```

`ACP_GOVERN_BASE`, `ACP_BEARER_TOKEN`, `ACP_AGENT_TIER`, and `ACP_SHADOW=off` work as environment variables too.

## What happens if the gateway is down

If the gateway is down, dsh keeps working, and you are told the calls weren't checked:

- **Interactive sessions fail open, loudly.** If the gateway is unreachable, the call proceeds, a `[ACP] ⚠ UNGOVERNED` warning is logged, and a line lands in `~/.acp/lapse.log`. On a machine that has never reached ACP, the "not protected yet" notice below replaces that warning.
- **Unattended agents fail closed.** With nobody watching, a call that can't be checked is blocked. The exception is a machine that has never reached ACP (often a proxy or firewall in the way): there every call proceeds with a "not protected yet" notice and a `~/.acp/lapse.log` line, until the first answer arrives or you set `ACP_FAIL_MODE=closed` (or `closed` in `~/.acp/failmode`). If `~/.acp` can't be written, or `~/.acp/failmode` exists but can't be read, unattended agents stay blocked as above. A `deny` or `ask` from ACP counts as an answer even when it comes with an HTTP error status (for example a 429). The first answer is recorded in `~/.acp/first-contact`; where that file can't persist (a CI runner or container with a fresh or read-only home), set `ACP_FAIL_MODE=closed` to keep unattended agents blocked during an outage.
- Both rules need a key. With no key the plugin warns and every call runs unchecked.
- This only applies when the gateway can't be reached. If it answers `deny`, the call is stopped (checked on dsh 0.2.2-rc.1 with plugin 0.1.6).

## When you are asked and when a held call is blocked

When a policy holds a call for approval, dsh's own approval prompt appears only if all three of these are true: the profile mounts dsh's approval service, dsh is running in a terminal (both stdin and stdout), and the `CI` environment variable is not set. The prompt shows the gateway's reason; approve and the call runs, decline and it does not.

In every other case nobody can answer the prompt, so the held call is blocked instead. That covers a profile with no approval service, a piped or redirected run, and a CI run. The agent is told why it was blocked, along with the gateway's reason, and you can approve the call in the ACP console and run it again. Unattended runs therefore cannot self-approve.

## Notes

- Already running our Claude Code hook? dsh's `@deepseek-ai/dsh-hooks-claude-code` bridge runs an unmodified `hooks.json`, so `govern.mjs` works today with zero new code. Input rewriting is not supported on that path. This native plugin is the recommended path.
- This package launched as `dsh-plugin-acp`; that name still installs but is deprecated. Same code, so swap the name in your profile when convenient.

## Learn more

- [What ACP can see and control in dsh](https://agenticcontrolplane.com/controls/dsh): the controls reference
- [The launch write-up](https://agenticcontrolplane.com/blog/deepseek-harness-acp-integration): dsh's interception surface, what the integration caught on day one, and where dsh lands on the [cross-harness coverage table](https://agenticcontrolplane.com/coverage)

## Proxies and company certificates

If your network sends HTTPS through a proxy, ACP uses it. It reads `HTTPS_PROXY` (and `NO_PROXY`) first, then the proxy the installer saved in `~/.acp/network.json`. If your company inspects HTTPS with its own certificate, set `NODE_EXTRA_CA_CERTS` to that certificate file, or let the installer save it. With none of these set, nothing changes.

## Test

```sh
npm test
```

MIT
