# autoagy

Before AGY CLI calls a tool, autoagy uses an independent, read-only reviewer to check risk and user authorization and sends refusal reasons back to the agent.

[简体中文](README.md) · **English** · [Review rules and evidence in Chinese](docs/guardian-0.180.md) · [Security and recovery](SECURITY.md)

`0.3.1` · `Linux x86-64 / macOS` · `Node.js >= 20` · `Tested on AGY CLI 1.6.7` · `Codex 0.180.0 policy parity` · [AGPL-3.0-only](LICENSE)

## How a tool request gets reviewed

Suppose the agent wants to run a local script. The reviewer can read the script and compare its effects with your instructions. If you withdraw permission during review, the plugin blocks the action even if the model later approves it. AGY still applies its own permission checks after a pass.

> The plugin adds no standing grants. The agent can use the refusal reason to revise its proposal and request a new review.

| Stage | What autoagy checks |
| --- | --- |
| Local checks | Eligible low-risk requests can skip model review. Ordinary workspace writes also require access checks on the target and its parent. Read-only targets, uncertain permissions and sensitive paths trigger review or a block. |
| Decision cache | Every reviewed tool uses the same check. Reuse requires unchanged authority, action, target and evidence. Approval also requires proof of safe repetition. Each session pair holds up to 64 entries for 15 minutes from the initial decision. |
| Independent review | The [reviewer](plugin/agents/autoagy-guardian.md) uses `gemini-helium-low` in `plan` mode with `--sandbox` and `request-review`. It inherits neither MCP servers nor customizations. |
| Read-only inspection | The reviewer can inspect local scripts, deletion targets and Git state. A separate network reader can check public script URLs in the proposal. The reviewer cannot perform the proposed action. |
| Policy source | [policy.md](plugin/prompts/policy.md) and [policy_template.md](plugin/prompts/policy_template.md) match the pinned Codex 0.180.0 Guardian files byte for byte. The [parity tests](test/guardian-parity.test.mjs) check both SHA-256 hashes. At runtime the plugin adapts the request to AGY tools and the response protocol. |

~~~mermaid
flowchart TD
  A["PreToolUse receives a request"] --> B{"Is the turn still active?"}
  B -->|No| Z["Stop and wait for a new user message"]
  B -->|Yes| C{"Exempt from review?"}
  C -->|Yes| P["Return to AGY permission checks"]
  C -->|No| D["Read history and check authorization"]
  D --> E{"Valid cached decision?"}
  E -->|Allow| P
  E -->|Deny| J
  E -->|No| F["One review session with one or more ordered packets"]
  F --> G{"Valid receipts and decision?"}
  G -->|No| X["Block and report the failure"]
  G -->|Yes| H{"Policy allows the action?"}
  H -->|Yes| I{"Authorization and target still valid?"}
  I -->|Yes| P
  I -->|No| Y["Block stale approval and reassess if eligible"]
  H -->|No| J["Return the refusal reason and count the denial"]
  J -->|3 consecutive denials or 10 in the last 50 reviews| Z
~~~

The **circuit breaker** counts policy denials only. Three consecutive denials or 10 denials in the last 50 reviews stop further tool calls in the current turn. A new user message starts a fresh turn. Timeouts, cancellations, incomplete history and service failures also block the action, but do not count as policy denials. The plugin cannot undo work already in progress.

### Cross-turn reuse

The [root connection](plugin/lib/connection.mjs) starts on a verified SessionStart. Independent hooks use a private Unix socket to share one review process and conversation per root. Subsequent reviews send only new context and the complete current action. The plugin sends no messages while idle. Each root can retain processes and memory even after disconnection or closure. Only offline stand-ins have exercised this path. Review the [trust boundary](SECURITY.md#trusted-session-owner) before deployment.

### How long histories reach the reviewer

In isolated tests, AGY CLI 1.6.7 clipped a single input at about 192 KB. The proposed action at the end could disappear. The [transport](plugin/lib/transport.mjs) splits data at character boundaries into packets of up to 180,000 UTF-8 bytes. It does not trim history to fit a total byte limit.

Short inputs take one round. Longer inputs preserve the order of the latest request, history, permissions and complete action. Earlier rounds acknowledge receipt only. The last round returns a single decision. The plugin compares each packet with the full review transcript and verifies random `BEGIN` and `END` codes in order. Missing packets or incorrect receipts block the action. All packets share a 90-second review budget. A failed persistent review blocks the current action. Legacy one-shot reviews allow up to three attempts.

Splitting a request cannot restore history lost before it reached the plugin. The plugin checks the full transcript first. If it cannot verify the original text, it blocks the action and reports an input failure.

## Platform support

| Platform | Status | Requirements and limits |
| --- | --- | --- |
| Linux x86-64 | Supported and tested | Node.js 20 or newer, GNU `timeout` and a signed-in AGY CLI. Read-only command inspection also needs `bubblewrap`, `prlimit`, user namespaces and `seccomp`. |
| Linux ARM64 | Untested | The [command sandbox](plugin/lib/sandbox.mjs) includes ARM64 `seccomp` rules. We have not verified them on hardware. |
| macOS on Apple Silicon or Intel | Supported (Apple Silicon tested) | Node.js 20 or newer and a signed-in AGY CLI. The hook launcher uses `/usr/bin/timeout` (macOS 15+), Homebrew `gtimeout`, or a built-in `/usr/bin/perl` fallback. [State locks](plugin/lib/lock.mjs) query `proc_pidinfo` (via Command Line Tools / Xcode / Homebrew Python 3, falling back to `/bin/ps`). Read-only command inspection uses macOS Seatbelt (`/usr/bin/sandbox-exec`) with a native Mach-O `git` binary. |
| Native Windows | Unsupported | Requires `/bin/sh`, POSIX paths and permissions, `process.getuid()`, Linux `/proc` and the inspection sandbox. |
| WSL2 | Potentially compatible, no support guarantee | Untested. User namespaces and sandbox support need verification. |
| WSL1 | Unsupported | Does not meet the Linux sandbox requirements. |

## Quick start

Run these commands at the root of a trusted checkout. Check that `node` and `agy` are available. The plugin looks for executables in `~/.local/bin`, `/opt/homebrew/bin` (on macOS), `/usr/local/bin` and `/usr/bin`. Reviews can consume model quota. Read the [data and permission boundaries](SECURITY.md) before sending requests.

### 1. Validate and install

~~~sh
node scripts/install.mjs --validate
node scripts/install.mjs
agy plugin list --json
~~~

The [installer](scripts/install.mjs) stages a temporary package from `plugin/`, validates it in strict mode and calls AGY's native installer. You can install without building `dist/`. The installer refuses to overwrite an existing plugin. If it detects an old grant record, follow the [recovery instructions](SECURITY.md) first.

### 2. Verify activation

Find `autoagy` in the native plugin list. Check that `enabled` is `true`, the agent is `autoagy-guardian` and the hook is `autoagy`. Validate the installed directory using the listed `path`. Replace the example path if yours differs.

~~~sh
agy plugin validate --strict "$HOME/.gemini/config/plugins/autoagy"
~~~

Strict validation checks the package structure. Use `agy plugin list --json` to check activation. Restart the AGY session after installation or a change in activation.

### 3. Pause, upgrade or uninstall

| Action | Command |
| --- | --- |
| Pause | `agy plugin disable autoagy` |
| Resume | `agy plugin enable autoagy` |
| Uninstall | `agy plugin uninstall autoagy` |

To upgrade, run `node scripts/install.mjs --validate` in the new checkout first. If validation passes, uninstall the previous plugin, then repeat the installation and verification steps above. Uninstalling cannot undo earlier actions.

## Configuration, logs and limits

By default, autoagy uses the reviewer's `outcome`. For scoring mode, set `AUTOAGY_DENY_THRESHOLD_BASIS_POINTS` to an integer from 0 to 10000 in the environment that launches AGY. The reviewer reports `p_deny` as an integer percentage. The plugin denies the action when `p_deny × 100` reaches or exceeds the threshold. For example, a threshold of `5000` denies at 50% or higher. An invalid setting blocks requests that require review.

~~~sh
node plugin/bin/cli.mjs status
node plugin/bin/cli.mjs stats --days 7
~~~

`status` prints guidance only. `stats` reads `~/.gemini/autoagy/logs/decisions.jsonl` and the previous rotated log. For multi-packet reviews, it sums the final counters for each round. Cumulative counters from the host can inflate the sum. Missing counters leave gaps. Use the figures as estimates only. They cannot establish billing or remaining quota.

- **Coverage** depends on AGY delivering a request to the hook. AGY and Codex expose different tools, network permissions and host approval interfaces. The plugin has no fallback model.
- **Context compaction** stays under AGY's control. Tests showed no explicit compaction event. A `checkpoint` and changes in usage cannot prove compaction. Receipts verify delivery but cannot guarantee that the model retained every detail.
- **Data handling** includes user requests, workspace paths, project rules and inspection results. AGY may send them to the model provider. Protect `~/.gemini/autoagy/`, which also holds turn state and cached decisions. Keep secrets out of requests.

## Development and verification

~~~text
autoagy/
├── plugin/
│   ├── agents/    Independent reviewer
│   ├── bin/       Hook entry points and statistics
│   ├── lib/       History, transport, inspection and decisions
│   └── prompts/   Pinned review policies
├── scripts/       Installation, packaging and zero-skip checks
├── test/          Synthetic requests and regression tests
├── docs/          Review rules and verification notes
└── legacy/        Recovery tools for earlier grants
~~~

Use a clean checkout for the [CI build check](.github/workflows/tests.yml). The `--build` option reuses an identical `dist/autoagy` directory. If the contents differ, it refuses to overwrite them. Move the old directory to a separate backup location or use a clean checkout.

~~~sh
node scripts/install.mjs --build
diff -qr plugin dist/autoagy
~~~

The `npm test` script in [package.json](package.json) runs `node --test test/*.test.mjs`. To reproduce the CI check for skipped tests, run these commands in Bash. CI runs on Node.js 22 across Ubuntu 24.04 (Linux) and macOS 15 (Apple Silicon and Intel).

~~~sh
set -o pipefail
node --test --test-reporter=tap test/*.test.mjs | tee tap.txt
node scripts/assert-no-skips.mjs tap.txt
~~~

Routine tests use synthetic data and require no model account. See the [review and verification notes](docs/guardian-0.180.md) for live testing methods and limits.

## License and attribution

This project derives from `JXMss/autoagy` and `openai/codex`. Original upstream material remains under [Apache-2.0](LICENSES/Apache-2.0.txt). Gwen Stacy modified this project on 2026-12-31 and releases the changes and the combined work under [AGPL-3.0-only](LICENSE). See [NOTICE](NOTICE) for credits and changes.
