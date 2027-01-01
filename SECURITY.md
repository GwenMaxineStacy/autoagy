# Security and recovery

Modified by Gwen Stacy on 2026-12-31. See NOTICE.

AGY invokes this plugin for PreToolUse. A pass returns an empty JSON object so the host decides whether execution may proceed. Missing hooks, disabled plugins and actions outside the hook are outside its protection. Keep host permissions restrictive. Use disposable fixtures for permissive-mode testing.

The reviewer receives the proposed action, workspace paths, project rules, root user messages, available delegation context and relevant task origins. AGY may transmit this information and inspected file contents to its model provider. A sensitive name triggers review but cannot guarantee a refusal. Keep secrets out of prompts, tool arguments and test data.

The plugin checks file identity before reusing selected approvals. Host execution happens after this check. Concurrent changes, compromised executables, shell configuration and repository-specific Git behavior can invalidate assumptions. Use trusted executables and workspaces. Protect `~/.gemini/autoagy`, where local decision metadata and hashed decision bindings and private turn files are stored. Turn files retain filtered root prompts, recognized task commands and denial history across invocations. They can contain personal information and have no automatic expiration.

## Tool delivery in AGY 1.6.6

One isolated YOLO session returned search results without a matching plugin decision or reviewer input. A native wildcard probe stopped the search, and two later runs with the packaged plugin denied it, including a replay of the original proposal. The cause of the earlier gap is unknown. Keep sensitive information out of search queries and enforce required restrictions at the host. A missing decision provides no evidence of approval.

The CLI submitted a local MCP call and a sandbox escalation for review. URL reads and explicit permission requests were tested with synthetic hook inputs because those tools were unavailable to the model in the test sessions. See the [validation details](docs/guardian-0.180.md).

## Local investigation

The nested hook returns observations through a tool refusal. Native execution stays blocked. Commands run with a clean environment, read-only filesystem access and OS-level isolation (separate namespaces and seccomp on Linux; Seatbelt `sandbox-exec` with socket/network syscall denial on macOS). If the platform sandbox cannot start, the hook withholds the observation. A command can inspect the directory selected by the reviewer even outside the original workspace. Use trusted workspaces and system binaries.

Path checks, credential-pattern detection and structured-field redaction reduce exposure. They cannot recognize every secret, especially arbitrary encodings, compressed Git history or data changed concurrently. Avoid repositories containing real credentials. The cancellation hook stops subsequent model invocations and cannot undo work already running.

## Network investigation

The local shell stays offline. The reviewer can request public searches and inspect a literal HTTP(S) URL in the proposal through a separate GET or HEAD handler. The handler checks DNS results, connects to one validated address, and sends no caller credentials, cookies, custom headers or body. It rejects redirects, special network ranges, oversized bodies and incomplete responses. Only an explicitly selected loopback origin in a disposable test HOME is used for local integration tests. Keep private information out of URLs and search terms. Search providers receive the approved query, and HTTP servers can observe requests. A GET can have effects on a poorly designed service.

The reviewer sees a snapshot. A subsequent client download can differ from that snapshot. Prefer a pinned artifact verified before execution. A withheld observation cannot prove that a script is safe. Every new root user message invalidates earlier cached decisions, including those of delegated sessions.

## Recover recorded grants from earlier releases

Close AGY sessions and back up the settings, hooks and setup record. From a trusted checkout run `node legacy/revoke.mjs` to preview changes.

Check the setup record under `~/.gemini/autoagy` or the original `AUTOAGY_HOME`. Only when it matches this account, run `node legacy/revoke.mjs --apply`.

This removes recorded grants, restores recorded settings and removes the matching tripwire registration and script. It leaves the plugin and other data in place. Without a setup record, only a recognized orphaned tripwire registration and its script can be removed. Settings remain untouched. For malformed or unexpected records, check the original backups before retrying. Each JSON file is replaced separately. A failure can leave a partial recovery, with the setup record retained for another run.

## Trusted session owner

This connection assumes trusted native hook envelopes and a protected local account. Registration pins the owner, canonical AGY artifact directory and filesystem identity to each root and its registered callers. Private directories, owner-only key files and a fresh two-way challenge authenticate local connections within that boundary. They cannot attest that AGY launched a particular hook. A process able to read the same account’s keys, forge native hook input or alter the transcripts is outside this boundary. Such a deployment needs additional OS isolation or a trusted host channel.

A verified SessionStart keeps a dedicated adapter and reviewer alive independently of the invoking shell. Reattachment rotates decision authority, including pending requests. New reviews need current native user history. Invalid bindings and unavailable registered endpoints block requests. Legacy events without an artifact field or registration retain the one-shot path.

There is no idle shutdown. A closed main session can leave the adapter, reviewer, local key and socket, conversation data and memory resident. An explicit adapter shutdown closes the stream and waits for natural EOF. A stuck child may delay it indefinitely. After an abrupt adapter failure, treat leftover endpoints as unavailable. Never remove a live endpoint just because a client disconnected. Verify ownership and child exit before manual recovery.

The command hook can establish local read evidence from regular file identities and bounded, nonrecursive workspace listings. For a write, single-path permission request or literal executable, a local target match can only repeat a refusal. It can never authorize repeated execution.

Only trusted host code can supply an external repeat-effect proof. Its version must cover all effective permissions, recipients and external state. A replay key requires enforced deduplication at the recipient. Tool-supplied flags cannot establish either guarantee. Local file identities and observation stamps detect changes before return. They cannot make subsequent execution atomic or protect against a hostile process running under the same account.
