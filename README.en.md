# autoagy

[中文](README.md) · [Security](SECURITY.md) · [Review and verification](docs/guardian-0.180.md)

Every AGY session that loads this plugin runs the same PreToolUse hook. Common low-risk actions may pass locally. Helium Low reviews other requests and can inspect local files, directories, Git history and public URLs, and search public documentation. Denials include feedback for the calling agent. A pass leaves AGY permission checks in place.

## Install and verify

Use Linux, Node.js 20 or newer, GNU timeout and an authenticated AGY CLI. Read-only command checks require bubblewrap, prlimit and user namespaces. Reviews can consume model quota. Inspect the build in a trusted directory first.

~~~sh
node scripts/install.mjs --build
diff -qr plugin dist/autoagy
agy plugin validate --strict ./dist/autoagy
node scripts/install.mjs
agy plugin list --json
~~~

Restart the session after installation or changes. Use `agy plugin disable autoagy` or `agy plugin enable autoagy` to change activation. The installer refuses to overwrite existing installations. See [recovery](SECURITY.md) for previous grants.

~~~sh
node plugin/bin/cli.mjs status
node plugin/bin/cli.mjs stats --days 7
node scripts/install.mjs --uninstall
~~~

## Development

Run `node --test test/*.test.mjs` for offline tests.

## License and attribution

This project derives from [JXMss/autoagy](https://github.com/JXMss/autoagy) and [openai/codex](https://github.com/openai/codex). Original upstream material remains under [Apache-2.0](LICENSES/Apache-2.0.txt). Gwen Stacy modified this project on 2026-12-31 and releases the changes and the combined work under [AGPL-3.0-only](LICENSE). See [NOTICE](NOTICE) for credits and changes.
