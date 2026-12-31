# autoagy

[English](README.en.md) · [审核规则和验证](docs/guardian-0.180.md) · [安全边界](SECURITY.md)

autoagy 在 AGY 调用工具前检查请求。所有加载此插件的会话都经过同一个 PreToolUse 入口。常见低风险操作可免审，其他操作交给 Helium Low。审核员可只读调查本地文件、Git、公开链接及网页搜索结果。拒绝时，执行模型会收到具体理由或故障说明。通过时由 AGY 继续处理自身权限。

## 安装与检查

适用于 Linux、Node.js 20 以上、GNU timeout 和已登录的 AGY。只读命令调查还需要 bubblewrap、prlimit 和用户命名空间。审核可能消耗订阅额度。先在可信目录检查发布内容。

~~~sh
node scripts/install.mjs --build
diff -qr plugin dist/autoagy
agy plugin validate --strict ./dist/autoagy
node scripts/install.mjs
agy plugin list --json
~~~

安装或切换插件后请重启会话。可用 `agy plugin disable autoagy` 暂停，用 `agy plugin enable autoagy` 恢复。从仓库根目录查看说明、近七天的统计或卸载。

~~~sh
node plugin/bin/cli.mjs status
node plugin/bin/cli.mjs stats --days 7
node scripts/install.mjs --uninstall
~~~

若发现旧版授权记录，先阅读[恢复说明](SECURITY.md)。安装器不会自动覆盖已有插件。

## 开发

`node --test test/*.test.mjs` 使用合成请求和临时目录。真实会话的核验入口见[验收说明](docs/guardian-0.180.md)。

## 许可与来源

本项目基于 [JXMss/autoagy](https://github.com/JXMss/autoagy) 和 [openai/codex](https://github.com/openai/codex) 衍生。上游原始部分沿用 [Apache-2.0](LICENSES/Apache-2.0.txt)。Gwen Stacy 于 2026-12-31 修改了本项目，修改部分和整体衍生作品按 [AGPL-3.0-only](LICENSE) 发布。署名与修改说明见 [NOTICE](NOTICE)。
