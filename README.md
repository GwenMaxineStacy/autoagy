# autoagy

autoagy 在 AGY CLI 调用工具前，用独立的只读审核员检查操作风险和用户授权，并将拒绝理由直接交还执行模型。

**简体中文** · [English](README.en.md) · [审核规则与实测](docs/guardian-0.180.md) · [安全与恢复](SECURITY.md)

`0.3.1` · `Linux x86-64 / macOS` · `Node.js >= 20` · `AGY CLI 1.6.7 实测` · `Codex 0.180.0 核心策略对齐` · [AGPL-3.0-only](LICENSE)

## 从工具请求到裁决

假设执行模型准备运行一个本地脚本。审核员可以先读脚本，核对它会更改什么、用户允许了什么。如果用户在审核期间撤回授权，即使模型稍后返回批准，插件也会阻止这次操作。通过审核后，AGY 仍会执行自己的权限检查。

> 插件不会授予长期权限。执行模型收到拒绝理由后，可以调整方案再请求审核。

| 环节 | autoagy 的处理方式 |
| --- | --- |
| 本地筛选 | 符合规则的低风险请求可免审。普通工作区写入还要检查目标及父目录的实际访问权限。只读、权限不明或涉及敏感路径的请求转审或被阻止。 |
| 裁决缓存 | 所有需审操作共用同一检查。复用时核对目标、证据、完整调用和授权。复用批准还需证明重复执行安全。每对会话最多 64 项，首次裁决后 15 分钟过期。 |
| 独立审核 | [审核员](plugin/agents/autoagy-guardian.md) 固定使用 `gemini-helium-low`，运行于 `plan` 模式，启用 `--sandbox` 和 `request-review`。不继承 MCP 或自定义配置。 |
| 只读取证 | 审核员可检查本地脚本、删除目标和 Git 状态。审核员还可通过独立的网络读取器核查提案中的公开脚本链接。审核员不能执行待审动作。 |
| 策略来源 | [policy.md](plugin/prompts/policy.md) 和 [policy_template.md](plugin/prompts/policy_template.md) 逐字节匹配固定的 Codex 0.180.0 Guardian 版本。[对照测试](test/guardian-parity.test.mjs) 校验两份文件的 SHA-256。运行时按 AGY 的工具和输出协议组装审核请求。 |

~~~mermaid
flowchart TD
  A["PreToolUse 收到请求"] --> B{"本轮仍可继续？"}
  B -->|否| Z["停轮，等待新用户消息"]
  B -->|是| C{"符合免审条件？"}
  C -->|是| P["交回 AGY 检查权限"]
  C -->|否| D["读取历史并核对授权快照"]
  D --> E{"可复用有效裁决？"}
  E -->|批准| P
  E -->|拒绝| J
  E -->|否| F["同一审核会话：单轮或按序分包"]
  F --> G{"回执和裁决有效？"}
  G -->|否| X["阻止操作，回传故障说明"]
  G -->|是| H{"策略允许？"}
  H -->|是| I{"授权与目标仍有效？"}
  I -->|是| P
  I -->|否| Y["阻止旧批准，必要时重审"]
  H -->|否| J["回传拒绝理由并计数"]
  J -->|连续拒绝 3 次或最近 50 次中拒绝 10 次| Z
~~~

**熔断**只统计政策拒绝。同一轮连续拒绝 3 次，或最近 50 次审核累计拒绝 10 次，插件就会阻止后续工具调用，等待新的用户消息。超时、取消、历史不完整及服务故障也会阻止操作，但不计入政策拒绝。已启动的操作不会因此回滚。

### 跨轮复用范围

[根会话连接](plugin/lib/connection.mjs) 在通过身份检查的 SessionStart 建立。独立 Hook 通过私有 Unix socket 复用同一审核进程和对话，后续只发送增量与本次完整动作。空闲时插件不发送消息。主对话断开或关闭后进程可能继续驻留，每个根都会占用资源。此路径仅做过离线替身验收。部署前请阅读[生命周期与信任边界](docs/guardian-0.180.md#常驻审核的宿主接口与边界)。

### 长历史如何送达

AGY CLI 1.6.7 的隔离实测中，单条输入在约 192 KB 处出现截断，末尾的待审动作可能丢失。[传输模块](plugin/lib/transport.mjs) 将每段数据控制在 180,000 个 UTF-8 字节以内，沿字符边界切分，不按总长度删减历史。

短输入一轮完成。长输入依次发送最新请求、历史、权限和完整动作。前几轮只确认收件，最后一轮才作出一次裁决。插件逐段比对完整日志原文，核验随机 `BEGIN` 和 `END` 标记及顺序。缺段或回执不符时拒绝放行。所有分段共享 90 秒审核预算。常驻审核失败时拒绝本次操作，旧式按次审核最多尝试 3 次。

如果历史在送达插件前就已残缺，分包无法补回缺失内容。插件会优先读取完整记录，无法核实原文时会阻止操作并报告输入故障。

## 平台支持

| 平台 | 状态 | 条件与限制 |
| --- | --- | --- |
| Linux x86-64 | 支持，已实测 | Node.js 20 或更高版本、GNU `timeout`、已登录的 AGY CLI。只读命令调查另需 `bubblewrap`、`prlimit`、用户命名空间和 `seccomp`。 |
| Linux ARM64 | 未实测 | [命令沙箱](plugin/lib/sandbox.mjs) 已内置 ARM64 的 `seccomp` 规则，尚未做真机验证。 |
| macOS（Apple Silicon / Intel） | 支持（Apple Silicon 已实测） | Node.js 20 或更高版本、已登录的 AGY CLI。限时包装优先使用 `/usr/bin/timeout`（macOS 15+）或 Homebrew `gtimeout`，缺省回退内置 `/usr/bin/perl`；状态锁使用 `proc_pidinfo`（需 Command Line Tools / Xcode / Homebrew Python 3，或回退 `/bin/ps`）；只读命令调查使用 macOS Seatbelt（`/usr/bin/sandbox-exec`）并查找原生 Mach-O `git`。 |
| 原生 Windows | 暂不支持 | 依赖 `/bin/sh`、POSIX 路径与权限、`process.getuid()`、Linux `/proc` 和调查沙箱。 |
| WSL2 | 可能兼容，未承诺支持 | 尚未实测，尤其需要核实用户命名空间和沙箱能力。 |
| WSL1 | 不支持 | 不满足本项目的 Linux 沙箱要求。 |

## 快速开始

在可信的仓库根目录执行以下命令。先确认 `node` 和 `agy` 可用。插件会在 `~/.local/bin`、`/opt/homebrew/bin`（macOS）、`/usr/local/bin` 和 `/usr/bin` 查找可执行文件。审核可能消耗模型额度，发起请求前请阅读[数据与权限边界](SECURITY.md)。

### 1. 校验并安装

~~~sh
node scripts/install.mjs --validate
node scripts/install.mjs
agy plugin list --json
~~~

[安装器](scripts/install.mjs) 从 `plugin/` 临时打包并严格校验，然后调用 AGY 原生安装接口。无需预先生成 `dist/`。安装器拒绝覆盖已有插件。发现旧版授权记录时，先按[恢复说明](SECURITY.md)处理。

### 2. 核实启用状态

在原生清单中找到 `autoagy`，核对 `enabled` 为 `true`、审核员为 `autoagy-guardian`、Hook 为 `autoagy`。使用清单中的 `path` 严格校验已安装目录。若路径与下例不同，请替换为实际路径。

~~~sh
agy plugin validate --strict "$HOME/.gemini/config/plugins/autoagy"
~~~

严格校验检查包结构，启用状态以 `agy plugin list --json` 为准。安装或切换插件后请重启 AGY 会话。

### 3. 暂停、升级或卸载

| 操作 | 命令 |
| --- | --- |
| 暂停 | `agy plugin disable autoagy` |
| 恢复 | `agy plugin enable autoagy` |
| 卸载 | `agy plugin uninstall autoagy` |

升级时先在新版本仓库运行 `node scripts/install.mjs --validate`。确认通过后，卸载旧插件，再按上面的步骤安装并核验。卸载插件不会撤回已执行的操作。

## 配置、日志与边界

默认使用审核员返回的 `outcome`。如需评分模式，在启动 AGY 的环境中设置 `AUTOAGY_DENY_THRESHOLD_BASIS_POINTS`，取值为 0 到 10000 的整数。审核员返回整数百分比 `p_deny`。当 `p_deny × 100` 大于或等于阈值时拒绝。例如阈值为 `5000` 时，50% 即触发拒绝。无效配置会阻止需要审核的请求。

如需启用本地 Discord Webhook 告警（仅在连续 3 次暗号回执校验失败或连续 3 次政策拒绝停轮时发送脱敏摘要），可在 `~/.gemini/autoagy/config.json` 写入 `{"discordWebhookUrl": "https://discord.com/api/webhooks/<id>/<token>"}`。

~~~sh
node plugin/bin/cli.mjs status
node plugin/bin/cli.mjs stats --days 7
~~~

`status` 只输出使用说明。`stats` 读取 `~/.gemini/autoagy/logs/decisions.jsonl` 和上一份轮换日志。多段审核会汇总各轮终态计数。若宿主返回累计值，求和可能偏高；若某轮缺少计数，统计可能不完整。用量仅供参考，不能据此推算账单或订阅余额。

- **覆盖范围**取决于 AGY 是否把请求交给 Hook。AGY 与 Codex 的工具、网络权限和宿主审批接口不同。固定审核模型不可用时，插件不会切换到其他模型。
- **上下文压缩**由 AGY 管理。实测没有观察到明确的压缩事件。`checkpoint` 和用量变化不足以确认压缩，收件成功也不能保证模型保留了每个细节。
- **数据处理**涉及用户请求、工作区路径、项目规则和调查结果。AGY 可能将这些内容发送给模型提供方。`~/.gemini/autoagy/` 还存有轮次状态和裁决缓存，请保护该目录，避免把密钥放入输入。

## 开发与验证

~~~text
autoagy/
├── plugin/
│   ├── agents/    独立审核员
│   ├── bin/       Hook 入口与统计命令
│   ├── lib/       历史、传输、调查与裁决
│   └── prompts/   固定版本的审核策略
├── scripts/       安装、打包和零跳过检查
├── test/          合成请求与回归测试
├── docs/          审核规则与实测记录
└── legacy/        旧版授权恢复工具
~~~

在干净的检出目录中，按 [CI 工作流](.github/workflows/tests.yml) 校验构建。`--build` 可复用内容相同的 `dist/autoagy`。若已有内容不同，它会拒绝覆盖。先将旧目录移到单独的备份位置，或换用干净的检出目录。

~~~sh
node scripts/install.mjs --build
diff -qr plugin dist/autoagy
~~~

[package.json](package.json) 的 `npm test` 运行 `node --test test/*.test.mjs`。复现 CI 的零跳过检查时，在 Bash 中运行以下命令。CI 使用 Node.js 22，在 Linux（Ubuntu 24.04）和 macOS 15（Apple Silicon 与 Intel）上运行完整测试。

~~~sh
set -o pipefail
node --test --test-reporter=tap test/*.test.mjs | tee tap.txt
node scripts/assert-no-skips.mjs tap.txt
~~~

常规测试使用合成数据，不要求真实模型账号。真实会话的验证方法与限制见[审核规则和验证](docs/guardian-0.180.md)。

## 许可与来源

本项目基于 `JXMss/autoagy` 和 `openai/codex` 衍生。上游原始部分沿用 [Apache-2.0](LICENSES/Apache-2.0.txt)。Gwen Stacy 于 2026-12-31 修改了本项目，修改部分和整体衍生作品按 [AGPL-3.0-only](LICENSE) 发布。署名与修改说明见 [NOTICE](NOTICE)。
