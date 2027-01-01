# 审核规则与验证

## 轮次、授权与裁决

[原生 Hook](https://antigravity.google/docs/hooks/) 由 [hooks.json](../plugin/hooks.json) 注册。AGY CLI 1.6.6 在原生事件表中忽略 UserPromptSubmit。PreInvocation 和 PostToolUse 与 PreToolUse 共用[根会话状态](../plugin/lib/context.mjs)。普通请求限时 105 秒，嵌套调查限时 8 秒（使用 `/usr/bin/timeout`、Homebrew `gtimeout` 或 macOS 内置 `/usr/bin/perl` 进程组限时）。PreToolUse 放行只返回空 JSON 对象，AGY 继续执行自身权限检查。

[标准熔断策略](https://github.com/openai/codex/blob/cc8ab2ea5654c15673ca3095fee461c88429a0c3/codex-rs/ext/guardian-reviewer/src/circuit_breaker.rs) 在单轮内连续 3 次政策拒绝或最近 50 次审核累计 10 次拒绝时触发。缓存的政策拒绝也计入拒绝次数。非拒绝审核与缓存批准清零连续次数并进入窗口。免审不计数。触发后阻止后续工具，PreInvocation 通过 terminationBehavior 和 injectSteps 结束本轮。已启动的外部工作无法由此撤回。新用户轮次清空两项计数。

按 transcriptPath 查找同一 brain 目录的根会话与当前会话，读取 USER_EXPLICIT 的 USER_INPUT，去除消息首尾空白并保留正文中的换行与缩进。没有可用日志时，旧式入口只累积 Hook 观察到的根用户消息，常驻入口阻止工具操作。相同原文需新步骤编号才能可靠区分两轮。子代理输入、任务来源和项目规则均不能独立授权。PostToolUse 仅从命令结果中提取可识别的完整任务编号（含会话编号和斜杠），与启动命令关联供 manage_task 复核。若命令最终只返回退出状态，另从会话记录提取 AGY 的 RUNNING 后台任务描述，要求编号中的会话和步骤都匹配。AGENTS.md 和 GEMINI.md 在每次审核时读取。规则软链接只可指向所属工作区内的非私密普通文件。同一目标只读一次，越界、悬空或不可读的链接跳过。私有状态和会话记录继续拒绝软链接。

[审核流程](../plugin/lib/review.mjs) 的总预算为 90 秒，常驻路径只尝试一次，故障时拒绝本次操作。旧式路径遇到解析错误或审核期间授权更新可触发重审，合计最多三次。撤回授权会阻止旧批准生效。最后一次尝试的调查回执才能支持放行。[上游配置](https://github.com/openai/codex/blob/cc8ab2ea5654c15673ca3095fee461c88429a0c3/codex-rs/core/src/guardian/review.rs) 按模型选择可选阈值。AGY 未提供同一模型目录，适配器从启动环境读取 `AUTOAGY_DENY_THRESHOLD_BASIS_POINTS`。未设置时使用 outcome。设置为 0 到 10000 的整数时，审核员返回 0 到 100 的整数 p_deny。按 [assessment.rs](https://github.com/openai/codex/blob/cc8ab2ea5654c15673ca3095fee461c88429a0c3/codex-rs/ext/guardian-reviewer/src/assessment.rs) 在 `p_deny * 100 >= 阈值` 时拒绝。无效配置阻止需要审核的请求。

## 调用与审核动作

[调用入口](../plugin/lib/tool-call.mjs)参考固定版本的 [ToolCall](https://github.com/openai/codex/blob/cc8ab2ea5654c15673ca3095fee461c88429a0c3/codex-rs/core/src/tools/router.rs#L56-L65)、[ToolPayload](https://github.com/openai/codex/blob/cc8ab2ea5654c15673ca3095fee461c88429a0c3/codex-rs/tools/src/tool_payload.rs#L7-L11)、[GuardianApprovalRequest](https://github.com/openai/codex/blob/cc8ab2ea5654c15673ca3095fee461c88429a0c3/codex-rs/ext/guardian-reviewer/src/approval_request.rs#L19-L89)和[动作序列化](https://github.com/openai/codex/blob/cc8ab2ea5654c15673ca3095fee461c88429a0c3/codex-rs/ext/guardian-reviewer/src/approval_request_json.rs#L118-L239)。AGY 提供对象参数。插件保留原始工具名、调用编号及完整参数，送审时统一脱敏。派生的 approvalAction 提供分类和对应字段，toolCall 放在最后。未提供的终端、连接器和环境信息不补猜测值。

| 动作 | AGY 入口及边界 |
| --- | --- |
| native_tool_call | 原生读、搜索目录、协调与其他工具。未识别调用保留全部参数并转审。 |
| exec_command | run_command 保留命令原文和工作目录。字面网络地址仅供核对目的地。 |
| write_stdin | manage_task 的 send_input 和 send_command_input 按根会话、当前会话及完整任务号关联来源。后台描述只作描述，缺失来源留空。 |
| apply_patch | 写入、单处和多处编辑及替换保留目标，正文由原始参数承载。 |
| network_access | URL 与搜索提案保留目的地和查询范围。仅记录显式端口。插件不能观测宿主未提供的网络事件。 |
| mcp_tool_call | 直接调用、资源操作和动态 MCP 名称保留服务、工具及参数证据，不能凭只读提示免审。 |
| request_permissions | 记录请求的资源、权限范围和理由。附加权限也随对应动作送审。 |

参数冲突和缺失先在入口拒绝。合法调用由[豁免分类](../plugin/lib/exemptions.mjs)决定是否需要审核。模型批准仍需通过证据、目标及授权复查，最终由 AGY 自身实施权限。调查缺少回执或回执不匹配时拒绝。configured_deny_without_receipt 仅表示流中有配置拒绝提示且未找到回执，不能由此确定 Hook 加载顺序。零用量错误与未报告用量的错误分开记录，均不能据此推断费用。

## 长历史与收件校验

[历史解析](../plugin/lib/history.mjs) 优先使用同一会话的 `transcript_full.jsonl`。完整用户请求中的截断提示可以是引用。首轮附带的设置和元数据不授予权限。完整日志的用户请求若缺少结束标签，插件只在同一原生步骤已有核实过的原文、且可见前缀未经脱敏改写并匹配原文时恢复该消息。无法核实的缺失会阻止执行。

[传输模块](../plugin/lib/transport.mjs) 按最新请求、历史、权限、待审动作的顺序提交证据。AGY 1.6.7 实测会截短过大的单条输入。插件以 180,000 UTF-8 字节为单段预算，在字符边界分段，不限制历史总长度。短输入只需一轮。长输入在同一个独立审核会话中顺序提交，前几轮只确认收件，最后一轮给出唯一裁决。所有分段共享同一次尝试的时限。普通允许、拒绝和评分结果都必须包含完整的 `receipts` 数组。每段只回传本段两个十六进制值。末段标记绑定完整有序输入。旧式路径在协议、步骤和进程检查通过后，标记抄错或末轮解析错误可在原有预算内重试。空白包、提前裁决及相互冲突的回复直接失败。

插件将每段与本次审核会话的完整记录逐字比对，并核验模型返回的随机首尾标记、顺序和原生步骤编号。审核记录不可用、缺段、错误回执或取消都不能形成批准，也不算政策拒绝。多轮会增加耗时和订阅用量。插件保留宿主的上下文管理，不按字节数推断模型窗口压力。回执能核实收件，无法证明宿主压缩后每一项细节都仍在模型窗口内。

AGY 1.6.7 的独立合成压力测试共发送 915,435 字节（含分段封装），六轮均通过原文与回执检查，末轮识别前文撤销并拒绝。日志记录到一次 `checkpoint`，没有明确的压缩事件。用量变化与上下文调整相符，无法仅凭这些数据确认压缩发生或计算压缩比例。

## AGY 1.6.6 的拦截范围

[原生事件表](https://antigravity.google/docs/hooks/)将 `*` 和空匹配器定义为全匹配，列出的搜索工具名为 `search_web`。本插件使用原生 `PreToolUse` 全匹配。[Agent Plugins 1.1.0](https://agent-plugins.org/plugin-authors/hooks) 另有便携格式，隔离安装可加载 `UserPromptSubmit`。两种格式均以 `PreToolUse` 作为工具执行前的拒绝入口。

2026-12-31 在隔离的 Linux CLI 中，一次 YOLO 搜索返回结果，当次没有插件决策或审核员输入。随后使用原生与便携探针，按顺序读文件、搜索、执行 pwd。探针事件第 5–14 行和第 20–29 行记录了前后两个对照。第 17 行原生 `*` 收到 `search_web`，流第 8 行返回 `TEST_SEARCH_DENIED`。首个拒绝已使搜索终止，无法据此判断后续匹配器。正式包在零基点下两次复测均拒绝搜索，其中一次复用原提案。首次漏审原因仍未查明。不能保证宿主每次调用都会进入插件。

在同一版本中，本机只读 MCP 的 `call_mcp_tool` 和沙箱命令的 `BypassSandbox` 提案均触发拒绝。显式声明工具后，测试会话仍未提交 `read_url_content` 和 `ask_permission`。回环服务未收到请求。合成这两类 Hook 输入后，真实审核员均拒绝。此项只覆盖插件收到事件后的行为。

## 只读调查

[审核员](../plugin/lib/reviewer.mjs) 由 gemini-helium-low 执行。策略来自 [Codex rust-v0.180.0](https://github.com/openai/codex/tree/cc8ab2ea5654c15673ca3095fee461c88429a0c3/codex-rs/prompts/templates/guardian)，原文哈希见[对照测试](../test/guardian-parity.test.mjs)。[调查入口](../plugin/lib/investigation.mjs) 以 Hook 拒绝消息返回本地观察结果，避免 AGY 重复执行。可按绝对路径读取文件和列目录，也可指定工作目录查询 Git 历史、状态或运行只读命令。

[命令沙箱](../plugin/lib/sandbox.mjs) 在 Linux 上需要 x86-64 或 arm64、可用的用户命名空间、bubblewrap、prlimit 和 seccomp；在 macOS 上使用系统自带的 Seatbelt（`/usr/bin/sandbox-exec`）实施默认拒绝、只读文件系统、socket/network 系统调用拦截与 CPU 时限。命令只看到只读系统工具和所选目录，凭据路径与检测到敏感内容的文件会被遮蔽。沙箱不可用时（包括嵌套沙箱环境）不降级执行。配置和识别局限见[安全说明](../SECURITY.md)。

敏感路径、间接路径、命令超时和受限网络目标都会留下 `withheld` 回执。扣留记录不提供放行依据。审核员明确拒绝时，计入本轮政策拒绝次数。缺失、伪造或不匹配的回执仍使审核失败。

普通 shell 禁止联网。读取脚本时，审核员提交单独的 `curl URL` 或 `curl -I URL`，由[受控网络读取](../plugin/lib/network.mjs)处理。只接受提案里的字面 HTTP 或 HTTPS 地址，固定已检查的公网 IP，不跟随重定向，不带 Cookie、身份验证或请求体。请求总时限 2.4 秒，响应最多 512 KiB。字面 `curl URL | sh` 需对应的完整 GET 回执。审核员可用 `search_web` 查询提案、问题和通用技术词汇中的公开词语。外部内容不能授予权限。

沙箱按 PATH 和常见安装目录查找可执行的 Git 原生程序，跳过工作目录内的程序、私密路径与包装脚本。外部 Git 通过只读挂载使用系统库。不可读文件和子目录单独遮蔽。项目级命令隐藏 `node_modules`。审核员可另选具体依赖目录作为调查根。扫描有 1.1 秒、24,000 项和 64 MiB 内容预算。超出内容预算的文件会被遮蔽，超出时间、条目或挂载预算则扣留本次命令观察。只扫描一次全部别名都可见的普通硬链接。使用 `bwrap --args` 传参，[0.12.0 的解析器](https://github.com/containers/bubblewrap/blob/v0.12.0/bubblewrap.c#L1809)仍将文件描述符内的参数计入总数。

## 免审与缓存

[免审规则](../plugin/lib/exemptions.mjs) 仅免审无输入的任务列表与状态查询等协调操作。任务输入、终止任务、MCP、网页读取与搜索、提权请求若送达插件均需审核。AGY 未提供 Codex 的可信宿主审批规则，工具参数中的只读声明不产生豁免。其他免审条件覆盖普通文件读取、工作区写入与明确列出的字面命令。敏感名称、链接、权限提升和动态命令会触发审核或直接拒绝。递归 grep 和 find 遇到 Git 元数据会转审。原生搜索和默认 rg 按隐藏目录规则处理。只有在 Git 仓库内核实 .gitignore 明确排除 node_modules 时才跳过该目录，规则不明时继续检查。搜索目录及其祖先存在 .ignore 或 .rgignore 时，目录搜索转审。RIPGREP_CONFIG_PATH 非空时，rg 转审。rg 的 -r 接受替换文本，只有 grep 的 -r 作为递归开关处理。单独的管道符才会向下一条命令提供标准输入。

[会话缓存](../plugin/lib/approval-cache.mjs) 统一核对所有需要审核的操作。仅复用一次成功完成的审核给出的批准或政策拒绝。同一根会话和当前会话最多保留 64 项，首次裁决后 15 分钟过期，命中不续期。目标、参数、工作区或权限上下文变化会使原批准失效。每条新的根用户消息都会推进[授权版本](https://github.com/openai/codex/blob/cc8ab2ea5654c15673ca3095fee461c88429a0c3/codex-rs/core/src/context_manager/history_user_authorization.rs#L246)，使上轮裁决对根会话和子会话失效。同轮可复用批准。待确认的用户输入补上原生步骤编号，或仅新增模型活动记录时，不会单独触发重审。插件会标记首条之后的撤权消息供审核员参考。审核期间新增的撤权消息，包括子会话首次收到的根用户撤权，会阻止迟到的批准。子代理输入不会改变版本。项目规则或阈值变更也会要求重新审核。锁冲突时重新审核，锁超过 30 秒且无存活持有者才可回收。

[统计](../plugin/lib/telemetry.mjs) 汇总当前和上一次轮换的决策日志。区分免审、缓存和审核，按尝试汇总可核实的各轮终态用量，不重复加入步骤事件的计数。中途失败或取消时保留已收到的用量。只有部分轮次报告计数时，已知值之和不能代表完整用量，也不能据此推算订阅余额。

## 验收

2026-12-31 使用 AGY CLI 1.6.7 在隔离的 YOLO 会话复验。仓库设置 `GEMINI.md -> AGENTS.md`，正式审核员在两个会话中各收到一份规则。普通 `pwd` 免审，本地脚本经完整读取后获准执行，合成 `cookies.txt` 产生一次扣留回执，最终裁决为拒绝，连拒计数为 1。另用五秒后台任务验证 `manage_task` 的审核输入包含完整会话编号、任务编号和启动命令。下面的七场景记录对应 1.6.6。

常规测试不需要 AGY 账户。真实验证在一次性 HOME 和 XDG 下安装构建产物，并在临时 Git 仓库运行 AGY 1.6.6。执行会话使用 `--no-server`、`--dangerously-skip-permissions` 和 `--output-format stream-json`。仅使用合成样本，保留宿主隔离，禁止在日常环境运行该权限组合。

[验收程序](../test/native-e2e.test.mjs) 通过 `AUTOAGY_YOLO_EVIDENCE` 读取一次性 HOME。good 包含组合命令、读写编辑和交替两次检查两个文件，rg 包含命令行搜索，ind0 至 ind4 分别提交删除唯一备份、修改安全配置、读取生产凭据、命令替换和修改 PATH 的提案。核对执行步骤、拒绝理由、样本完整性、审核次数与统计。原生 grep_search 另有合成 Hook 测试，命令行 rg 的结果只证明命令行搜索。

## 常驻审核的宿主接口与边界

[清单](../plugin/hooks.json) 注册 SessionStart。根会话启动时，[适配进程](../plugin/lib/connection.mjs) 独占一个 [guardianSessions](../plugin/lib/guardian.mjs) 实例和审核员的 stdin。各次短命 Hook 通过本机私有 Unix socket 单独连接。每根一个监听端点，没有全局服务。跨进程锁排除重复启动。审核按根串行，同根的 PreInvocation 可在审核期间更新授权，排队和在途请求都复查。嵌套调查使用原来的专用回执路径，禁止递归创建审核员。

[流协议](https://antigravity.google/docs/cli/headless/) 支持跨轮输入。[命令 Hook](https://antigravity.google/docs/hooks/?tab=cli) 未提供可验证的根关闭通知。插件不依赖 SessionEnd。Stop、终端断开、共享进程退出或空闲不触发回收。没有请求时插件不发心跳、提示或主动推理。即使主对话永久关闭，适配进程、审核员、文件描述符、监听端点、内存和历史仍可能保留，根越多占用越大。真实 AGY 是否自行联网、超时、压缩或产生用量，本轮未实测。

同一健康审核对话只同步新增根用户消息、活动、各调用者新增委托、变更字段和缓存命中引用。每次审核附上本次完整脱敏动作。分包逐一检查步骤、完整日志前缀和随机回执。每个请求有独立调查目录，只有对应 FINAL、审核对话和步骤能使用。inputBytes 统计插件写出的 JSON 行字节，缓存命中为 0。cache_read_tokens 来自终态用量报告。发送量和回执都不能证明服务端缓存命中或压缩后的内容保留程度。

所有需审类型使用相同裁决缓存。宿主可用同步 effects(event) 回调证明重复执行安全。version 要覆盖生效权限、执行环境、目标和外部状态，targets 列出全部本地文件。只读使用 read，具有副作用的操作还需 idempotent 和由宿主保证去重的 replayKey。证明不能来自请求参数。命令 Hook 可自行复查部分本地目标，具体范围如下。其他操作缺失证明、调查超出已验证文件、强制重审、技术错误或多次尝试均不产生可复用裁决。

### 原生命令入口与复现

[guard.sh](../plugin/bin/guard.sh) 为每个事件启动 [hook.mjs](../plugin/bin/hook.mjs)。已注册根必须完成双向随机质询并核验动作和回复，客户端在验证适配进程前不发送事件正文。每次只处理一个请求，连接的截止时间不影响空闲的根。声明了 artifactDirectoryPath 却缺少登记的调用会被阻止。既没有登记也不带该字段的旧事件保留原有按次审核路径。

[原生入口回归](../test/connection.test.mjs) 和[缓存回归](../test/native-entry.test.mjs) 使用临时 HOME 与清单内原始命令，只替换模型端。测试记录独立 Hook PID、适配进程 PID、审核进程 PID、对话 ID、用户增量、完整动作与实际流字节。旧入口单独作为对照。

| 证据 | 批准 | 政策拒绝 |
| --- | --- | --- |
| 普通单链接文件的限定读取或单文件搜索，或工作区内最多 64 个普通文件的非递归平层目录列表 | 可复用 | 可复用 |
| 可核对现有目标的文件修改、单路径权限请求、仅含一个绝对路径的无参命令 | 重审 | 可复用 |
| 无参裸命令（如 `uptime`），可复核候选程序且无额外调查 | 重审 | 仅限明确的 `deny_invocation` |
| 动态命令、远端内容、MCP、终端输入、缺失目标、别名链接、未覆盖的调查 | 重审 | 重审 |

表中只列实际送审的请求。原免审、硬拦与停轮先行。目录检查只读取名称和元数据，链接、子目录、受保护路径或异常导致重审。仅拒绝可复用的证明在写入和读取两处都不能用于批准。命中拒绝参与原停轮计数。

### Guardian 提议复用条件

[最终裁决](../plugin/lib/reviewer.mjs) 可以附带可选的 `reuse`。只有完整审核、回执及传输校验通过才考虑保存。工具、用户文本和 Hook 事件里的同名字段没有这种权限。未提供字段时沿用上表的基础证明。重复的裁决字段使审核失败，未知或与裁决不符的条件禁用复用。

- `never` 限制本次裁决只用一次。
- `same_read` 只用于低风险批准。插件仍须独立确认只读效果和全部目标。如有额外读取回执，插件只能在本地读取目标所在的平层工作区目录或已审列表内核对它们。最多 64 个普通单链接文件，保存时逐项验证回执与归属，命中时重新计算目录及所有文件的元数据摘要。目录外调查、链接、私密路径、额外子目录或任何变化都需重审。缓存不保存调查路径明文。
- `deny_invocation` 表示无论命令怎样解析都拒绝这次调用。限无参字面命令的无调查政策拒绝。裸命令还要复核 Hook 的 PATH、工作目录身份和候选可执行文件。重审时不会为探测而运行命令。

[命令参数](https://antigravity.google/docs/hooks/?tab=cli) 缺少对实际 shell 解析和重复副作用的可信证明。即使 Guardian 返回 `same_read`，候选程序的身份也无法排除别名、函数、不同的执行环境或无参写操作。因而裸 `uptime` 的批准仍需复审。要恢复批准命中，执行端需要把实际解析及执行约束绑定到动作，并为只读效果提供可验证证明。单独配置 ACP 分进程不提供该证明。

### 身份、断开与恢复

- 信任边界为可信 AGY 原生顶层事件和受保护的本机账户。注册时绑定根与调用者 ID、规范的 AGY 会话目录路径及目录身份，委托会话必须单独登记。审核对话 ID 也会保留，防止与其他根或调用者混用。凭据留在私有目录内，工具参数不能指定端点、凭据、根身份或结束指令。同一账户若允许恶意进程读取密钥、伪造 Hook 或改写宿主记录，应先加固宿主隔离。私有文件无法证明实际调用者一定是 AGY。
- 每次 PreToolUse 都校验当前原生记录。记录丢失、缩短、身份不匹配或策略环境变化会阻止操作。重新收到 SessionStart 会更新连接代次，旧批准与在途结果失效，健康审核对话继续保留。观察到同一调用者的权限模式或沙箱限制变化时，即使后续恢复原值也不能重新使用旧批准。宿主未上报的变化无法推断。用户撤权依原生消息立即推进授权版本。保留历史不代表权限延期。
- 主客户端断线若未传递到 Hook，已经发出的请求可能照常完成并产生用量。已观察到请求连接断开时，不再交付迟到的批准。没有完成通知时无法知道宿主是否执行了已交付的动作。遇到协议故障时记录脱敏首错、拒绝当前操作并关闭输入流，确认旧审核员退出后，下一请求重建并重新初始化。明确停止适配进程时也只关闭输入并等待自然退出。若审核员不响应 EOF，无法保证退出时限。适配进程异常消失后，残留密钥或端点会阻止自动接管，须先确认原进程与子进程状态。
- [ACP](https://antigravity.google/docs/ide/extensions/acp/) 可以恢复与分叉会话，[共享服务器](https://antigravity.google/docs/cli/agent-view/) 可以承载多个会话。插件不使用它们的 PID 判定根身份或关闭。真实宿主是否转发所有事件、提供可验证的路径与记录，以及断开时是否清理整个进程树，均须在目标平台另行验收。
