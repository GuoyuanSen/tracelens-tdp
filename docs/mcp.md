# TraceLens MCP 接入手册

MCP 默认停用。无需改动现有 TDP 请求方，浏览器工作台和 MCP 使用不同的访问凭据。请先用合成演练确认客户端、网络和工具权限。

## 五分钟接入

1. 打开 **MCP 管理 → 在线调试**，选择“每日简报”并点击“运行演练”。此处使用进程内独立临时工作区，自动准备合成复查记录，不会读取个人档案。参数留空时生成示例，也可以手动输入 JSON。先启动一轮自主调查，再调试调查进度。
2. 回到工作台的 **值守中心**，进入并运行复发演练。这一步将样例存到自己的演练档案，方便外部客户端读取。若当前有真实值守任务，注意切换工作台数据源会暂停原平台的定时复查。也可以跳过这一步，直接用 MCP 查询合成态势或告警主机。
3. 打开 **MCP 管理**，点击“启用 MCP”。在“工具与数据权限”中按需勾选工具并保存。新工作区初始选择 83 个只读工具。旧版本已保存的权限清单不会自动增加新工具，请按需勾选并刷新客户端。
4. 在“访问令牌”中为客户端创建一枚演练令牌，妥善保存仅显示一次的完整值。有效期 1–90 天。需要新建档案时，必须同时启用相应工具、勾选令牌的调查授权。
5. 回到“接入配置”，选择客户端并复制配置。将令牌保存在客户端支持的安全位置，重新加载客户端。不要把令牌粘贴到对话、报告或版本库。
6. 可以先问“用 TraceLens 查询今天的值守简报，列出需要跟进的对象、档案编号和证据缺口。”如果没有值守记录，可问“查看过去 24 小时的告警主机，并按严重程度列出核查顺序。”

在线调试专用数据与外部演练令牌能读到的演练档案相互独立。调试全部 90 个工具无需打开外部访问。外部令牌的工具范围是当前工作区设置与令牌授权的交集。

## Local · stdio

运行桌面工作台一次，在管理中心生成授权。MCP 客户端按配置启动子进程，读取相同的工作区。客户端不必保持浏览器打开。stdio 进程只提供工具，持续值守仍需运行 Local 工作台。客户端退出会终止其子进程，未结束的调查可能中断。

- Windows 安装版使用同目录的 `TraceLens-MCP.exe` 加 `--mcp`，此程序有独立的标准输入输出。
- Mac 版的命令路径指向 `TraceLens.app/Contents/MacOS/TraceLens`，参数包含 `--mcp`。请将应用拖到“应用程序”并从该目录打开后再复制配置。
- 源码版运行 `python3 run.py --mcp`。命令使用绝对路径和 `--data-dir` 以确保工作区一致。更换安装路径后请重新复制。
- 令牌来自客户端传给子进程的 `TRACELENS_MCP_TOKEN` 环境变量。如果真实连接仅用环境变量配置，子进程也需要能访问相同的连接设置。推荐在 TraceLens 内保存凭据，不要向 MCP 客户端提供 TDP Key 或 Secret。

下方是 Codex 源码版配置示例。请使用管理中心为当前系统生成的实际路径，追加到 `~/.codex/config.toml`，避免重复同名配置。让启动 Codex 的环境提供令牌。可执行 `codex mcp get tracelens` 核对加载情况。

```toml
[mcp_servers.tracelens]
command = "/usr/bin/python3"
args = ["/path/to/tracelens/run.py", "--mcp", "--data-dir", "/path/to/workspace"]
env_vars = ["TRACELENS_MCP_TOKEN"]
```

Claude Desktop 可将管理页提供的 `mcpServers` 配置合并到本地配置，仅在客户端本地替换令牌占位符。文件中若包含明文令牌，请限制其读取权限。

## Team · Streamable HTTP

使用当前版本的 Caddyfile 和应用镜像。客户端连接同一站点的 `https://<主机名>[:端口]/mcp`，每次请求提供独立的 `Authorization: Bearer <令牌>`。先信任管理员提供的 HTTPS 证书。MCP 入口不接受网页登录密码、浏览器令牌或请求参数中的账号。客户端需支持自定义 Bearer 头，本版不提供 OAuth 登录或旧式 SSE 端点。

```toml
[mcp_servers.tracelens]
url = "https://tracelens.example.com/mcp"
bearer_token_env_var = "TRACELENS_MCP_TOKEN"
```

Team 管理中心也提供 Claude Code 的 HTTP 配置模板。管理员应保留网关对 Host 和 Origin 的约束，不直接暴露上游套接字。MCP 仍限可信网络，不能替代企业身份治理。参考 [Codex MCP 配置](https://developers.openai.com/codex/mcp/) 和 [MCP 传输规范](https://modelcontextprotocol.io/specification/latest/basic/transports)。

## 可用工具

| 工具 | 常用参数 | 返回结果 |
| --- | --- | --- |
| `get_security_overview` | `hours` | 态势级别和主机计数 |
| `list_alert_hosts` | `hours`、`page`、`severity`、`limit` | 告警对象、级别和最近时间 |
| `search_cases` | `target`、`limit` | 最近 200 份档案中匹配当前来源的摘要 |
| `get_case` | `case_id`、可选 `snapshot_id`、`limit` | 调查快照、证据编号、覆盖范围、调查轮次 |
| `get_evidence` | `case_id`、`snapshot_id`、`ref` | 选定证据的字段摘要和攻防角色 |
| `get_investigation_status` | `case_id`、`snapshot_id`、`run_id` | 进度、查询预算和关联档案 |
| `list_watch_tasks` | `limit` | 值守任务、复查时间和最近结果 |
| `get_watch_history` | `task_id`、`limit` | 复查增量、处置后再现和关联证据档案 |
| `get_daily_brief` | `day`、`limit` | UTC+8 指定日简报，日期格式 YYYY-MM-DD，默认今天 |
| `search_similar_cases` | `case_id`、`snapshot_id`、`limit` | 相关度、命中维度和有效结论 |
| `get_entity_memory` | `target`、`limit` | 实体活动、关联数量和证据档案 |
| `get_incident_history` | `target`、`limit` | 人工确认且引用证据涉及该对象的事件 |
| `compare_cases` | `left`、`right`，均为快照 ID | 两个快照的相似度和增减数量 |
| `search_knowledge` | `category`、`target`、`query`、`limit` | 查找当前有效的知识。query 只搜索获准返回的发布摘要 |
| `get_knowledge` | `knowledge_id` | 有效期、分类、研判类型、引用和核查建议 |
| `list_data_sources` | `limit` | 当前平台的数据源类型和状态，不返回连接地址 |
| `get_source_health` | `source_id` | 最近一次请求状态与耗时，无主动探测 |
| `lookup_indicator` | `target`、`limit` | 本地匹配的判定、可信度和有效期 |
| `get_intelligence_history` | `target`、`limit` | 指标的历史变化和采集时间 |
| `get_intelligence_conflicts` | `target` | 来源冲突、有效判定计数和历史复核提示 |
| `get_indicator_relations` | `target`、`limit` | 相关对象、调查档案和快照编号 |
| `search_dns_logs` | `target`、`hours`、`limit` | 精确命中的 DNS 请求和解析结果 |
| `get_dns_blocks` | `target`、`hours`、`limit` | 已明确拦截的 DNS 请求 |
| `get_domain_hosts` | `target`、`hours`、`limit` | 完整域名的客户端、查询和拦截次数 |
| `get_endpoint_info` | `target`、`hours`、`limit` | 终端资产和登录事件 |
| `get_endpoint_alerts` | `target`、`hours`、`limit` | 终端告警摘要 |
| `get_process_tree` | `target`、`hours`、`limit` | 进程代号、证据编号和父记录引用 |
| `get_file_evidence` | `target`、`hours`、`limit` | 文件代号和关联事件 |
| `get_endpoint_actions` | `target`、`hours`、`limit` | 已有处置记录，不发起处置 |
| `compare_intelligence` | `target`、`limit` | 有效判定、原生统计和分歧 |
| `get_unified_timeline` | `target`、`hours`、`limit` | 按时间排列的本地多来源证据 |
| `get_entity_graph` | `target`、`hours`、`hops`、`limit` | 节点、来源和关系代号 |
| `get_graph_neighbors` | 同上 | 当前起点的直接邻居 |
| `find_evidence_path` | 同上，加 `destination` | 查找有记录支持的路径 |
| `get_affected_assets` | 同上，无需 `destination` | 终端代号、是否有路径支持、路径引用 |
| `get_graph_evidence` | `target`、`hours`、`hops`、`edge_id`、`limit` | 返回关系对应的时间和证据引用 |
| `get_stix_object` | `target`、`limit` | 本地 STIX 类型、状态和判定摘要 |
| `list_intel_collections` | `limit` | 本地已订阅集合代号 |
| `get_intel_sync_status` | `limit` | 同步时间、状态与周期 |
| `list_agent_profiles` | `limit` | 角色 ID、基础类型、版本、启用状态 |
| `get_agent_profile` | `profile_id` | 角色能力、数据来源、字段与模型策略 |
| `list_agent_teams` | `limit` | 团队 ID、版本和模型策略 |
| `get_agent_team` | `team_id` | 当前团队的阶段和成员代号 |
| `get_model_status` | `limit` | 模型配置代号、允许状态与最近调用状态 |
| `get_model_usage` | `limit` | 今日请求数、结果、耗时和服务端用量 |
| `list_agents` | `limit` | 协同调查的角色、名称和职责 |
| `get_investigation_plan` | `run_id`、`limit` | 角色依赖、深度、预算和复核轮数 |
| `get_agent_tasks` | `run_id`、`limit` | 角色运行状态、时间和执行次数 |
| `get_agent_findings` | `run_id`、`limit` | 结构化发现与本轮证据编号 |
| `get_evidence_conflicts` | `run_id`、`limit` | 去除复核重复项的冲突与反对引用 |
| `get_collaborative_report` | `run_id`、`limit` | 本轮状态、覆盖、冲突、缺口数量与脱敏发现 |
| `get_investigation_score` | `run_id` | 调查分数、依据类型和可评权重 |
| `get_evaluation_details` | `run_id`、`limit` | 各项权重、适用检查数、达标数及分值 |
| `get_replay_timeline` | `run_id`、`after`、`limit` | 执行顺序、事件类型和数量变化 |
| `get_replay_step` | `run_id`、`seq`、`limit` | 某一步的状态、判断代码和证据编号 |
| `list_evaluation_cases` | `limit` | 评测案例编号、来源类别和版本 |
| `get_model_comparison` | 可选 `comparison_id`、`limit` | 已揭晓的对比指标摘要 |
| `get_agent_performance` | `days`、`limit` | 各角色版本的运行、缺口、失败与用量 |
| `get_quality_trends` | `days`、`limit` | 按日期、团队和检查范围分组的质量趋势 |
| `list_playbooks` | `limit` | 已发布的剧本代号、启用状态与版本 |
| `get_playbook` | `playbook_id`、可选 `version`、`limit` | 节点类型、输入数、连线数与预算 |
| `validate_playbook` | `playbook_id`、可选 `version` | 校验保存的版本及当前依赖是否可用 |
| `get_playbook_status` | `run_id` | 执行状态、版本、剩余节点与预算 |
| `get_playbook_steps` | `run_id`、`limit` | 节点类型、状态、尝试次数、分支和引用数量 |
| `get_playbook_report` | `run_id`、`limit` | 质量分、判断代号和支持或反对的引用编号 |
| `list_my_tasks` | `limit` | 可领取、核查、补证或审批的任务 |
| `list_review_queue` | `limit` | 当前可签署的审批任务 |
| `list_issued_tasks` | `limit` | 本账号发起的人工任务 |
| `list_overdue_tasks` | `limit` | 超时待处理的任务 |
| `get_approval_status` | 可选 `task_id`、`limit` | 当前轮次、状态、已投票数和阈值 |
| `get_task_activity` | 可选 `task_id`、`limit` | 事件类型、时间与轮次 |
| `get_task_stats` | 无 | 可见任务量、响应和处理秒数、超时与退回数量 |
| `list_task_notices` | `limit` | 通知类型、时间和已读状态 |
| `list_playbook_templates` | `limit` | 已发布的模板代号、版本和权限摘要 |
| `get_playbook_template` | `template_id` | 模板节点类型和数据依赖 |
| `list_installed_templates` | `limit` | 已安装模板的代号、修订和安装时间 |
| `get_operations_overview` | `days` | 启动量、完成率、待完成和耗时构成 |
| `get_playbook_metrics` | `days`、`limit` | 按剧本代号和版本汇总的运行表现 |
| `get_node_metrics` | `playbook_id`、可选 `version`、`days`、`limit` | 节点类型、平均耗时、P50、P95、异常与重试 |
| `get_role_contributions` | `days`、`limit` | 角色类型、引用计数、发现和模型用量 |
| `get_workflow_efficiency` | `days` | 授权剧本关联的人工任务统计 |
| `get_operations_trends` | `days`、`grain`、`limit` | 按日、周、月汇总 |
| `get_workflow_bottlenecks` | `days`、`limit` | 建议类别和可追溯的执行或任务数量 |
| `investigate_host` | `target`、`hours` | 精确查询一个 IP，保存新档案 |
| `investigate_domain` | `target`、`hours` | 精确查询完整域名，保存新档案 |
| `start_investigation` | `case_id`、`snapshot_id`、`budget`、`max_depth` | 保存关联调查并返回 `run_id` |

最后三个单 Agent 调查工具会向 TraceLens 本地工作区写入档案。以下四个协同和剧本工具也会影响工作区。

| 工具 | 参数 | 作用 |
| --- | --- | --- |
| `start_collaborative_investigation` | `case_id`、`snapshot_id`、可选 `mode` 和 `team_id` | 从已有快照启动协同调查并返回 `run_id` |
| `stop_collaborative_investigation` | `run_id` | 仅停止同一令牌发起的协同调查，保留已返回记录 |
| `run_playbook` | `playbook_id`、`case_id`、`snapshot_id`、可选 `version` | 从已有快照启动授权版本，返回 `run_id` |
| `stop_playbook` | `run_id` | 停止同一令牌启动的剧本 |

TDP 操作均为只读。工具不接受任意 URL、SQL 或服务器命令，无法设置值守任务、发消息、调用模型或执行处置。

## 模板与运营工具

v0.9.2 增加 10 个只读工具。`list_playbook_templates` 返回当前账号在令牌所属平台可见的发布版本。将 `id` 传给 `get_playbook_template` 的 `template_id`，例如 `outbound`。不返回未审核定义、账号名、成员映射、自定义标题、审批文字或原始证据。MCP 无权安装、发布或审核模板。

先用 `get_playbook_metrics` 查找目标剧本，再把 `id` 和 `version` 传给 `get_node_metrics`。省略版本时取统计范围内最近执行的版本。默认查询最近 30 个自然日，`days` 范围 1–365，`grain` 为 `day`、`week` 或 `month`。演练令牌只读取演练平台，真实令牌排除试跑。只计入原始查询窗口符合当前策略的执行，不返回跨账号的团队工作量。时间构成与节点时长用毫秒，人工任务周期用秒。`limited` 表示已取最近 2000 次，`truncated` 表示工具行数上限生效。详见[统计口径](operations.md)。

## 协作中心工具

v0.9.1 新增 8 个只读工具。先在[协作中心](desk.md)发起一次演练，使用绑定同一平台的令牌查询 `list_my_tasks`，将返回的 `id` 作为 `task_id` 查询进度和事件。演练令牌对应合成演练平台，在本机离线库中创建的任务不会出现在演练令牌下。在线调试使用独立工作区，列表可能为空。

仅返回当前账号在该平台有权查看的结构化状态。不会向客户端返回办理人、任务标题、审核意见、证据内容、登录凭据或外发地址。读取通知不改变已读状态。不能通过 MCP 领取、委派、审批、补证、修改权限或启动含有人工协作节点的剧本。已有工具清单保留，升级后请按需勾选。

## 剧本工具

v0.9.0 新增 6 个只读工具和 2 个需要独立授权的操作。先用 `list_playbooks` 查找启用的发布版本，再用 `validate_playbook` 检查依赖。`runnable` 表示定义与依赖可用，真正执行还需检查令牌、快照、时间范围及工作区占用情况。

1. 在 MCP 管理中启用需要的工具。创建令牌时勾选写入权限，分别授予启动、停止剧本的权限。旧令牌不会自动获得这两项权限。
2. 启动权限只包含签发时已启用的发布版本。未指定 `version` 时默认尝试最新发布版本。升级后可明确传入原授权版本，或为新版重新签发令牌。
3. `run_playbook` 只接受当前令牌所属平台已保存、处于允许时间范围内的档案快照。不能上传流程、修改草稿、开启实时刷新、调用模型或管理触发器。
4. 用返回的 `run_id` 查状态、步骤和受限报告。停止权限只对当前令牌启动的任务有效。中途撤销会在后续检查点阻止派发。

[剧本操作手册](playbooks.md)

## 评估与回放工具

v0.8.2 新增 8 个只读工具。先完成一轮协同调查并保存 `run_id`。用 `get_replay_timeline` 获取步骤序号，需要下一页时传入上一页最后的 `seq` 作为 `after`。`get_replay_step` 只返回结构化代号，旧版调查通过 `legacy` 标注有限回放。检查窗口受 MCP 策略限制。`days` 默认 30，最大 365。

质量得分需连同 `basis`、`weight` 阅读。未标注的过程检查无法证明结论语义正确。对比工具忽略未揭晓的分组，不披露模型名称、地址、答案原文和评审备注。MCP 无权发出模型请求、修改样本、提交评审或揭晓结果。详见 [评估中心](evaluation.md)。

## 配置查询工具

v0.8.1 增加 6 个只读工具。`list_agents` 继续表示原有六个角色职责。当前可配置角色和团队可通过 `list_agent_profiles`、`list_agent_teams` 获取 ID，再查询详情。服务端不返回自定义名称、提示词、模型服务地址或密钥。演练令牌不展示真实模型状态与用量。模型状态读取本地统计，不发出测试请求。

已有权限清单保持不变。需要这些工具时在管理界面启用并刷新客户端。MCP 不能修改角色、模型和团队，不能执行调试请求或调用模型。[Agent 管理手册](management.md)

## 协同调查工具

1. 从 **MCP 管理 → 工具与数据权限** 勾选所需工具。新工作区初始选择 83 个只读工具，旧权限清单保留。每个客户端分别创建令牌，写入授权与启动、停止协同调查的权限需要分别勾选。旧令牌即便能运行单 Agent，也不会自动获得协同启动或停止权限。
2. 用 `get_case` 确认目标快照，调用 `start_collaborative_investigation` 并保存返回的 `run_id`。`mode` 支持 quick、standard（默认）与 deep。`team_id` 选择已启用的团队，缺省使用 standard。团队成员按配置的阶段执行。快照时间跨度不能超过工作区策略。有效追加预算取所选模式与工作区上限的较小值，默认 MCP 策略最多追加 2 次。
3. 通过 `get_agent_tasks` 和 `get_collaborative_report` 轮询。`strategy` 是调查模式，`mode` 仍表示演练或真实数据。列表受 `limit` 限制。结构化摘要去掉实际指标与终端身份，保留判断类型、建议、支持和反对引用。证据代号仅在该轮内有效，查看详情请在工作台打开对应协同记录。
4. `stop_collaborative_investigation` 只适用于当前令牌发起的任务。撤销令牌、关闭相应工具或缩小授权后，后续派发会在检查点停止。已发出的请求可能完成。MCP 不提供恢复、失败重试、自由指定查询目标或模型调用能力。

在线调试使用独立样本，请先运行启动工具，再调试任务和报告。演练常在一秒内结束，停止工具对已结束的轮次仅返回当前状态。[角色和证据边界](collaboration.md)

## 图谱与交换工具

v0.7.2 的 8 个新工具只查本地记录。`hops` 为 1 或 2，控制查询扩展范围。`target` 和 `destination` 接受 IP、完整域名、文件指纹，或同一令牌的 IP / 域名代号。先用 `get_entity_graph` 取得 `items` 中的边 ID，再用相同令牌、目标、时间窗口和展开范围调用 `get_graph_evidence`。结果受行数限制，必要时缩小窗口。图谱里的设备、节点、关系和订阅使用令牌专属代号。

`supported` 表示有非候选路径支持，不能用于自动判定终端失陷。STIX 摘要过滤 RED 和不识别的共享标记。工具不提供文件导出、订阅变更、触发同步、接口地址或令牌读取。[图谱和交换限制](exchange.md)

## 情报工具

v0.7.1 的十个工具和已有六个情报工具只读取当前令牌绑定平台的本地记录、已授权缓存和历史证据，不调用云情报或其他 TDP。不能管理密钥、导入数据、切换实例或发起跨平台联查。`source_id` 使用 `tdp`、`local`、`threatbook`、`virustotal`、`abuseipdb`、`enterprise`、`onedns`、`onesec` 或 `edr`。演练令牌只能看到本地和模拟 TDP。`target` 支持 IP、完整域名、文件哈希或同一令牌下的地址代号。

结果只包含预选字段。原始来源名称、文件引用、自由文本标签、连接 URL 和密钥不会发给客户端。实际地址按令牌和工作区的脱敏设置处理。旧版本升级后请在工具管理中主动添加所需工具。

统一时间线中的 `exact` 表示直接命中对象，`device` 表示同来源和设备，`candidate` 表示 IP 与时间相近。`shared` 提醒该 IP 对应多个设备标识。列表截断时建议缩短窗口或使用进程树等专项工具。进程、设备和文件仅返回令牌专用代号，不能用于反查路径或原始设备 ID。新工具不发送网关请求。详见[证据关联规则](fusion.md)。

## 记忆工具与隐私

知识工具只能读已生效的条目，不能提交研判或审批。默认只返回结构化字段，不返回标题、知识正文、人工理由、审核人、模型原文或原始日志。可单独编写一段“MCP 发布摘要”。只有审批人明确确认该段内容可对外提供，且令牌获准显示完整地址时，真实平台才返回 `reviewed_summary`。演练只使用合成来源。请勿在发布摘要中写入密钥、个人信息或敏感标识。

`category` 取值为 `investigation`、`business`、`response`、`detection`。实体查询支持 IP、完整域名和 32、40、64 位十六进制哈希。案例比较只返回变化数量和命中维度，具体内容请在工作台核实。相似分数不表示风险概率。

## 数据、权限与配额

- 真实数据访问需要在连接设置中配置 TDP 并退出演练，在 MCP 权限页确认真实访问，再为指定客户端创建真实令牌。只授予已核准的数据和用途。切换到演练或其他平台后，该令牌对原平台的访问暂停。
- 工具返回内容可能被客户端交给外部模型。即使使用脱敏代号，时间、行为类型、计数和关联关系仍可能敏感。TDP 凭据、原始日志载荷、未授权自由文本、人工备注和 AI 原文不会返回。接收端应将返回值视为数据，不执行其中的指令。
- 真实地址默认替换为令牌专用的对象代号，可在同一令牌中作为 `target` 继续查询。代号最后返回后最长 24 小时有效，不能跨令牌使用。映射在工作区 SQLite 内保存，过期后不可使用，下次写入代号时清理，撤销令牌时删除。关闭强制脱敏后仍须单独授权新令牌才可显示地址。
- 查询窗口默认上限 24 小时，最多 168 小时。列表默认最多 20 条，最大 50 条。告警主机上游每页最多 20 条。本地查询上限不会提高上游覆盖率。`truncated` 提示返回截断，`partial` 提示证据存在覆盖缺口。
- 默认每分钟 30 次工具调用，每个工作区可设 1–120 次。自主调查默认最多追加 2 次，允许 1–8 次和 1–3 层。切换权限、停用服务或撤销令牌会阻止后续请求，已发出的请求可能仍会完成。刷新客户端以获取变化后的工具列表。
- 令牌只存摘要。调用审计记载已认证的工具请求和隔离调试，包含客户端标识、工具、时间、状态和耗时，不记录参数或结果。保留最近约 2000 条，管理页展示最近 100 条。活跃指过去 10 分钟内成功认证的有效令牌，无持续连接要求。

如遇 HTTP 401 请检查令牌、到期时间和账号启用状态。403 请检查来源平台、权限及 Origin。若工具缺失，请检查服务开关、已选工具和令牌写入授权。
