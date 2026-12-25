![TraceLens · 威胁透镜，多 Agent 安全调查与运营平台](docs/brand/banner.png)

# TraceLens · 威胁透镜

**从一条告警到一份可复核的调查报告。** TraceLens 面向企业安全团队，帮助分析员把网络、DNS、终端和威胁情报放回同一条时间线，区分已确认的事实、相反证据和仍需补查的线索。可以在个人电脑离线体验，也可以在可信内网私有部署，由团队分派、补证和审批。

[下载 v1.0.0](https://github.com/GuoyuanSen/tracelens-tdp/releases/tag/v1.0.0)　·　[离线体验](#第一次调查)　·　[Team 部署](docs/deployment.md)　·　[使用手册](docs/README.md)　·　[版本记录](CHANGELOG.md)

**20 个内置剧本**　/　**35 种工作流节点**　/　**90 个 MCP 工具**　/　**12 个合成评测案例**

![工作台演练。左侧按任务和时限筛选，右侧在同一屏核对判断、证据与审批意见](docs/workbench-v1.png)

## 下载安装

| 选择 | 适合谁 | 安装和启动 |
| --- | --- | --- |
| [Windows x64 · EXE](https://github.com/GuoyuanSen/tracelens-tdp/releases/download/v1.0.0/TraceLens-Windows-x64-v1.0.0-Setup.exe) | Windows 用户 | 运行安装向导，从开始菜单打开 TraceLens |
| [macOS Apple 芯片 · DMG](https://github.com/GuoyuanSen/tracelens-tdp/releases/download/v1.0.0/TraceLens-macOS-arm64-v1.0.0.dmg) | M 系列 Mac | 打开镜像，拖入“应用程序” |
| [macOS Intel · DMG](https://github.com/GuoyuanSen/tracelens-tdp/releases/download/v1.0.0/TraceLens-macOS-x64-v1.0.0.dmg) | Intel Mac | 打开镜像，拖入“应用程序” |
| [Local 本地源码版 · ZIP](https://github.com/GuoyuanSen/tracelens-tdp/releases/download/v1.0.0/TraceLens-Local-v1.0.0.zip) | Windows、macOS、Linux，Python 3.9+ | 解压后运行 `start.bat`、`sh start.command` 或 `python3 run.py` |
| [Team 私有部署版 · ZIP](https://github.com/GuoyuanSen/tracelens-tdp/releases/download/v1.0.0/TraceLens-Team-v1.0.0.zip) | 可信内网团队 | 管理员按[部署指南](docs/deployment.md)配置账号、HTTPS 和 Docker Compose |

桌面安装包已包含 Python。启动后在浏览器操作，请保留本机服务窗口。Local 源码版默认地址为 [127.0.0.1:8765](http://127.0.0.1:8765)。[本地配置与启动](docs/local.md) · [发布说明及 SHA-256](https://github.com/GuoyuanSen/tracelens-tdp/releases/tag/v1.0.0)

> **签名与升级**　Windows 安装包未使用发行证书签名。macOS 采用临时签名，未经 Apple 公证。请按组织策略选择安装方式。升级前停止旧服务和 MCP 客户端，备份包含隐藏文件的完整工作区。v1.0 沿用旧数据目录、应用标识和 MCP 配置。[备份、恢复与回退](docs/backup.md)

## 第一次调查

**DNS 拦截发生后，能否认定终端没有外连？**

1. 在首次启动页选择 **体验离线调查**。已有工作区可点 **工作台 → 新建演练**。无需真实 TDP 凭据或模型密钥。
2. 打开“核实三条记录的设备归属”，依次点开 `D001`、`H001` 和 `D002`。合成记录显示终端在 DNS 查询被拦截前 36 秒已经外连。此次拦截无法排除先前的连接，单凭外连也无法确认终端失陷。
3. 点 **提交核查**，选中引用，写下判断和待补查事项。在后续任务中选择 **同意** 或 **退回补证**。完成后打开 **执行记录与报告 → 导出报告**，保留引用和办理历史。

Local 可由本人完成上述演练。Team 可在 **协作 → 发起协作演练** 中分配核查与审批角色。演练平台、真实平台的记录分别保存。切换到演练会暂停真实平台的自动任务，结束后请退出演练。[完整案例与反证](docs/demo-case.md)

## 日常工作

| 入口 | 能完成的工作 |
| --- | --- |
| **工作台** | 查看当前角色的待办、临期任务和最近调查。在同一屏核对依据、提交意见或复核 |
| **调查** | 从 IP、域名、告警主机或已存快照开始单次、自主、协同或剧本调查。保存筛选视图，预览报告 |
| **情报** | [关联 DNS 与终端](docs/fusion.md)，[核对情报冲突](docs/intelligence.md)，查看[图谱与交换](docs/exchange.md)、[历史知识](docs/memory.md) |
| **自动化** | [编排剧本](docs/playbooks.md)、安装模板、[配置持续值守](docs/watch.md)，按新增或变化触发复查 |
| **协作** | [分配任务、独立复核、多人会签](docs/desk.md)，退回后重新计票，等待期间保留执行进度 |
| **分析** | [回放和评测](docs/evaluation.md)，[检查耗时热力图、比较版本、导出运营报表](docs/operations.md) |

在顶栏使用 **⌘ K / Ctrl K** 查找功能、档案和任务。设置入口集中管理数据源、Agent、模型和 MCP。主题按钮可切换深色与浅色。[工作台操作指南](docs/product.md)

![调查详情。当前证据快照、调查判断、覆盖缺口和后续核查建议](docs/investigation-v1.png)

## 接入环境与数据边界

- **TDP**　通过 **设置 → 连接设置** 配置已授权的 HTTPS 地址和独立请求方凭据。兼容目标为 ThreatBook TDP 3.3.13 的安全态势、告警主机和日志只读接口。单次查询最长 31 天，每个快照最多保留 500 条有效记录。注意查询权限和覆盖提示。[接口范围](docs/local.md#结果覆盖与兼容性)
- **DNS、终端和情报**　OneDNS、OneSEC 和通用 EDR 支持导出文件或组织自建的授权 HTTPS 网关。外部情报接收方和指标需单独核对。[数据源手册](docs/fusion.md)
- **模型与 MCP**　模型可选，未配置时仍可按本地规则调查。使用模型前检查接收方和数据预览。MCP 默认关闭，90 个工具中 83 个只读。外部客户端可将结果转交模型，请按最小范围授权。[Agent 与模型](docs/management.md) · [MCP 接入](docs/mcp.md)
- **私有部署**　Team 按账号与平台隔离档案，协作只共享经授权的任务数据。部署主机管理员可以接触存储文件。密钥和备份未做应用层加密，需限制目录和备份访问。Team 适用于可信内网单实例，不提供 SSO 或公有多租户服务。
- **调查边界**　不自动封禁地址、隔离设备或改写 TDP 策略。人工状态变更只更新工作区。模型建议和质量评分需结合证据人工复核。[架构与权限边界](docs/architecture.md)

## 开发与反馈

[开发与测试](docs/development.md) · [安装包构建](https://github.com/GuoyuanSen/tracelens-tdp/actions/workflows/desktop.yml) · [提交问题](https://github.com/GuoyuanSen/tracelens-tdp/issues)。请附版本、系统和脱敏复现步骤，不要上传密钥、原始业务日志或工作区备份。

TraceLens 是独立的非官方项目，未获得 ThreatBook 官方背书。ThreatBook 与 TDP 名称用于说明兼容目标。图谱使用本地打包的 [Cytoscape.js](docs/cytoscape-LICENSE.txt)。早期讨论受到 [NAXG/ThreatMCP](https://github.com/NAXG/ThreatMCP) 的启发。
