# 本地开发与测试

以下命令在完整源码仓库执行。

```bash
python3 -m unittest discover -s tests -v
for file in tracelens/static/*.js; do node --input-type=module --check < "$file"; done
python3 scripts/verify_mcp.py
python3 scripts/package.py
```

从完整源码目录运行打包脚本可在 `dist/` 生成 Local 和 Team 两份 ZIP。脚本使用固定文件清单，排除账号、个人配置和运行数据。

测试覆盖工作台、个人视图、历史快照导出、备份恢复、模板审核与安装隔离、修订更新、并行时间去重、分位数、演练隔离、独立审批、会签阈值、并发领取、超时改派、断点恢复、证据变更、权限隔离、剧本拓扑、分支、版本锁定、定时与值守触发、授权与失败重试、分项评分、旧任务有限回放、失败重试、匿名评审与模型对照、角色版本、团队阶段、独立模型与配额、字段权限、协同调查预算、单次 AI 授权、角色重试、跨进程暂停恢复、图谱路径、STIX 版本与撤销、TAXII 分页回滚、多实例隔离、导入和融合、缓存与出站控制、旧档案索引、身份冲突、失效与审核、MCP 权限与隔离、跨进程调查、定时复查、并发抢占、通知格式、每日简报、自主调查排序、预算、停止、档案隔离、签名、目标角色、归并边界、IP/域名查询、双向关联、数据覆盖、来源哈希、结构化 AI 输出、处置复查、历史档案兼容、并发存档、凭据隐藏与跨站防护。测试不连接真实 TDP 或模型服务。

```text
tracelens/
  workspace.py       工作台、个人筛选视图和批量档案状态变更
  server.py          本机 HTTP 服务与共用业务接口
  connectors.py      实例、凭据隔离、查询配额与运行状态
  indicators.py      规范化、微步只读适配、去重和融合
  providers.py       VirusTotal、AbuseIPDB 与企业情报网关
  telemetry.py       DNS 和终端事件、时间线和证据索引
  graph.py           有界图谱、证据路径和影响范围
  exchange.py        本地交换索引、预览、共享限制和操作记录
  stixio.py          STIX 2.1 常用对象子集
  taxii.py           HTTPS 集合发现、只读分页与同步周期
  intelligence.py    本地情报、按平台存储的缓存与关联证据
  memory.py          人工研判、知识审核与历史关联
  memory_index.py    SQLite 快照、实体与全文检索索引
  mcp_protocol.py    stdio 和 Streamable HTTP
  mcp_gateway.py     访问令牌、预算、审计与隔离演练
  mcp_tools.py       90 个工具的参数定义与脱敏输出
  watch.py           定时复查、增量对照和每日简报
  notify.py          按任务订阅的统计通知
  agent.py           证据排序、多步查询与停止控制
  market.py          个人和团队模板、版本审核、依赖映射和草稿安装
  operations.py      流程与协作指标、趋势、耗时分布和优化建议
  opsclock.py        节点计时和重叠等待区间去重
  desk.py            任务分派、会签、成员权限、站内通知和协作审计
  handoffs.py        人工节点的持久化等待与断点恢复
  playbooks.py       剧本模板、连线校验与发布版本
  workflow.py        运行调度、触发器、执行记录与版本对比
  workflow_steps.py  证据处理、条件判断与各节点输出
  collaboration.py   协同计划、共享预算、任务控制和可追溯报告
  analysts.py        共享证据、专业分析和交叉复核
  adviser.py         单次预览授权、角色提示和模型引用校验
  profiles.py        角色与团队版本、字段过滤和只读能力组合
  models.py          独立模型、凭据、接收方限制、额度与使用统计
  evaluation.py      评估中心、审核入库与趋势
  replay.py          阶段快照、证据增量与有限回放
  quality.py         分项计分和适用范围
  comparison.py      固定输入、匿名评审和同组对比
  benchmarks.py      12 个标准合成案例和标注校验
  team.py            私有部署版入口与账号工作区
  demo.py            显式选择的合成案例演练
  tdp.py             只读 TDP 适配、签名与错误处理
  investigation.py   证据归一化、复查和报告
  evidence.py        角色识别、归并、来源追溯与处置对比
  storage.py         本机配置与 SQLite 存储
  ai.py              可选模型分析与证据摘要
  static/            网页界面，无远端 CDN 依赖
    shell.js         导航、搜索、主题、系统检查和统一调查入口
    workspace.js     首次体验与任务工作台
    library.js       个人档案列表、视图和导出
    product.css      界面令牌、桌面与窄屏布局
```

详细设计见 [架构与边界](architecture.md)。
