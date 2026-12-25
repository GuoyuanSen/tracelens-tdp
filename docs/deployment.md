# TraceLens Team 私有部署

适用于可信内网的小团队。每位成员在浏览器通过 HTTPS 登录。管理端固定 TDP 和可选模型服务地址，账号分别保存 API 凭据、演练模式、证据和查询进度。Local 版继续使用原启动脚本，原有本机档案不会自动上传。

## 在部署主机上启动

准备 Docker Engine 和 Compose v2 或更新版本。以下操作在包含 `compose.yaml` 的目录执行，首次构建需要获取 Python、Waitress 和 Caddy。先用默认的回环地址体验。

```bash
cp deploy/team.env.example .env
bash deploy/add-user.sh alice
docker compose up -d --build --wait
docker compose cp gateway:/data/caddy/pki/authorities/local/root.crt ./deploy/root.crt
```

- 第一条命令仅用于首次初始化，已有配置时保留原文件。Windows 可在 Git Bash 或 WSL 中执行。
- 账号以小写字母开头，最长 32 位，可含小写英文字母、数字、下划线和连字符。脚本提示两次输入口令，仅将 bcrypt 哈希写入 `deploy/users`。不要提交、分发或打包这个文件。
- 默认使用 Caddy 内部 CA。由管理员核对并通过可信渠道分发公开的 `root.crt`，在访问端按组织策略信任该 CA，或由管理员替换为内网已信任的证书。保护好证书卷中的私钥。不要忽略证书警告。
- 在部署主机打开 **https://localhost:8443**，使用新账号登录。初始地址为空，点击 **自主调查 → 进入演练** 即可使用合成案例。浏览器会缓存 HTTP Basic 凭据，共享设备建议使用独立的隐私窗口，用完后关闭所有隐私窗口。

## 开放给内网成员

在 `.env` 中将 `TEAM_HOST` 改成访问者实际使用的内网 DNS 主机名，不含协议和端口。`TEAM_BIND` 设为部署主机的指定内网地址。仅向授权网段开放 `TEAM_PORT`，默认 8443。访问域名、端口和 Origin 必须与配置一致。示例使用文档保留地址。

```dotenv
TEAM_HOST=tracelens.intra.example.com
TEAM_BIND=192.0.2.10
TEAM_PORT=8443
TEAM_TDP_URL=https://tdp.intra.example.com
TEAM_AI_URL=
```

`TEAM_TDP_URL` 为 TDP 的 HTTPS 根地址。`TEAM_AI_URL` 可留空，启用时填 HTTPS 模型基础地址。未设置的服务禁止连接。修改 `.env` 后运行 `docker compose up -d --build --wait`。成员首次连接时在“连接设置”填写自己的 Key 和 Secret。切换目标地址后必须重新填写对应密钥，服务不会将原地址的凭据自动带到新地址。

如 TDP 或模型使用内部 CA，可以通过 `compose.override.yaml` 给 app 服务挂载包含所需信任链的 PEM 文件。这里的 CA 用于出站 API 请求，与浏览器访问网关使用的证书无关。

```yaml
services:
  app:
    volumes:
      - ./deploy/upstream-ca.crt:/etc/tracelens/upstream-ca.crt:ro
    environment:
      TRACELENS_CA_FILE: /etc/tracelens/upstream-ca.crt
```

## 多实例与微步情报

v0.7 的默认实例继续读取 `TEAM_TDP_URL`。若需要添加分支平台，请更新部署主机的 `.env`，为附加实例设置 HTTPS 根地址允许列表。使用自己的内网地址替换示例。

```dotenv
TEAM_TDP_URLS='["https://branch-a.intra.example.com","https://branch-b.intra.example.com"]'
TEAM_THREATBOOK_ENABLED=0
```

重建服务后，用户可从数据源中心选择管理员允许的地址并设置自己的凭据。用户之间不会共享凭据、情报或查询额度。地址移出允许列表后，新请求将被拒绝，请手动选回其他实例。

微步云情报默认关闭。管理员在获得使用和出站授权后可设 `TEAM_THREATBOOK_ENABLED=1`，重建应用容器。用户还需单独配置自己的 API Key，并确认每次外部查询。只允许访问 `api.threatbook.cn` 的固定查询接口，不需要对外开放额外的入站端口。详见[数据源与融合规则](intelligence.md)。

## 接入 MCP 客户端

升级至 v0.5 时同时更新 `deploy/Caddyfile`、`compose.yaml` 和应用，重建网关和应用。`/mcp` 仅接受当前账号签发的独立 Bearer 令牌，Caddy 不将浏览器身份头传入此入口。其余站点和 `/api/mcp/*` 管理路径仍通过 Basic Auth 和应用会话保护。

用户需在管理中心明确启用 MCP，选择工具、创建令牌并授权数据来源。不要在反向代理或网关日志中记录 Authorization、请求正文和响应正文。请保留站点 HTTPS、Host 和 Origin 检查。当前没有 OAuth 登录，客户端需能发送 Bearer 请求头。见[MCP 接入手册](mcp.md)。

## 持续值守和通知

Team 随应用服务定时复查，浏览器退出后仍会继续。更新到 v0.4 时请同时更新 `compose.yaml`、`deploy/gateway.sh`、应用和网关容器。网关读取 `deploy/users` 并在 `roster` 卷发布账号名称，应用不会读取密码哈希。工作区和通知订阅按账号隔离。移除账号并重建网关后，该账号不再发起新的值守复查，已在进行的查询可能完成。恢复同名账号会重新启用原任务。

通知默认关闭。管理员可在部署主机的 `.env` 中设置 `TEAM_WATCH_HOOKS`，为每个账号分配可选目的地址。以下仅展示 JSON 格式，示例域名不会接收通知。

```dotenv
TEAM_WATCH_HOOKS='{"alice":{"webhook":"https://receiver.example.com/tracelens"},"bob":{"feishu":"https://open.feishu.cn/open-apis/bot/v2/hook/EXAMPLE"}}'
```

通道名为 `wecom`、`feishu` 或 `webhook`。地址含密钥，请限制 `.env` 和容器管理权限，不要将解析后的 Compose 配置发到聊天或日志。更新后重建应用容器，用户还需要在值守中心确认渠道并订阅具体任务。未分配的账号无法自行设置出站地址。详见[值守说明](watch.md)。

## 账号和升级

- 增加账号时执行 `bash deploy/add-user.sh bob`，然后执行 `docker compose up -d --force-recreate gateway`。停用账号时从 `deploy/users` 移除该行并重建网关。已开始的只读任务可能继续运行到停止条件。
- 账号名也是数据目录的标识。删除账号不会清除存档，不要把已有账号名分配给其他人。改密时为原账号替换哈希，重建网关。
- 升级前等待调查结束，停服并备份 `workspaces`、`certificates` 两个命名卷、`.env` 和 `deploy/users`。在同一目录使用新版源码，保留上述文件和 Compose 项目名，再运行 `docker compose up -d --build --wait`。如解压到不同目录，需继续指定原来的 Compose 项目名。
- `docker compose down` 停止并移除容器，保留命名卷。避免使用删除卷的参数。数据卷中含明文 API 配置和调查证据，应限制宿主机访问并对磁盘及备份加密。

## 服务边界

网关采用 [Caddy Basic Auth](https://caddyserver.com/docs/caddyfile/directives/basic_auth)，认证后用[反向代理](https://caddyserver.com/docs/caddyfile/directives/reverse_proxy)重写账号头并移除浏览器认证头。应用仅监听挂载在两容器间的 [Waitress Unix 套接字](https://docs.pylonsproject.org/projects/waitress/en/stable/arguments.html#unix-socket)。不要共享套接字卷、额外映射后端端口或直接把本地版暴露到网络。

应用按账号隔离工作区，不同用户之间不共享档案。部署主机管理员能访问所有数据。只支持单实例，没有组织权限管理、SSO、集中审计、自动留存或公网服务所需的滥用防护。

## 升级到 v0.6

保持原有项目名、工作区卷、网关用户清单、证书和数据路径。升级前停止正在写入的进程并备份数据卷。首次恢复工作区会为 v0.4 和 v0.5 的证据快照补建索引。索引和知识仍保存在各账号的 SQLite 文件中，服务管理员应限制卷和备份的访问权限。现有 MCP 工具清单不会自动增加记忆权限。

## 第三方报告与日志网关

v0.7.1 默认关闭所有新增外部连接。OneDNS、OneSEC 与通用 EDR 文件导入无需开放网络。按账号、当前 TDP 地址隔离数据。请勿把真实日志放入演练空间。

| 变量 | 默认值 | 作用 |
| --- | --- | --- |
| `TEAM_VIRUSTOTAL_ENABLED` | `0` | 设置 `1` 后允许配置 VirusTotal 已有报告查询，接收方为 `www.virustotal.com` |
| `TEAM_ABUSEIPDB_ENABLED` | `0` | 设置 `1` 后允许查询 AbuseIPDB，接收方为 `api.abuseipdb.com` |
| `TRACELENS_FEEDS` | 空 | 按需将 onedns、onesec、edr 或 enterprise 绑定到指定 TDP 与 HTTPS 网关 |

根据[网关示例](fusion.md#可选网关)准备 `.env`，在原 Compose 项目下重建容器。使用者在数据源页配置自己的 API Key，管理员开关不会自动查询。请检查[第三方许可与出站范围](intelligence.md#第三方已有报告)。升级前备份原卷和配置，沿用原项目名称，升级后按需勾选新增的只读 MCP 工具。

## TAXII 订阅

Team 默认不允许 TAXII 出站请求。获得出站授权后，管理员在部署目录的 `.env` 设置精确的 HTTPS API Root 列表，再用原 Compose 项目重建服务。地址不含凭据和查询串。

```sh
TRACELENS_TAXII_ROOTS='["https://taxii.example.org/api/"]'
```

账号分别在 **情报交换 → 情报订阅** 填写自己的可选 Bearer 令牌并选择可读集合。按账号、当前 TDP 范围和 API Root 隔离。禁止在地址中携带密钥。移除允许列表中的地址后，对应订阅不再发出请求。停用时建议同时移除订阅。请保护数据卷与备份，令牌按工作区保存在 SQLite 中。

仅需向获准的 HTTPS 服务器发出 GET 请求，无需开放额外入站端口。参阅[交换与订阅手册](exchange.md)。

## v0.8.0 升级

停止旧实例并备份工作区卷及部署配置，沿用原 Compose 项目名称和账号。更新源码与部署文件并执行 `docker compose up -d --build --wait`。首次打开工作区时自动增加协同调查与令牌授权表。没有额外消息队列、模型、数据库服务或对外端口要求。

协同任务由启动它的服务进程负责。浏览器离开页面不会中止服务端任务。运维升级前请检查正在运行或暂停的调查，进程退出后不会自动重放未确认的请求。初始安装不向外部模型发送证据。启用 AI 后使用者仍需逐次预览和确认。原有 MCP 权限策略保留，新增协同启停工具需要重新明确授权。

## 多模型允许列表

v0.8.1 保留 `TEAM_AI_URL` 作为原有默认模型的基础地址。专用模型通过 `TEAM_AI_URLS` 逐项配置，`TEAM_AI_INTERNAL_URLS` 只用于标记已允许地址中的可信内网端点。未标记的接收方不能用于“仅内网模型”团队。默认列表为空，不自动连接第三方服务。

```sh
TEAM_AI_URL=https://gateway.example.com/v1
TEAM_AI_URLS='["https://gateway.example.com/v1","https://inference.example.com/v1"]'
TEAM_AI_INTERNAL_URLS='["https://inference.example.com/v1"]'
```

请在部署目录 `.env` 中替换为实际批准的地址。完整匹配 HTTPS 基础地址，包含路径和端口，不包含密钥、查询参数或 `/chat/completions`。更改后使用原 Compose 项目重建容器。各账号自行设置模型 ID 与密钥。模型配置、调用统计和角色版本按账号隔离，原权限及旧连接保留。服务端始终复核接收方，移出允许列表后旧绑定无法继续发送。

升级前请停止旧实例，备份工作区卷与配置。恢复时保留项目名称和账号目录。模型测试需使用真实模式，每次核对预览后确认，测试可能消耗服务商额度。详见 [Agent 管理手册](management.md)。

## v0.8.2 升级

停止原实例并备份工作区、卷和部署配置，沿用既有账号和 Compose 项目名。重新构建并启动容器。首次打开工作区会添加回放、评分、案例和对比记录表，无需额外服务或端口。旧调查保留最终状态和已有日志，完整逐步回放从新版本创建的协同调查开始。请监控 SQLite 数据卷增长并按组织要求安排留存和备份。旧 MCP 权限不自动增加工具。

## v0.9.0 升级

停止旧版服务，备份完整数据卷和现有部署配置，保留 Compose 项目名、成员文件和数据卷。用 Team v0.9.0 更新应用、网关和 Compose 文件，按上文重新构建并启动。无需额外队列、数据库或端口。首次打开工作区会在现有 SQLite 中创建剧本、版本、触发器、执行缓存和授权表。

升级后先用一个测试账号打开“剧本中心”，从模板试跑，再检查原档案、回放和 MCP 权限。原有工具清单保持不变，启动和停止剧本需在签发令牌时分别授权。工作区间没有共享剧本库，跨账号复用请按[剧本手册](playbooks.md)导出和导入定义。

需要长期值守时保持服务运行，并确认相应账号、平台与任务仍启用。绑定定时任务前请核对是否允许刷新 TDP。自动触发不调用模型，不向平台写入数据。回退时先停止新版服务，使用与旧版匹配的配置和完整备份恢复。

## v0.9.1 升级与协作管理

1. 停止旧版写入，备份整个 `workspaces` 卷、证书、`deploy/users` 和 `.env`。保留项目名、账号标识、原数据卷和 HTTPS 域名。用 Team v0.9.1 包更新源码及 Compose、网关配置，避免覆盖自己的成员文件。
2. 在部署目录的 `.env` 加入 `TEAM_REVIEW_ADMINS=alice`，将示例换成实际已启用的账号。多个账号用英文逗号分隔。首次升级默认没有协作管理员。请只授权可信成员。已有角色分组保存在卷内，更换管理员名单不会删除已分配的其他角色。
3. 执行 `docker compose up -d --build --wait`。管理员打开 **协作中心 → 成员管理**，给分析员填写分组并勾选“安全分析员”，为复核成员勾选“审批人”。需要独立复核时请使用不同账号。分组和角色适用于本部署所有平台，任务按平台隔离。
4. 各账号进入同一平台，按[协作手册](desk.md)演练一次组内领取、补证和审批。配置外部渠道时仍沿用 `TEAM_WATCH_HOOKS`，每个账号需另行订阅。系统不会将任务意见或原始证据放进通知。

各账号的个人档案仍单独存储。新增的协作数据库位于卷内 `/data/accounts/.review.sqlite3`，原有工作区内保存相应的等待记录。应使用同一块持久化本地文件系统，单实例运行，备份时包含隐藏文件。不要只恢复其中一个数据库。停用账号后先检查尚未结束的分派或会签。禁止把旧账号名重新分配给其他人员。回退请停服后恢复与旧版匹配的完整备份和部署配置。

## v0.9.2 升级与团队模板

停服并备份完整工作区、Team 数据卷及现有配置，包含隐藏的 `.review.sqlite3` 文件。保留原 Compose 项目名、成员清单和数据目录，使用新版应用、Compose 与网关文件执行 `docker compose up -d --build --wait`。原有审批、剧本与 MCP 已保存的权限清单保留。新版会添加个人模板、收藏、安装来源、团队模板及统计索引。待办继续按原有身份和权限办理。

协作管理员仍由 `TEAM_REVIEW_ADMINS` 指定。团队模板要求作者以外的管理员审核，只有一名管理员时，可由普通成员提交、管理员审核。模板安装后重新配置角色和成员，再从草稿发布。未配置管理员时仍可使用本地和个人模板。无需启动额外的模板服务器。详见[模板市场与运营分析](operations.md)。

## v1.0.0 升级与工作台

先停服并[备份完整数据](backup.md)。使用原 Compose 项目名称及原部署配置更新应用、网关和 Compose 文件。请勿用示例配置覆盖已有账号。执行 `docker compose up -d --build --wait`，确认网关与应用健康后从原站点登录。

首次打开会在个人工作区增加视图和批量变更记录。通过设置图标进入“系统检查”，再核对旧档案、模板、待办和 MCP 授权。主页根据现有账号角色展示任务。管理员从设置进入“成员与权限”。没有新增对外端口、云端账号或外发目标。见[工作台指南](product.md)。
