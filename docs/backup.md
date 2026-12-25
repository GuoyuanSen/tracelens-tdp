# 备份、恢复与回退

升级前请保留旧版本安装包，停止工作台、值守进程及所有使用相同目录的 MCP 客户端。不要在写入过程中拷贝数据库。备份包含配置、密钥、令牌相关记录、调查证据及协作意见，请在受限目录操作并采用组织批准的加密存储。工具生成的 ZIP 未加密。

## Local

默认数据目录为 `~/.local/share/tracelens-tdp`，Windows 位于用户主目录下的 `.local\share\tracelens-tdp`。自定义路径以 `TRACELENS_DATA_DIR` 或启动时的 `--data-dir` 为准。可在停服后完整复制目录，务必包含隐藏文件 `.review.sqlite3`。另行保存环境变量和外部 CA 证书。

Local 与 Team ZIP 中均附带 `scripts/workspace_backup.py`，使用独立的 Python 3.9+。桌面用户可以下载同版本 Local ZIP 获取工具，或者直接完整备份已停服的目录。在解压后的根目录运行下列命令。目标文件和恢复目录须事先不存在。

```bash
python3 scripts/workspace_backup.py backup "$HOME/.local/share/tracelens-tdp" "$HOME/tracelens-backup.zip"
python3 scripts/workspace_backup.py verify "$HOME/tracelens-backup.zip"
python3 scripts/workspace_backup.py restore "$HOME/tracelens-backup.zip" "$HOME/tracelens-restored"
```

Windows 可使用 `py -3`，在 PowerShell 中使用 `"$HOME\.local\share\tracelens-tdp"` 等相应路径。工具只处理标准工作区文件，拒绝符号链接、未知文件、重复成员、未清理的数据库日志、覆盖已有目标和越界路径。请使用可信的备份。校验涵盖文件摘要和 SQLite 一致性，不能证明备份来自可信发布者。

恢复后在隔离环境内复核副本。可从源码目录用 `python3 run.py --data-dir "$HOME/tracelens-restored" --port 8766` 打开。若存在定时任务、订阅或通知，先阻断复核环境的外部连通，避免副本重复执行。验证通过后，再将启动路径指向恢复目录。不要让两个实例同时处理同一工作区。

## Team

在原 Compose 项目目录停止服务，保留 `workspaces` 和 `certificates` 卷，备份 `.env`、`deploy/users`、网关配置及所需证书。不要执行删除卷的命令。建议由部署管理员对停止写入的卷做完整快照，保留文件权限、账号目录和 `/data/accounts/.review.sqlite3`。若已将整个 accounts 目录安全复制到受控主机，也可以把上述工具的输入目录改为该副本，另行备份卷内其他内容。

恢复时使用同一时间点的完整卷备份及匹配的配置。先在隔离网络中复核原账号权限、审批、审计、档案、模板和触发器。工具不会直接修改 Docker 卷或创建网关用户。

## v0.9.2 升级到 v1.0.0

原数据目录、应用标识、仓库路径、Compose 项目名和 MCP 服务名均保留。首次启动会在个人数据库中新增筛选视图和批量更新日志表。升级后检查历史快照、旧回放、未办结审批、账号和客户端权限，确认无误后再恢复外部访问。回退时停服，使用旧版程序和升级前的完整备份。不要将仅含一张表或一个账号的备份混入当前协作数据库。
