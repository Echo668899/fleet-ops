# Fleet Ops — Antigravity 零侵入多服务器 Linux 运维管理插件

[English](./README.md) | **简体中文**

**Fleet Ops** (`fleet-ops`) 是一款面向 Google Antigravity 的一体化远程 Linux 多机运维插件，支持在单个对话中同时连接、巡检、对比和排障多台远程 Linux 服务器，无需在远端安装任何守护进程或 Agent。

---

## 核心特性

1. **多服务器统一管理（自动兼容 `~/.ssh/config` + 标签清单）**
   - 自动发现本机 `~/.ssh/config` 中的非通配主机配置（无缝复用本机 SSH 私钥、`ssh-agent`、1Password Agent 与 `ProxyJump` 跳板机）。
   - 支持在插件持久化清单（`${PLUGIN_DATA}/inventory.json`）中叠加角色标签（如 `web`、`db`、`gateway`、`prod`）、分组、自定义端口/密钥及单机只读保护锁。
   - 支持按主机列表或标签（如 `targets: ["tag:web"]`）并发执行巡检、命令与配置对比。

2. **零侵入（Agentless）与广泛系统兼容**
   - 纯基于标准 OpenSSH（`ssh` / `scp` SFTP 模式）与 100% POSIX `/bin/sh` 探针工作。
   - 兼容 **Ubuntu/Debian、RHEL/Rocky、Alpine Linux (`musl` + OpenRC)、OpenWrt (`procd` + BusyBox)、群晖/威联通 NAS 及精简容器环境**。

3. **纵深运维安全护栏与持久化审计**
   - **三级命令与路径分级**：
     - `SAFE_READ`：只读诊断命令免确认直接并发执行；
     - `MUTATING_CONFIRM`：重启服务、写文件等状态变更操作受只读锁限制，必须征得用户明确同意后才可执行，写配置自动生成 `.fleetops.bak` 备份；
     - `CRITICAL_BLOCKED`：`rm -rf /`、`mkfs`、`dd` 覆写块设备、`iptables -F`、`curl | sh`、停用 `sshd`、`poweroff` 等高危指令无条件硬拦截。
   - **宿主层 `PreToolUse` 安全钩子（`hooks.json`）**：即使模型尝试通过终端裸调 `ssh`/`scp`，宿主钩子也会在执行前进行拦截或弹窗确认。
   - **全量审计日志**：所有探针、命令、文件传输与拦截记录均写入 `${PLUGIN_DATA}/audit.jsonl`。

4. **交互式多语言仪表盘（MCP App）与全栈可视化运维套件（`v1.2.0`）**
   - **多语言可视化仪表盘（默认英文 `English`，顶栏一键切换 `简体中文` / `日本語`）**：内置 CPU/内存 **SVG 历史趋势折线微图（Sparkline）**、全局/单机只读保护开关及 **敏感凭据自动脱敏开关**。
   - **可视化 SFTP 文件管理器与在线 Diff 编辑器（`fleet_files`）**：目录浏览、配置文件在线编辑、`diff -u` 变更预览与自动 `.fleetops.bak` 备份保存。
   - **快捷指令库与文字描述生成指令（`fleet_snippets`）**：内置 8 条高频 Linux/Docker/Nginx/Systemd 诊断指令，支持**输入自然语言文字描述（如“查看占用 8080 端口的进程”、“查找 /var 下大于 100MB 的文件”、“排查 Nginx 502 错误”）自动生成安全 Shell 指令**，并支持一键保存、立即执行或让 AI 深度定制。
   - **磁盘空间分析与安全清理向导（`fleet_disk_cleanup`）**：只读扫描可释放的 Docker 悬空镜像/构建缓存（严禁触碰数据卷）、Systemd 日志、包管理缓存、归档日志及 `/var` 大目录排行，支持受控清理并精确统计释放 MB 数。
   - **HTTPS / SSL 证书到期雷达（`fleet_ssl_radar`）**：自动从远端 Nginx / OpenResty / 1Panel / Caddy 提取域名，探测 HTTPS 状态码、延迟、颁发机构与剩余天数预警（`<14天` 黄警、`<7天` 红警）。
   - **容器与系统服务交互控制 + 面板实时日志查看器（`fleet_container_service_action`）**：自动识别 Docker Compose 项目分组标签，面板内直接查看并检索容器/`journalctl` 日志，支持带二次确认的启动/停止/重启（硬拦截停用 `sshd`）。
   - **SSH 免密引导与连接诊断医生（`fleet_ssh_doctor`）**：检查本地 `~/.ssh` 公钥与权限（绝不读取私钥内容），一键生成专用 Ed25519 密钥与 `ssh-copy-id` 命令，并基于 `ssh -v` 自动诊断连接失败根因。
   - **可视化定时任务管理器（`fleet_cron_manager`）**：聚合用户 `crontab`、`/etc/cron.d/*` 与 `systemd timers`，将 Cron 表达式翻译为自然语言，并支持带 `.bak` 备份的受管任务增删改。
   - **可视化防火墙规则透视与一键健康安全巡检报告导出（`fleet_firewall_and_report`）**：结构化解析 `ufw` / `firewalld` / `iptables` / `nftables` 并高亮公网高危裸露端口，一键导出可分享的 Markdown / HTML 集群体检报告。
   - **高级运维底座**：OpenSSH `ControlMaster` 多路复用加速、防失控熔断器、SSH 本地端口转发隧道（`fleet_tunnel`）、跨机配置漂移对比（`fleet_diff`）、事务式金丝雀配置热更新（`fleet_atomic_deploy`）及 `tmux`/`nohup` 远端后台长任务托管（`fleet_bg_job`）。
   - **内置排障技能**：`fleet-health-audit`、`service-troubleshooter`、`log-forensics`、`security-hardening`。
   - **内置子智能体**：`fleet-operator`。

---

## 快速安装

```bash
agy plugin install https://github.com/Echo668899/fleet-ops
```

## 本地构建与校验

```bash
npm install
npm run build
npm test
npm run validate
```
