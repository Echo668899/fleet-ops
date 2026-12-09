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

4. **交互式多语言仪表盘（MCP App）+ 隧道 + 容器洞察 + 安全体检**
   - **多语言可视化仪表盘（默认英文 `English`，顶栏一键切换 `简体中文` / `日本語`）**：内置 CPU/内存 **SVG 历史趋势折线微图（Sparkline）**、**SSH 端口转发隧道管理器**（安全绑定 `127.0.0.1`）、**主机详情抽屉**（Docker/Podman 容器实时资源、系统服务、监听端口、一键 **0–100 分 Linux 安全基线体检**）以及 **敏感凭据自动脱敏开关**。
   - **高级运维工具**：OpenSSH `ControlMaster` 多路复用加速、防失控熔断器、跨机配置漂移对比（`fleet_diff`）、写入前 `diff -u` 变更预览与一键 `.fleetops.bak` 回滚、事务式金丝雀配置热更新（`fleet_atomic_deploy`）以及 `tmux`/`nohup` 远端后台长任务托管（`fleet_bg_job`）。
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
