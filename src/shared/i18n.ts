export type SupportedLocale = "en" | "zh-CN" | "ja";

export const DEFAULT_LOCALE: SupportedLocale = "en";

export function normalizeLocale(input?: string | null): SupportedLocale {
  if (!input) return DEFAULT_LOCALE;
  const lower = input.trim().toLowerCase();
  if (lower.startsWith("zh")) return "zh-CN";
  if (lower.startsWith("ja")) return "ja";
  return "en";
}

export interface UiDictionary {
  subtitleDefault: string;
  subtitleLoading: string;
  opFailedPrefix: string;
  initErrorPrefix: string;
  roShieldTiered: string;
  roShieldLocked: string;
  roSwitchTitle: string;
  redactOnLabel: string;
  redactOffLabel: string;
  redactSwitchTitle: string;
  addHostBtn: string;
  probeAllBtn: string;
  probingBtn: string;
  statTotal: string;
  statOnlineOffline: string;
  statReadOnly: string;
  statTunnels: string;
  statAudit: string;
  tabHosts: string;
  tabTunnels: string;
  tabAudit: string;
  btnInspect: string;
  tunnelHostLabel: string;
  tunnelLocalPort: string;
  tunnelRemoteHost: string;
  tunnelRemotePort: string;
  tunnelLabel: string;
  tunnelCreateBtn: string;
  tunnelCloseBtn: string;
  emptyTunnels: string;
  inspectTitle: (id: string) => string;
  inspectLoading: string;
  inspectTabContainers: string;
  inspectTabServices: string;
  inspectTabPorts: string;
  inspectTabSecurity: string;
  inspectRunSecurityBtn: string;
  inspectScoreLabel: string;
  btnAiContainerLogs: string;
  promptContainerLogs: (hostId: string, container: string) => string;
  tagAll: string;
  searchPlaceholder: string;
  selectedCount: (n: number) => string;
  probeSelectedBtn: string;
  attachContextBtn: string;
  compareChatBtn: string;
  clearSelectionBtn: string;
  attachedContextNotice: (n: number) => string;
  emptyFleetTitle: string;
  emptyFleetDescHtml: string;
  noMatchingHosts: string;
  statusIdle: string;
  statusProbing: string;
  statusOffline: string;
  chipReadOnly: string;
  chipContainers: (n: number) => string;
  chipFailedUnits: (n: number) => string;
  metricCpu: (cores: number, load: string | number) => string;
  metricMem: (used: string | number, total: string | number) => string;
  metricDisk: (used: string | number, total: string | number) => string;
  idleCardHint: string;
  uptimePrefix: (u: string) => string;
  btnProbe: string;
  btnLockRo: string;
  btnUnlockRo: string;
  btnRoTitle: string;
  btnEdit: string;
  btnDiagnose: string;
  emptyAudit: string;
  auditTargets: string;
  auditReason: string;
  auditExecuted: string;
  auditBlocked: string;
  auditConfirm: string;
  auditFailed: string;
  modalAddTitle: string;
  modalEditTitle: (id: string) => string;
  modalCloseAria: string;
  fieldId: string;
  fieldIdPlaceholder: string;
  fieldHostname: string;
  fieldHostnamePlaceholder: string;
  fieldUser: string;
  fieldUserPlaceholder: string;
  fieldPort: string;
  fieldTags: string;
  fieldTagsPlaceholder: string;
  fieldGroup: string;
  fieldGroupPlaceholder: string;
  fieldJump: string;
  fieldJumpPlaceholder: string;
  fieldKey: string;
  fieldKeyPlaceholder: string;
  fieldNotes: string;
  fieldNotesPlaceholder: string;
  fieldReadOnlyHtml: string;
  btnDeleteHost: string;
  btnCancel: string;
  btnSaveHost: string;
  errInvalidHostId: string;
  errInvalidPort: string;
  promptCompareHosts: (ids: string) => string;
  promptDiagnoseHost: (id: string) => string;
}

export const UI_MESSAGES: Record<SupportedLocale, UiDictionary> = {
  en: {
    subtitleDefault: "Agentless OpenSSH Multi-Host Operations & Safety Guardrails",
    subtitleLoading: "Loading remote Linux fleet inventory & telemetry...",
    opFailedPrefix: "Operation failed: ",
    initErrorPrefix: "UI initialization error: ",
    roShieldTiered: "🔓 Tiered Guardrails",
    roShieldLocked: "🔒 Global Read-Only",
    roSwitchTitle: "When enabled, blocks all write operations and state-changing commands across every host",
    redactOnLabel: "🛡️ Redact ON",
    redactOffLabel: "🛡️ Redact OFF",
    redactSwitchTitle: "Automatically masks API keys, tokens, private keys, and passwords before sending output to AI",
    addHostBtn: "+ Add Host",
    probeAllBtn: "⚡ Probe Fleet",
    probingBtn: "⏳ Probing...",
    statTotal: "Managed Hosts",
    statOnlineOffline: "Online / Offline",
    statReadOnly: "Read-Only Nodes",
    statTunnels: "Active Tunnels",
    statAudit: "Audit Entries",
    tabHosts: "Server Fleet",
    tabTunnels: "SSH Tunnels",
    tabAudit: "Safety Audit Log",
    btnInspect: "🔎 Inspect",
    tunnelHostLabel: "Target Host",
    tunnelLocalPort: "Local Port (127.0.0.1)",
    tunnelRemoteHost: "Remote Bind Host",
    tunnelRemotePort: "Remote Port",
    tunnelLabel: "Label",
    tunnelCreateBtn: "+ Open Tunnel",
    tunnelCloseBtn: "Close",
    emptyTunnels: "No active SSH port-forwarding tunnels. Forward internal remote databases or dashboards safely to 127.0.0.1 above.",
    inspectTitle: (id) => `Host Deep Inspector: ${id}`,
    inspectLoading: "Querying live containers, services, and sockets over SSH...",
    inspectTabContainers: "🐳 Containers",
    inspectTabServices: "⚙️ Services",
    inspectTabPorts: "🔌 Ports",
    inspectTabSecurity: "🛡️ Security Baseline",
    inspectRunSecurityBtn: "🛡️ Run Read-Only Security Scan",
    inspectScoreLabel: "Security Score",
    btnAiContainerLogs: "AI Logs",
    promptContainerLogs: (hostId, container) =>
      `Please inspect recent logs and container state for container "${container}" on remote Linux host ${hostId} and diagnose any warnings or errors.`,
    tagAll: "All",
    searchPlaceholder: "Search host ID, IP, OS, tag...",
    selectedCount: (n) => `${n} host${n === 1 ? "" : "s"} selected`,
    probeSelectedBtn: "Probe Selected",
    attachContextBtn: "📌 Attach to Chat Context",
    compareChatBtn: "🤖 Compare & Troubleshoot",
    clearSelectionBtn: "Clear",
    attachedContextNotice: (n) => `Attached ${n} host(s) telemetry snapshot to your next chat message`,
    emptyFleetTitle: "No Remote Linux Servers Found Yet",
    emptyFleetDescHtml:
      "Fleet Ops automatically discovers host aliases from <code>~/.ssh/config</code>. You can also click <strong>+ Add Host</strong> above to register server IPs, role tags (<code>web</code>, <code>db</code>, <code>gateway</code>), and read-only policies.",
    noMatchingHosts: "No hosts match the current filter.",
    statusIdle: "Not Probed",
    statusProbing: "⏳ Probing...",
    statusOffline: "● Offline",
    chipReadOnly: "🔒 Read-Only",
    chipContainers: (n) => `🐳 ${n} container${n === 1 ? "" : "s"}`,
    chipFailedUnits: (n) => `⚠ ${n} failed unit${n === 1 ? "" : "s"}`,
    metricCpu: (cores, load) => `CPU (${cores}C · Load ${load})`,
    metricMem: (used, total) => `Memory (${used} / ${total} MB)`,
    metricDisk: (used, total) => `Root Disk / (${used} / ${total} GB)`,
    idleCardHint: 'Click "Probe" to collect live telemetry via agentless SSH',
    uptimePrefix: (u) => `⏱ Up ${u}`,
    btnProbe: "Probe",
    btnLockRo: "🔒 Lock RO",
    btnUnlockRo: "🔓 Unlock",
    btnRoTitle: "Toggle per-host Read-Only lock",
    btnEdit: "Edit",
    btnDiagnose: "AI Diagnose",
    emptyAudit: "No command executions or safety blocks recorded yet.",
    auditTargets: "Targets",
    auditReason: "Reason",
    auditExecuted: "Executed",
    auditBlocked: "🛑 Blocked",
    auditConfirm: "⚠️ Confirm Required",
    auditFailed: "Failed",
    modalAddTitle: "Add Remote Linux Host",
    modalEditTitle: (id) => `Edit Host: ${id}`,
    modalCloseAria: "Close dialog",
    fieldId: "Host Alias / ID *",
    fieldIdPlaceholder: "e.g. web-prod-01 (can match ~/.ssh/config)",
    fieldHostname: "Hostname / IP Address",
    fieldHostnamePlaceholder: "e.g. 10.0.1.12 (leave blank to inherit ~/.ssh/config)",
    fieldUser: "SSH Username",
    fieldUserPlaceholder: "e.g. root / ubuntu / alpine",
    fieldPort: "SSH Port",
    fieldTags: "Role Tags (comma-separated)",
    fieldTagsPlaceholder: "e.g. web, prod, nginx",
    fieldGroup: "Logical Group",
    fieldGroupPlaceholder: "e.g. production",
    fieldJump: "Bastion / ProxyJump",
    fieldJumpPlaceholder: "Optional, e.g. bastion-host",
    fieldKey: "Private Key (IdentityFile)",
    fieldKeyPlaceholder: "Optional, e.g. ~/.ssh/id_ed25519",
    fieldNotes: "Operational Notes",
    fieldNotesPlaceholder: "e.g. Primary Nginx ingress / Alpine edge node",
    fieldReadOnlyHtml:
      "🔒 Enable <strong>Strict Read-Only Lock</strong> for this host (allows health probes & log reads only; blocks all writes)",
    btnDeleteHost: "Remove Host",
    btnCancel: "Cancel",
    btnSaveHost: "Save Host",
    errInvalidHostId:
      "Please enter a valid Host ID (letters, numbers, dots, underscores, and hyphens only).",
    errInvalidPort: "SSH port must be between 1 and 65535.",
    promptCompareHosts: (ids) =>
      `Please run a comparative health audit and troubleshoot any anomalies across these remote Linux hosts: ${ids}`,
    promptDiagnoseHost: (id) =>
      `Please run a deep health inspection on remote Linux host ${id}, checking resource bottlenecks, failed services/containers, and recent error logs.`
  },
  "zh-CN": {
    subtitleDefault: "零侵入 OpenSSH 多机运维与安全护栏",
    subtitleLoading: "正在加载远程服务器资产与状态...",
    opFailedPrefix: "操作失败：",
    initErrorPrefix: "UI 初始化异常：",
    roShieldTiered: "🔓 分级护栏",
    roShieldLocked: "🔒 全局只读已锁定",
    roSwitchTitle: "开启后将拦截所有远程主机上的写操作与状态变更命令",
    redactOnLabel: "🛡️ 凭据脱敏开启",
    redactOffLabel: "🛡️ 凭据脱敏关闭",
    redactSwitchTitle: "在命令与文件输出进入大模型上下文前自动掩码 API Key、私钥与数据库密码",
    addHostBtn: "+ 添加主机",
    probeAllBtn: "⚡ 并发巡检",
    probingBtn: "⏳ 巡检中...",
    statTotal: "纳管主机",
    statOnlineOffline: "在线 / 离线",
    statReadOnly: "只读保护节点",
    statTunnels: "活跃 SSH 隧道",
    statAudit: "安全审计记录",
    tabHosts: "服务器集群",
    tabTunnels: "SSH 端口隧道",
    tabAudit: "安全审计日志",
    btnInspect: "🔎 详情",
    tunnelHostLabel: "目标主机",
    tunnelLocalPort: "本机端口 (127.0.0.1)",
    tunnelRemoteHost: "远端目标地址",
    tunnelRemotePort: "远端端口",
    tunnelLabel: "备注标签",
    tunnelCreateBtn: "+ 建立隧道",
    tunnelCloseBtn: "关闭",
    emptyTunnels: "当前暂无活跃的 SSH 端口转发隧道。可在上方将远端内网数据库或面板安全映射至本机 127.0.0.1。",
    inspectTitle: (id) => `主机深度洞察：${id}`,
    inspectLoading: "正在通过无侵入 SSH 采集容器、服务与监听端口...",
    inspectTabContainers: "🐳 容器",
    inspectTabServices: "⚙️ 系统服务",
    inspectTabPorts: "🔌 监听端口",
    inspectTabSecurity: "🛡️ 安全基线体检",
    inspectRunSecurityBtn: "🛡️ 执行只读安全基线扫描",
    inspectScoreLabel: "安全基线得分",
    btnAiContainerLogs: "AI 看日志",
    promptContainerLogs: (hostId, container) =>
      `请帮我查看并分析远程服务器 ${hostId} 上容器 "${container}" 的运行状态与近期日志，排查是否存在报错或重启隐患。`,
    tagAll: "全部",
    searchPlaceholder: "搜索主机 ID / IP / 系统 / 标签...",
    selectedCount: (n) => `已选 ${n} 台主机`,
    probeSelectedBtn: "巡检选中",
    attachContextBtn: "📌 附加到对话上下文",
    compareChatBtn: "🤖 让 AI 对比排障",
    clearSelectionBtn: "取消选择",
    attachedContextNotice: (n) => `已将 ${n} 台主机上下文附加到下一条对话消息`,
    emptyFleetTitle: "尚未发现远程 Linux 服务器",
    emptyFleetDescHtml:
      "Fleet Ops 会自动读取本机 <code>~/.ssh/config</code> 中的主机别名；你也可以点击右上角 <strong>+ 添加主机</strong> 录入服务器 IP、角色标签（<code>web</code>/<code>db</code>/<code>gateway</code>）与只读策略。",
    noMatchingHosts: "没有匹配当前筛选条件的主机。",
    statusIdle: "待巡检",
    statusProbing: "⏳ 探测中...",
    statusOffline: "● 离线",
    chipReadOnly: "🔒 只读锁定",
    chipContainers: (n) => `🐳 ${n} 容器`,
    chipFailedUnits: (n) => `⚠ ${n} 失败服务`,
    metricCpu: (cores, load) => `CPU (${cores}C · Load ${load})`,
    metricMem: (used, total) => `内存 (${used} / ${total} MB)`,
    metricDisk: (used, total) => `根分区 / (${used} / ${total} GB)`,
    idleCardHint: "点击“巡检”通过无侵入 SSH 采集实时指标",
    uptimePrefix: (u) => `⏱ 运行 ${u}`,
    btnProbe: "巡检",
    btnLockRo: "🔒 只读",
    btnUnlockRo: "🔓 解锁",
    btnRoTitle: "切换单机只读保护",
    btnEdit: "编辑",
    btnDiagnose: "AI 诊断",
    emptyAudit: "暂无命令执行或安全拦截记录。",
    auditTargets: "目标",
    auditReason: "原因",
    auditExecuted: "已执行",
    auditBlocked: "🛑 已拦截",
    auditConfirm: "⚠️ 待确认",
    auditFailed: "执行失败",
    modalAddTitle: "添加远程 Linux 主机",
    modalEditTitle: (id) => `编辑主机：${id}`,
    modalCloseAria: "关闭弹窗",
    fieldId: "主机标识 (Alias / ID) *",
    fieldIdPlaceholder: "如 web-prod-01（可与 ~/.ssh/config 同名）",
    fieldHostname: "主机地址 (IP / 域名)",
    fieldHostnamePlaceholder: "如 10.0.1.12（留空则沿用 ~/.ssh/config）",
    fieldUser: "SSH 用户名",
    fieldUserPlaceholder: "如 root / ubuntu / alpine",
    fieldPort: "SSH 端口",
    fieldTags: "角色标签（逗号分隔）",
    fieldTagsPlaceholder: "如 web, prod, nginx",
    fieldGroup: "所属分组",
    fieldGroupPlaceholder: "如 production",
    fieldJump: "跳板机 (ProxyJump)",
    fieldJumpPlaceholder: "可选，如 bastion-host",
    fieldKey: "私钥路径 (IdentityFile)",
    fieldKeyPlaceholder: "可选，如 ~/.ssh/id_ed25519",
    fieldNotes: "备注说明",
    fieldNotesPlaceholder: "如 主站 Nginx 接入层 / Alpine 轻量节点",
    fieldReadOnlyHtml:
      "🔒 为该主机开启<strong>严格只读保护</strong>（仅允许巡检与日志读取，禁止任何写操作）",
    btnDeleteHost: "移除配置",
    btnCancel: "取消",
    btnSaveHost: "保存主机",
    errInvalidHostId: "请输入有效的主机标识（仅支持字母、数字、点、下划线和连字符）。",
    errInvalidPort: "SSH 端口必须在 1 到 65535 之间。",
    promptCompareHosts: (ids) =>
      `请对以下选中的远程 Linux 服务器进行健康对比巡检与异常排查：${ids}`,
    promptDiagnoseHost: (id) =>
      `请帮我深入巡检并诊断远程服务器 ${id} 的系统负载、资源瓶颈、服务运行状态与近期错误日志。`
  },
  ja: {
    subtitleDefault: "エージェントレス OpenSSH マルチホスト運用 & 安全ガードレール",
    subtitleLoading: "リモート Linux ホスト一覧とテレメトリを読み込み中...",
    opFailedPrefix: "操作に失敗しました: ",
    initErrorPrefix: "UI 初期化エラー: ",
    roShieldTiered: "🔓 段階ガードレール",
    roShieldLocked: "🔒 全体読み取り専用",
    roSwitchTitle: "有効にすると全ホストへの書き込み・状態変更コマンドをブロックします",
    redactOnLabel: "🛡️ 秘匿マスク ON",
    redactOffLabel: "🛡️ 秘匿マスク OFF",
    redactSwitchTitle: "APIキー・秘密鍵・パスワードをAIコンテキスト送信前に自動マスクします",
    addHostBtn: "+ ホスト追加",
    probeAllBtn: "⚡ 一括点検",
    probingBtn: "⏳ 点検中...",
    statTotal: "管理ホスト数",
    statOnlineOffline: "オンライン / オフライン",
    statReadOnly: "読み取り専用ノード",
    statTunnels: "有効トンネル数",
    statAudit: "監査ログ件数",
    tabHosts: "サーバー一覧",
    tabTunnels: "SSH トンネル",
    tabAudit: "安全監査ログ",
    btnInspect: "🔎 詳細",
    tunnelHostLabel: "対象ホスト",
    tunnelLocalPort: "ローカルポート (127.0.0.1)",
    tunnelRemoteHost: "リモート接続先",
    tunnelRemotePort: "リモートポート",
    tunnelLabel: "ラベル",
    tunnelCreateBtn: "+ トンネル作成",
    tunnelCloseBtn: "切断",
    emptyTunnels: "有効な SSH ポート転送トンネルはありません。上のフォームから内部 DB や管理画面を 127.0.0.1 に安全に転送できます。",
    inspectTitle: (id) => `ホスト詳細インスペクタ: ${id}`,
    inspectLoading: "SSH 経由でコンテナ・サービス・待受ポートを取得中...",
    inspectTabContainers: "🐳 コンテナ",
    inspectTabServices: "⚙️ サービス",
    inspectTabPorts: "🔌 待受ポート",
    inspectTabSecurity: "🛡️ セキュリティ診断",
    inspectRunSecurityBtn: "🛡️ 読み取り専用セキュリティ診断を実行",
    inspectScoreLabel: "セキュリティスコア",
    btnAiContainerLogs: "AI ログ解析",
    promptContainerLogs: (hostId, container) =>
      `リモート Linux ホスト ${hostId} のコンテナ "${container}" の稼働状態と直近ログを確認し、エラーや異常がないか診断してください。`,
    tagAll: "すべて",
    searchPlaceholder: "ホスト ID / IP / OS / タグを検索...",
    selectedCount: (n) => `${n} 台選択中`,
    probeSelectedBtn: "選択を点検",
    attachContextBtn: "📌 会話コンテキストに添付",
    compareChatBtn: "🤖 AI 比較・診断",
    clearSelectionBtn: "解除",
    attachedContextNotice: (n) => `${n} 台のホスト情報を次のメッセージに添付しました`,
    emptyFleetTitle: "リモート Linux サーバーがまだ登録されていません",
    emptyFleetDescHtml:
      "<code>~/.ssh/config</code> のホスト設定を自動検出します。右上の <strong>+ ホスト追加</strong> から IP・タグ（<code>web</code>, <code>db</code> 等）・読み取り専用設定を登録することもできます。",
    noMatchingHosts: "条件に一致するホストがありません。",
    statusIdle: "未点検",
    statusProbing: "⏳ 点検中...",
    statusOffline: "● オフライン",
    chipReadOnly: "🔒 読み取り専用",
    chipContainers: (n) => `🐳 ${n} コンテナ`,
    chipFailedUnits: (n) => `⚠ ${n} 異常サービス`,
    metricCpu: (cores, load) => `CPU (${cores}C · Load ${load})`,
    metricMem: (used, total) => `メモリ (${used} / ${total} MB)`,
    metricDisk: (used, total) => `ルート領域 / (${used} / ${total} GB)`,
    idleCardHint: "「点検」をクリックして SSH 経由でメトリクスを取得",
    uptimePrefix: (u) => `⏱ 稼働 ${u}`,
    btnProbe: "点検",
    btnLockRo: "🔒 RO保護",
    btnUnlockRo: "🔓 解除",
    btnRoTitle: "ホスト単位の読み取り専用ロックを切替",
    btnEdit: "編集",
    btnDiagnose: "AI 診断",
    emptyAudit: "実行履歴またはブロック記録はまだありません。",
    auditTargets: "対象",
    auditReason: "理由",
    auditExecuted: "実行済",
    auditBlocked: "🛑 ブロック",
    auditConfirm: "⚠️ 要確認",
    auditFailed: "失敗",
    modalAddTitle: "リモート Linux ホストを追加",
    modalEditTitle: (id) => `ホスト編集: ${id}`,
    modalCloseAria: "閉じる",
    fieldId: "ホスト識別子 (Alias / ID) *",
    fieldIdPlaceholder: "例: web-prod-01 (~/.ssh/config と同名可)",
    fieldHostname: "ホスト名 / IP アドレス",
    fieldHostnamePlaceholder: "例: 10.0.1.12 (空欄で ~/.ssh/config を継承)",
    fieldUser: "SSH ユーザー名",
    fieldUserPlaceholder: "例: root / ubuntu / alpine",
    fieldPort: "SSH ポート",
    fieldTags: "ロールタグ (カンマ区切り)",
    fieldTagsPlaceholder: "例: web, prod, nginx",
    fieldGroup: "グループ",
    fieldGroupPlaceholder: "例: production",
    fieldJump: "踏み台ホスト (ProxyJump)",
    fieldJumpPlaceholder: "任意、例: bastion-host",
    fieldKey: "秘密鍵パス (IdentityFile)",
    fieldKeyPlaceholder: "任意、例: ~/.ssh/id_ed25519",
    fieldNotes: "メモ",
    fieldNotesPlaceholder: "例: 本番 Nginx ノード",
    fieldReadOnlyHtml:
      "🔒 このホストに<strong>厳格な読み取り専用ロック</strong>を有効化（点検・ログ閲覧のみ許可）",
    btnDeleteHost: "設定を削除",
    btnCancel: "キャンセル",
    btnSaveHost: "保存",
    errInvalidHostId: "有効なホスト ID を入力してください（英数字、ドット、アンダースコア、ハイフンのみ）。",
    errInvalidPort: "SSH ポートは 1〜65535 の範囲で指定してください。",
    promptCompareHosts: (ids) =>
      `選択したリモート Linux サーバーの健全性を比較し、異常があれば診断してください: ${ids}`,
    promptDiagnoseHost: (id) =>
      `リモート Linux サーバー ${id} の負荷、リソースボトルネック、サービス稼働状態、直近のエラーログを詳しく診断してください。`
  }
};
