import type { FleetHost } from "./inventory.js";
import { execOnHost } from "./ssh.js";

export interface SecurityFinding {
  id: string;
  severity: "high" | "medium" | "low" | "pass";
  title: string;
  observed: string;
  recommendation: string;
}

export interface HostSecurityAuditReport {
  hostId: string;
  checkedAt: string;
  ok: boolean;
  error?: string;
  score: number;
  findings: SecurityFinding[];
  publicPorts: string[];
}

export const POSIX_SECURITY_AUDIT_SCRIPT = `LC_ALL=C
SSHD_CFG=""
if command -v sshd >/dev/null 2>&1; then
  SSHD_CFG=$(sshd -T 2>/dev/null || true)
fi
if [ -z "$SSHD_CFG" ] && [ -r /etc/ssh/sshd_config ]; then
  SSHD_CFG=$(grep -v '^[[:space:]]*#' /etc/ssh/sshd_config 2>/dev/null || true)
fi
ROOT_LOGIN=$(printf '%s\\n' "$SSHD_CFG" | awk 'tolower($1)=="permitrootlogin"{print tolower($2)}' | tail -n 1)
PASS_AUTH=$(printf '%s\\n' "$SSHD_CFG" | awk 'tolower($1)=="passwordauthentication"{print tolower($2)}' | tail -n 1)
EMPTY_PASS=$(printf '%s\\n' "$SSHD_CFG" | awk 'tolower($1)=="permitemptypasswords"{print tolower($2)}' | tail -n 1)
echo "PERMIT_ROOT_LOGIN=\${ROOT_LOGIN:-unknown}"
echo "PASSWORD_AUTH=\${PASS_AUTH:-unknown}"
echo "EMPTY_PASSWORDS=\${EMPTY_PASS:-no}"

FW="none"
if command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -qi "Status: active"; then
  FW="ufw-active"
elif command -v firewall-cmd >/dev/null 2>&1 && firewall-cmd --state 2>/dev/null | grep -qi "running"; then
  FW="firewalld-active"
elif command -v nft >/dev/null 2>&1 && [ "$(nft list ruleset 2>/dev/null | wc -l)" -gt 5 ]; then
  FW="nftables-active"
elif command -v iptables >/dev/null 2>&1 && [ "$(iptables -S 2>/dev/null | grep -v '^-P ' | wc -l)" -gt 0 ]; then
  FW="iptables-active"
fi
echo "FIREWALL=$FW"

UID0_EXTRA=$(awk -F: '($3 == 0 && $1 != "root") {print $1}' /etc/passwd 2>/dev/null | tr '\\n' ',' | sed 's/,$//')
echo "UID0_EXTRA=$UID0_EXTRA"

SHADOW_PERM="ok"
if [ -e /etc/shadow ]; then
  SP=$(stat -c '%a' /etc/shadow 2>/dev/null || echo "640")
  case "$SP" in
    0|400|600|640) SHADOW_PERM="ok ($SP)" ;;
    *) SHADOW_PERM="weak ($SP)" ;;
  esac
fi
echo "SHADOW_PERM=$SHADOW_PERM"

F2B="inactive"
if command -v fail2ban-client >/dev/null 2>&1 && fail2ban-client status >/dev/null 2>&1; then
  F2B="active"
fi
echo "FAIL2BAN=$F2B"

REBOOT_REQ="no"
if [ -f /var/run/reboot-required ]; then
  REBOOT_REQ="yes"
fi
echo "REBOOT_REQUIRED=$REBOOT_REQ"

echo "===PUBLIC_PORTS==="
if command -v ss >/dev/null 2>&1; then
  ss -tulpnH 2>/dev/null | awk '$5 ~ /^(0\\.0\\.0\\.0|\\*|\\[::\\]|:::)/ {print $1 ":" $5 " (" $7 ")"}' | head -n 30
elif command -v netstat >/dev/null 2>&1; then
  netstat -tulpn 2>/dev/null | awk 'NR>2 && $4 ~ /^(0\\.0\\.0\\.0|:::)/ {print $1 ":" $4 " (" $7 ")"}' | head -n 30
fi
`;

export async function runSecurityAuditOnHost(host: FleetHost): Promise<HostSecurityAuditReport> {
  const checkedAt = new Date().toISOString();
  const res = await execOnHost(host, POSIX_SECURITY_AUDIT_SCRIPT, {
    timeoutMs: 18_000,
    connectTimeoutSec: 6
  });

  if (!res.ok) {
    return {
      hostId: host.id,
      checkedAt,
      ok: false,
      error: (res.stderr || `SSH exited with code ${res.exitCode ?? "unknown"}`).trim(),
      score: 0,
      findings: [],
      publicPorts: []
    };
  }

  const [kvPart, portsPart = ""] = res.stdout.split("===PUBLIC_PORTS===");
  const kv = new Map<string, string>();
  for (const line of kvPart.split(/\r?\n/)) {
    const idx = line.indexOf("=");
    if (idx > 0) kv.set(line.slice(0, idx).trim(), line.slice(idx + 1).trim());
  }

  const publicPorts = portsPart
    .split(/\r?\n/)
    .map((l) => l.trim())
    .filter(Boolean);

  let score = 100;
  const findings: SecurityFinding[] = [];

  // 1. SSH Password Authentication
  const passAuth = kv.get("PASSWORD_AUTH") ?? "unknown";
  if (passAuth === "yes") {
    score -= 22;
    findings.push({
      id: "ssh-password-auth",
      severity: "high",
      title: "SSH Password Authentication Enabled",
      observed: `PasswordAuthentication=${passAuth}`,
      recommendation:
        "Verify SSH key login works first, then set `PasswordAuthentication no` in sshd_config to eliminate brute-force password risk."
    });
  } else if (passAuth === "no") {
    findings.push({
      id: "ssh-password-auth",
      severity: "pass",
      title: "SSH Password Authentication Disabled",
      observed: "PasswordAuthentication=no (key-only authentication)",
      recommendation: "Compliant."
    });
  }

  // 2. SSH PermitRootLogin
  const rootLogin = kv.get("PERMIT_ROOT_LOGIN") ?? "unknown";
  if (rootLogin === "yes") {
    score -= passAuth === "yes" ? 20 : 8;
    findings.push({
      id: "ssh-root-login",
      severity: passAuth === "yes" ? "high" : "medium",
      title: "Direct Root SSH Login Permitted",
      observed: `PermitRootLogin=${rootLogin}`,
      recommendation:
        "Set `PermitRootLogin prohibit-password` (or `no` after configuring a sudo user) in `/etc/ssh/sshd_config`."
    });
  } else if (rootLogin === "no" || rootLogin === "prohibit-password" || rootLogin === "without-password") {
    findings.push({
      id: "ssh-root-login",
      severity: "pass",
      title: "Root SSH Password Login Restricted",
      observed: `PermitRootLogin=${rootLogin}`,
      recommendation: "Compliant."
    });
  }

  // 3. Empty Passwords
  const emptyPass = kv.get("EMPTY_PASSWORDS") ?? "no";
  if (emptyPass === "yes") {
    score -= 30;
    findings.push({
      id: "ssh-empty-passwords",
      severity: "high",
      title: "SSH Permits Empty Passwords",
      observed: "PermitEmptyPasswords=yes",
      recommendation: "Immediately set `PermitEmptyPasswords no` in `/etc/ssh/sshd_config`."
    });
  }

  // 4. Host Firewall
  const fw = kv.get("FIREWALL") ?? "none";
  if (fw === "none") {
    score -= 18;
    findings.push({
      id: "host-firewall",
      severity: "medium",
      title: "No Active Host Firewall Detected",
      observed: "ufw / firewalld / nftables / iptables rules not detected (or requires root privilege to inspect)",
      recommendation:
        "Ensure cloud security groups or host firewall (`ufw` / `nftables`) restrict ingress to required ports (ensure SSH port stays allowed before enabling!)."
    });
  } else {
    findings.push({
      id: "host-firewall",
      severity: "pass",
      title: "Host Firewall Active",
      observed: fw,
      recommendation: "Compliant."
    });
  }

  // 5. Extra UID 0 accounts
  const uid0Extra = kv.get("UID0_EXTRA") ?? "";
  if (uid0Extra) {
    score -= 25;
    findings.push({
      id: "uid0-accounts",
      severity: "high",
      title: "Non-root Accounts with UID 0 Detected",
      observed: uid0Extra,
      recommendation: "Audit `/etc/passwd` immediately; only `root` should have UID 0."
    });
  } else {
    findings.push({
      id: "uid0-accounts",
      severity: "pass",
      title: "Single Root UID 0 Account",
      observed: "Only `root` holds UID 0",
      recommendation: "Compliant."
    });
  }

  // 6. /etc/shadow permissions
  const shadowPerm = kv.get("SHADOW_PERM") ?? "ok";
  if (shadowPerm.startsWith("weak")) {
    score -= 20;
    findings.push({
      id: "shadow-permissions",
      severity: "high",
      title: "Weak /etc/shadow File Permissions",
      observed: shadowPerm,
      recommendation: "Restrict `/etc/shadow` permissions to `0640` or `0600` (`chmod 640 /etc/shadow`)."
    });
  }

  // 7. Exposed database / internal ports on 0.0.0.0 / ::
  const riskyPortRegex = /:(3306|5432|6379|27017|9200|2375|11211)\b/;
  const exposedRisky = publicPorts.filter((p) => riskyPortRegex.test(p));
  if (exposedRisky.length > 0) {
    score -= 20;
    findings.push({
      id: "exposed-db-ports",
      severity: "high",
      title: "Sensitive Database / Daemon Port Bound to All Interfaces",
      observed: exposedRisky.join("; "),
      recommendation:
        "Bind internal databases/caches to `127.0.0.1` and use `fleet_tunnel` SSH port forwarding for local access."
    });
  }

  // 8. Pending kernel/security reboot & fail2ban
  if (kv.get("REBOOT_REQUIRED") === "yes") {
    score -= 5;
    findings.push({
      id: "reboot-required",
      severity: "low",
      title: "System Reboot Pending for Kernel/Security Updates",
      observed: "/var/run/reboot-required present",
      recommendation: "Schedule a maintenance window reboot if kernel patches were installed."
    });
  }

  if (kv.get("FAIL2BAN") !== "active" && passAuth === "yes") {
    score -= 8;
    findings.push({
      id: "fail2ban-inactive",
      severity: "low",
      title: "Fail2ban Not Active While Password Auth Is Enabled",
      observed: "fail2ban=inactive",
      recommendation: "Install/enable `fail2ban` or disable SSH password authentication."
    });
  }

  return {
    hostId: host.id,
    checkedAt,
    ok: true,
    score: Math.max(0, Math.min(100, score)),
    findings,
    publicPorts
  };
}
