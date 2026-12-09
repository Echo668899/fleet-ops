export interface RedactionResult {
  text: string;
  redactedCount: number;
  categories: string[];
}

interface RedactionRule {
  category: string;
  regex: RegExp;
  replace: string | ((substring: string, ...args: string[]) => string);
}

const REDACTION_RULES: RedactionRule[] = [
  {
    category: "PRIVATE_KEY",
    regex: /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----/g,
    replace: "[REDACTED:PRIVATE_KEY]"
  },
  {
    category: "AWS_KEY",
    regex: /\b(A3T[A-Z0-9]|AKIA|AGPA|AIDA|AROA|AIPA|ANPA|ANVA|ASIA)[A-Z0-9]{16}\b/g,
    replace: "[REDACTED:AWS_ACCESS_KEY]"
  },
  {
    category: "GITHUB_TOKEN",
    regex: /\b(gh[pousr]_[A-Za-z0-9_]{20,}|github_pat_[A-Za-z0-9_]{20,})\b/g,
    replace: "[REDACTED:GITHUB_TOKEN]"
  },
  {
    category: "API_KEY",
    regex: /\b(sk-(?:proj-|ant-|live_|test_)?[A-Za-z0-9_-]{20,}|rk_(?:live|test)_[A-Za-z0-9]{20,}|xox[baprs]-[A-Za-z0-9-]{16,}|AIza[0-9A-Za-z_-]{35})\b/g,
    replace: "[REDACTED:API_KEY]"
  },
  {
    category: "JWT",
    regex: /\b(Bearer\s+)eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b/gi,
    replace: "$1[REDACTED:JWT]"
  },
  {
    category: "URI_PASSWORD",
    regex: /\b(postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|redis|rediss|amqp|amqps|http|https):\/\/([^:\s/@]+):([^@\s/]{3,})@/gi,
    replace: "$1://$2:[REDACTED:URI_PASSWORD]@"
  },
  {
    category: "ENV_SECRET",
    regex: /\b([A-Za-z0-9_]*(?:PASSWORD|PASSWD|SECRET|API_KEY|ACCESS_KEY|SECRET_KEY|PRIVATE_KEY|AUTH_TOKEN|ACCESS_TOKEN|REFRESH_TOKEN|CLIENT_SECRET|DB_PASS|MYSQL_PWD|PGPASSWORD|REDIS_PASS)[A-Za-z0-9_]*)\s*([=:])\s*(['"]?)([^\s'"#;,]{4,})\3/gi,
    replace: (_full, key, sep, quote) => `${key}${sep}${quote}[REDACTED:SECRET]${quote}`
  }
];

/**
 * Scrubs sensitive credentials, private keys, tokens, and connection URI passwords
 * before remote command or file outputs enter the LLM context window.
 */
export function redactSecrets(input: string, enabled = true): RedactionResult {
  if (!enabled || !input) {
    return { text: input, redactedCount: 0, categories: [] };
  }

  let output = input;
  let totalCount = 0;
  const matchedCategories = new Set<string>();

  for (const rule of REDACTION_RULES) {
    let ruleHits = 0;
    if (typeof rule.replace === "string") {
      const replacement = rule.replace;
      output = output.replace(rule.regex, (...args) => {
        ruleHits++;
        // Handle capture group `$1` replacement if used
        return replacement
          .replace("$1", args[1] ?? "")
          .replace("$2", args[2] ?? "");
      });
    } else {
      const fn = rule.replace;
      output = output.replace(rule.regex, (sub, ...args) => {
        ruleHits++;
        return fn(sub, ...(args.map(String)));
      });
    }
    if (ruleHits > 0) {
      totalCount += ruleHits;
      matchedCategories.add(rule.category);
    }
  }

  return {
    text: output,
    redactedCount: totalCount,
    categories: Array.from(matchedCategories)
  };
}
