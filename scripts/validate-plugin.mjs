import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const rootDir = path.resolve(__dirname, "..");
const strict = process.argv.includes("--strict");

const errors = [];
const warnings = [];

function err(msg) {
  errors.push(msg);
}
function warn(msg) {
  warnings.push(msg);
}

// 1. Validate plugin.json
const manifestPath = path.join(rootDir, "plugin.json");
if (!fs.existsSync(manifestPath)) {
  err("Missing required plugin.json at plugin root.");
} else {
  const manifest = JSON.parse(fs.readFileSync(manifestPath, "utf8"));
  const allowedKeys = new Set([
    "name",
    "displayName",
    "version",
    "description",
    "author",
    "logo",
    "homepage",
    "repository",
    "suggestedPrompts",
    "disabled"
  ]);
  for (const k of Object.keys(manifest)) {
    if (!allowedKeys.has(k)) {
      warn(`Unknown top-level key "${k}" in plugin.json (silently discarded by loader).`);
    }
  }
  if (!manifest.name || !/^[a-z0-9]+(-[a-z0-9]+)*$/.test(manifest.name)) {
    err(`plugin.json "name" must be lowercase kebab-case (got "${manifest.name}").`);
  }
  if (/^(antigravity|gemini|claude|cursor)\b/i.test(manifest.name || "")) {
    warn(`plugin.json "name" cannot start with restricted brand names (${manifest.name}).`);
  }
  if (!manifest.displayName) {
    warn(`plugin.json is missing "displayName" (required for Marketplace).`);
  }
  if (!manifest.version || !/^\d+\.\d+\.\d+(-[0-9A-Za-z.-]+)?$/.test(manifest.version)) {
    warn(`plugin.json "version" must be valid semantic version MAJOR.MINOR.PATCH.`);
  }
  if (!manifest.description || manifest.description.trim().length < 15) {
    warn(`plugin.json "description" is missing or too short.`);
  }
  if (!manifest.author) {
    warn(`plugin.json "author" is required for Marketplace publishing.`);
  }
  if (!Array.isArray(manifest.suggestedPrompts) || manifest.suggestedPrompts.length !== 3) {
    warn(`plugin.json "suggestedPrompts" should provide 3 non-empty starter prompts.`);
  }
  if (!manifest.logo) {
    warn(`plugin.json "logo" is required for Marketplace publishing.`);
  } else if (/^https?:\/\//i.test(manifest.logo) || path.isAbsolute(manifest.logo)) {
    err(`plugin.json "logo" must be a relative path inside the plugin, not URL or absolute.`);
  } else {
    const logoFull = path.join(rootDir, manifest.logo);
    if (!fs.existsSync(logoFull)) {
      err(`Logo asset "${manifest.logo}" does not exist.`);
    } else if (manifest.logo.endsWith(".svg")) {
      const svg = fs.readFileSync(logoFull, "utf8");
      const vb = svg.match(/viewBox="0 0 (\d+) (\d+)"/);
      if (vb && vb[1] !== vb[2]) {
        warn(`Logo SVG viewBox should be 1:1 square (got ${vb[1]}x${vb[2]}).`);
      }
    }
  }
}

// 2. Validate README.md
const readmePath = path.join(rootDir, "README.md");
if (!fs.existsSync(readmePath) || fs.statSync(readmePath).size < 200) {
  warn("A comprehensive README.md is required for Marketplace submission.");
}

// 3. Validate mcp_config.json
const mcpPath = path.join(rootDir, "mcp_config.json");
if (fs.existsSync(mcpPath)) {
  const mcp = JSON.parse(fs.readFileSync(mcpPath, "utf8"));
  if (!mcp.mcpServers || typeof mcp.mcpServers !== "object") {
    err("mcp_config.json must contain a top-level mcpServers object.");
  } else {
    const allowedServerKeys = new Set([
      "command",
      "args",
      "env",
      "cwd",
      "url",
      "headers",
      "disabled",
      "variables"
    ]);
    for (const [name, cfg] of Object.entries(mcp.mcpServers)) {
      for (const k of Object.keys(cfg)) {
        if (!allowedServerKeys.has(k)) {
          warn(`mcp_config.json server "${name}" has unsupported key "${k}".`);
        }
      }
      for (const arg of cfg.args || []) {
        if (typeof arg === "string" && arg.startsWith("${PLUGIN_ROOT}/")) {
          const rel = arg.slice("${PLUGIN_ROOT}/".length);
          if (!fs.existsSync(path.join(rootDir, rel))) {
            err(`mcp_config.json references missing bundled file "${rel}".`);
          }
        }
      }
    }
  }
}

// 4. Validate hooks.json at plugin root
const hooksPath = path.join(rootDir, "hooks.json");
if (fs.existsSync(hooksPath)) {
  const hooks = JSON.parse(fs.readFileSync(hooksPath, "utf8"));
  for (const [hookGroupName, spec] of Object.entries(hooks)) {
    if (!spec || typeof spec !== "object") {
      err(`hooks.json "${hookGroupName}" must be an object.`);
      continue;
    }
    for (const eventName of ["PreToolUse", "PostToolUse"]) {
      if (!spec[eventName]) continue;
      for (const group of spec[eventName]) {
        for (const h of group.hooks || []) {
          const match = String(h.command || "").match(/(?:^|\s)(\.\/[^\s"']+)/);
          if (!match) {
            warn(`Hook command "${h.command}" in "${hookGroupName}" should use a relative ./ path.`);
          } else if (!fs.existsSync(path.join(rootDir, match[1]))) {
            err(`Hook script "${match[1]}" referenced in hooks.json does not exist.`);
          }
        }
      }
    }
  }
}

// 5. Validate skills/<dir>/SKILL.md frontmatter
const skillsDir = path.join(rootDir, "skills");
if (fs.existsSync(skillsDir)) {
  for (const entry of fs.readdirSync(skillsDir, { withFileTypes: true })) {
    if (!entry.isDirectory()) continue;
    const skillMd = path.join(skillsDir, entry.name, "SKILL.md");
    if (!fs.existsSync(skillMd)) {
      err(`Skill folder "skills/${entry.name}" is missing SKILL.md.`);
      continue;
    }
    const text = fs.readFileSync(skillMd, "utf8");
    const fm = text.match(/^---\r?\n([\s\S]*?)\r?\n---/);
    if (!fm) {
      err(`skills/${entry.name}/SKILL.md is missing YAML frontmatter.`);
      continue;
    }
    const nameMatch = fm[1].match(/^name:\s*(.+)$/m);
    const descMatch = fm[1].match(/^description:/m);
    if (!nameMatch || nameMatch[1].trim() !== entry.name) {
      err(
        `skills/${entry.name}/SKILL.md frontmatter name ("${nameMatch?.[1]?.trim()}") must match folder name "${entry.name}".`
      );
    }
    if (!descMatch) {
      err(`skills/${entry.name}/SKILL.md frontmatter is missing "description".`);
    }
  }
}

// 6. Validate agents/<name>.md
const agentsDir = path.join(rootDir, "agents");
if (fs.existsSync(agentsDir)) {
  for (const file of fs.readdirSync(agentsDir)) {
    if (!file.endsWith(".md")) continue;
    const text = fs.readFileSync(path.join(agentsDir, file), "utf8");
    const fm = text.match(/^---\r?\n([\s\S]*?)\r?\n---/);
    if (!fm) {
      err(`agents/${file} is missing YAML frontmatter.`);
      continue;
    }
    for (const reqKey of ["name:", "description:", "subagent:", "tools:"]) {
      if (!fm[1].includes(reqKey)) {
        warn(`agents/${file} frontmatter should declare "${reqKey.replace(":", "")}".`);
      }
    }
  }
}

// 7. Validate rules/AGENTS.md size limit (24,000 bytes)
const rulesFile = path.join(rootDir, "rules/AGENTS.md");
if (fs.existsSync(rulesFile)) {
  const size = fs.statSync(rulesFile).size;
  if (size > 24_000) {
    err(`rules/AGENTS.md exceeds 24,000 byte limit (${size} bytes).`);
  }
}

// 8. Validate MCP App single-file HTML bundle
const dashboardHtmlPath = path.join(rootDir, "dist/dashboard.html");
if (!fs.existsSync(dashboardHtmlPath)) {
  err("Missing dist/dashboard.html MCP App bundle.");
} else {
  const stat = fs.statSync(dashboardHtmlPath);
  if (stat.size > 10 * 1024 * 1024) {
    err(`dist/dashboard.html exceeds 10 MiB MCP App limit.`);
  }
  const html = fs.readFileSync(dashboardHtmlPath, "utf8");
  if (/<script[^>]+src=/i.test(html) || /<link[^>]+rel=["']stylesheet["']/i.test(html)) {
    err("dist/dashboard.html contains external script/stylesheet links that violate default MCP App CSP.");
  }
}

console.log(`Plugin validation summary (strict=${strict}): ${errors.length} error(s), ${warnings.length} warning(s).`);
for (const e of errors) console.error(`  [ERROR] ${e}`);
for (const w of warnings) console.warn(`  [WARN]  ${w}`);

if (errors.length > 0 || (strict && warnings.length > 0)) {
  process.exit(1);
}
console.log("✅ Fleet Ops passed strict Antigravity Marketplace plugin validation.");
