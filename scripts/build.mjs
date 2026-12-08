import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import * as esbuild from "esbuild";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const rootDir = path.resolve(__dirname, "..");

async function buildAll() {
  fs.mkdirSync(path.join(rootDir, "dist"), { recursive: true });
  fs.mkdirSync(path.join(rootDir, "hooks"), { recursive: true });

  // 1. Bundle standalone MCP Server (Node ESM with createRequire shim for any CJS sub-deps)
  await esbuild.build({
    entryPoints: [path.join(rootDir, "src/server/index.ts")],
    outfile: path.join(rootDir, "dist/server.mjs"),
    bundle: true,
    platform: "node",
    target: "node20",
    format: "esm",
    sourcemap: false,
    minify: false,
    banner: {
      js: `import { createRequire as __fleetCreateRequire } from "node:module"; const require = __fleetCreateRequire(import.meta.url);`
    }
  });
  fs.chmodSync(path.join(rootDir, "dist/server.mjs"), 0o755);

  // 2. Bundle zero-dependency PreToolUse Hook script
  await esbuild.build({
    entryPoints: [path.join(rootDir, "src/hooks/safety-gate.ts")],
    outfile: path.join(rootDir, "hooks/safety-gate.mjs"),
    bundle: true,
    platform: "node",
    target: "node20",
    format: "esm",
    sourcemap: false,
    minify: false
  });
  fs.chmodSync(path.join(rootDir, "hooks/safety-gate.mjs"), 0o755);

  // 3. Bundle single-file self-contained MCP App HTML (CSP default-src 'none' compliant)
  const uiJsResult = await esbuild.build({
    entryPoints: [path.join(rootDir, "src/ui/app.ts")],
    bundle: true,
    platform: "browser",
    target: ["es2022"],
    format: "iife",
    write: false,
    minify: true
  });

  const inlineJs = uiJsResult.outputFiles[0].text;
  const rawCss = fs.readFileSync(path.join(rootDir, "src/ui/styles.css"), "utf8");
  const templateHtml = fs.readFileSync(path.join(rootDir, "src/ui/index.html"), "utf8");

  // Escape `</script>` inside JS string literals so HTML parser never terminates <script> early
  const safeJs = inlineJs.replace(/<\/script>/gi, "<\\/script>");
  const finalHtml = templateHtml
    .replace("<!-- __INLINE_CSS__ -->", () => `<style>\n${rawCss}\n</style>`)
    .replace("<!-- __INLINE_JS__ -->", () => `<script>\n${safeJs}\n</script>`);

  const outHtmlPath = path.join(rootDir, "dist/dashboard.html");
  fs.writeFileSync(outHtmlPath, finalHtml, "utf8");

  const serverSizeKb = (fs.statSync(path.join(rootDir, "dist/server.mjs")).size / 1024).toFixed(1);
  const uiSizeKb = (fs.statSync(outHtmlPath).size / 1024).toFixed(1);
  const hookSizeKb = (fs.statSync(path.join(rootDir, "hooks/safety-gate.mjs")).size / 1024).toFixed(1);

  console.log(`Built Fleet Ops plugin artifacts:`);
  console.log(`  - dist/server.mjs      (${serverSizeKb} KiB)`);
  console.log(`  - dist/dashboard.html  (${uiSizeKb} KiB)`);
  console.log(`  - hooks/safety-gate.mjs (${hookSizeKb} KiB)`);
}

buildAll().catch((err) => {
  console.error(err);
  process.exit(1);
});
