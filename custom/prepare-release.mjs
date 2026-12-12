import { readFileSync, writeFileSync } from "node:fs";
import { execFileSync } from "node:child_process";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

// Fork versions sort normally but never masquerade as an official upstream release.
export function releaseVersion({ upstream, revision }) {
  if (!/^v\d+\.\d+\.\d+$/.test(upstream) || !Number.isSafeInteger(revision) || revision < 1) {
    throw new Error("Expected a stable upstream tag and a positive fork revision");
  }
  return `${upstream.slice(1)}-custom.${revision}`;
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  const root = join(dirname(fileURLToPath(import.meta.url)), "..");
  const metadata = JSON.parse(readFileSync(join(root, "custom/release.json"), "utf8"));
  const version = releaseVersion(metadata);
  // Reuse upstream's version propagation so GUI, CLI, MCP and plugin contracts agree.
  for (const name of ["apps/desktop", "apps/vscode", "packages/callimachus-mcp"]) {
    const path = join(root, name, "package.json");
    const text = readFileSync(path, "utf8");
    writeFileSync(path, text.replace(/^( {2}"version": ")[^"]+(")/m, `$1${version}$2`));
  }
  execFileSync(process.execPath, [join(root, "scripts/sync-versions.mjs")], { stdio: "inherit" });
}
