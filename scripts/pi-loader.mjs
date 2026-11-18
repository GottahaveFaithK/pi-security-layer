import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";

// Resolve from this project's installed package; exercise Pi's own Jiti setup,
// host-module aliases, factory initialization, and error handling.
export const piRoot = new URL("../", import.meta.resolve("@earendil-works/pi-coding-agent"));
export const piCli = fileURLToPath(new URL("dist/cli.js", piRoot));
export async function loadSecurityExtension(root = new URL("../", import.meta.url)) {
  const { version } = JSON.parse(readFileSync(new URL("package.json", piRoot), "utf8"));
  if (version !== "1.5.2") throw new Error(`Expected Pi 1.5.2, found ${version}`);
  const { loadExtensions } = await import(new URL("dist/core/extensions/loader.js", piRoot).href);
  return loadExtensions([fileURLToPath(new URL(".pi/extensions/security-layer.ts", root))], fileURLToPath(root));
}
export async function requireSecurityExtension(root) {
  const result = await loadSecurityExtension(root);
  const extension = result.extensions[0];
  if (result.errors.length || result.extensions.length !== 1 ||
      !["read", "write", "edit", "bash"].every(name => extension?.tools.has(name)) ||
      !extension?.handlers.has("tool_call") || !extension?.handlers.has("tool_execution_end")) {
    throw new Error(`Security extension startup refused: ${JSON.stringify(result.errors)}`);
  }
  return extension;
}
