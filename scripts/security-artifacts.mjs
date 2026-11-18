import { createHash, randomUUID } from "node:crypto";
import { cpSync, mkdirSync, readFileSync, readdirSync, rmSync, statSync, writeFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import path from "node:path";

const manifestPath = "dist/security-build.json";
function snapshot(root) {
  root = root instanceof URL ? fileURLToPath(root) : root;
  const files = [];
  function walk(relative, accept) {
    for (const entry of readdirSync(path.join(root, relative), { withFileTypes: true })) {
      const name = `${relative}/${entry.name}`;
      if (entry.isDirectory()) walk(name, accept);
      else if (accept(name)) files.push(name);
    }
  }
  walk("src", name => name.endsWith(".ts"));
  walk("scripts", name => name.endsWith(".mjs"));
  walk("dist/src", name => name.endsWith(".js"));
  walk("dist/runtime", name => name.endsWith(".js"));
  files.push("tsconfig.json", "package.json", "package-lock.json", ".pi/extensions/security-layer.ts");
  // Explicitly require the compiled entry, even if a damaged tree omits it.
  if (!statSync(path.join(root, "dist/src/security/pi-extension.js")).isFile()) throw new Error("Missing compiled entry");
  return Object.fromEntries(files.sort().map(name => [name, createHash("sha256").update(readFileSync(path.join(root, name))).digest("hex")]));
}
export function writeArtifactManifest(root) {
  // A unique URL for the WHOLE application graph avoids Node's persistent ESM
  // cache, including transitive modules (an entry-only query string does not).
  const runtime = `dist/runtime/${randomUUID()}/src/`;
  rmSync(new URL("dist/runtime/", root), { recursive: true, force: true });
  mkdirSync(new URL(runtime, root), { recursive: true });
  cpSync(new URL("dist/src/", root), new URL(runtime, root), { recursive: true });
  const entry = `${runtime}security/pi-extension.js`;
  writeFileSync(new URL(manifestPath, root), JSON.stringify({ version: 1, entry, files: snapshot(root) }, null, 2) + "\n");
}
export function assertCurrentArtifacts(root) {
  try {
    const manifest = JSON.parse(readFileSync(new URL(manifestPath, root), "utf8"));
    if (manifest.version !== 1 || !/^dist\/runtime\/[0-9a-f-]+\/src\/security\/pi-extension\.js$/.test(manifest.entry) ||
        !manifest.files?.[manifest.entry] || JSON.stringify(manifest.files) !== JSON.stringify(snapshot(root))) throw new Error("Artifact fingerprint mismatch");
    return new URL(manifest.entry, root);
  } catch (cause) {
    throw new Error("Security extension compiled artifacts are missing, changed, or stale. Run npm run build successfully before starting or reloading Pi. No source fallback is allowed.", { cause });
  }
}
