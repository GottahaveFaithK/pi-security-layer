import { spawnSync } from "node:child_process";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { piCli, requireSecurityExtension } from "./pi-loader.mjs";
import { loadProjectEnv } from "./load-project-env.mjs";

export async function startPi({ build, launch, root = new URL("../", import.meta.url) }) {
  loadProjectEnv(fileURLToPath(root));
  await build();
  await requireSecurityExtension(root);
  // Never launch a host after a failed build or failed actual Pi factory load.
  return launch();
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const root = new URL("../", import.meta.url);
  try {
    const args = process.argv.slice(2);
    if (args.some(arg => /^(?:-ne|--no-extensions)(?:=|$)/.test(arg))) throw new Error("Disabling extensions is not supported by the security startup workflow.");
    const run = (file, args) => {
      const result = spawnSync(process.execPath, [file, ...args], { cwd: fileURLToPath(root), stdio: "inherit" });
      if (result.error) throw result.error;
      if (result.status !== 0) throw new Error(`Startup process failed (${result.status ?? result.signal}).`);
    };
    await startPi({
      root,
      build: () => run(fileURLToPath(new URL("scripts/build.mjs", root)), []),
      // Explicit loading makes the required bootstrap independent of discovery.
      launch: () => run(piCli, ["--extension", fileURLToPath(new URL(".pi/extensions/security-layer.ts", root)), ...args]),
    });
  } catch (error) { console.error(error.message); process.exitCode = 1; }
}
