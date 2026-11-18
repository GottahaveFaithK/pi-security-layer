import { spawnSync } from "node:child_process";
import { realpathSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

export const projectRoot = fileURLToPath(new URL("../", import.meta.url));
export const tsc = fileURLToPath(new URL("bin/tsc", import.meta.resolve("typescript/package.json")));

export function runTsc(args, cwd = projectRoot) {
  const result = spawnSync(process.execPath, [tsc, ...args], { cwd, encoding: "utf8", maxBuffer: 32 * 1024 * 1024 });
  if (result.error) throw result.error;
  if (result.status !== 0) throw new Error(result.stdout + result.stderr);
  return result.stdout;
}

export function checkCompilerInputs(cwd = projectRoot) {
  // --listFilesOnly resolves the full dependency graph without emitting anything.
  const files = runTsc(["--project", "tsconfig.json", "--listFilesOnly"], cwd).split(/\r?\n/).filter(Boolean);
  const output = path.resolve(cwd, "dist");
  const isWithin = (base, file) => {
    const relative = path.relative(base, file);
    return relative === "" || (!relative.startsWith(`..${path.sep}`) && relative !== ".." && !path.isAbsolute(relative));
  };
  const forbidden = files.filter(file => isWithin(output, path.resolve(cwd, file)) || isWithin(output, realpathSync(file)));
  if (forbidden.length) throw new Error(`Compiler input boundary violation: project-local dist files cannot be inputs:\n${forbidden.join("\n")}`);
  return files;
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  try { checkCompilerInputs(); console.log("Compiler inputs contain no project-local dist files."); }
  catch (error) { console.error(error.message); process.exitCode = 1; }
}
