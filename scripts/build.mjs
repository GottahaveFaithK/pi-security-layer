import { rmSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { checkCompilerInputs, runTsc } from "./check-compiler-inputs.mjs";
import { writeArtifactManifest } from "./security-artifacts.mjs";

export function buildProject(root = new URL("../", import.meta.url)) {
  try {
    // Check BEFORE cleaning: existing declarations must not hide an output import.
    checkCompilerInputs(fileURLToPath(root));
    rmSync(new URL("dist/", root), { recursive: true, force: true });
    runTsc(["--project", "tsconfig.json"], fileURLToPath(root));
    writeArtifactManifest(root);
  } catch (error) {
    // Failed builds must never leave a usable stale build marker.
    rmSync(new URL("dist/security-build.json", root), { force: true });
    throw error;
  }
}
if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  try { buildProject(); console.log("Clean build completed; current security artifacts fingerprinted."); }
  catch (error) { console.error(error.message); process.exitCode = 1; }
}
