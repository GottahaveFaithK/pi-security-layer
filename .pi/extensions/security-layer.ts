// Runtime-only entry point. Do not import this file into the emitting TS project.
import { assertCurrentArtifacts } from "../../scripts/security-artifacts.mjs";
import { loadProjectEnv } from "../../scripts/load-project-env.mjs";
import { fileURLToPath } from "node:url";

// Validate before importing: Jiti otherwise permits a missing .js to resolve .ts.
const root = new URL("../../", import.meta.url);
loadProjectEnv(fileURLToPath(root));
const entry = assertCurrentArtifacts(root);
// Every successful build has a distinct URL for its complete compiled graph.
const implementation = await import(entry.href);
export const SUPPORTED_TOOLS = implementation.SUPPORTED_TOOLS;
export const createToolCallHandler = implementation.createToolCallHandler;
export default implementation.default;
