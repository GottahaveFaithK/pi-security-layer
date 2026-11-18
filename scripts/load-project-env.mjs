import { config } from "dotenv";
import path from "node:path";

/** Load project-root credentials, preferring values explicitly configured in .env. */
export function loadProjectEnv(projectRoot) {
  config({ path: path.join(projectRoot, ".env"), override: true, quiet: true });
}
