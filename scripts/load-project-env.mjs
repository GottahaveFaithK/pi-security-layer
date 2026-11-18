import { config } from "dotenv";
import path from "node:path";

/** Load the project-root .env without overriding variables supplied by the process. */
export function loadProjectEnv(projectRoot) {
  config({ path: path.join(projectRoot, ".env"), override: false, quiet: true });
}
