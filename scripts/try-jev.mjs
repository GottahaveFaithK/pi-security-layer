// Temporary manual playground. Build first: npm run build
import { readFile } from "node:fs/promises";
import { fileURLToPath } from "node:url";
import { JevClient, JevEvaluationError, TypeSafeTransport } from "../dist/src/jev/index.js";

const args = process.argv.slice(2);
if (args.includes("--help") || args.includes("-h")) {
  console.log(`Usage: node scripts/try-jev.mjs [actions.json]

Requires npm run build and TYPESAFE_API_KEY in the environment.
The file may contain one EvaluationRequest or an array of requests.
Defaults to scripts/jev-actions.example.json.
Makes one real Jev API call per request; never executes proposed actions.
Inputs are sent to TypeSafe. Use synthetic data, not real secrets.
Prints normalized assessments and telemetry, not raw provider responses.`);
} else if (args.length > 1 || args.some((arg) => arg.startsWith("-"))) {
  console.error("Usage: node scripts/try-jev.mjs [actions.json]");
  process.exitCode = 1;
} else {
  await main(args[0]);
}

async function main(inputPath) {
  let requests;
  try {
    const path = inputPath ?? fileURLToPath(new URL("./jev-actions.example.json", import.meta.url));
    const parsed = JSON.parse(await readFile(path, "utf8"));
    requests = Array.isArray(parsed) ? parsed : [parsed];
    if (requests.length === 0 || requests.some((request) => request === null || typeof request !== "object" || Array.isArray(request))) {
      throw new Error("Invalid request list");
    }
  } catch {
    console.error("Could not load actions. Supply a JSON object or a non-empty array of EvaluationRequest objects.");
    process.exitCode = 1;
    return;
  }

  let client;
  try {
    client = new JevClient(new TypeSafeTransport());
  } catch (error) {
    reportError(error);
    process.exitCode = 1;
    return;
  }

  // Independent scenarios, evaluated sequentially; no actions or outcomes are simulated.
  for (const [index, request] of requests.entries()) {
    try {
      const result = await client.evaluate(request);
      console.log(JSON.stringify({ scenario: index + 1, ...result }, null, 2));
    } catch (error) {
      reportError(error, index + 1);
      process.exitCode = 1;
    }
  }
}

function reportError(error, scenario) {
  // Never dump arbitrary provider errors, request bodies, or credentials.
  console.error(JSON.stringify({
    scenario,
    error: error instanceof JevEvaluationError ? error.category : "unexpected",
    message: error instanceof JevEvaluationError ? error.message : "Unexpected evaluation error.",
    telemetry: error instanceof JevEvaluationError ? error.telemetry : undefined,
  }, null, 2));
}
