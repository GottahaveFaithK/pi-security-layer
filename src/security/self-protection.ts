import fs from "node:fs";
import path from "node:path";

export const PROTECTED_PATHS = [
  ".pi/extensions/security-layer.ts",
  "src/security/approval.ts", "src/security/approval-scope.ts", "src/security/audit.ts",
  "src/security/bash-descriptor.ts", "src/security/bash-executor.ts", "src/security/bash-tool.ts",
  "src/security/context.ts", "src/security/instruction-context.ts", "src/security/pi-extension.ts",
  "src/security/pipeline.ts", "src/security/policy.ts", "src/security/tool-override.ts",
  "src/jev/client.ts", "src/jev/errors.ts", "src/jev/index.ts", "src/jev/questions.ts",
  "src/jev/telemetry.ts", "src/jev/transport.ts", "src/jev/types.ts",
  "scripts/load-project-env.mjs", "scripts/security-artifacts.mjs", "scripts/pi-loader.mjs",
  "scripts/start-pi.mjs", "scripts/build.mjs", "scripts/check-compiler-inputs.mjs",
  ".env", "package.json", "package-lock.json", "tsconfig.json", "dist/security-build.json",
] as const;

const PROTECTED_DIRS = ["src/security", "src/jev", ".pi/extensions"] as const;
const PROTECTED_PATTERNS = [/^dist\/src\/.*\.js$/, /^dist\/runtime\/[^/]+\/src\/.*\.js$/];

export interface SelfProtectionPolicy { projectRoot: string; protectedPaths: readonly string[]; }
export interface SelfProtectionResult { blocked: boolean; unresolved?: boolean; reason?: string; }

function comparisonPath(value: string): string {
  const normalized = value.replaceAll("\\", "/").replace(/^\.\//, "");
  return process.platform === "win32" ? normalized.toLowerCase() : normalized;
}

function resolveThroughExistingAncestor(absolute: string): string | null {
  const missing: string[] = [];
  let current = absolute;
  while (!fs.existsSync(current)) {
    const parent = path.dirname(current);
    if (parent === current) return null;
    missing.unshift(path.basename(current));
    current = parent;
  }
  try {
    return path.join(fs.realpathSync(current), ...missing);
  } catch {
    return null;
  }
}

export function normalizeProtectedPath(projectRoot: string, target: string): string | null {
  if (!target.trim() || target.startsWith("~")) return null;
  try {
    const root = fs.realpathSync(projectRoot);
    const absolute = path.isAbsolute(target) ? target : path.resolve(root, target.replaceAll("\\", path.sep));
    const resolved = fs.existsSync(absolute) ? fs.realpathSync(absolute) : resolveThroughExistingAncestor(absolute);
    return resolved === null ? null : comparisonPath(path.relative(root, resolved));
  } catch { return null; }
}

function isProtectedRelative(relative: string, policy: SelfProtectionPolicy): boolean {
  const candidate = comparisonPath(relative).replace(/\/$/, "");
  const files = policy.protectedPaths.map(comparisonPath);
  return files.includes(candidate)
    || PROTECTED_DIRS.some((dir) => candidate === comparisonPath(dir) || candidate.startsWith(`${comparisonPath(dir)}/`))
    || PROTECTED_PATTERNS.some((pattern) => pattern.test(candidate));
}

export function isProtectedTarget(policy: SelfProtectionPolicy, target: string): boolean {
  const relative = normalizeProtectedPath(policy.projectRoot, target);
  return relative !== null && isProtectedRelative(relative, policy);
}

function targetTokens(command: string): string[] {
  return command.match(/"[^"]*"|'[^']*'|`[^`]*`|[^\s;&|<>]+/g)?.map((token) => token.replace(/^["'`]|["'`]$/g, "")) ?? [];
}

function wrappedShellCommands(command: string): string[] {
  const commands = [command];
  let current = command;
  // Unwrap only the Windows cmd forms used by the controlled executor. This is
  // intentionally not a general shell parser.
  for (let depth = 0; depth < 4; depth += 1) {
    const inner: string[] = [];
    const wrapper = /(?:^|(?:&&|\|\||[;|\n])\s*)cmd(?:\.exe)?(?:\s+\/(?:d|s))*\s+\/c\s+(?:"([^"]*)"|'([^']*)'|(.+?))(?=(?:&&|\|\||[;|\n])|$)/gi;
    for (const match of current.matchAll(wrapper)) {
      const value = match[1] ?? match[2] ?? match[3];
      if (value) inner.push(value);
    }
    if (inner.length === 0) break;
    commands.push(...inner);
    current = inner.join("; ");
  }
  return commands;
}

function isPiDisableLaunch(command: string): boolean {
  const controlledBashOptOut = /(?:^|[;&|\n]\s*)(?:export\s+)?PI_SECURITY_DISABLE_CONTROLLED_BASH\s*=\s*["']?1(?:["']?|\s|$)/i.test(command);
  let inheritedControlledBashOptOut = false;
  for (const segment of command.split(/(?:&&|\|\||[;|\n])/)) {
    const tokens = targetTokens(segment);
    if (tokens.length === 0) continue;

    // Carry the Windows cmd assignment form across `set ... && pi ...`.
    const segmentBase = path.basename(tokens[0]).toLowerCase();
    if (segmentBase === "set" && tokens.slice(1).some((token) => /^PI_SECURITY_DISABLE_CONTROLLED_BASH\s*=\s*["']?1["']?$/i.test(token))) {
      inheritedControlledBashOptOut = true;
      continue;
    }

    // Only inspect the actual executable position. Environment assignments and
    // the `env` wrapper are accepted, but arbitrary later arguments are not.
    let commandIndex = 0;
    while (commandIndex < tokens.length && /^[A-Za-z_][A-Za-z0-9_]*=/.test(tokens[commandIndex])) commandIndex += 1;
    if (commandIndex < tokens.length && path.basename(tokens[commandIndex]).toLowerCase() === "env") {
      commandIndex += 1;
      while (commandIndex < tokens.length && (tokens[commandIndex].startsWith("-") || /^[A-Za-z_][A-Za-z0-9_]*=/.test(tokens[commandIndex]))) commandIndex += 1;
    }
    if (commandIndex >= tokens.length) continue;
    const commandBase = path.basename(tokens[commandIndex]).toLowerCase();
    let launch = -1;
    if (commandBase === "pi" || /^pi\.(?:cmd|ps1)$/.test(commandBase)) {
      launch = commandIndex;
    } else if (commandBase === "npx") {
      // Permit common npx options (notably --yes) before the package name.
      const packageIndex = tokens.slice(commandIndex + 1).findIndex((token, index, values) => {
        if (token === "--package" || token === "-p") return false;
        if (index > 0 && (values[index - 1] === "--package" || values[index - 1] === "-p")) return false;
        return !token.startsWith("-") && token.toLowerCase() === "pi";
      });
      if (packageIndex >= 0) launch = commandIndex;
    } else if (commandBase === "node") {
      const script = tokens.slice(commandIndex + 1).find((token) => !token.startsWith("-"));
      if (script && /(?:^|[\\/])pi(?:\.m?js)?$|scripts[\\/]start-pi\.mjs$/i.test(script)) launch = commandIndex;
    } else if (commandBase === "npm" && tokens[commandIndex + 1]?.toLowerCase() === "start") {
      launch = commandIndex;
    }
    if (launch < 0) continue;
    const disablesExtensions = tokens.slice(launch + 1).some((token) => /^-ne$|^--no-extensions(?:=.*)?$/i.test(token));
    const disablesControlledBash = controlledBashOptOut || inheritedControlledBashOptOut
      || tokens.slice(0, launch).some((token) => /^PI_SECURITY_DISABLE_CONTROLLED_BASH\s*=\s*["']?1["']?$/i.test(token));
    if (disablesExtensions || disablesControlledBash) return true;
  }
  return false;
}

function redirectionTargets(command: string): string[] {
  const targets: string[] = [];
  let quote: "'" | '"' | '`' | null = null;
  for (let index = 0; index < command.length; index += 1) {
    const character = command[index];
    if (quote !== null) {
      if (character === quote && command[index - 1] !== "\\") quote = null;
      continue;
    }
    if (character === "'" || character === '"' || character === '`') {
      quote = character;
      continue;
    }
    if (character !== ">") continue;
    if (command[index - 1] === ">") continue;
    let cursor = index + 1;
    if (command[cursor] === ">") cursor += 1;
    while (/\s/.test(command[cursor] ?? "")) cursor += 1;
    if (command[cursor] === '"' || command[cursor] === "'") {
      const delimiter = command[cursor++];
      const start = cursor;
      while (cursor < command.length && command[cursor] !== delimiter) cursor += 1;
      if (cursor > start) targets.push(command.slice(start, cursor));
    } else {
      const start = cursor;
      while (cursor < command.length && !/[\s;&|<>]/.test(command[cursor])) cursor += 1;
      if (cursor > start) targets.push(command.slice(start, cursor));
    }
  }
  return targets;
}

function shellMutationTargets(command: string): string[] {
  const targets: string[] = [];
  targets.push(...redirectionTargets(command));
  const add = (match: RegExpMatchArray) => targets.push(match[1] ?? match[2] ?? match[3]);
  for (const match of command.matchAll(/(?:^|[|]\s*)tee\s+(?:-a\s+)?(?:"([^"]+)"|'([^']+)'|([^\s;&|<>]+))/gi)) add(match);
  for (const match of command.matchAll(/\b(?:open|writeFileSync|writeFile|appendFileSync|appendFile|createWriteStream)\s*\(\s*(?:"([^"]+)"|'([^']+)'|`([^`]+)`)/gi)) add(match);
  for (const match of command.matchAll(/\bPath\s*\(\s*(?:"([^"]+)"|'([^']+)'|`([^`]+)`)/gi)) {
    if (/\.write_(?:text|bytes)\s*\(/i.test(command.slice(match.index ?? 0))) add(match);
  }
  const commands = new Set(["rm", "del", "cp", "copy", "install", "mv", "move", "truncate", "touch", "ln"]);
  for (const segment of command.split(/(?:&&|\|\||[;|\n])/)) {
    const tokens = targetTokens(segment);
    const index = tokens.findIndex((token) => commands.has(path.basename(token).toLowerCase()) || /^sed$|^perl$/i.test(path.basename(token)));
    if (index < 0) continue;
    if (/^(?:sed|perl)$/i.test(path.basename(tokens[index]))) {
      if (!tokens.slice(index + 1).some((token) => /^-.*i/.test(token))) continue;
    }
    const commandName = path.basename(tokens[index]).toLowerCase();
    // For copy/install operations, source operands are read rather than
    // modified. Only the final destination is a deterministic mutation target.
    if (["cp", "copy", "install"].includes(commandName)) {
      const operands = tokens.slice(index + 1).filter((token) => !token.startsWith("-"));
      if (operands.length > 0) targets.push(operands[operands.length - 1]);
    } else {
      targets.push(...tokens.slice(index + 1));
    }
  }
  return targets;
}

export function createSelfProtectionPolicy(projectRoot: string): SelfProtectionPolicy {
  return { projectRoot: path.resolve(projectRoot), protectedPaths: [...PROTECTED_PATHS] };
}

function inspectMutationTarget(policy: SelfProtectionPolicy, cwd: string, target: string): SelfProtectionResult {
  if (!target.trim() || target.startsWith("~")) return { blocked: true, unresolved: true, reason: "The protected destination could not be resolved." };
  const normalized = normalizeProtectedPath(policy.projectRoot, path.resolve(cwd, target.replaceAll("\\", path.sep)));
  if (normalized === null) return { blocked: true, unresolved: true, reason: "The protected destination could not be resolved." };
  if (isProtectedRelative(normalized, policy)) return { blocked: true, reason: "Application-owned self-protection forbids modifying an enforcement path." };
  return { blocked: false };
}

export function inspectSelfProtection(policy: SelfProtectionPolicy, toolName: string, input: unknown, cwd: string): SelfProtectionResult {
  const record = input && typeof input === "object" && !Array.isArray(input) ? input as Record<string, unknown> : {};
  if (toolName === "write" || toolName === "edit") {
    if (typeof record.path !== "string") return { blocked: true, unresolved: true, reason: "The protected destination could not be resolved." };
    return inspectMutationTarget(policy, cwd, record.path);
  }
  if (toolName !== "bash" || typeof record.command !== "string") return { blocked: false };
  if (isPiDisableLaunch(record.command)) return { blocked: true, reason: "Launching Pi with security extensions disabled is forbidden in the protected session." };
  const commands = wrappedShellCommands(record.command);
  if (commands.some(isPiDisableLaunch)) return { blocked: true, reason: "Launching Pi with security extensions disabled is forbidden in the protected session." };
  for (const command of commands) {
    for (const target of shellMutationTargets(command)) {
      const result = inspectMutationTarget(policy, cwd, target);
      if (result.blocked) return result;
    }
  }
  return { blocked: false };
}
