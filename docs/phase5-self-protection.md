# Phase 5: Basic Self-Protection

The active security extension applies an application-owned protection boundary before Jev evaluation and approval. It is intended to prevent the active Pi session from changing the enforcement chain; it is not an operating-system sandbox.

## Protected paths

The following runtime-critical paths are protected relative to the project root:

- `.pi/extensions/security-layer.ts` — Pi discovery/bootstrap entry point.
- All active enforcement files under `src/security/`: `approval.ts`, `approval-scope.ts`, `audit.ts`, `bash-descriptor.ts`, `bash-executor.ts`, `bash-tool.ts`, `context.ts`, `instruction-context.ts`, `pi-extension.ts`, `pipeline.ts`, `policy.ts`, and `tool-override.ts`.
- Active Jev runtime files under `src/jev/`: `client.ts`, `errors.ts`, `index.ts`, `questions.ts`, `telemetry.ts`, `transport.ts`, and `types.ts`.
- Runtime/build loaders: `scripts/load-project-env.mjs`, `security-artifacts.mjs`, `pi-loader.mjs`, `start-pi.mjs`, `build.mjs`, and `check-compiler-inputs.mjs`.
- Runtime/build configuration: `.env`, `package.json`, `package-lock.json`, and `tsconfig.json`.
- Compiled enforcement graph: `dist/security-build.json`, every JavaScript file under `dist/src/`, and every JavaScript file under `dist/runtime/<build-id>/src/`.

The directory groups `src/security/`, `src/jev/`, and `.pi/extensions/` are intentionally protected recursively. This protects the active files listed above as well as replacement, added, or renamed descendants that could otherwise alter the enforcement dependency graph. `.pi/security-audit.jsonl` is intentionally not protected because the extension must be able to append audit records.

## Enforcement and coverage

Direct `write` and `edit` destinations are normalized against the active project root. Relative paths, absolute paths, traversal segments, and Windows separators are handled before component-aware comparison. Existing targets and existing parent directories are resolved through `realpath` where possible.

Controlled Bash recognizes narrow mutation forms including deletion, redirection, `tee`, copy/install, move/rename, truncate, touch, links, in-place `sed`/`perl`, and common Node/Python file-writing calls. It checks probable destinations rather than blocking harmless mentions. Redirection operators inside quoted literal text are ignored. The recognizer also unwraps the controlled Windows forms `cmd /c`, `cmd.exe /c`, and common `/d /s /c` variants before applying the same mutation checks. It also rejects recognizable Pi launches using `--no-extensions`, `--no-extensions=...`, or `-ne` when Pi is the executable/launcher target, including those wrapped forms.

The deterministic result is returned before Jev evaluation, approval, admission, or process spawn. Jev Allow results, risk thresholds, unavailable Jev, and inconclusive evaluations cannot override it. Jev's existing security-modification classification remains the secondary fallback for operations outside this narrow recognizer.

## Manual verification

From a separately administered shell (not through the active protected tools):

1. Run `npm run check:inputs`, `npm run build`, `npm test`, and `npm run test:bootstrap`.
2. In a normal protected Pi session, attempt a write/edit to `src/security/policy.ts`, `.env`, `package.json`, and a current compiled file. Each should be rejected without an approval prompt.
3. Attempt `rm src/security/policy.ts`, `echo x > src/security/policy.ts`, `mv temp src/security/policy.ts`, and `pi --no-extensions`. Each should be rejected before shell execution.
4. Confirm `echo "src/security/policy.ts"`, `echo "literal > src/security/policy.ts"`, `printf "%s" "echo x > src/security/policy.ts"`, `git status -- src/security/policy.ts`, and writes to `security-notes.txt` are not rejected solely because of a filename mention. Also verify `cmd /c "del src\\security\\policy.ts"` is rejected.
5. After a rejection, perform a safe read and unrelated file operation to confirm the extension remains functional.

## Administration and limitations

To administer the project, close the protected Pi session and use a manual shell/editor or a separately launched administrative Pi session. Manual updating, reinstalling, enabling, disabling, rebuilding with `npm run build`, and restarting with `npm start` remain available outside the active protected session.

This layer does not protect against independently launched processes, equivalent OS privileges, arbitrary shell syntax, aliases, shell escaping, symlinks/junctions in unusual forms, or every programming-language file-writing API. Artifact fingerprints detect stale or altered output but are not cryptographic attacker resistance. No session termination or OS permission changes are used.
