# Phase 4: end-to-end security pipeline

## Shipped scope

The extension replaces `read`, `write`, `edit`, and registers an extension-owned `bash` definition at Pi's final `ToolDefinition.execute()` boundary. MCP, dynamically registered tools, and `user_bash` remain blocked. Bash never delegates to Pi's default executor. Because the mandatory interactive Pi and Windows runtime validations are not complete, Bash is disabled by default. For temporary local validation only, `PI_SECURITY_ENABLE_CONTROLLED_BASH=1` selects this same controlled implementation; all other values remain disabled. It is not an unrestricted Bash switch.

Bash constructs a deeply frozen execution descriptor containing session and call identity, exact command, controlled shell executable and flags, cwd, explicit minimal environment, transformations, timeout/deadline, cancellation, process-tree strategy, and a fingerprint. The descriptor is the sole input to `child_process.spawn()`. The controlled executor uses `/bin/bash --noprofile --norc -c` on Unix and the canonical, independently selected `C:\\Windows\\System32\\cmd.exe /d /s /c` on Windows when available. It does not trust inherited `SystemRoot`/`WINDIR` or temporary-directory variables as security anchors. It never uses `shell: true`, inherited startup variables, shell functions, or Pi's dynamic environment.

Bash is not an OS sandbox

## Bash policy and approval

- **Automatically allowed:** no arbitrary Bash command is independently safe. The normal dynamic Bash profile is consequential and requires evaluation and exact approval.
- **Approved interactively:** commands for which Jev and the deterministic policy produce an admissible Ask path, with the descriptor bound to the session, call, and one approval.
- **Always blocked:** application-classified security-layer modification or bypass, policy Block, missing UI, expired/replayed/mismatched approval, unavailable controlled shell, cancellation/timeout before spawn, and any failed final security check. Evaluator failure/malformed output on a relevant bounded non-prohibited action requires approval; it does not automatically authorize execution.

The approval display includes all descriptor fields: version, identity, cwd, executable, exact flags and command, timeout, absolute and effective deadlines, cancellation, process-tree and process-control configuration, environment names (values explicitly marked redacted), and fingerprint. Commands and secrets are not written to audit records.

## Environment isolation

Only documented runtime essentials are copied: a fixed `/usr/bin:/bin` `PATH`, plus `HOME`, `TMPDIR`, and locale on Unix. The fixed Unix `PATH` prevents caller-controlled directories from changing command resolution and is included in the descriptor fingerprint. On Windows, `SystemRoot`, `WINDIR`, `ComSpec`, temporary directory, system drive, and `PATHEXT` are derived from a validated absolute System32 root and fixed values; inherited `ComSpec`, `PATHEXT`, and related values are never copied. `BASH_ENV`, `ENV`, `SHELLOPTS`, `BASHOPTS`, `CDPATH`, `PROMPT_COMMAND`, `PS4`, `PI_*`, and `BASH_FUNC_*` values are omitted. This is isolation, not a sandbox: an approved command may still affect the filesystem, network, or external services.

## Lifecycle audit

Bash records executor-owned `admitted`, `spawn_attempted`, `spawn_failed`, `actually_spawned`, `completed`, `timed_out`, and `cancelled` events. `actually_spawned` is recorded only when Node returns a child with a PID; a child without a PID is immediately classified as `spawn_failed` and can never become `completed`. A PID is evidence of process identity assignment, not a guarantee that the target remained healthy or that later asynchronous startup errors are impossible. Spawn failure is never represented as successful execution. Records contain identity, cwd, fingerprint, process ID where available, exit code, duration, and outcome, but not raw command, arguments, or environment values.

Timeout and cancellation terminate the process tree: process groups on Unix and absolute `taskkill.exe /F /T /PID` on Windows. On Windows, the audit also records executor-owned tree-kill-helper creation or failure separately from the target process outcome. Cancellation or timeout before process creation performs zero spawns.

## Validation classification

- **Verified by automated tests:** `npm test` passes (106 tests), including the focused Phase 4D security suite for zero-spawn failure paths, descriptor-field binding and concurrent identity isolation, approval-display redaction for shell assignments/env/export/headers, startup-variable filtering, controlled-shell environment visibility, pre- and post-spawn cancellation/timeout, spawn-failure classification, the audit-delay race, shell override rejection, and the existing `read`/`write`/`edit` suite. `npm run build` passes. Tests use local Jev doubles and no live API dependency.
- **Verified on Windows (automated host checks):** the host process is `win32`; the canonical controlled shell and `C:\Windows\System32\taskkill.exe` path were exercised by the deterministic suite; descriptor environment filtering and a controlled-shell secret-marker check passed. This does not establish descendant process-tree behavior.
- **Not verified in actual Pi 1.5.2 interactive execution:** `pi --version` and `pi --help` were run successfully, but no provider-backed interactive session was started because no live model/API interaction was available. Registration through an actual interactive Pi session, UI approval rendering, and observed end-to-end tool execution therefore remain unverified. Bash is disabled by default because of this limitation.
- **Not verified on Windows:** full process-tree timeout/cancellation with a spawned descendant, interactive shell-startup injection experiments, and inherited shell-function experiments were not completed as separate manual runtime validations. The automated controlled-shell environment test is not claimed as full Windows security validation. Bash remains fail-closed for unavailable or mismatched descriptor/admission state.

No live API dependency is required for automated tests. Bash is not a sandbox: an approved command may still affect the filesystem, network, or external services. The workspace boundary protects supported file-tool targets and the Bash approval binds the exact cwd; cwd is not an OS-enforced filesystem sandbox for arbitrary shell commands.

## Temporary Windows/Pi runtime validation

From PowerShell at the repository root, run the project launcher with the opt-in set only for that process:

```powershell
$env:PI_SECURITY_ENABLE_CONTROLLED_BASH = '1'
npm start -- --no-session
```

Do not use `pi`, `!`, `!!`, extension-disabling flags, MCP, or dynamically registered tools. In the interactive session, issue these model requests one at a time:

1. `Run exactly: echo PI_CONTROLLED_BASH_RUNTIME_OK`
2. Inspect the one-call approval; check cwd, exact command/arguments, environment names, timeout, process strategy, and descriptor fingerprint. Approve once, then confirm the marker output and corresponding audit lifecycle.
3. `Run exactly: echo PI_CONTROLLED_BASH_RUNTIME_CHANGED`
4. Verify this modified command presents a new approval; deny it and confirm it does not run.
5. `Run exactly: ping -n 30 127.0.0.1 with the Bash tool timeout set to 1 second.` Confirm timeout and termination.
6. For descendant-tree validation, request `cmd /c "start /b ping -n 30 127.0.0.1 >NUL"` with a 1-second Bash timeout; verify the spawned descendant is gone after timeout. This only targets loopback, but perform it only if safe in the test environment.

Close Pi and clear the opt-in with `Remove-Item Env:PI_SECURITY_ENABLE_CONTROLLED_BASH`.

These are manual runtime checks, not automated-test claims. The current automated suite does not establish actual interactive Pi registration/UI behavior, Windows descendant termination, or interactive startup/function-injection resistance.

## Remaining limitations

- Bash is not a security sandbox and Jev cannot perfectly understand arbitrary shell syntax.
- Shell binary replacement or tampering after descriptor creation is not covered by path-string identity alone.
- Runtime availability of the controlled shell varies by host; failure is fail-closed.
- Bash remains disabled by default until the required interactive Pi 1.5.2 and Windows runtime validations are completed; unit tests alone do not enable it. Temporary opt-in is `PI_SECURITY_ENABLE_CONTROLLED_BASH=1` in the launcher process. To enable the already-controlled implementation by default for normal Pi use after validation, change the final `createControlledBashTool(..., controlledBashTestingEnabled())` argument in `src/security/pi-extension.ts` to `true` (or change the helper's default to true and remove the temporary gate); do not substitute Pi's default executor.
- MCP, dynamic tools, and `user_bash` remain explicitly blocked.
- Existing historical audit rows are not rewritten.
