# Pi 1.5.2 security extension build and startup

## Supported workflow

From the repository root, install the locked dependencies (`npm ci`), create a
project-local `.env` file if needed, configure the Jev API key, then run:

```sh
# Create .env manually and add this setting when Jev access is configured:
TYPESAFE_API_KEY=replace-with-your-key
npm start -- --no-session
```

The extension loads `.env` from the project root (based on the extension file's
location), not from the shell's current directory. `.env` is ignored by Git.
Do not commit the file or replace the placeholder with a real key in tracked
content. An already-set `TYPESAFE_API_KEY` environment variable takes precedence
over the file. Keep the key private; never commit or paste it into logs/issues.
If neither source provides a key, the Jev transport fails closed with a
configuration error.

This uses the project's pinned Pi **1.5.2**, not an arbitrary global `pi`:

1. Resolve the TypeScript input graph without emitting. Reject any project-root
   `dist` input (including transitive declaration imports and symlink targets).
2. Delete `dist` and compile with `noEmitOnError`.
3. Publish a build-specific copy of the compiled application graph under
   `dist/runtime/<unique-build-id>/src/`. Record SHA-256 fingerprints of source
   TypeScript, build/runtime scripts, compiler/package configuration, bootstrap,
   canonical compiled application JavaScript, and the runtime copy.
4. Load and initialize the real bootstrap with Pi's installed extension loader.
   Require its four tool overrides and both security lifecycle hooks.
5. Only then launch Pi with an explicit absolute bootstrap path. Pi loads the
   bootstrap again in the actual host process. Any load error is fatal to its CLI.

Build failure invalidates the build marker. Missing, changed, or stale artifacts
produce an explicit bootstrap error **before** importing compiled implementation
code. There is no source fallback, previous-output fallback, or implicit build on
extension load. The fingerprints detect accidental staleness/corruption; they are
not signatures or a defense against an attacker who can rewrite trusted code.
Do not edit/build concurrently with startup or reload.

After changing code, stop Pi and restart with `npm start`. For a deliberate hot
reload, first run `npm run build` successfully in another terminal, then `/reload`.
A build does not replace an already-loaded extension. If reload reports a security
extension error, stop the session and restart using the supported workflow; the
CLI startup guarantee should not be assumed for interactive reload failure.
Do not use extension-disabling flags or follow Pi's generic suggestion to restart
without extensions. This project requires the security extension.

## Layout and resolution

- `.pi/extensions/security-layer.ts`: runtime-only discovery bootstrap.
- `src/security/pi-extension.ts`: unchanged security factory implementation,
  compiled to `dist/src/security/pi-extension.js`, then published with the whole
  application graph to a unique `dist/runtime/<build-id>/src/` tree.
- Behavior tests import the source implementation; runtime `.mjs` tests load the
  shipped bootstrap through Pi itself after building.

Pi 1.5.2 uses Jiti 2.7.0 and `jiti.import(path, { default: true })` with
`moduleCache: false`. Normal installed Node builds alias host Pi imports to Pi's
own modules; bundled builds use virtual host modules and `tryNative: false`.
Relative paths are relative to the importing file. Existing `.js` targets win;
if absent, Jiti can substitute corresponding `.ts` targets. Pi does not map
`src` imports to `dist`. The bootstrap validates the complete compiled JS file
set and fingerprints before importing its explicit compiled entry, preventing
that substitution from masking missing compiled application modules.

Pi also caches extension factories; resource reload clears that cache. Jiti's
async loader can delegate compiled ESM to native import even when its own module
cache is disabled. This retains stale modules in Node's ESM cache. Therefore each
successful build publishes the complete application module graph under a unique
runtime directory, and the manifest selects that build's entry URL. Changing only
an entry URL query parameter would NOT refresh its transitive dependencies.
The bootstrap validates both canonical output and the runtime copy before import.
A runtime test publishes two different builds in one process and verifies the
second wins. Direct Jiti synchronous `require` was rejected: it traverses Pi's
host package and encounters a Pi 1.5.2 host-alias/subpath resolution failure.

TypeScript's `include` chooses initial files, not a dependency boundary. Previously
`tests/pi-extension.test.ts` imported the bootstrap and pulled it into compilation.
Pointing that compiled file at `dist` made clean builds fail with TS2307; existing
emitted `.d.ts` files could instead become inputs and cause TS5055. `exclude` does
not stop explicitly imported files. The new graph contains no bootstrap/output
imports, and the pre-emission input guard enforces the output boundary.

## Failure behavior and verification

The low-level Pi loader catches load/initialization errors, discards registrations
from a failed factory, and returns `{ extensions, errors, ... }`. Callers must
check errors: calling the loader alone does not terminate a process.

Pi 1.5.2's CLI converts extension-load errors to runtime diagnostics and exits
with status **1** before entering the agent loop (normal interactive/RPC/print
startup). Its informational `--help`/`--list-models` paths differ; the supported
launcher still requires a successful security preflight before invoking any CLI
mode. The launcher checks returned errors and required registrations explicitly.

```sh
npm test                 # behavior and integration tests
npm run test:bootstrap   # runtime loader/CLI/startup/input-boundary tests
npm run check:inputs     # no-emission compiler dependency-graph check
npm run build            # safe on clean and populated output trees
```

Runtime tests use the actual installed Pi 1.5.2 loader, not a direct import of
compiled TypeScript. They test missing artifacts, stale source, changed output,
Jiti fallback prevention, startup refusal, CLI exit status, and rejection of a
transitive output declaration before clean/emission. No model request or tool
execution is needed to verify loading.
