# TypeScript and TSX with Ciphermend

Ciphermend scans `.ts`, `.tsx`, `.mts` and `.cts` for Node.js crypto, Web Crypto and selected CryptoJS calls. It can plan [npm updates](javascript.md#match-npm-advisories-and-prepare-updates) and apply operator-reviewed source repairs. Typed projects use the same validation settings, monthly model budget, schedule and repository merge rules as JavaScript.

## Try the example

Build the CLI with Go 1.25 or later. A scan needs no Node installation, credentials, model or Docker daemon.

```sh
go build -o bin/ciphermend ./cmd/ciphermend
bin/ciphermend scan -root examples/typescript -recipes docs/examples/typescript.json
bin/ciphermend scan -root examples/typescript -format cbom
```

The [badge component](../examples/typescript/badge.tsx) calls `globalThis.crypto.subtle.digest`. Both reports identify SHA-256 at `badge.tsx:10:22`. The JSON report also counts in-scope runtime TypeScript files under `inventory.coverage.typescript` and marks the planned repair with `"typescript": true`.

The [reviewed recipe](examples/typescript.json) fixes how the component handles a typed array view. It passes the selected bytes to Web Crypto. The test takes the middle three bytes from `[abc]` and checks the badge against the known SHA-256 digest of `abc`. A separate test checks empty input. The component uses a small [JSX factory](../examples/typescript/view.ts) so this example has no external runtime dependencies.

Use a clean checkout and a dedicated Docker engine with Linux amd64 support, cgroup v2 and the containerd image store. The image build needs network access. Validation containers run offline.

```sh
image=$(sh docs/examples/build-js.sh)
bin/ciphermend validate -root examples/typescript \
  -config examples/typescript/.github/ciphermend.yml \
  -recipes docs/examples/typescript.json -js-image "$image"
```

Look for `"state": "validated"`. The result includes `validation.compiler`, `validation.toolchain`, `validation.runtimes` and three cold samples per version. Both Node.js and headless Chromium must reproduce the original mismatch and pass the candidate. Validation leaves the checkout unchanged.

## What the scan covers

The scanner parses each file in memory with [esbuild](https://esbuild.github.io/content-types/#typescript), removes types and inspects the JavaScript syntax tree. It maps call locations back to the original file using its own source map. Lines and UTF-8 byte columns start at one. Scanning never loads a project configuration, follows imports, fetches source maps or runs repository code.

- Static ES imports, CommonJS `require`, TypeScript `import = require`, destructuring and local aliases identify providers. Local declarations can shadow imported or global names.
- Generic calls, type assertions, `satisfies`, typed parameters and JSX expressions can contain runtime uses. Calls in event handlers count as observations. Text and comments inside JSX do not.
- Recognized algorithm names can come from literal arguments, simple local constants or object properties. A dynamic name can leave the algorithm blank. The report omits keys, messages and argument snippets.
- Declaration files such as `.d.ts`, `.d.mts` and `.d.cts` are excluded from runtime inventory. Type-only declarations and imports do not establish a runtime provider.
- The input and transformed file each have a 256 KiB limit, plus parser and traversal limits. Review coverage gaps for invalid syntax, large bundles or unsupported constructs. Wrappers, runtime mutation, JSX factory behavior, project-wide type information and dynamically resolved providers may be missed. A scan cannot prove that a call executes in production.

## Configure validation

Use `.github/ciphermend.yml` in the adopting repository. [The example](../examples/typescript/.github/ciphermend.yml) requires both runtimes.

```yaml
validation:
  profile: auto
  javascript: both
```

Choose `node`, `browser` or `both`. The default is `both`. A recipe can add a runtime. The `js-linux-amd64-v1` worker uses the pinned `js_image` for both languages. Rebuild the [image](../tools/js-image) and update the controller and [Actions workflow pins](github.md#3-install-the-actions-caller-if-needed) together when upgrading from a JavaScript-only installation. An old worker cannot satisfy a typed job without compiler evidence.

For a source repair, register the exact original SHA-256, replacement, runtime, and a new `*.ciphermend.ts`, `*.ciphermend.tsx`, `*.ciphermend.mts`, `*.ciphermend.cts` or `*.ciphermend.mjs` test in an operator-controlled recipe. The test must export the specified `Test*` function. A returned `false` or an assertion mismatch can identify the expected failure. Compilation errors, failed imports and unrelated failing tests block validation. Keep source and test paths in scope. Recipes cannot edit declaration files, existing tests or compiler configuration.

Typed source and test paths require type checking. So do JavaScript and npm repairs when the scan encounters runtime TypeScript files in scope. The worker checks both snapshots even if no crypto API appears in the TypeScript code.

1. **Install dependencies.** Use a standalone npm project with a v2 or v3 lockfile when dependencies are present. All archives, including framework packages and their types, must be in the [approved offline cache](javascript.md#configure-the-operator). The worker disables lifecycle hooks. A configured `npm test` still runs separately.
2. **Run regression tests.** The worker bundles named modules for each target with the image's esbuild binary. It runs the bundles in Node.js or Chromium on a secure virtual origin. The same test must fail on the original and pass on the candidate in every required runtime. Without a package test script, the worker also discovers `*.test.ts`, `*.test.tsx`, `*.test.mts` and `*.test.cts` named modules.
3. **Check types.** Each sample uses the image's [TypeScript compiler](https://www.typescriptlang.org/tsconfig/noEmit.html) with emit disabled. The worker reads a root `tsconfig.json` and adds the typed source repair and named typed tests explicitly. It forces semantic checking even when `noCheck` is configured. Without a root config, defaults include strict checking, ES2022, bundler resolution and automatic JSX. Node runs can use the image's fallback Node declarations. Supply matching project types and compiler settings for application builds.
4. **Gate the PR.** Compiler and bundler versions must agree across all six samples. The controller checks runtime coverage, source revision, validated files, evidence and resource limits before promotion. PR measurements cover cold installation, JavaScript syntax checks, type checking and installed tree size. Bundling, runtime tests, production latency and network use are outside these samples.

The worker accepts a single project. Project references, npm workspaces and nested package roots are unsupported. Applications that require a framework server, custom compiler plugins or additional build steps need separate verification. The browser target is Chromium.
