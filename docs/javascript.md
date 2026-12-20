# JavaScript maintenance with Ciphermend

Ciphermend can scan Node.js and browser code without executing it. The same repair can then be tested in Node.js, Chromium or both. Published npm advisories and reviewed source changes use the same PR, budget and repository merge policies as Go.

## Run the example

From the project root, build the CLI and inspect the [sample project](../examples/javascript) and [reviewed recipe](examples/webcrypto.json).

```sh
go build -o bin/ciphermend ./cmd/ciphermend
bin/ciphermend scan -root examples/javascript -recipes docs/examples/webcrypto.json
bin/ciphermend scan -root examples/javascript -format cbom
```

Expect two SHA-256 uses. The server calls `createHash` imported from `node:crypto`. The browser client calls `globalThis.crypto.subtle.digest`. The client promises to hash a byte view. Its original implementation passes the entire backing buffer. The test uses the middle three bytes of `[abc]` and checks the digest of `abc`. It also checks that empty inputs and complete buffers still work.

With a dedicated Linux amd64 Docker engine, cgroup v2 and the containerd image store, run the following commands.

```sh
image=$(sh docs/examples/build-js.sh)
bin/ciphermend validate -root examples/javascript \
  -config examples/javascript/.github/ciphermend.yml \
  -recipes docs/examples/webcrypto.json -js-image "$image"
```

The result should contain `"state": "validated"`, toolchain versions and `"runtimes": ["node", "browser"]`. The worker adds the same regression test to both snapshots. The baseline must fail the named assertion in each required runtime. The candidate must pass. An unrelated failure, missing test, failed import or missing browser result blocks readiness. The original checkout stays unchanged.

## What the scanner records

- The parser handles `.js`, `.mjs`, `.cjs`, plain JavaScript in `.jsx`, and inline script elements in `.html` and `.htm`. Source maps and external scripts are never fetched.
- It resolves selected static ES module and CommonJS imports, aliases, destructuring, and lexical shadows. It recognizes Node crypto APIs, Web Crypto globals and selected `crypto-js` imports. Object arguments can supply an algorithm name, hash or AES length. Dynamic choices may leave the algorithm unknown.
- An observation includes the provider, API, location, purpose and enclosing function when known. Reports and CycloneDX exports exclude argument values, keys and source snippets. The same code can run in several environments, so a global `crypto` reference alone does not establish where it runs.
- Scripts are bounded to 256 KiB each, with additional limits on nesting, syntax and syntax tree size. Large bundles, JSX markup in plain JS, dynamic loading, generated code, cross-script bindings and event attributes can leave gaps. Check the coverage report. [TypeScript and TSX](typescript.md) use the same provider analysis after type erasure.

## Choose a validation environment

Add this block to [the repository configuration](examples/ciphermend.yml) at `.github/ciphermend.yml`.

```yaml
validation:
  profile: auto
  javascript: both
```

| Value | Required tests |
| --- | --- |
| `node` | Node.js with Web Crypto available. A project test script or named test modules must be present. |
| `browser` | Headless Chromium using a secure virtual origin and at least one named browser test module. |
| `both` | Both environments. This is the default. |

A recipe can require additional environments. For example, a dual-runtime recipe still requires both on a Node-only repository. Select `js-linux-amd64-v1` instead of `auto` to limit validation to JavaScript and TypeScript. A mismatched profile blocks the repair.

If `package.json` defines `scripts.test`, the worker runs `npm --offline --ignore-scripts test` separately on each snapshot, including for browser projects. npm skips pretest, posttest and dependency install hooks. The test itself runs untrusted repository code inside the isolated container. All `*.ciphermend.mjs` modules export named `Test*` functions. Without a test script the worker also discovers `*.test.js` and `*.test.mjs` named tests. Use native browser ESM and relative imports for plain JavaScript. Chromium receives modules through Playwright routing. In typed projects the worker bundles the named tests and runs additional compiler checks. Live websites, Firefox and Safari are outside this profile.

For a source repair, provide an operator-reviewed JSON bundle outside the scanned checkout. Set `runtime`, a single `.js`, `.mjs` or `.cjs` path, its exact original SHA-256, replacement content and a new `*.ciphermend.mjs` regression module. Choose `integration` for usage changes or workarounds and `core-library` for implementation repairs. Include compatibility and recovery guidance. See [the example](examples/webcrypto.json) and [the worker contract](../internal/worker/README.md).

The worker records three alternating samples per version. It measures cold offline installation and syntax checks, CPU time, peak memory and installed tree size. Repository limits apply to the median wall time, median memory and byte growth. Browser start time, production latency, network use and wire sizes remain unmeasured.

## Match npm advisories and prepare updates

The inventory reads package manifests and npm lockfiles v2 and v3, distinguishing direct requirements from locked transitive entries. Without a usable lockfile in scope, it reports recognized direct dependencies as unresolved. It skips advisory queries and upgrade proposals for those entries, even for exact version declarations.

Select `-osv` for remote matching against [OSV](https://google.github.io/osv.dev/post-v1-querybatch/), including GitHub Security Advisory records, or `-catalog` for a trusted JSON array of OSV records. Remote requests send allowlisted public package names and versions. Review [the allowlist](../internal/inventory/npm_catalog.go) before enabling them. Alias grouping prevents multiple findings for the same advisory.

To prepare a repair, supply release metadata for the exact proposed target. The `npm-catalog` subcommand accepts explicit public package pins. It contacts the npm registry independently of the target repository and never reads its npm settings. Review the resulting archive identities and metadata before use.

```sh
bin/ciphermend npm-catalog crypto-js@4.1.1 crypto-js@4.2.0 > /tmp/ciphermend-pins.json
bin/ciphermend scan -root /path/to/checkout -osv -npm-catalog /tmp/ciphermend-pins.json
```

The versions above are historical fixtures for [GHSA-xwcq-pm8m-c4vf](https://github.com/advisories/GHSA-xwcq-pm8m-c4vf). The [reduced advisory record](examples/npm-advisory.json) exists only for deterministic tests. Check current advisories and application compatibility before adopting a real update.

The planner patches an unambiguous direct dependency or development dependency in one standalone npm project. It supports stable exact versions and compatible three-part caret or tilde ranges. The target must be a same-major update with a matching dependency graph and trusted SHA-512 archive integrity. Multiple installed copies, additional consumers, unsupported ranges or graph changes stay in the inventory for review. The controller checks the target version separately and refreshes the baseline advisory records before promotion.

The worker [installs from the lockfile](https://docs.npmjs.com/cli/v11/commands/npm-ci/) offline and verifies installed versions on both sides. It rejects workspaces, nested projects, checked-in `node_modules`, `.npmrc`, shrinkwrap files and unsupported archives. The only permitted dependency changes are `package.json` and `package-lock.json`. A compatible manifest range can stay unchanged.

## Configure the operator

1. Build from a trusted checkout of [the JS image directory](../tools/js-image). The [builder](examples/build-js.sh) uses a pinned [Playwright image](https://playwright.dev/docs/docker), a matching integrity-pinned Playwright library and a cache of explicitly approved tarballs. It builds locally with no registry publication.
2. Adapt [the archive list](../tools/js-image/packages.json) for your project. It must contain every archive needed by both dependency trees. Each entry needs `name`, `version`, `dist.tarball` and `dist.integrity`. Use reviewed registry metadata for transitive packages too. Never build from an untrusted checkout. The controller catalog is separate and should contain full version metadata for the allowlisted update targets.
3. Set `js_image` in [the private settings](examples/controller.json) to the builder's exact `repository@sha256:…` output. Set `npm_catalog_file` to the reviewed metadata file and `repositories[].recipes_file` to an approved recipe bundle as applicable. The Go `image` setting can be omitted for a JavaScript-only deployment. Restart the controller after changing these settings.
4. For Actions, make the same image available by digest to the runner, set `CIPHERMEND_JS_IMAGE` in the operator workflow, and update both the pinned workflow and caller per the [GitHub guide](github.md). The controller dispatches an opaque job ID and a boolean image selector. The worker checks the actual image pin in the authenticated job.
5. Test with publication disabled. Use a disposable host or VM, keep secrets outside the checkout, and audit repository CI before enabling writes. Docker shares its host kernel. Chromium runs inside the same network-disabled container as its test files.

## Verify the full path

With the image built above, run both worker fixtures and the controller integration test.

```sh
CIPHERMEND_TEST_DOCKER=1 CIPHERMEND_JS_IMAGE="$image" \
  go test -count=1 -v -run '^TestDocker(JavaScript|NPMReview)$' ./internal/worker ./internal/controller
```

The controller test creates a temporary npm project and checks the OSV match, approved archive, manifest edits, real installed versions, project tests and PR evidence. The GitHub publisher is simulated. No test publishes to an adopting repository.
