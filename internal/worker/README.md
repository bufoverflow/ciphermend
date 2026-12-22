# Go, JavaScript, TypeScript and Python validation workers

Hosted and Actions supervisors share the `go-linux-amd64-v1`,
`js-linux-amd64-v1` and `python-linux-amd64-v1` profiles.
The controller supplies a pinned source snapshot, candidate files, immutable
job digest, image digest, and optional resource limits. Each attempt gets a
fresh job ID. Only the controller decides whether to publish a change.

## Run the local checks

The unit tests use an in-memory HTTP transport for Actions, local signed test
tokens and simulated process output. The Docker checks additionally run both a
seeded regression and an offline module upgrade with real Go tools.

```sh
go test -race ./internal/worker ./internal/controller
docker pull --platform linux/amd64 docker.io/library/golang@sha256:c268a04d59aea0b180ed9946a658cfab9e7b3391dc90eed6e4969ccff98c851f
CIPHERMEND_TEST_DOCKER=1 go test -count=1 -timeout=33m -run '^TestDocker' ./internal/worker
```

The image above is Go 1.25.14 on Debian Bookworm. It handles standard-library
projects. The Go dependency test supplies an isolated proxy fixture containing
two synthetic versions of one module. No test needs a GitHub or model token.

For JavaScript and TypeScript, the [image builder](../../docs/examples/build-js.sh) prepares a
reviewed Node, Playwright and Chromium image with TypeScript, esbuild and a local npm cache. Building
the image needs network access. Test containers always run offline.

```sh
export CIPHERMEND_JS_IMAGE="$(sh docs/examples/build-js.sh)"
CIPHERMEND_TEST_DOCKER=1 go test -p 1 -count=1 -timeout=33m -run '^TestDocker(JavaScript|SourcePatch|NPMReview|TypeScript|TypeScriptReview|TypeScriptSourcePatch)$' ./internal/worker ./internal/controller
```

For Python, preload the reviewed CPython 3.13 image.

```sh
export CIPHERMEND_PYTHON_IMAGE=docker.io/library/python@sha256:2250ab58be81eeb3fc8bf1aed26c0cf3f3067a82646d2d769e032613e7432d7f
docker pull --platform linux/amd64 "$CIPHERMEND_PYTHON_IMAGE"
CIPHERMEND_TEST_DOCKER=1 go test -count=1 -run '^TestDockerPython' ./internal/worker ./internal/controller
```

## Configure a worker

1. Use a disposable host with a local Docker engine, cgroup v2, an amd64 Linux
   toolchain and support for the limits in [docker.go](docker.go). The supervisor
   needs Docker access. Keep it separate from untrusted workloads and do not
   point it at a shared production daemon. A Docker container shares a kernel
   with its host. Use dedicated hosts or VMs per trust boundary.
   For a custom local engine set `CIPHERMEND_DOCKER_HOST` in the trusted
   supervisor environment to a Unix socket such as `unix:///tmp/docker.sock`.
   Only the Docker client receives this setting. TCP and SSH endpoints are rejected.
2. Choose an image by repository and SHA-256 manifest digest in the controller's
   `image` setting for Go, `js_image` for JavaScript and TypeScript or
   `python_image` for Python. Preload it for hosted validation. The worker never pulls an
   image itself. Select a trusted image without embedded credentials or volumes.
   Each image must provide a POSIX shell, tar, awk, xargs, cmp and GNU coreutils.
3. For dependencies, build an image with the complete reviewed baseline and
   candidate graphs in a Go file proxy under `/opt/proxy`. Populate it in a
   separate trusted fetch phase with checksum verification enabled. Include
   every needed .info, .mod and .zip file, readable by UID 65534. The
   [example builder](../../docs/examples/build-proxy.sh) handles two historical
   versions of one dependency. The worker uses `GOPROXY=file:///opt/proxy`
   and disables online checksum lookups inside the offline sandbox. The
   approved image and existing go.sum files are trust inputs.
4. For GitHub Actions, set the HTTPS controller origin and the immutable
   `CIPHERMEND_IMAGE`, `CIPHERMEND_JS_IMAGE` or `CIPHERMEND_PYTHON_IMAGE` in the operator's
   [reusable workflow](../../.github/workflows/worker.yml).
   Use an image the GitHub-hosted runner can pull by digest. Pin this workflow's
   commit both in the controller's `workflow_ref` and in the enrolled repository's
   [caller](../../docs/examples/worker.yml). Install the caller at
   `.github/workflows/ciphermend.yml` on the default branch. The operator
   workflow builds the supervisor from its own [job context](https://docs.github.com/en/actions/reference/workflows-and-actions/contexts#job-context).
   For a private operator repository, enable workflow sharing and pass
   `OPERATOR_READ_TOKEN` as shown in the caller, scoped to read that repository.
   Only the supervisor checkout step uses this optional secret.
5. The controller must have permission to dispatch the caller. The supervisor
   requests an [OIDC token](https://docs.github.com/en/actions/reference/security/oidc)
   with the exact controller origin as audience. The verifier checks GitHub.com's
   signing key, time window, numeric repository and run IDs, source and caller,
   default branch subject, and [reusable workflow identity](https://docs.github.com/en/actions/how-tos/secure-your-work/security-harden-deployments/oidc-with-reusable-workflows).
   This profile accepts the initial GitHub-hosted workflow dispatch with a
   legacy or immutable default subject. Retries need a new controller dispatch.
   The job capability permits source retrieval and result submission only.

## Isolation and limits

The snapshot may contain up to 20,000 regular files, 8 MiB per file and 64 MiB
in total. Symlinks fail validation. The supervisor streams
a normalized archive to a non-root, network-disabled container with an immutable
image and private scratch space. It never mounts a host directory or the Docker
socket. Each command has four minutes, each validation has fifteen minutes,
and command output is capped at 8 MiB. Raw test output stays out of service logs.

## Go checks

This profile covers one root Go module with cgo disabled. Workspaces,
nested modules and vendor trees fail validation.

- Dependency updates first resolve the baseline graph and verify that the
  selected module matches `from`. The candidate graph must select `version`.
  Either graph using a replacement blocks acceptance. The resolver verifies
  the module cache, preserves go.mod, and returns only the candidate's refreshed
  go.sum. Both suites must pass and execute tests.
- Registered regressions add the same new test file to both inputs. The named
  top-level test must fail on the baseline and pass in the same package on the
  candidate. A build failure, unrelated failed test, or skipped regression leaves
  validation incomplete. The supervisor checks structured Go test events.
  Repository-controlled tests alone cannot prove arbitrary behavior.
- Each side gets three alternating cold builds with no warm-up. A sample records
  wall time for `go list -export ./...`, cgroup CPU time and peak memory through
  the build, and total compiled package archive bytes. Limits compare medians
  for wall time and peak memory, and absolute growth for archive bytes. Missing
  or inconsistent samples block acceptance. Production request latency, protocol
  sizes, network traffic, and other platforms remain outside this workload.

## Python checks

The Python profile uses CPython 3.13 in isolated mode with `-I -S -B`.
It supports standard-library projects and runs no package installer, build
backend, startup hook or site customization. Local substitutes for hashlib,
precompiled Python modules and native extensions block validation.

1. The supervisor sends just the selected `.py` source and its sibling
   `test_<stem>_ciphermend.py` to each regression container. It loads each
   by its exact path. The generated `TestDigestContract(subject)` must return
   the boolean `False` on the baseline and `True` on the candidate. An
   exception, import failure or missing verdict blocks validation.
2. A separate container runs existing `test*.py` and `*_test.py` modules
   on each snapshot when present, up to 100 modules. The supervisor adds
   the repository root and `src/` to the import path for this phase only.
   Each module must supply runnable `unittest` cases or a previous Ciphermend
   regression. Both sides must pass with the same set of test IDs. Skips,
   expected failures, unsupported standalone test functions and missing
   dependencies block validation. Projects with no existing test modules
   still require the independent negative and positive regression checks.
3. The supervisor alternates three cold bytecode builds of all `.py` files
   per side. Each sample records compilation time, cgroup CPU time and peak
   memory, and total compiled `.pyc` bytes including file headers.

## JavaScript checks

Select `node`, `browser`, or `both`. The worker verifies Web Crypto availability
with a SHA-256 known answer in every selected runtime. The browser runs real
headless Chromium. Playwright fulfills requests for a secure test origin from
JavaScript files under the snapshot root. Use browser-native ESM and relative
imports for plain JavaScript. Only typed jobs bundle their named tests.
The result records the requested `runtime` and a separate `runtimes` list
of observed environments that met both baseline and candidate expectations.
Browser evidence must include the Chromium version alongside Node's version.

Register a new `*.ciphermend.mjs` module as the recipe's `test_path`. For
example, the following module exports a test named `TestDigestLength`.

```js
import { digest } from './digest.mjs'

export async function TestDigestLength() {
  const result = await digest(new Uint8Array())
  if (result.byteLength !== 32) throw new Error('Expected 32 bytes')
}
```

- The worker injects the identical module into both snapshots. The specified
  export must fail on the baseline and pass on the candidate in every selected
  runtime. Signal a mismatch with `false`, an `Error`, or an `AssertionError`.
  Module loading errors, missing exports and unrelated test failures block
  validation.
- All `*.ciphermend.mjs` files run their named `Test*` exports. When
  `scripts.test` exists, the worker also executes `npm --offline --ignore-scripts
  test` in a fresh container per snapshot. The script owns ordinary suite
  discovery. Without that script, the worker also runs named exports from
  `*.test.mjs` and `*.test.js`. Browser jobs require at least one named module.
- Dependency jobs require a root package.json and package-lock.json v2 or v3.
  The local `/opt/npm-cache` must supply all registry packages for both graphs.
  The worker uses `npm ci --offline --ignore-scripts`, checks the installed
  direct package's exact name and version on both sides, and accepts only the
  two authorized files. Registry entries require SHA-512 integrity pins.
  Workspaces, nested projects, checked-in node_modules, .npmrc, shrinkwrap
  manifests, local packages and Git URLs fall outside this profile.
- Three fresh samples per side measure offline setup, installation when a
  lockfile exists, and `node --check` on project JavaScript files. The storage
  metric is the total installed tree size in bytes. Median wall time, median
  cgroup peak memory and total byte growth use the configured limits. These
  measurements do not cover browser startup or production response times.

## TypeScript and TSX checks

The authenticated job carries `typescript: true` for typed source or tests
and for JavaScript or npm repairs in projects with in-scope TypeScript.
The same image and runtime policy apply. The supervisor bundles named tests
for each target in a fresh temporary directory using the image's esbuild.
It never writes bundles to the original checkout or includes them in a PR.

Generated TypeScript and TSX digest repairs require both Node and Chromium.
The worker runs the sibling `*.ciphermend.ts` regression first in each harness.
It must explicitly return `false` on the baseline and `true` on the patch.
An exception blocks validation. Both esbuild and the TypeScript compiler
must resolve the test's import to the exact source file under review.
The isolated Node digest benchmark uses the same Node version as the tests.
Its reference timings exclude Web Crypto scheduling and JSX rendering.

Each cold build checks the root TypeScript project with emit disabled and
adds the typed repair and test modules to the compiler inputs. The controller
requires matching TypeScript and esbuild versions across all six measurements.
Compiler failures and missing evidence block promotion. See the
[TypeScript guide](../../docs/typescript.md) for the test protocol, defaults
and supported project layouts.

## Signature operation measurements

A [signature migration](../../docs/signature-migrations.md) uses the Node.js
profile and a pinned runtime supporting the named SLH-DSA parameter set.
The candidate adds a named verifier and a regression module. The same
regression must fail on the baseline and pass on the candidate. Ordinary
tests still run on both snapshots.

After validation, the supervisor runs an embedded benchmark separately in a
fresh offline container. It passes only the approved target name. Synthetic
keys and a 1 KiB input never mix with repository tests or provider credentials.
Three samples each cover signing and verification for ES256, SLH-DSA and
the pair. The controller requires the expected toolchain, counts, widths and
positive timing values. Optional microsecond ceilings apply to the median of
the paired operations. A failing ceiling keeps the PR in draft.

## Measuring application operations

For generated digest repairs, the supervisor measures the original backing
buffer operation and the proposed view operation in an empty container.
The Node and Python hashlib harnesses hash 1 KiB and 1 MiB views into buffers
twice their length and check the selected output encoding. Python supports
hex output and measures copied views using `bytes(view)` when requested.
The uncorrected operation processes
different bytes. Compare workload impact separately from hash throughput.
Timing evidence must match the algorithm, encoding, copy policy, runtime and
sample counts in the approved job.

For signature migrations, the worker returns lengths of the two ephemeral
public keys in DER SubjectPublicKeyInfo format. It never exports a private
key. The controller checks the lengths against the pinned P-256 and SLH-DSA
profiles and projects raw signature storage at one million artifacts. Count
keys per issuer and signatures per artifact. Actual disk cost depends on
indexes, replication, compression and retention. Measure production workloads
separately before deciding on a rollout.
