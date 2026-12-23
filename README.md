# Ciphermend

**Research preview** · [Apache-2.0](LICENSE) · [Preview scope and rollout criteria](docs/v2-status.md)

Ciphermend runs on GitHub Actions or as a self-hosted GitHub App. It inventories crypto APIs, matches published advisories, and prepares pull requests with tests, build measurements and release notes.

Each pull request identifies **integration** work, such as a dependency update or workaround, or **core-library** work that changes a cryptographic library itself. Ciphermend never merges a PR, bypasses branch rules, creates a tag, or publishes a release.

Start with inventory on a test repository. Automated repairs cover selected Go, [JavaScript](docs/javascript.md), [TypeScript including TSX](docs/typescript.md) and [Python](docs/model.md#repository-specific-python-source-edits) cases. Review coverage gaps and validate changes in your own environment before enabling writes. This preview is intended for evaluation.

[Native inventory](docs/native-inventory.md) · [Install the App](docs/github.md) · [Configure a repository](docs/examples/ciphermend.yml) · [Signed registry](docs/registry.md) · [Model budgets](docs/model.md) · [Workers](internal/worker/README.md) · [Target design](docs/ciphermend-v2.md) · [Agent skill](skills/ciphermend/SKILL.md)

## Get pull requests on GitHub

[Install Ciphermend PRs](docs/quickstart.md) in a test repository. The installer writes a repository policy and a pinned weekly workflow. Add a checkpoint secret, configure your provider key and monthly model budget, then start the first run from Actions. No always-on service is required.

Choose OpenAI, Anthropic, local Qwen on the runner or offline checks. The workflow covers selected advisory upgrades and private Node.js digest repairs. It keeps inferred changes in draft for a maintainer to review. Use the GitHub App for the broader set of operator-approved migrations.

## Try the preview

From the source directory, use Go 1.25 or later. The first build downloads Go dependencies. This example needs no GitHub installation, model credentials, Docker or running service.

```sh
go run ./cmd/ciphermend scan -root examples/generation -goals docs/examples/goals.json -config examples/generation/.github/ciphermend.yml
```

Inspect `inventory.uses` and `inventory.gaps` in the JSON. The example plans a fix for a checksum that includes bytes outside the selected view. It leaves the checkout unchanged. To scan your own project, run `go run ./cmd/ciphermend scan -root /path/to/checkout`. Treat the output as repository data.

For scheduled scans without repair PRs, use [GitHub Actions inventory](docs/native-inventory.md). Model-authored source edits require a separately configured controller, a private test repository and reviewed, source-pinned goals.

## Check onboarding locally

Copy the [updates example](docs/examples/ciphermend-updates.yml) to `.github/ciphermend.yml` and run `go run ./cmd/ciphermend doctor -root .`. The local check validates configuration and summarizes scan coverage without sending data. GitHub permissions, worker identity and provider access remain unchecked until connected. See [repository controls](docs/updates.md).

## Enable Ciphermend for a company

Each company controls its GitHub installation, provider credentials and the maximum monthly model spend for each repository. Repository owners choose the schedule and a budget within that ceiling. Use [self-service Actions](docs/quickstart.md) per repository or [set up a company controller and preview a migration](docs/signature-migrations.md).

Every generated PR includes a **Compute & Storage Impact Diff**. The first signature recipe prepares a Node.js verifier that requires both ES256 and SLH-DSA on new artifacts and keeps legacy readers available. [See an example draft held by a 512-byte column and an 8 KiB header limit](docs/examples/signature-impact.md).

## Generate a scoped repair

A company operator can supply a [generation goal](docs/examples/goals.json) through a grant's `goals_file`. The goal names a reviewed file digest, exported function, algorithm and encoding. It contains no source replacement or regression code. The initial adapter accepts standalone Node.js ESM helpers that digest the backing buffer of a Uint8Array. It parses the module, preserves the function interface and surrounding source, and emits a regression module with independent Go reference values.

```sh
make build
image=$(sh docs/examples/build-js.sh)
bin/ciphermend validate -root examples/generation -config examples/generation/.github/ciphermend.yml -goals docs/examples/goals.json -js-image "$image"
```

Use `-format impact` on the validation command for measured timing and output widths. [View an example result](docs/examples/digest-impact.md). The [benchmark guide](internal/worker/README.md#measuring-application-operations) explains the workloads and storage projections. The offline planner uses the view directly. Set `require_model` to true on a goal for [model-directed synthesis](docs/model.md). The default digest goal accepts only a typed sequence matching the authorized digest and encoding. A failed baseline assertion, passing candidate, unchanged ordinary suite and file identity checks are required before the first PR. Review the diff and cache compatibility before merging. Unsupported module shapes require manual review.

For [repository-specific JavaScript source edits](docs/model.md#repository-specific-javascript-source-edits), an operator can instead select [`js-source-patch`](docs/examples/source-goals.json). The local model writes actual statements for one pinned Node.js function. Ciphermend checks the data flow, preserves surrounding code and generates its own regression tests. It blocks extra calls, file selection, test changes and fallback to a template. This mode requires a private repository, the controller and an explicit loopback meter.

For [TypeScript and TSX Web Crypto edits](docs/model.md#repository-specific-typescript-and-tsx-source-edits), use the [`ts-source-patch` goals](docs/examples/ts-source-goals.json). The model writes the digest statements inside a pinned function that mistakenly hashes an entire backing buffer. Ciphermend preserves the types, encoding and JSX, then checks the edited function and independent regression in both Node.js and Chromium.

For [repository-specific Go source edits](docs/model.md#repository-specific-go-source-edits), use [`go-source-patch`](docs/examples/go-source-goal.json). The model writes a Go body with the approved import aliases and parameter names. The controller owns the unused import removal and regression test. The first supported case restores a raw HMAC-SHA-256 tag from an API returning hexadecimal text. The core-library PR stays in draft until independent signed checks cover the exact patch.

## Try Python locally

Use a trusted system CPython 3.9+ interpreter for [import-aware inventory](docs/python-inventory.md). Preview a [repository-specific Python repair](docs/model.md#repository-specific-python-source-edits) with the operator's pinned goal.

```sh
go run ./cmd/ciphermend scan -root examples/python \
  -config examples/python/.github/ciphermend.yml \
  -goals docs/examples/python-source-goals.json
```

Look for a `hashlib.sha256` use in `fingerprint.py` and a `needs-review` proposal. The controller requires a private repository and a local model to generate this edit. It checks that only the selected contiguous bytes of a `memoryview` are hashed and supplies an independent `unittest` regression.

## Try TypeScript and TSX locally

The [TSX sample](examples/typescript/badge.tsx) renders a digest badge. Its original code hashes the entire backing buffer when the caller passes a smaller view. The [repair](docs/examples/typescript.json) corrects that behavior and adds a typed regression test.

```sh
go build -o bin/ciphermend ./cmd/ciphermend
bin/ciphermend scan -root examples/typescript -recipes docs/examples/typescript.json
```

To type-check and test both snapshots in Node.js and Chromium, use the same Docker setup as JavaScript.

```sh
image=$(sh docs/examples/build-js.sh)
bin/ciphermend validate -root examples/typescript -config examples/typescript/.github/ciphermend.yml \
  -recipes docs/examples/typescript.json -js-image "$image"
```

Look for `"state": "validated"`, a compiler version and both runtimes. See [TypeScript setup](docs/typescript.md) for project requirements and limits.

## Try JavaScript locally

Use Go 1.25 or later. This sample includes a CommonJS server and a Web Crypto client. It plans a change to hash only the selected bytes in a typed array.

```sh
go build -o bin/ciphermend ./cmd/ciphermend
bin/ciphermend scan -root examples/javascript -recipes docs/examples/webcrypto.json
```

To run the original and repaired code in Node.js and headless Chromium, use a dedicated Docker host with Linux amd64 support, cgroup v2 and the containerd image store.

```sh
image=$(sh docs/examples/build-js.sh)
bin/ciphermend validate -root examples/javascript -config examples/javascript/.github/ciphermend.yml \
  -recipes docs/examples/webcrypto.json -js-image "$image"
```

Look for `"state": "validated"` and both `node` and `browser` in `validation.runtimes`. See [JavaScript setup](docs/javascript.md) for npm advisory matching, offline package updates and the worker configuration.

## Try Go locally

Use Go 1.25 or later. Run these commands from the Ciphermend checkout.

```sh
go build -o bin/ciphermend ./cmd/ciphermend
bin/ciphermend scan -root examples/interop -recipes docs/examples/interop.json
bin/ciphermend scan -root examples/interop -format cbom
```

The [sample library](examples/interop) promises a 32-byte HMAC-SHA-256 tag but returns 64 hexadecimal characters. The first command after the build reports one planned core-library repair. The second emits a CycloneDX 1.7 cryptographic bill of materials. Neither command executes the scanned repository.

To run the same repair in a disposable container, start Docker with Linux containers and cgroup v2 support, then run the following commands.

```sh
docker pull --platform linux/amd64 docker.io/library/golang@sha256:c268a04d59aea0b180ed9946a658cfab9e7b3391dc90eed6e4969ccff98c851f
bin/ciphermend validate -root examples/interop \
  -config examples/interop/.github/ciphermend.yml \
  -recipes docs/examples/interop.json
```

Look for `"state": "needs-review"` and `"passed": true`. Core-library repairs require [independent verification](docs/github.md#independent-verification-for-core-repairs) before promotion. The worker adds the same [RFC 4231 regression](https://www.rfc-editor.org/rfc/rfc4231.html#section-4.2) to the original and candidate snapshots. The original must fail that test. The candidate must pass it and the existing suite. The result includes six cold build samples and migration guidance. The checkout stays unchanged.

**Use a clean checkout.** Local validation streams the whole working tree except `.git` to the isolated worker, including untracked files. Keep secrets, credentials, personal files, the service database and unrelated build outputs outside it. Scope filters select observations and edits. Tests still need the full snapshot.

## Scan another repository

```sh
bin/ciphermend scan -root /path/to/checkout
bin/ciphermend scan -root /path/to/checkout -osv
bin/ciphermend scan -root /path/to/checkout -catalog /trusted/advisories.json
```

The first scan is local. The second sends selected public Go module and npm package names and versions to [OSV](https://google.github.io/osv.dev/post-v1-querybatch/). The third reads a trusted JSON array of OSV records. Select one advisory source. Use `-config PATH` to apply repository policy locally. Local commands never contact a model or write to GitHub.

| Surface | What Ciphermend can verify |
| --- | --- |
| Go source | Direct package calls, selected algorithm identities and consumers, including import aliases. Dynamic dispatch and runtime reachability remain unknown. |
| JavaScript | Syntax trees for Node.js, Web Crypto and selected CryptoJS calls. Includes static aliases, destructuring, algorithm objects and inline HTML scripts. |
| TypeScript and TSX | Syntax-aware scanning of `.ts`, `.tsx`, `.mts` and `.cts` with original source locations, including calls inside JSX expressions and handlers. |
| [Python](docs/python-inventory.md) | Import-aware AST analysis of `.py` and `.pyw` with same-file callers. Requires a trusted system CPython 3.9+ interpreter. |
| C and C++ | Selected calls and literal algorithms by lexical matching. These are inventory hints. |
| Dependencies | Go requirements, npm package-lock v2/v3, selected Python manifest and lockfile pins and selected Cargo, Maven, NuGet, RubyGems and Composer declarations. A declared Go minimum may differ from the selected version. |
| Automatic upgrades | Direct requirements in a root Go module or standalone npm project. Compatible same-major target, verified graphs and tests. Matching advisories share a single change. |
| Source changes | A trusted operator recipe can supply a Go, JavaScript or TypeScript implementation repair, usage change, or workaround. Its source digest must match exactly. A new named regression must distinguish baseline and candidate. |
| Resource effects | Three Linux/amd64 samples per side measure wall time, CPU, peak memory and bytes. Go measures cold builds with cgo off. JavaScript measures offline setup, syntax checks and installed size. TypeScript adds compiler checks. Python measures bytecode compilation, compiled size and synthetic digest operations. Runtime traffic and persistent storage require separate evidence. |

The Go advisory allowlist currently covers `golang.org/x/crypto`, `filippo.io/edwards25519`, `github.com/cloudflare/circl`, `github.com/golang-jwt/jwt/v4`, `github.com/golang-jwt/jwt/v5` and `github.com/ProtonMail/go-crypto`. The report lists exclusions, unsupported files and parsing failures. An empty findings list cannot establish that a project is secure.

## Run the GitHub App

1. Follow the [GitHub setup guide](docs/github.md) to register Ciphermend and grant access to selected repositories. Use a private test repository first.
2. Copy [the repository example](docs/examples/ciphermend.yml) to `.github/ciphermend.yml` on the adopting repository’s default branch. Review the [schema](docs/schemas/ciphermend.schema.json).
3. Configure [operator settings](docs/examples/controller.json) outside the checkout. Enter the App ID and a separate grant for each repository ID, installation ID and full name. Provision `CIPHERMEND_WEBHOOK_SECRET` and the repository token named in `api_token_env` through your secret manager. Use unique secrets of at least 24 bytes.
4. Preload approved validator images on a dedicated Docker host. Set `image` for [Go](docs/examples/build-proxy.sh), `js_image` for [JavaScript](docs/javascript.md) and [TypeScript](docs/typescript.md), and `python_image` for [Python](internal/worker/README.md#python-checks). For GitHub Actions, set up the [pinned reusable workflow and caller](docs/github.md#3-install-the-actions-caller-if-needed).
5. Run a single controller with a durable private directory and an HTTPS reverse proxy. The example uses loopback HTTP between proxy and service.

```sh
bin/ciphermend serve \
  -settings /etc/ciphermend/controller.json \
  -key-file /etc/ciphermend/github-app.pem \
  -db /var/lib/ciphermend/controller.db \
  -listen 127.0.0.1:8080
```

Verify `GET /healthz`, the repository status and the source SHA before turning on `publish`. A grant with `publish: false` prevents GitHub branch, check and PR writes. It can still dispatch approved Actions jobs and query configured external services. The example uses OSV, a zero model budget and hosted Docker. Omit `osv_url` and supply `catalog_file` for offline advisory matching. Restart after replacing settings, catalogs or recipe bundles.

### What happens on a review

1. A signed webhook, manual request, startup or schedule queues work. Scheduled reviews default to Monday at 09:00 UTC. Repositories can set a five-field cron and IANA timezone. Push and advisory checks are independent. A push can also trigger policy and open-PR reconciliation.
2. The controller checks its enrollment, reads a verified default-branch snapshot and applies repository policy within operator limits. An optional [model profile](docs/model.md) receives public advisory coordinates or four approved signature migration fields. Source and local call graphs stay out of model requests. The one monthly USD budget per repository covers model use across backends. It excludes storage, compute and Actions minutes.
3. The bot plans an upgrade or applies a [reviewed conformance recipe](docs/examples/interop.json) selected by the operator’s `recipes_file`. Workarounds must specify residual exposure and a removal condition. Private recipes stay out of PRs and worker execution.
4. A model review can request an investigation draft for an eligible public change. The controller requires an approved diff. Model output cannot supply executable code, verification evidence or publication permission. Independent advisory fixes can proceed when a model call is deferred. A migration that requires a model proposal waits for an accepted response on the configured route.
5. A hosted Docker worker or the GitHub Actions supervisor compares both versions. The controller rechecks the current source, advisory records and proposed target before marking a PR ready. When `auto_promote` is off, validated PRs stay drafts. Existing repository merge rules apply to both scopes.
6. Ciphermend checks for equivalent Dependabot or Renovate updates, preserves human edits, respects a closed PR and the open-PR limit, and includes rollback guidance. A stale base, failed test or missing measurement blocks readiness.

The [worker contract](internal/worker/README.md) explains trust boundaries, file limits, test requirements and the offline proxy. Review ordinary repository CI before allowing branch publication. A draft PR can trigger workflows.

### Company inventory

Add `"portfolios": [{"installation_id": 67890, "api_token_env": "COMPANY_INVENTORY_KEY"}]` to the controller settings. Use a distinct random secret of at least 24 bytes for each reader. Send it as an HTTPS bearer token to `GET /v1/installations/67890/inventory`. Only that installation's enrolled repositories contribute. Repository API keys cannot access the aggregate and the reader cannot trigger reviews.

The view refreshes from a consistent snapshot of the latest scans. It groups algorithms by purpose, counts sites and repositories, lists affected repository IDs and exposes unresolved observations, scan times and coverage. Totals exclude stale, unscanned and disabled rows. Inspect those statuses before interpreting a zero. Follow up with the per-repository inventory to see locations and dependencies. Static evidence cannot prove deployment coverage. The Node adapter also recognizes [asymmetric key types](https://nodejs.org/api/crypto.html) including ML-KEM, ML-DSA and SLH-DSA.

The [installation operations guide](docs/github.md#operate-an-installation) explains current backlog, review timing, possible duplicate PRs, validation outcomes, monthly model spending and reserved charges. Private investigations and private destinations are excluded from action counts.

### Prepare a release

Each PR carries a rollout sequence, compatibility checks and recovery guidance. The CLI includes a structured `release_plan` for each candidate. The controller's read-only release queue binds proposals to the reviewed base, PR head, worker job digest and SHA-256 of the proposed file map. A prepared plan still requires the repository's normal review and merge process. After merge, rebuild from the actual release commit and verify the resulting artifact independently.

The queue uses the last reviewed snapshot. Pending pushes, stale evidence, draft status, blocked capacity and conflicting edits hold preparation. When two proposals share a file, follow `revalidate_after` and run a fresh review on the new base before using the later plan. Steps are ordered by their `after` dependencies. Reader deployment precedes issuance, and old verification stays available through the compatibility window. The bot does not merge, sign, publish or deploy the application.

### Repository API

Use `Authorization: Bearer <repository token>` over HTTPS. Protect the administrative routes separately at the proxy. Replace `{id}` with the numeric GitHub repository ID.

| Request | Result |
| --- | --- |
| `GET /v1/repositories/{id}/status` | Latest snapshot, review and delivery state, validation evidence and next review |
| `GET /v1/repositories/{id}/audit` | Redacted public outcome counts for the latest 256 reviews within 90 days |
| `GET /v1/repositories/{id}/inventory` | Usage inventory, dependencies, findings and coverage gaps. Add `?format=cbom` for CycloneDX. |
| `GET /v1/repositories/{id}/release-plan` | Ordered preparation steps, evidence bindings, holds, overlapping file dependencies and recovery guidance |
| `GET /v1/repositories/{id}/findings` | Current repository findings |
| `GET /v1/findings/{finding}` | One finding scoped to the bearer token |
| `GET /v1/repositories/{id}/budget` | UTC month, spend, reserved balance and unresolved model operations in nanodollars |
| `POST /v1/repositories/{id}/reviews` | Queue a review. Supply a unique `Idempotency-Key` for each intended request. |
| `POST /v1/findings/{finding}/suppressions` | Supply JSON such as `{"reason":"Tracked upstream","expires_at":"2030-01-01T00:00:00Z"}`. Expired entries are ignored on the next review. |

### Operating limits

This release uses a single writer and a local bbolt database. Configure [state encryption and backup checks](docs/state-encryption.md) before the first deployment. Stop the service before copying the database or using `reconcile` with a verified provider receipt. Retain budget history across restarts. Delivery and operation records grow over time. A restart invalidates outstanding worker sessions and queues a fresh review. Set `"paused": true` in controller settings and restart to [pause automation](docs/github.md#pause-and-recover).

The [developer specification](docs/ciphermend-v2.md) describes a broader target. Automated validation covers selected Go, JavaScript, TypeScript and Python repairs. The Python worker supports standard-library projects and `unittest` with a restricted contiguous byte-view digest contract. Other language adapters provide inventory only. Ciphermend handles published guidance and functional conformance. It does not discover cryptographic breaks, design new primitives, rewrite arbitrary libraries or run production migrations. Release preparation produces PR notes and supports [opt-in draft release PRs](docs/github.md#opt-in-post-merge-preparation) for compatible libraries. Production rollout still requires real App credentials, a reachable controller, and a pilot against the target repositories.

## License

Ciphermend is licensed under the [Apache License, Version 2.0](LICENSE). The research preview label describes project maturity. Dependencies, container images and model weights have their own licenses.

## Development

Run `make` from the repository root with Go 1.25 or later to build `bin/ciphermend` and `bin/ciphermend-worker`. Use `make help` for all targets.

```sh
make test
make check
make scan ROOT=examples/typescript
make cbom ROOT=examples/javascript > cbom.json
```

`make check` verifies modules and formatting, runs vet and race tests, and scans all six examples. The standard tests use local GitHub, model, OSV, and Actions test doubles. For the optional Docker tests, preload the pinned Go image above, [preload the Python image](internal/worker/README.md#run-the-local-checks) and build the [JavaScript and TypeScript image](internal/worker/README.md#run-the-local-checks). The last two commands create a local image for a historical two-advisory fixture and exercise a real Go upgrade without publishing an image.

```sh
image=$(sh docs/examples/build-js.sh)
CIPHERMEND_JS_IMAGE="$image" make test-docker
image=$(sh docs/examples/build-proxy.sh)
CIPHERMEND_PROXY_IMAGE="$image" go test -v -run '^TestOfflineCryptoUpgrade$' -count=1 -timeout=16m ./internal/repair
```

The fixture versions are historical test data. Always check current advisories and your own build matrix when selecting release versions.

### Inventory coverage and refresh

The scanner assigns a stable `CP-` occurrence ID to each detected use. Line-only changes preserve the ID. Moving a file or changing its enclosing symbol can change it. See [source and configuration coverage](docs/portable-coverage.md) and [manifest coverage](docs/manifest-coverage.md) for exact adapter boundaries. Additional languages and manifest formats are inventory-only.

The controller refreshes idle repositories daily and performs full parses on scheduled deep reviews. Push and advisory reviews can reuse unchanged source parses within a repository grant. The in-memory cache holds at most 2,048 files, 8 MiB of source input by size and 10,000 observations or graph items. It stores parsed facts and hashes, rebuilds caller relationships and reevaluates manifests and advisories. Restart, revocation and scope changes invalidate reuse.

Use `bin/ciphermend scan -root . -format sarif -catalog /path/to/osv.json` for a SARIF 2.1.0 report of supported public package advisories. Omit the catalog to run offline without package advisory data. The JSON inventory contains more detail, including coverage gaps. Keep inventory and CBOM exports private unless authorized.
