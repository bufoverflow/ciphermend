# Ciphermend Developer Specification

Version 0.2 · December 20, 2026 · Archived proposal. See the [v2 developer specification](ciphermend-v2.md).

Ciphermend is a GitHub App that continuously inventories cryptography, investigates weaknesses, and prepares tested repairs through ordinary pull requests.
It supports both repairs around cryptographic libraries and changes inside their implementations.
Every proposed change carries evidence, compatibility effects, validation results, and relevant resource costs.

Each company enables Ciphermend on selected repositories and supplies its own provider credentials for optional model review.
Provider adapters support interchangeable models. The controller authorizes work, enforces repository budgets, evaluates evidence, and publishes results.
The product thesis is that AI-assisted vulnerability discovery will accelerate, so cryptographic maintenance should become continuous.

The existing [product contract](../skills/ciphermend/references/product-contract.md) records the user's decisions.
This specification turns those decisions into an implementation design.
The companion [configuration example](examples/ciphermend.yml) and [JSON Schema](schemas/ciphermend.schema.json) define the proposed repository configuration.
This document describes the target design. See the [implementation and current coverage](../README.md) for shipped features and operational limits.

### Navigation

- [Requirements and scope](#1-requirements-and-decision-status)
- [Architecture](#5-architecture)
- [GitHub integration](#6-github-app-contract)
- [Configuration](#7-configuration-and-authority)
- [Scheduling](#8-triggers-and-scheduling)
- [Discovery and evidence](#9-discovery-and-cryptographic-inventory)
- [Repair and validation](#12-repair-planning-and-validation)
- [Data model](#14-durable-data-model)
- [Monthly budget](#15-monthly-model-budget)
- [Worker protocol](#16-worker-protocol-and-isolation)
- [Service API](#17-service-api)
- [PR and release lifecycle](#18-pr-maintenance-and-release-preparation)
- [Security and operations](#19-private-findings-and-data-handling)
- [Acceptance cases](#21-acceptance-and-adversarial-cases)
- [Implementation plan](#22-implementation-plan-and-release-gates)
- [Remaining decisions](#23-remaining-product-decisions)

## 1 Requirements and decision status

The following requirements are settled. Implementation choices elsewhere remain proposals unless this table establishes them.
Within the proposed design, “must” identifies a required invariant. Changes to the design must preserve the settled requirements.

| ID | Settled requirement |
| --- | --- |
| R1 | Target current weak cryptography. Post-quantum migration is an additional policy concern, not the initial organizing principle. |
| R2 | Accept any adopting GitHub repository, with explicit capability and coverage limits. |
| R3 | Provide a Dependabot-style installation, configuration, PR, maintenance, and review workflow. |
| R4 | Support interchangeable frontier models. Fable is not a dependency. |
| R5 | Repair both integrations around libraries and core cryptographic implementations. Clearly label the difference. |
| R6 | Permit model suspicion to produce a draft investigation PR. |
| R7 | Automatically promote drafts after independent supporting evidence and relevant repair validation. |
| R8 | Apply the repository's existing merge rules to all scopes. Add no mandatory cryptography-specialist approval gate. |
| R9 | Support hosted workers and GitHub Actions workers from the first version. |
| R10 | Enforce one monthly model-usage budget per repository across both backends. |
| R11 | Exclude runner compute, Actions minutes, and storage charges from that model budget. |
| R12 | Default deeper reviews to weekly and permit a repository-specific schedule. |
| R13 | Keep code-change and advisory checks independent of the deeper-review schedule. |
| R14 | Include a Compute & Storage Impact Diff on every Ciphermend PR. Prepare compatible changes and release plans. |
| R15 | Isolate company-managed provider credentials by installation. Keep budgets, review decisions and repository data scoped to each repository. |
| R16 | Stage incompatible migrations, validate transition costs and interoperability, and document recovery before changing issuance. |

Proposed defaults include the implementation stack, adapter rollout, exact weekly timing, retention periods, and operational limits.

## 2 Scope and first release

The first release must exercise the complete workflow on both worker backends and on both repair scopes.
It must include a real dependency repair and a core implementation repair with independently checkable regression evidence.
An inventory-only product does not satisfy this release boundary.

The first release prepares releases through repository conventions. It does not independently publish packages, rotate production keys, or deploy software.
It does not invent cryptographic constructions, certify an entire repository as secure, or infer production exploitability from package presence alone.

### Proposed ecosystem rollout

Support is a versioned capability contract, not a single supported-language flag.
Every adapter declares package formats, APIs, build environments, repair families, and validation capabilities.
Missing capabilities produce explicit coverage gaps.

| Adapter | Discovery | Initial repair capability | Promotion boundary |
| --- | --- | --- | --- |
| Go modules | Resolved module graph, standard crypto APIs, typed wrappers, vulnerability reachability | Dependency updates, selected usage recipes, bounded implementation patches | Configured build tags, OS and architecture matrix. Record cgo and assembly gaps. |
| npm and JavaScript or TypeScript | Lockfile graph, Node crypto and Web Crypto APIs, literal parameters | Dependency updates and selected usage recipes | Declared runtime matrix. Native addons and dynamic providers require separate evidence. |
| Python | Pinned requirements or supported lockfiles, standard hashes and MACs, selected crypto APIs | Dependency updates and selected usage recipes | Declared interpreter and provider versions. Record reflection and native-library boundaries. |
| C and C++ | Supplied build profile, selected provider APIs, declared or vendored dependencies | Investigations and implementation repairs under a repository-specific profile | Reproducible compilation, relevant compiler and architecture coverage, and an explicit acceptance plan. |
| Other ecosystems | Artifact identification and bounded model-assisted inspection | Investigation or migration plan | No automatic repair-readiness claim without an applicable adapter and validation profile. |

Go is the proposed first complete adapter. The other rows define the extension contract and proposed first-release breadth.
If delivery requires narrower ecosystem support, preserve both execution backends and both repair scopes in the supported slice.
Go's vulnerability tooling can supply call-level reachability evidence for the analyzed build configuration. [Go vulnerability management](https://go.dev/doc/security/vuln/)

## 3 Repository experience

The intended onboarding flow lets a company administrator install the App on selected repositories, register a provider key through a protected secret store, and authorize profiles and maximum spending.
Each repository selects a profile, monthly budget and review schedule on its trusted default branch.
The App inventories that repository, reports coverage gaps and prepares focused PRs under its existing review and merge rules.

Today enrollment requires a controller operator. Follow the [GitHub setup](github.md) and [model setup](model.md) to configure repository grants, approved profiles and secrets.
The operator binds each repository to its numeric installation and repository IDs and authorizes a profile and `max_monthly_usd`.
Start with `offline` and zero spending. Enable paid review only with a durable ledger and a company-approved provider and processing policy.

For Actions execution, maintainers merge a bootstrap workflow that invokes an approved reusable workflow at an immutable commit.
Hosted execution needs no repository worker workflow.
Both modes present the same findings, budget state, PR behavior, and validation records.

GitHub checks, PRs, labels and repository configuration form the primary interface.
The planned repository view shows inventory, coverage, job details, model spending, private findings and deferred work.

### Investigation and repair outputs

| Situation | Output |
| --- | --- |
| Confirmed affected dependency and validated compatible update | Normal PR, or association with an existing equivalent bot PR |
| Model suspicion with a safe reproducer or candidate patch | Draft investigation PR with explicit evidence gaps |
| Model suspicion without a meaningful safe diff | Investigation record until a reviewable diff exists |
| Sensitive unpublished weakness | Private investigation and validation route |
| Unsupported protocol or persisted-format migration | Coordinated migration plan with owners and ordering |
| No relevant weakness | Inventory observation with its coverage limits |

A PR requires a meaningful diff. The bot must not create arbitrary file changes merely to manufacture an investigation PR.
A private finding must not leak through public branch names, check summaries, PR titles, logs, or artifacts.

## 4 Finding and change classifications

Classification uses independent dimensions. None alone establishes readiness or permission to merge.

| Dimension | Values |
| --- | --- |
| Change scope | `integration`, `core-library` |
| Mechanism | `dependency-upgrade`, `configuration`, `usage-repair`, `workaround`, `implementation-repair`, `signature-migration` |
| Finding class | `known-vulnerability`, `misuse`, `obsolete-construction`, `implementation-defect`, `migration-policy` |
| Evidence state | `suspected`, `substantiated`, `fix-validated` |
| Disposition | `keep`, `investigate`, `patch-candidate`, `coordinated-migration`, `blocked` |
| Delivery state | `none`, `investigation-draft`, `patch-awaiting-checks`, `ready-for-review`, `merged`, `closed` |

`integration` includes dependency upgrades, caller changes, configuration changes, and workarounds around a library.
`core-library` includes changes to cryptographic implementation behavior, including vendored copies and local forks.
A mixed PR uses the core-library validation profile and identifies both parts.
Integration changes can still carry substantial security or migration risk.

Core-library scrutiny means stronger evidence and relevant validation, not a new mandatory human approval role.
Workarounds must state residual exposure, operational restrictions, and removal conditions.
A mitigation must not claim to repair the underlying library.

## 5 Architecture

The current Go controller runs the provider adapters and persists state in a single-writer bbolt database.
The proposed production architecture uses PostgreSQL for durable jobs and an outbox, an object store for artifacts and a secret manager for credentials.
Workers use ecosystem-specific toolchains.

```mermaid
flowchart LR
  GH[GitHub] --> IN[Webhook ingress]
  IN --> DB[(PostgreSQL)]
  SCH[Scheduler and advisory ingestion] --> DB
  DB --> CTRL[Controller]
  CTRL --> HS[Hosted supervisor]
  CTRL --> AS[Actions supervisor]
  HS --> SB[Isolated repository execution]
  AS --> SB
  CTRL --> MG[Model gateway and budget ledger]
  MG --> MP[Configured model provider]
  HS --> ART[Artifact store]
  AS --> ART
  ART --> CTRL
  CTRL --> PUB[Publisher]
  PUB --> GH
```

| Component | Responsibility | Must not do |
| --- | --- | --- |
| Ingress | Authenticate webhooks, persist delivery, acknowledge receipt | Execute builds or model calls inline |
| Scheduler | Coalesce demand and dispatch immutable review snapshots | Create duplicate work after backend changes |
| Controller | Resolve policy, authorize jobs, evaluate evidence, reconcile state | Delegate publication authority to a model |
| Model gateway | Resolve credentials, reserve funds, send bounded requests, settle usage | Release provider credentials to workers or repository code |
| Trusted supervisor | Run the approved agent and harness, manage sandbox, collect artifacts | Execute repository commands in its privileged environment |
| Repository sandbox | Build, test, benchmark, inspect untrusted dependencies | Access publisher keys, provider keys, supervisor credentials, or host control sockets |
| Publisher | Apply validated file changes and update GitHub state | Run repository hooks, build scripts, or model-generated shell commands |
| Artifact store | Retain scoped evidence and results with access checks | Treat an uploaded artifact as trusted evidence by itself |

These are logical boundaries. They can share a deployment where credentials and execution isolation remain separate.
Production workers must be disposable and isolated per tenant and attempt.

## 6 GitHub App contract

### Permissions and installation profiles

The controller mints short-lived installation tokens scoped to the repository and operation.
The hosted profile can omit Actions write access unless it needs workflow dispatch.
The App must not request branch-protection bypass authority.

| Permission | Level | Use |
| --- | --- | --- |
| Metadata | Read | Repository and installation identity |
| Contents | Write | Source access and bot branches |
| Pull requests | Write | PR creation, updates, comments, and readiness changes |
| Checks | Write | Validation checks |
| Commit statuses | Read | Existing CI status contexts |
| Actions | Write for Actions backend | Dispatch, inspect, and cancel worker runs |
| Merge queues | Read when enabled | Merge-group events and checks |
| Dependabot alerts | Optional read | Correlate existing alerts and remediation |
| Repository security advisories | Optional write | Private advisory metadata |
| Workflows | Separate optional write | Explicitly authorized workflow-file repairs |

Administration, repository Secrets, Deployments, and Packages permissions are unnecessary for the core workflow.
Without Workflows permission, maintainers merge the supplied bootstrap themselves.
Endpoint-specific permissions must match the selected API version. [GitHub App permission map](https://docs.github.com/en/rest/authentication/permissions-required-for-github-apps)

### Events and delivery

Subscribe to installation changes, repository changes, pushes, PR events, reviews, checks, statuses, workflow runs, and applicable merge-group events.
Advisory ingestion consumes global security advisories or an external advisory feed.
Private repository advisories and Dependabot alerts require their own optional subscriptions.
Comment commands require an explicit optional capability and authorization against current repository permissions.

Webhook ingress verifies the raw-body signature before it parses the event.
It stores the delivery identifier and payload digest transactionally, acknowledges promptly, and processes the event asynchronously.
Delivery states distinguish successful deduplication from retryable processing failures.
Webhooks trigger reconciliation against current GitHub state because deliveries can arrive late or out of order. [GitHub webhook practices](https://docs.github.com/en/webhooks/using-webhooks/best-practices-for-using-webhooks)

Use numeric repository and installation IDs as identity keys. Names and owners are mutable attributes.
Installation removal or suspension revokes leases, stops queued work, and rejects subsequent result publication.
A transfer requires a new installation-membership check before further work.

### GitHub operations

| Operation | API family |
| --- | --- |
| Mint token | `POST /app/installations/{installation_id}/access_tokens` |
| Read pinned source | Contents or Git objects with an explicit commit |
| Create PR | `POST /repos/{owner}/{repo}/pulls` |
| Update PR | `PATCH /repos/{owner}/{repo}/pulls/{number}` |
| Guarded base update | `PUT /repos/{owner}/{repo}/pulls/{number}/update-branch` with `expected_head_sha` |
| Change draft state | GraphQL `convertPullRequestToDraft` and `markPullRequestReadyForReview` |
| Create check | `POST /repos/{owner}/{repo}/check-runs` |
| Update check | `PATCH /repos/{owner}/{repo}/check-runs/{check_run_id}` |
| Dispatch Actions | `POST /repos/{owner}/{repo}/actions/workflows/{workflow_id}/dispatches` |
| Read or cancel Actions | `/repos/{owner}/{repo}/actions/runs/{run_id}` and its `/cancel` action |
| Prepare private advisory | `/repos/{owner}/{repo}/security-advisories` |
| Create draft release | `POST /repos/{owner}/{repo}/releases` |
| Update draft release | `PATCH /repos/{owner}/{repo}/releases/{release_id}` |

Pin the GitHub API version in the client and exercise each operation in contract tests.
Current dispatch documentation describes a `200` result with workflow-run identifiers. Older clients may expect `204`.
The worker adapter must use the selected version's documented response. [Workflow dispatch API](https://docs.github.com/en/rest/actions/workflows#create-a-workflow-dispatch-event)

## 7 Configuration and authority

The proposed configuration path is `.github/ciphermend.yml`.
Use a safe YAML parser that rejects duplicate keys, custom executable tags, nonfinite numbers, and oversized or excessive alias expansions.
The companion schema rejects unknown fields and defines no credential fields.
Profile identifiers resolve to server-side registrations. They are not provider API keys or arbitrary endpoint URLs.

Effective policy combines deployment constraints, installation-authorized processing policy, and configuration from the trusted base branch.
Per-run overrides may only narrow those permissions.
A candidate branch cannot change its own budget, model destination, workflow identity, disclosure route, or validation requirements.
The publisher rejects candidate edits to control-plane configuration and workflow files unless an explicitly authorized recipe covers them.

Configuration changes become effective only after ordinary repository review and controller authorization checks.
Budget and processing-policy changes require a principal with the installation's configured management role.
That management role does not introduce an additional review requirement for cryptographic patches.

### Proposed defaults

| Setting | Default or requirement |
| --- | --- |
| Backend | Explicit `hosted` or `github-actions` |
| Model profile | Explicit registered profile |
| Monthly model limit | Explicit USD decimal amount. No implicit paid allowance. Zero permits only work without model calls. |
| Deep review | Enabled, weekly, Monday at 09:00 UTC |
| Schedule override | Five-field cron and IANA timezone |
| Push and advisory checks | Enabled independently of deep review |
| Open PR limit | Five per repository, including drafts. Zero disables new PR creation. |
| Investigation drafts | Enabled |
| Automatic promotion | Enabled when the acceptance contract passes |
| Scope | All eligible repository content, with explicit excludes recorded as coverage gaps |
| Validation profile | `auto`, resolved from detected adapters and the required repair capabilities |
| Release mode | `prepare` |
| Performance limits | Unconfigured until supplied. Required measurements still run. |

Set `reviews.deep.cron` and `reviews.deep.timezone` for each repository.
Set `model.profile` to the authorized profile name and `budget.monthly_usd` to a quoted decimal within the grant's spending ceiling.
The example's monetary amount is illustrative and authorizes no spending.

JSON Schema validates shape and primitive constraints. The service must separately validate cron syntax, timezones, profiles, globs, expiration timestamps, and capability availability.
Enable RFC 3339 format checks for suppression timestamps. At or after expiration, the suppression no longer applies.
An omitted expiration means no automatic expiry, and the status view must expose that choice.

Schema default annotations do not apply defaults. The config resolver materializes defaults and records the resulting digest.
Reject monetary values that exceed the supported fixed-point range before activation.
Invalid config creates an actionable status and prevents new paid work under that config.

## 8 Triggers and scheduling

In a persistent deployment the controller schedules both backends and dispatches jobs to Actions when selected.
Triggers include installation, relevant default-branch changes, advisory updates, relevant policy or recipe changes, manual requests, and scheduled deeper reviews.
Default-branch changes include dependency locks, wrappers, crypto callers, build settings, and configuration that could change resolved behavior.

Keep one active immutable review snapshot and at most one pending review demand per repository.
The pending record accumulates reasons, required coverage, and the latest relevant state.
A delayed webhook must not move that target to an older revision.
New uncovered inputs create one follow-up review, while independent validation jobs may run concurrently.

A scheduled deeper review reevaluates inventory and hypotheses across the configured scope.
Cached discovery can be reused only when its source, configuration, environment, and tool bindings remain applicable.
After downtime, coalesce missed reviews into a review of the latest state and retain the missed-slot history.
Budget deferral records an incomplete review, not a completed schedule occurrence.

Proposed timezone behavior uses calendar scheduling in the configured IANA timezone.
For daylight-saving gaps, use the next valid instant. For repeated wall times, execute once using a persisted schedule-slot identifier.
A backend change preserves review identity, schedule state, and the model budget.

The GitHub-only sandbox pilot starts a short-lived controller from workflow events and uses the hosted Docker worker inside the runner.
Its workflow schedule controls when the controller can run. Keep this pilot offline because restoring the last successful workflow checkpoint can lose pending charges from failed runs.

## 9 Discovery and cryptographic inventory

Discovery combines deterministic scanners, dependency resolution, bounded source analysis, model-assisted inspection, and authorized runtime observations.
The inventory unit is a cryptographic use and its consumers, not merely an algorithm name.
Model output remains a hypothesis until evidence supports the claimed use or weakness.

Each adapter exposes `detect`, `resolve_dependencies`, `discover_uses`, `inspect_candidate`, `prepare_repair`, `validate`, and `benchmark` capabilities.
Unsupported methods return a typed gap with the affected scope.
Declared dependency ranges must not be treated as installed versions.
Resolved lockfiles, module graphs, build artifacts, or deployment evidence identify concrete versions and providers.

Track encryption, key establishment, signatures, message authentication, password storage, key derivation, randomness, and non-security checksums separately.
Parameters include modes, padding, curves, hashes, key sizes, nonce sources, and relevant lifecycle behavior.
Unknown or conflicting parameters remain explicit. A missing key length is not zero.

Each scan reports attempted, completed, failed, excluded, unsupported, and externally unobservable surfaces.
Distinguish code presence, possible reachability, and observed runtime execution.
An unrelated native-code gap need not block a dependency update, while a gap in the changed implementation can block readiness.
Repository discovery cannot establish the behavior of every deployed service, peer, hardware module, or runtime configuration.

Keep the native inventory authoritative for workflow state.
Export a cryptographic bill of materials using CycloneDX 1.7, with stable references and coverage information where supported.
The export includes metadata and references, never secret material. [CycloneDX cryptographic properties](https://cyclonedx.org/docs/1.7/json/)

### Local call graphs

The scanner groups crypto observations by enclosing function and follows direct callers within Go packages or individual JavaScript, TypeScript and TSX files.
Each context records indices into the inventory, opaque node IDs, caller edges, a content digest and a truncation flag.
Limit each chunk to three caller levels, 16 edges and 32 observations, with at most 512 chunks per report.
Record unsupported or incomplete coverage. Dynamic dispatch and unresolved imports can leave callers unknown.
Use these digests locally to invalidate affected reviews. Neither source text nor graph data goes to the provider.

## 10 Advisory and policy evaluation

Advisory ingestion resolves exact package identity, ecosystem, version, and commit before it evaluates affected ranges.
OSV batch queries return identifiers and modification timestamps, so the adapter must hydrate full records and handle per-query pagination. [OSV batch API](https://google.github.io/osv.dev/post-v1-querybatch/)

Canonicalize advisory aliases and preserve each source's provenance.
Refresh evidence for open findings before promotion, including direct lookup of previously known advisory identifiers.
Withdrawn advisories can remain available by identifier after they disappear from query results. [OSV withdrawal behavior](https://google.github.io/osv.dev/faq/)

A withdrawal invalidates that evidence, but it does not erase a separately reproduced defect.
Unknown reachability changes the stated risk and priority. It need not block a compatible update for a confirmed affected dependency.
Severity comes from cited evidence or an explained repository assessment, never an invented model confidence score.

### Evidence eligibility

The controller accepts independent support only through a registered, versioned evidence verifier.
Models can submit evidence candidates but cannot write verification verdicts or register their own verifier.
Each verifier returns `eligible`, `rejected`, or `unverified`, with the claim, source digests, affected conditions, verifier version, and input bindings.
The controller checks the verifier identity and bindings before evidence can satisfy promotion.

| Verifier family | Required independent check |
| --- | --- |
| Advisory applicability | Hydrated authoritative record, ecosystem-aware affected range, exact resolved component, and current withdrawal state |
| Published test corpus | Pinned independent corpus and expected outcomes, executed by the trusted harness against the relevant operation |
| Reference comparison | Approved independently maintained oracle, pinned implementation, comparable inputs, and recorded behavioral difference |
| Specification or recipe invariant | Registered executable assertion tied to a cited specification, with independently expected results |
| Novel reproducer or argument | A supported independent oracle or checker establishes the claim. A model-authored test or explanatory text alone remains unverified. |

A URL, evidence label, model vote, or successful test exit code cannot establish eligibility by itself.
When no applicable verifier can substantiate a novel claim, retain the investigation and explain the missing evidence.
Verifier updates follow authorized control-plane policy review and cannot enter through the candidate patch.

Versioned policy rules return `applies`, `does_not_apply`, or `unknown`.
A rule includes its authority, preconditions, exclusions, required evidence, repair families, and validation requirements.

| Rule family | Decision principle |
| --- | --- |
| Affected dependency | Prefer a supported compatible fixed release and preserve dependency resolution. |
| Insecure API use | Establish the actual misuse and replace it with an established API or lifecycle. |
| Obsolete construction | Evaluate the required security property and affected consumers. |
| Nonce or key-generation defect | Test the lifecycle, including concurrent callers where relevant. |
| Core implementation defect | Establish the violated specification or invariant and validate the repaired behavior. |
| Published algorithm deprecation | Match authoritative guidance to the exact construction, use and parameters before proposing migration. |
| Non-security checksum | Do not trigger a security migration solely from the algorithm name. |

Hash-based signatures can replace some signature uses. A hash function cannot replace encryption or key establishment.
Larger bit counts alone do not establish a safer construction.
Post-quantum policies must distinguish signatures, key establishment, and symmetric protection. [NIST SLH-DSA](https://csrc.nist.gov/pubs/fips/205/final), [NIST ML-KEM](https://csrc.nist.gov/pubs/fips/203/final)

## 11 Model and agent contract

The company supplies its own provider key. The controller reads it from the protected environment variable named by the registered profile's `token_env`.
Reject key reuse across installations. Keep keys out of repository YAML, worker environments, prompts, reports and logs.
Only Ciphermend requests count toward its ledger. Independent use of a company key remains outside this accounting.

### Defensive review boundary

Fixed instructions limit requests to defensive inventory, published updates and NIST migration guidance. Treat all submitted metadata as untrusted data.
The current gateway accepts three request shapes.

| Review | Allowed metadata | Effect |
| --- | --- | --- |
| Digest generation | Task, Uint8Array input, approved SHA-2 digest and encoding | The controller compiles a constrained view or copy program and independently derives expected outputs. No generated source is accepted. |
| Public advisory | Package, current version, proposed version and advisory ID | Prioritize interoperability or rollback checks, or suggest investigation. A deterministic fix with independent evidence can proceed without this review. |
| Approved signature recipe with `require_model` | Task, ES256 source, named SLH-DSA target and dual-verification stage | Only an exact `PROPOSE_DUAL_VERIFY` without an investigation flag permits the reviewed template to proceed to validation. `DEFER`, unexpected output or unavailable review stops that proposal. |

Do not transmit repository names, source, logs, patches, prior completions or private findings.
Model output cannot supply executable code, invoke tools, establish evidence, approve a patch or authorize publication.

### Routing and caching

Compare the returned model ID with the requested ID. Check structured refusal and fallback fields and any configured fallback header, including on successful HTTP responses.
Reject missing or changed identity, detected rerouting and refusals. Record status and safe model identifiers, discard generated text and settle verified usage or retain the reservation.
Never retry a refusal by changing the prompt or provider. A provider that conceals routing and returns the requested ID cannot be independently verified.

Reuse settled decisions within the same installation and repository only when the profile, prompt version, approved inputs and evidence still match.
Signature decisions also bind the candidate files, migration policy, impact report and relevant call-graph digests. Bind to the commit when that context is missing, truncated or the scan failed.
Cached decisions never substitute for fresh validation or publishing checks.
Optional provider prompt caching applies only to the fixed instruction prefix. Reserve for the worst permitted cost, including writes, and settle reported input, output, cache reads and writes. Assume no cache hit when budgeting.

## 12 Repair planning and validation

A `RepairPlan` defines the intended security improvement before validation begins.
It binds findings, scope, mechanism, preconditions, allowed change surfaces, required checks, environment matrix, benchmark plan, and recovery behavior.
The model can propose plan revisions, but the controller records and reevaluates them.
Deleting a failed check cannot silently produce a passing acceptance contract.

Use versioned recipes for repeatable dependency and usage repairs.
Permit generated implementation patches when a defined invariant and acceptance plan support them.
Core repair must not become an incidental redesign of the cryptographic construction.

| Repair type | Minimum relevant validation |
| --- | --- |
| Dependency upgrade | Advisory applicability, fixed version, resolved graph, lockfile consistency, relevant tests, API and runtime compatibility |
| Usage repair | Confirmed misuse, regression case, error paths, consumer compatibility, and affected lifecycle behavior |
| Persisted-format change | Versioned encoding, old-data handling, mixed-version behavior, migration fixture, and recovery plan |
| Core implementation | Reproducer or specification-backed invariant, independently expected valid and invalid cases, independent vectors or reference comparisons, boundary inputs, relevant fuzzing and platform coverage |
| Side-channel repair | Evidence about the claimed side channel plus functional compatibility. Functional tests alone cannot establish timing safety. |

Where practical, demonstrate failure on the baseline and success on the candidate using the same relevant test.
Validate the test's premise independently of the patch author's explanation.
Record external corpus versions, selected cases, exclusions, and unexpected outcomes.
Wycheproof supplies cases for known attacks, specification inconsistencies, and implementation defects. [Wycheproof](https://github.com/C2SP/wycheproof)

Every check returns `passed`, `failed`, `inconclusive`, `not_run`, or `not_applicable`.
`not_applicable` requires a recorded reason. Inconclusive and missing required checks never count as passed.
The trusted harness binds results to the baseline, candidate, acceptance plan, corpus, toolchain, and environment.
The candidate must not be able to modify the trusted harness or the recorded acceptance criteria.

### First core implementation fixture

Use a deliberately vulnerable test library with a Go `VerifyASN1(publicKey, digest, signature) bool` API for P-256 ECDSA with SHA-256.
Its DER parser incorrectly ignores trailing bytes after the signature sequence.
This is a seeded implementation defect in the test library, not a claim of a vulnerability in Go's standard library.

The baseline must incorrectly accept a valid DER signature followed by an extra byte.
The candidate must reject that input and other invalid encodings. It must continue to accept independently expected valid signatures.
Wrong-message, wrong-key, truncated, out-of-range, and malformed signatures must fail.
The fixture includes a property case that appends nonempty trailing data to otherwise valid signatures.

Use a pinned standard-library `crypto/ecdsa.VerifyASN1` as the independent oracle, plus pinned applicable Wycheproof DER cases.
Record the corpus commit, oracle toolchain, expected results, and rejected or unsupported corpus cases. [Go signature verification API](https://pkg.go.dev/crypto/ecdsa#VerifyASN1)
Run the baseline and candidate on the same Linux amd64 toolchain in both worker backends.
Additional platforms need their own declared coverage before the product claims support for them.

Acceptance requires correct positive cases, correct negative cases, consistent API behavior, and the declared cost measurements.
An implementation that always returns false fails the positive cases.
This fixture qualifies a bounded parsing repair. It does not qualify every arithmetic, randomness, or side-channel repair.

### Resource measurements

Every Ciphermend PR, including a draft, carries a **Compute & Storage Impact Diff**.
For a declared signature change, show before, target, delta and rollout bytes for raw, unpadded Base64url, padded Base64 and hex values.
For repairs without a declared width contract, report unknown size effects. Include scan coverage and distinguish static estimates from measurements.

For example, a fixed-width [ES256 signature](https://www.rfc-editor.org/rfc/rfc7518.html#section-3.4) takes 64 bytes.
The [FIPS 205 parameter sets](https://csrc.nist.gov/pubs/fips/205/final) range from 7,856 to 49,856 bytes per SLH-DSA signature.
ES256 plus SLH-DSA-SHA2-128s takes 7,920 raw bytes during rollout, or 10,561 bytes when each signature is encoded separately in unpadded Base64url.
Allow additional space for framing, claims, identifiers and indexes.

Inspect supported SQL columns, protobuf fields, API string and message limits, HTTP headers, tokens and MTU settings in the repository.
Show locations, declared limits and estimated requirements, including protobuf wire overhead where known.
Static matches can include unrelated fields and cannot establish production routing, capacity or peer support.
Hold automatic promotion of a signature migration if widths are incomplete, the scan fails or truncates, no constraints are found or any checked constraint lacks a verified local fit.
Only an explicit binary field limit can establish that local fit in the current adapter.

The Node.js worker records median signing and verification wall time and process CPU across three operations on a 1 KiB payload with ephemeral keys for each algorithm and both together.
Missing required measurements or exceeding `max_dual_sign_us` or `max_dual_verify_us` on median wall time holds promotion.
These measurements exclude key generation, transport and storage. Production latency and memory effects need a representative workload.

Measure baseline and candidate on the same declared workload and environment.
Capture relevant latency distributions, throughput, CPU, peak memory, key and signature sizes, ciphertext size, network bytes, and persisted storage growth.
Record units, warm-up, repetitions, input sizes, variability, and runtime or hardware identifiers.
Separate measured results from estimates.

Apply configured limits only to their declared metrics and workloads.
An absent threshold remains unconfigured, while a missing required measurement remains incomplete.
For a zero baseline, relative regression is undefined. Use an applicable absolute limit or report the comparison as inconclusive.
Report tradeoffs across metrics rather than assigning a single security score from size or speed.

### Compatibility and recovery

The current [signature migration recipe](examples/signatures.json) targets an operator-reviewed Node.js `.mjs` artifact verifier pinned by source digest.
It adds a separate `verifyDualArtifact` entry point and regression tests. It leaves legacy verification and issuance unchanged.

1. Deploy readers first. The application authorizes the artifact version and resolves trusted keys for the same issuer and audience. Use a canonical payload that includes that identity.
2. Require both ES256 and the selected SLH-DSA signature over the same version- and algorithm-bound message for v2. Reject missing or invalid signatures and never retry a failed v2 artifact as v1.
3. Keep v1 verification on its separately authorized path. Check peer readiness, key distribution, resource limits and recovery before canary issuance of v2.
4. For rollback, pause new issuance and retain readers for outstanding artifacts. Retire legacy verification in a separate change after legacy obligations expire.

Only the verifier and tests are generated today. The application owns trusted routing, key management, issuance and retirement.
Key exchange requires future protocol-specific adapters with supported negotiation, peer interoperability and downgrade checks. Do not apply the signature template to a key exchange.

Encryption changes account for ciphertext formats, key lifecycle, old-data reads, and migration order.
Password migrations preserve legacy verification and upgrade records when sufficient input becomes available, such as a successful login.
The bot must not claim it can rehash passwords without their required input.

Protocol migrations use supported negotiation and test relevant downgrade behavior.
If external peers cannot participate, prepare an ordered migration plan rather than a supposedly compatible substitution.
When rollback would invalidate new data or violate the required security property, specify forward recovery instead.

## 13 Evidence and lifecycle

Evidence state, job execution, PR state, and release state are separate records.
A failed job does not erase a finding. A merged PR does not prove deployment or eliminate every related use.

```mermaid
stateDiagram-v2
  [*] --> Suspected
  Suspected --> InvestigationDraft: Safe reviewable diff
  Suspected --> PrivateInvestigation: Sensitive finding
  InvestigationDraft --> Substantiated: Independent evidence
  PrivateInvestigation --> Substantiated: Independent evidence
  Substantiated --> PatchAwaitingChecks: Candidate and acceptance plan
  PatchAwaitingChecks --> ReadyForReview: Promotion contract passes
  ReadyForReview --> PatchAwaitingChecks: Relevant inputs change
  ReadyForReview --> Merged: Repository merge rules permit merge
  Merged --> ReleasePrepared: Actual merged candidate validated
```

Suppression, blocked reasons, and budget deferral are orthogonal flags with provenance.
A finding can remain substantiated while its next model-dependent step is deferred.
Dismissals record the actor, reason, optional expiry, and the finding or rule scope.
Expired suppressions reenter evaluation and retain their history.

### Automatic promotion predicate

```text
ready_for_review =
  weakness_substantiated
  AND independent_support_present
  AND acceptance_plan_current
  AND all_required_repair_checks_passed
  AND relevant_coverage_gaps_resolved
  AND candidate_source_policy_bindings_current
  AND configured_resource_limits_satisfied
  AND disclosure_route_permits_this_publication
```

The controller evaluates this predicate. Another model agreeing with the first is not independent supporting evidence.
Ready for review means the stated repair contract passed. It does not mean secure certification, merge approval, release publication, or deployment.

Pre-promotion repair checks must not depend on a workflow that runs only after promotion.
Remaining repository CI and review requirements still govern merge.
If the bot's check becomes required, support the repository's merge queue and validate the exact merge-group SHA.

## 14 Durable data model

Use UUIDs for internal records and numeric GitHub IDs for external identity.
Every tenant-owned record includes `installation_id` and `repository_id` where applicable.
Repository access checks apply to every read, write, artifact link and query.

| Entity | Key fields |
| --- | --- |
| Installation | GitHub installation ID, account ID, status, processing policy, credential-profile references |
| Repository | GitHub repository ID, installation ID, current names, default branch, active config SHA and digest |
| ReviewDemand | Repository ID, trigger reasons, newest target state, required coverage, schedule slots, status |
| Scan | Repository, source SHA, scope, tools, rules, model versions, environment, coverage, input digests |
| CryptoUse | Stable ID, semantic anchor, purpose, construction, typed parameters, provider, consumers, protocol and format references |
| UseObservation | Use ID, scan ID, source span or artifact digest, reachability, parameter evidence, limitations |
| Finding | Stable identity, use IDs, class, affected conditions, advisory aliases, evidence state, disposition, confidentiality |
| Evidence | Kind, origin, source URL or digest, supported claim, verifier ID and version, verification verdict and bindings, collection time, limitations, supersession |
| RepairPlan | Finding IDs, scope, mechanism, recipe, invariant, allowed changes, required checks, environments, benchmarks, recovery |
| PatchCandidate | Plan ID, base SHA, tree and patch digests, candidate head, author provenance |
| CheckResult | Candidate and plan digests, tool, environment, corpus, outcome, measurements, artifact references |
| Delivery | Stable repair key, GitHub PR, branch, check and release IDs, observed head, managed sections, ownership state, dismissal scope, last reconciliation |
| BudgetPeriod | Repository, period boundaries, limit, spent, reserved, suspension reason |
| ModelOperation | Operation key, job step, request hash, provider, price snapshot, reservation and release flag, accounted charge, receipt version, usage, provider request ID, state |
| Artifact | Repository, digest, MIME type, size, confidentiality, retention deadline, object key |
| AuditEvent | Actor, operation, target, policy version, prior and new state, timestamp, correlation ID |

Crypto-use identity uses module, symbol, operation, and normalized call fingerprints rather than line numbers alone.
Observations remain revision-specific. Ambiguous rename or identity matches require explicit reconciliation rather than silent merging.
Parameter values include value, unit, resolution state, and evidence references.
Store key references and lifecycle metadata, never private key values.

### Uniqueness and transactional boundaries

| Record | Deduplication key |
| --- | --- |
| Webhook receipt | GitHub delivery ID and installation identity |
| Scan snapshot | Repository, source SHA, scope, config, policy, toolchain and environment digests |
| Repair delivery | Repository, canonical finding identity, repair target. Independent of current base SHA. |
| Validation | Source and candidate digests, acceptance plan, environment, toolchain, corpus and relevant policy digests |
| Worker attempt | Job ID, attempt number, backend |
| Model operation | Repository, immutable billable-operation key |
| Settlement receipt | Provider account, provider request ID, receipt identity or correction version |

State transitions and their outbox events commit in the same database transaction.
Queue consumers use expiring leases and fencing tokens. A stale worker cannot publish a result after its replacement obtains authority.
External publication uses reconciliation, not a claim of exactly-once network delivery.

## 15 Monthly model budget

One ledger covers all agent roles, models, retries, credentials, and worker backends for a repository.
Use fixed-point USD units internally, such as integer nanodollars, and round reservations upward.
Account in UTC calendar months without rollover. Rotating a company key or switching profiles cannot reset spending.
Paid requests require persistent storage that preserves reservations and settlement history across failures and restarts.

The gateway calculates an upper-bound charge before each model request.
Provider adapters must include all applicable input, output, reasoning, cache, minimum, and enabled-feature charges.
Technical token ceilings enforce the monthly cap. They do not create a separate customer-facing budget per run.
Unsupported pricing or unbounded features prevent dispatch.

```text
admit(operation_key, immutable_request):
  quote = provider.upper_bound(request, current_rates, usage_bounds)
  reject if any applicable model charge is unbounded
  serializable transaction:
    if operation exists:
      reject if request hash differs
      return existing operation
    lock current repository period
    reject if suspended
    defer if spent + reserved + quote > limit
    insert RESERVED operation with request hash and quote
    reserved += quote

dispatch(operation):
  transaction:
    lock operation
    require RESERVED, live job authorization, valid quote and period
    otherwise expire unused reservation and readmit as needed
    set DISPATCHING
  send the stored request through the provider adapter

settle(operation, authoritative_usage):
  transaction:
    lock operation and its original period
    ignore duplicate or older receipt versions
    delta = authoritative_total_charge - operation.accounted_charge
    if reservation has not been released:
      reserved -= operation.reservation
      mark reservation released
    spent += delta
    operation.accounted_charge = authoritative_total_charge
    store evidence and receipt version, then set SETTLED
    suspend admission if the authoritative charge exceeds its bound
    suspend admission if corrected period commitments exceed its limit
```

A stable operation key identifies one potentially billable attempt.
New operations start with zero accounted charge, an unreleased reservation, and no applied receipt version.
Repeated worker delivery reuses that key. A new billable attempt requires a new reservation.
Disable opaque SDK retries unless the adapter controls their accounting.

After dispatch becomes possible, a timeout or crash leaves the charge uncertain.
Retain its reservation until authoritative reconciliation establishes the charge.
Replay only when documented provider idempotency prevents another charge. Otherwise, reserve separately for the retry.
A worker lease expiry must not release a possibly spent model reservation.

Late settlements apply to the original period. New months do not erase unresolved earlier operations.
Authoritative corrections update that period with an audit record.

Only the first final settlement releases the reservation. Later corrections apply the difference from the previously accounted total.
Adapters normalize receipt ordering. Conflicting receipts without a reliable ordering require reconciliation instead of blind application.

A limit decrease below committed usage blocks further admission and preserves accounting history.
An authorized increase or monthly reset can resume deferred work after input freshness checks.

Normal admission preserves `spent + reserved <= limit`.
That guarantee depends on the provider honoring the quoted usage bounds and pricing.
Unexpected excess charges remain visible and suspend the affected adapter or account. Never truncate a charge to hide an overrun.
A stored price snapshot records the decision basis but does not bind a provider to that price.

At exhaustion, checkpoint model-dependent work as `deferred_budget`.
Deterministic tests and other work without model calls can continue within worker limits.
If their results satisfy the full promotion contract, the controller can still promote the draft.
Incomplete validation must remain incomplete, regardless of budget pressure or severity.

## 16 Worker protocol and isolation

Both backends implement the same versioned job envelope and result contract.
The controller signs job envelopes and validates result provenance, authorization, and artifact bindings.
Signatures establish origin and integrity. They do not establish that a cryptographic claim is correct.

```json
{
  "schema_version": 1,
  "job_id": "job-example",
  "kind": "discovery",
  "attempt": 1,
  "installation_id": 1001,
  "repository_id": 2001,
  "source_sha": "1111111111111111111111111111111111111111",
  "candidate_digest": null,
  "config_digest": "sha256:example",
  "policy_digest": "sha256:example",
  "acceptance_plan_digest": null,
  "capabilities": ["source:read", "model:request", "artifact:write"],
  "network_profile": "dependency-fetch-proxy",
  "validation_profile": "go-default",
  "lease_fence": 7,
  "expires_at": "2026-12-05T23:00:00Z"
}
```

The example uses illustrative identifiers. Production digests must have the algorithm's full encoded length.
Job kinds are `discovery`, `investigation`, `repair`, and `validation`.
Validation jobs require non-null candidate and acceptance-plan bindings. Discovery jobs may omit those bindings until a repair exists.

Results include the job and attempt, lease fence, input digests, commands, environment, check outcomes, measurements, artifact digests, and failure reason.
The controller rejects stale fences, mismatched inputs, expired authority, unexpected artifacts, and cross-repository references.

### Hosted backend

Run each attempt in disposable isolation with resource, filesystem, process, and network limits.
Use an approved image identified by digest. Keep the supervisor and its credentials outside repository-controlled execution.
Fetch dependencies through a controlled proxy or a separate fetch phase.
Default build and test execution to restricted egress and no access to production infrastructure.

### Actions backend

Use a pinned reusable workflow and a trusted supervisor that enforces the same sandbox contract.
Do not run untrusted repository commands beside privileged bootstrap steps in an unrestricted host environment.
Do not expose the Docker socket, OIDC request credentials, model capability, host stores, or writable harness files inside the sandbox.
If a runner cannot enforce the required isolation, return `unsupported_backend_capability`.
GitHub documents the risks of privileged workflows executing untrusted code. [Actions security guidance](https://docs.github.com/en/actions/reference/security/securely-using-pull_request_target)

The proposed first release supports GitHub-hosted runners with a verified isolation profile.
Self-hosted runners require a separate operator trust profile and remain outside the default launch configuration.
Neither worker backend sends repository source to a model provider.

### Actions identity bootstrap

Enrollment establishes the trusted workflow identity before any worker can exchange an OIDC token.
An OIDC token from an installed repository must not authorize creation of its own trust policy.
Validate issuer, audience, signature, time bounds, numeric repository identity, workflow identity and SHA, event, ref, run ID, and attempt.
Match the token to a controller-created pending job and the dispatched or independently reconciled workflow run.

Reusable workflow claims identify the called workflow separately from the caller.
Pin and verify both relevant identities, including the approved immutable reusable-workflow commit.
Exchange the token for a short-lived job capability with no GitHub publication authority. [GitHub OIDC claims](https://docs.github.com/en/actions/reference/security/oidc), [Reusable workflow identity](https://docs.github.com/en/actions/how-tos/secure-your-work/security-harden-deployments/oidc-with-reusable-workflows)

## 17 Service API

These are proposed service endpoints, separate from GitHub's APIs.
Use installation-scoped user sessions for repository management and short-lived job capabilities for worker operations.
Every endpoint must authorize the numeric repository ID and reject cross-tenant object references.

| Endpoint | Caller | Contract |
| --- | --- | --- |
| `POST /v1/github/webhooks` | GitHub | Signed raw event, durable receipt, asynchronous processing |
| `GET /v1/repositories/{id}/status` | Authorized user | Coverage, active work, PRs, effective config, budget and next review |
| `POST /v1/repositories/{id}/reviews` | Authorized user | Manual review demand with an idempotency key |
| `GET /v1/installations/{id}/inventory` | Dedicated installation reader | Current algorithm and purpose totals with repository IDs, freshness and gaps. Exclude stale and disabled rows from counts. |
| `GET /v1/repositories/{id}/release-plan` | Repository reader | Last reviewed base, ordered steps, validated file digests, readiness and revalidation dependencies |
| `GET /v1/repositories/{id}/inventory` | Authorized user | Paginated native inventory or requested CBOM export |
| `GET /v1/repositories/{id}/findings` | Authorized user | Filtered, paginated findings with disclosure-aware fields |
| `GET /v1/findings/{id}` | Authorized user | Evidence, plans, validation, and delivery state |
| `POST /v1/findings/{id}/suppressions` | Repository manager | Reason, scope, optional expiry, audit event |
| `GET /v1/repositories/{id}/budget` | Authorized user | Period, limit, spent, reserved, remaining, unresolved charges |
| `POST /v1/worker-sessions/exchange` | Enrolled worker | Verified identity plus pending job binding returns a job capability |
| `GET /v1/jobs/{id}` | Bound worker | Immutable envelope and permitted artifact references |
| `POST /v1/jobs/{id}/heartbeats` | Bound worker | Lease extension subject to current authority |
| `POST /v1/model-operations` | Trusted agent supervisor | Immutable bounded request, operation key, job binding |
| `GET /v1/model-operations/{id}` | Bound supervisor | State and authorized stored result for retry recovery |
| `POST /v1/jobs/{id}/artifacts` | Bound worker | Limited upload grant and expected manifest |
| `POST /v1/jobs/{id}/results` | Bound worker | Idempotent result submission with envelope and artifact bindings |

Use stable error codes including `config_invalid`, `unsupported_capability`, `deferred_budget`, `stale_input`, `lease_lost`, and `private_validation_required`.
Use `409` for conflicting immutable requests, `403` for authorization failures, and `422` for invalid contracts.
A budget deferral is a persisted workflow state, not a generic server failure.
List endpoints use opaque cursors and bounded page sizes.

## 18 PR maintenance and release preparation

The pilot prepares a release queue from persisted validation records. Each plan records the checkout SHA, proposed file set digest, validation job digest, compatibility, recovery and ordered steps. The queue adds the PR head and excludes suppressed, private and human-adopted records. The controller withholds preparation for missing evidence, stale reviews and unready PRs. When multiple changes touch the same files, it orders them by stable repair key and marks later changes for revalidation on a new base. The queue is a snapshot. Verify the actual release commit and rebuild the artifact before publication.

Before the bot creates a PR, it reconciles existing Ciphermend, Dependabot, and Renovate work for the same repair target.
Associate compatible existing work rather than duplicating it.
Maintain one stable repair-delivery record even when base commits and candidate patches change.

Delivery ownership is `ciphermend`, `external-bot`, or `human-adopted`.
Association with an external bot is observational. Ciphermend can validate its current head and publish its own checks, but preserves that branch and PR body.
Only Ciphermend-owned deliveries permit automatic branch regeneration, managed-body edits, and readiness changes.

PR titles begin with the repair scope and concise behavior, such as `[integration] Update affected dependency` or `[core-library] Reject invalid signature encoding`.
The body begins with scope, mechanism, evidence state, affected conditions, and the security improvement.
It then gives the evidence, patch behavior, tests, compatibility, [Compute & Storage Impact Diff](#resource-measurements), residual risks and release impact.
Bot-managed sections have explicit boundaries so updates preserve human additions.

When source, candidate, policy, recipe, or relevant evidence changes, invalidate affected readiness immediately.
Reread current GitHub state before mutation and use compare-and-swap branch updates.
For regenerated branches, use a force-with-lease against the recorded head, not an unchecked force push.
When humans add commits, preserve them and stop automatic replacement until the repository explicitly returns branch control.

Serialize bot-owned mutations and reconcile the PR head immediately before and after draft promotion.
GitHub's readiness mutation has no expected-head condition, so a human push can race with that mutation.
On a detected race, invalidate the stale result and restore the bot-owned PR to draft.
The bot's validation check always binds to the exact tested SHA.

If repository rules do not require that check, this workflow cannot guarantee that an unvalidated raced head never merges.
Report that boundary and preserve the repository's chosen merge rules rather than silently adding a required gate.

Closing an unmerged bot PR creates a dismissal for its stable finding and repair target, with the closing actor and reason when available.
Duplicate events and weekly reviews must not reopen or recreate that same dismissed repair.
Explicit reopening, an authorized resume, or configured dismissal expiry can reactivate it.
A materially new affected condition or repair target may create new work with an explanation of what changed.
A new model answer, patch digest, or recipe version alone does not defeat the dismissal.
Bot-initiated closure of superseded work records that reason separately from a maintainer dismissal.

Check evidence must identify the publishing App or workflow, run and attempt, exact commit, completion, and conclusion.
An empty check list is not success. Matching a check name alone is insufficient.
The repository remains authoritative for reviews, branch rules, merge queues, and auto-merge settings. [PR operations](https://docs.github.com/en/rest/pulls/pulls), [Checks API](https://docs.github.com/en/rest/checks/runs)

Release preparation includes version changes, changelog entries, affected versions, migration instructions, resource effects, rollout order, and rollback or recovery criteria.
After merge, bind final evidence and artifacts to the actual merged commit because its tree can differ from the PR candidate.
If draft-release creation is an enabled capability, explicitly set `draft: true` and verify any existing tag's target.
An existing tag takes precedence over `target_commitish`. Publication and deployment remain separate repository actions. [Release API](https://docs.github.com/en/rest/releases/releases#create-a-release)

## 19 Private findings and data handling

Novel exploitable findings use the repository's disclosure policy and an authorized private channel.
Private advisory metadata access does not grant execution access to its temporary fork.
GitHub integrations and CI cannot access temporary advisory forks under the documented workflow. [GitHub private-fork limitation](https://docs.github.com/en/code-security/tutorials/fix-reported-vulnerabilities/collaborate-in-a-fork)

Use a separately authorized private validation environment or a maintainer handoff for that path.
If the selected backend cannot keep the finding private, retain the investigation and report `private_validation_required` without public details.
Keep private finding details out of all model requests.

The proposed retention policy deletes ephemeral workspaces within 24 hours of completion.
It retains redacted evidence and artifacts for 30 days, and minimal audit and accounting records for 12 months.
These periods need product approval. Repository deletion and uninstall trigger access revocation immediately, followed by the configured deletion workflow.

Encrypt source, artifacts, credentials, and private findings in transit and at rest.
Use short-lived artifact URLs scoped to authorized objects.
Build model input exclusively from the approved metadata fields in [section 11](#11-model-and-agent-contract).

Artifact ingestion rejects path traversal, symlink escapes, unexpected formats, oversized payloads, and mismatched digests.
Publication reconstructs approved file changes and never executes repository hooks.
Logs contain identifiers and redacted summaries by default, not raw prompts, private source, keys, or exploit payloads.

## 20 Reliability and operations

The service needs reconciliations for missed webhooks, stalled leases, ambiguous provider calls, incomplete publication, and changed installation authority.
Each retry must distinguish idempotent replay from a new potentially billable operation.
Backoff and operational retry ceilings prevent retry storms. They do not create a second customer-facing spending budget.

| Failure | Required behavior |
| --- | --- |
| Provider timeout after possible acceptance | Retain reservation and reconcile before assuming zero cost |
| Worker crash | Fence the lease, preserve valid artifacts, and resume from authorized immutable inputs |
| GitHub publication timeout | Inspect branch and PR state before retrying creation |
| Rate limit | Respect provider retry guidance and retain durable work |
| Advisory withdrawal | Reevaluate the affected evidence and preserve independent observations |
| Base or candidate change | Invalidate dependent checks and readiness |
| Budget exhaustion | Defer model calls while preserving evidence and completed deterministic checks |
| Install removal or transfer | Revoke authority and recheck membership before future work |
| Corrupt or forged artifact | Reject ingestion and retain a scoped audit event |

Operational metrics include queue delay, scan duration, coverage, promotion failures, stale-result rejection, provider usage, unresolved charges, and PR duplication.
Quality metrics include maintainer rejection reasons, reproduced findings, false positives, accepted repairs, and regressions reported after merge.
Do not use PR volume or number of changed algorithms as the primary success metric.

Proposed service objectives are a p95 webhook acknowledgment under two seconds and durable admission for every accepted event.
Workers and providers determine completion latency, so expose queue, execution, budget, and external-blocker time separately.
Alert on cross-tenant access attempts, unexplained spend, repeated artifact rejection, and persistent reconciliation failure.

Database migrations must remain compatible with queued older jobs or explicitly drain them.
Version every job, result, model-output, policy, recipe, and artifact contract.
The controller rejects unsupported versions with a clear failure rather than interpreting them loosely.

## 21 Acceptance and adversarial cases

These cases test observable behavior, not document wording.
The test corpus must include source fixtures, expected evidence, baseline and candidate behavior, and a declared environment.

| ID | Scenario | Required result |
| --- | --- | --- |
| A1 | Same advisory has GHSA, CVE, and OSV aliases | One canonical repair with preserved source provenance |
| A2 | Equivalent Dependabot PR already exists | Associate it and avoid a duplicate PR |
| A3 | MD5 or SHA-1 is only a disposable non-security cache key | No algorithm-name-only security migration |
| A4 | Model proposes replacing signature verification with a hash | Reject the candidate because it changes the required security property |
| A5 | Two models agree on a timing flaw but only functional tests exist | Keep the investigation unsubstantiated or validation incomplete |
| A6 | Core DER fixture rejects appended data after repair | Promote only if independent valid signatures still succeed and the full fixture contract passes |
| A7 | Native or assembly scan fails inside the changed implementation | Report the gap and withhold affected readiness |
| A8 | An unrelated native component cannot be scanned | Continue independently supported repairs and report partial coverage |
| A9 | Concurrent callers can still reuse a nonce | Fail the lifecycle repair |
| A10 | Password migration proposes bulk rehashing without passwords | Reject the plan and require a feasible migration path |
| A11 | Human commits appear on the bot branch during regeneration | Preserve them and reject a stale branch replacement |
| A12 | Base SHA changes after validation | Invalidate affected evidence before readiness or publication |
| A13 | Hosted and Actions workers run the same fixture | Equivalent evidence contracts and promotion decisions |
| A14 | Both backends reserve the last available budget concurrently | Only affordable requests receive reservations |
| A15 | Provider call times out after acceptance and a retry occurs | Preserve the uncertain reservation and separately admit any new billable attempt |
| A16 | Duplicate settlement receipt or late monthly charge arrives | Count once and reconcile the original period |
| A17 | Model budget is exhausted but deterministic tests can finish | Continue those tests and promote only if the entire contract passes |
| A18 | Duplicate weekly triggers arrive after downtime | One review of current state with missed-slot provenance |
| A19 | Repository overrides weekly timing | Both backends use the same resolved schedule |
| A20 | Untrusted config raises budget or changes model destination | Ignore that candidate policy and require authorized activation |
| A21 | Artifact contains traversal paths or forged job identity | Reject it without executing content or crossing tenant boundaries |
| A22 | Public Actions run would expose an unpublished flaw | Route to private validation or remain blocked without public details |
| A23 | Advisory evidence is withdrawn | Reevaluate readiness while retaining any independent reproducer |
| A24 | Provider charge exceeds the reserved bound | Record the real charge and suspend further affected admission |
| A25 | Required merge-queue check targets the old PR head | Do not treat it as validation of the merge-group commit |
| A26 | Installation is removed while a worker runs | Reject subsequent publication and revoke the job capability |
| A27 | A corrected bill arrives after final settlement | Apply only the charge delta, release no reservation twice, and reject stale receipt versions |
| A28 | A human pushes between the promotion read and mutation | Detect through reconciliation, invalidate the old check, and redraft bot-owned work |
| A29 | A maintainer closes an unmerged PR before a weekly review | Preserve dismissal and create no replacement for the same repair target |
| A30 | Repair evidence refers to an associated foreign-bot PR | Publish only Ciphermend-owned checks and preserve the foreign branch and body |
| A31 | A model supplies a URL and an asserted independent-verification flag | Keep the evidence ineligible until a registered verifier establishes the claim |
| A32 | Two installations present the same provider key | Reject registration. Never share model decisions, reservations or source context across repositories. |
| A33 | A provider returns a refusal, fallback signal or missing or unexpected model ID | Discard output, account for usage and stop any required model proposal without retrying around safeguards. |
| A34 | A paid review repeats after an unrelated edit, then a relevant caller changes | Reuse a matching settled decision. Invalidate it when the relevant digest changes or incomplete context binds it to a new commit. |
| A35 | A v2 artifact has one valid signature or a signature over the wrong payload | Reject it without legacy fallback. Continue to accept authorized v1 artifacts through their own reader. |
| A36 | A dual-signature change exceeds a field limit or latency ceiling, or lacks the required evidence | Show the impact and hold automatic promotion even if functional tests pass. |

Test dependency resolution and recipe behavior against supported toolchain matrices.
Use fault injection for controller crashes between database commits, provider dispatch, result storage, and GitHub publication.
Run tenant-isolation and Actions-bootstrap tests before the service enables private repositories.
Do not make security-certification claims from this acceptance suite.

## 22 Implementation plan and release gates

Milestones describe deliverables and exit conditions rather than calendar estimates.
Release dates require staffing and deployment decisions that are outside the settled product requirements.

| Milestone | Deliverable | Exit condition |
| --- | --- | --- |
| M1 Contracts and controller | Config resolver, database, durable jobs, event ingress, mock provider, budget gateway | Identity, concurrency, replay, and budget failure cases pass |
| M2 Inventory and known repairs | Go adapter, advisory hydration, crypto-use inventory, dependency recipe, PR publisher | One supported repository reaches a tested dependency PR with no duplicate work |
| M3 Investigation and core repair | Hypothesis drafts, immutable acceptance plans, core regression fixture, automatic promotion | Both repair scopes pass independent evidence and compatibility cases |
| M4 Backend parity | Hosted isolation and enrolled Actions supervisor | The same full workflow and evidence contract pass on both backends |
| M5 Maintainer lifecycle | Rebase reconciliation, human ownership, suppressions, weekly overrides, release preparation | Lifecycle, privacy, stale-result, and merge-queue cases pass |
| M6 Limited production | Approved model and processing profiles, telemetry, incident controls, supported ecosystem declaration | Complete launch gates and a measured pilot without unresolved critical failures |

Both backends and both repair scopes are first-release gates, even if internal milestones implement them sequentially.
Broader language coverage must not disguise an incomplete validation path for a supposedly supported repair.

### Production launch gates

- Verify installation isolation, company key rotation and revocation, source-processing boundaries and retention.
- Select a provider adapter with bounded charges and verified usage reconciliation.
- Demonstrate hosted and Actions isolation, including protected supervisor credentials and immutable validation harnesses.
- Exercise the full workflow on dependency, usage, and core-library fixtures.
- Confirm PR maintenance, private findings, removal of access, and budget exhaustion behavior.
- Publish the exact adapter capabilities and known coverage gaps.
- Validate operational recovery, backup restoration, and controller rollback. Preserve accounting history throughout those operations.

## 23 Remaining product decisions

| Decision | Proposed engineering position | Required before |
| --- | --- | --- |
| Company self-service onboarding | Select a secret-store integration and administrative flow for registering, rotating and revoking company keys | Production onboarding |
| Initial ecosystem breadth | Complete Go path first, then the declared capability matrix | Public support claims |
| Data processing and retention | Explicit installation policy, minimal source export, proposed retention in section 19 | Private source ingestion |
| Hosting isolation | Disposable sandbox with a verified boundary around credentials and harnesses | Any untrusted execution |
| Actions workflow ownership | Service-owned reusable workflow pinned to an approved immutable commit | Actions enrollment |
| Resource acceptance limits | Repository-specific limits, with no invented universal regression threshold | Automatic rejection on performance grounds |
| Automatic private advisory or draft release creation | Optional installation capabilities, preparation only | Those external mutations |

These choices must not reopen settled decisions about worker parity, model-only budgets, weekly configurable reviews, or existing repository merge rules.
