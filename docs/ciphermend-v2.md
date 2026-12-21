# Ciphermend v2 developer specification

December 21, 2026 · Target architecture and release criteria

This document supersedes the [0.2 proposal](ciphermend-developer-spec.md) and the December 5 Crypto Dependabot design. The [README](../README.md) describes shipping behavior. A requirement here is a release criterion, not evidence of completion. Each numbered feature ships in a separate commit with implementation, tests and operator instructions.

## Product contract

An owner enables Ciphermend on selected repositories, chooses a schedule, model profile and monthly ceiling, and reviews changes in ordinary GitHub PRs. A new trusted advisory should reach every applicable installation on its next review. Each affected use gets a traceable decision. An eligible repair gets a PR, an unsupported migration gets a design recommendation, and uncertainty stays visible. Unaffected repositories receive no repair PR.

Focus on published guidance, current maintenance and functional correctness. Treat transition to post-quantum standards as one policy concern. Do not search for new attacks, infer weakness from a model score, expose secret material, invent algorithms, rotate production keys, merge, tag, deploy or publish releases. Repository merge rules govern both classes. No additional human approval role is imposed.

### Trust boundaries and data flow

1. A GitHub App installation or a pinned workflow authorizes a single repository by immutable ID. Verify webhook signatures, deduplicate deliveries, fence concurrent writers and discard work after revocation. Resolve the default branch to an immutable commit. Treat every repository file and event field as untrusted input.
2. Read-only detection emits coverage, occurrences and dependencies. Join them with signed policy, public advisories, scoped suppressions and the UTC evaluation date. A no-op run consumes no model budget.
3. A broker may send bounded, redacted context to an approved provider. No model receives credentials, arbitrary tools, network authority, publish privileges or direct control of files. Treat replies as untrusted data. Record requested and reported models, fallback notices and refusal states. Hold required reviews on fallback, refusal, invalid schema or missing attribution. Never retry to evade a provider control.
4. Disposable hosted or Actions validators receive one content-addressed job. Pin runtime images by digest. Use read-only roots, no repository or provider secrets, bounded CPU, memory, files and time, and no runtime network. Resolve allowed dependencies separately. For Actions, verify the expected workflow, repository, run, attempt and one-use job identity. Never run fork code under a privileged event.
5. A deterministic publisher alone holds short-lived write credentials. Validate schemas and evidence again, re-read authorization, default branch and bot head, and write conditionally. New installations default to inventory-only until granted writes. Use least privilege for each optional output. No model runs in this trust zone.

Use the same engine in standalone GitHub Actions and managed or self-hosted controller deployments. Standalone inventory needs no controller, database or paid model. Separate read and write jobs on fresh runners, exchange only bounded versioned artifacts and verify their digests against successful producer runs. Paid or writing deployments require durable, replay-safe accounting and state. A managed controller uses a single durable writer per repository and a transactional outbox or equivalent reconciliation. Do not grant a repository control over provider endpoints, trust anchors, execution images or higher spending limits.

### Contracts and lifecycle

| Object | Required semantics |
| --- | --- |
| Snapshot | Installation, repository, commit, detector version, scope digest, coverage, freshness and UTC scan time |
| Occurrence | Stable ID, normalized API and algorithm, purpose, path, coordinates, enclosing symbol, detection method, confidence, security use and role where known. Represent unknown explicitly. |
| Plan item | Stable finding key, occurrence IDs, source references, advisory and policy versions, evidence state, class, radius, priority, deadline, options, rejection reasons, action and assumptions |
| Candidate | Finding key, base commit, permitted paths, exact file hashes, tests, runtime, compatibility, recovery, privacy and proposed impact |
| Validation | Job digest, source, toolchain, result, regression evidence, measurements and independent gate records. Bind evidence to immutable inputs before permitting writes. |
| Delivery | Bot branch, PR number and head, state, generation, release plan, validation reference and last reconciliation reason |

Version machine formats independently of the product. Unknown required versions, duplicate identifiers, unknown control fields and ambiguous inputs fail closed. Preserve stable JSON ordering for reproducible plans. Use a full digest for authorization and collision detection. Never authorize writes from a deserialized public report.

A suspected finding may produce a draft only within its disclosure boundary. Confirmation needs a published source or independently reproduced check. A candidate becomes ready after validation and all required gates pass with auto-promotion enabled. Unavailable evidence yields a reason and a held draft. A changed commit, withdrawn advisory, failed refresh, changed policy, expired review or exceeded limit revokes readiness. Preserve human edits, stop managing adopted branches, close obsolete bot-owned PRs with an explanation, and avoid duplicates on retries.

## 1. Enforce promotion gates

Classify caller and configuration work as `integration` and library implementation work as `core-library`. Separate linked changes across classes. A model cannot choose the lower class or approve its own patch.

Require applicable build, regression, compatibility, dependency, policy and impact checks. Source repairs need a named regression that fails on the base and passes on the candidate. Upgrades need fresh advisory resolution and evidence that the exact fixed dependency is installed. For core work additionally require known-answer vectors, applicable negative vectors, differential checks against an independent implementation, constant-time review and a fresh independent patch review in a separate context. A documented independent verifier may attest these results. Its trust root and evidence inputs must be outside the scanned repository. A generated patch must have a different reviewing operation.

Expose gate names, pass/fail/not-run and bounded details in the PR and authenticated report. Bind results to repository, base, candidate and validation profile. Fail closed on stale or mismatched evidence, including at release preparation. Require compatibility and recovery text and explain what could go wrong. Keep failed checks distinct from missing evidence.

**Acceptance.** Prove the offline core fixture stays draft after ordinary tests pass, every missing gate blocks, forged or replayed evidence fails, complete independent evidence permits promotion, and a later failed refresh withdraws readiness. Ordinary validated integrations still promote.

## 2. Verify a signed registry

Distribute a versioned declarative registry containing algorithms, advisories, implementation choices, policy and deadlines. Pin trusted keys outside repository control. Verify the exact signed payload with a standard library before interpretation. Bind the signature to its format and purpose. Require a positive increasing generation, expiry, a digest, source links and unique identifiers. Reject unknown references, rollback, same-version substitution and invalid overlays. Recovery uses a new signed generation. Release governance requires two maintainers to review changes and rotate keys out of band.

Keep advisory states reported, confirmed and withdrawn distinct. A report is informational. A withdrawal forces reevaluation. Only a confirmed public source or vetted standard can drive an automatic policy change. Never accept executable code, URLs to fetch on demand, model prompts or shell commands as registry instructions. Persist the highest trusted generation and digest across restarts. Replan even when source files did not change.

**Acceptance.** Test valid data, missing or wrong keys, malformed and modified payloads, expiry, rollback after restart, equal-version forks, input limits, key rotation, withdrawal and idempotent reuse. An invalid configured registry stops planning and prevents stale promotion.

## 3. Continuously inventory cryptography

Keep semantic adapters for Go, Node, browser JavaScript, Web Crypto, TypeScript and TSX. Add explicit detection support for common source, configuration and key-material formats with a published capability matrix. Target at least 62 suffixes and eight manifest ecosystems including Go, npm, PyPI, Cargo, Maven, NuGet, RubyGems and Composer. Distinguish declarations, resolved versions and direct dependencies. Never execute a manifest or persist raw keys, private literals or source excerpts. Unsupported discovery does not imply repair support.

Provide stable occurrence IDs based on rule, normalized repository path, enclosing definition, non-secret match identity and duplicate ordinal. Preserve identities across line shifts. Record dynamic values and coverage gaps. Bound file and tree sizes, avoid symlinks and reject escapes. A daily change review may reuse unchanged facts only under identical content, parser and scope. Rebuild caller relationships, drop deleted files, rerun policy and rescan fully each week. A configurable weekly deep review remains independent of push and advisory events. Cache optional model confirmation by input and model version, with unknowns when budget runs out.

Export CycloneDX 1.7, link occurrences to findings and validate exports against the pinned schema before claiming interoperability. Emit deterministic public-only SARIF with stable fingerprints and a dashboard summary. Distinguish scanned, unsupported, excluded and failed files. Inventory never claims runtime reachability.

**Acceptance.** Use positive and negative fixtures, aliases, shadowing, wrappers, malformed files, duplicate sites, line moves, credentials, generated files and deletion. Incremental and fresh scans must agree. Measure at least 95% recall on labeled supported fixtures and report false positives separately.

## 4. Apply policy and recommend migrations

Evaluate signed algorithm rules and version advisories separately. Determine use, security relevance, role, priority, due date and change radius (configuration, code, stored format or protocol). Keep unknown uses under review. Select candidates in policy order, requiring no worse status on either classical or post-quantum policy axes, an approved implementation for the language and compliance with configured cost bounds. Record rejected choices and assumptions. Recheck at publication. Unknown or missing data cannot authorize a downgrade. Only allow stricter organization overlays.

Prefer urgent work, then due dates and stable IDs. Skip plain version bumps owned by Dependabot under automatic mode. Keep workarounds time-limited and identify residual risk. For a protocol change or no viable replacement produce a design issue with compatibility steps. A format change starts with readers and gated writers. Model guidance may explain evidence and select among vetted options, never supply trust or change a deadline.

**Acceptance.** Adding one signed advisory affects only matching uses. Test report-only and withdrawn cases, deadlines, no viable choice, conflicting limits, unsupported languages, exclusions, exact version resolution and reproducible ordering.

## 5. Make installation and PR maintenance familiar

Keep `.github/ciphermend.yml` and existing version 1 configuration. Support Dependabot-style `updates` with directory, interval, policy, limits, groups and justified ignores plus a disclosure policy. Reject unsupported settings explicitly. Do not silently weaken an owner restriction. Keep credentials in an operator secret store or GitHub encrypted secrets. A setup check validates configuration, coverage, permissions, worker trust and budget before enabling writes.

Default to weekly deep runs, push and advisory checks, five planned PRs, a separate maximum of ten urgent PRs and three days of planned cooldown. Zero disables the corresponding new PRs. Permit groupings only within compatible class, radius and priority. Issue commands require write access and the exact bot PR. Parse a fixed grammar for rebase, recreate, ignore, unignore and review. Persist decisions with reasons and optional expiry. Protect human changes.

Publish a single updatable dashboard and optional code-scanning alerts. Pin shared workflows and actions to reviewed immutable revisions. Do not check out repository content in a write job. Limit patches to approved paths, 20 files and 800 changed lines by default. Reject traversal, links, CI files, build scripts, ownership changes, secrets and unapproved dependencies. Include provenance, evidence, impact, compatibility, rollback, gate table and release notes on every repair PR.

**Acceptance.** Run an inventory-only fixture and three consenting repositories on a schedule without opening PRs. Test config migration and errors, permissions, forged commands, seven expected fixture repairs, duplicate-free reruns, rename, rebase, ignore persistence and closure.

## 6. Generate bounded patches and verify independently

Extend the existing typed goal compiler. Provide only the smallest redacted call graph and contract needed for the task. Restrict edits to approved symbol spans and typed operations supported by the selected runtime. Validate original hashes, imports, dependency choices, test paths and result schema. Derive expected behavior and independent tests from the contract. Reject out-of-scope proposals, fabricated evidence, raw commands, changed tests that bypass checks and model attempts to approve a patch. Unsupported goals remain visible without a write.

Use one monthly UTC model-only budget per repository shared across workers. Reserve conservatively before calling a provider, deduplicate operations, settle actual usage once and hold uncertain charges for reconciliation. Keep runner, storage and network costs separate. Limit model work to ten findings per run by default, with bounded turns and time. Partition caches by installation, repository, input digest, model, prompt version and policy. Never cache raw credentials. No budget means deterministic work continues.

**Acceptance.** Exercise at least two independent goal families with different source layouts, denied edits, refusal, malformed replies, fallback, independent reviewer disagreement, stale tests, exhausted budget, concurrent reservations and retries. No generated output grants a write.

## 7. Measure compatibility and resource costs

Every PR includes a Compute & Storage Impact Diff. Report baseline, candidate and delta with units, workload, runtime, sample count and uncertainty. Distinguish operation measurements from cold builds and estimates. Inspect encoded signatures, key sizes, tokens, header limits, database widths, serialization boundaries, memory and storage. Unknown costs remain unknown. Missing required measurements and exceeded limits hold promotion.

Use synthetic inputs and established library APIs only. Measure actual operations in isolation. For migrations, benchmark transitional paths too. Introduce new readers first, require all signatures specified by a new format, isolate legacy verification by explicit version and never retry a failed new record through a legacy path. Stage issuance behind a flag, check peer support and retain rollback readers until removal criteria hold.

**Acceptance.** Exercise compatible legacy and new artifacts, invalid inputs, downgrade rejection, size boundaries, missing samples, latency variance, bad units and configured limits. Compare both backends on the same fixture. No production keys or request data enter workers.

## 8. Keep unpublished findings private

Classify visibility before any public output. A public advisory permits public maintenance only for the documented scope. Unknown visibility or novelty defaults to private. On private repositories, investigation drafts require authorization. For a public repository with a new finding, use only an explicitly authorized private mirror with a separate job, credential, artifact store and access policy. Without it hold the work silently outside public artifacts. Never publish a suspicion in a public draft.

Produce a private mirror PR, a draft advisory for maintainers and a redacted upstream report for human delivery. Do not send reports or disclose findings automatically. Remove sensitive data from check summaries, logs, branch names, issue titles, metrics and shared caches. Recheck access before every delivery.

**Acceptance.** Test public, private, missing, revoked and misbound mirrors. Canary private strings must be absent from all public outputs including errors and counts that would disclose the finding.

## 9. Prepare releases after merge

Keep the existing pre-merge release queue, evidence freshness and overlap sequencing. On verified merge of an urgent core repair, bind preparation to repository, original bot PR, validated head, merge commit and current default branch. Respect repository version conventions. Prepare a separate version and changelog PR, compatibility and migration notes, rollback instructions and a draft advisory with affected and fixed versions. Hold ambiguous version or disclosure decisions. Replays must converge on one preparation. A human publishes and triggers downstream advisory review.

**Acceptance.** Test forged events, changed heads, non-merge closure, duplicates, stale validation, overlapping files, incompatible changes, unknown version schemes and private output. No automatic tag, release, disclosure or deployment.

## 10. Operate across installations

Give each owner a view of authorized repositories with commit, freshness, coverage, algorithms, open actions, held reasons, spending and adoption health. No cross-installation data sharing. Aggregate by installation only unless each owner explicitly grants further access. Provide encrypted storage, audit trails, revocation, retention limits, backup and restore checks, deletion on uninstall and a kill switch. Report time to advisory review, gate outcomes, model cost, duplicate rate and maintenance backlog without leaking private details.

**Acceptance.** Exercise cross-tenant denial, stale scans, revoked grants, interrupted work and recovery. Three independent owners must complete onboarding from the guide before broad rollout.

## Verification and rollout

For each feature, run focused tests, then the full race suite, formatting and static checks. Keep fixtures local and synthetic. Run the pinned container integration suite and GitHub sandbox before enabling writes. Archive redacted evidence for each exit criterion. Distinguish tests with fake providers from live executions. Require deterministic golden plans, zero duplicate PRs on replay, zero private details in public output and at least 80% first-pass validation on supported application-level fixture repairs.

Ship read-only inventory first. Enable ordinary repairs only after owner controls and validation work. Enable core and private paths independently after their negative tests pass. A failed rollout disables the relevant writes, retains inventory where safe and reconciles outstanding drafts. Never revert a registry by lowering its generation.
