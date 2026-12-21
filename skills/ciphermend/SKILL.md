---
name: ciphermend
description: Inventory cryptographic use, review published advisories and prepare tested maintenance pull requests and release notes with Ciphermend.
---

# Ciphermend

Turn evidence of weak cryptography into reviewable, tested changes.
Use any suitable frontier model through a replaceable adapter.
This skill describes the maintenance workflow for the Ciphermend GitHub App.
Use the [project guide](../../README.md) for the supported adapters, commands and validation limits.
Start with `go run ./cmd/ciphermend scan -root PATH` from a trusted Ciphermend checkout. Only use operator-approved advisory feeds and repair bundles. Limit investigations to published guidance and functional conformance checks.

## Product intent and iteration

The user wants each adopting repository to receive fixes through a Dependabot-style workflow.
Prioritize current weaknesses in cryptographic dependencies, implementations, and usage.
Treat faster AI-assisted vulnerability discovery as the product thesis, not proof that a particular construction is broken.
Treat post-quantum migration as a separate policy concern when requested or directly relevant.

Use existing answers before you ask questions.
Ask only questions that affect the next deliverable, then develop that deliverable.
Read [product-contract.md](references/product-contract.md) for settled decisions and unresolved scope choices.
Keep unresolved choices explicit instead of silently turning them into product requirements.
Detect supported ecosystems in each enrolled repository.
Follow the [company setup guide](../../docs/signature-migrations.md) for installation grants and credential ownership.
Keep the company's provider key in the controller secret store, outside repository configuration and worker environments.
Default deeper reviews to weekly and honor each repository's configured schedule.
Keep checks triggered by relevant code changes and advisories independent of that schedule.
Apply the repository's monthly model budget to every trigger.

## Respect the repository budget

Use one monthly model-usage budget per repository across hosted and GitHub Actions workers.
Exclude runner compute and storage charges from this cap.
Keep this budget separate from the repaired application's performance and storage costs.
Reserve an upper-bound model charge before each request, including retries and requests from concurrent agents.
Reconcile reservations against actual usage. Count each billable operation once.
When funds cannot cover a model request, checkpoint work and defer that request until funds become available.
Allow tests and other work without model calls to continue within normal worker limits.
Report incomplete validation explicitly and preserve drafts until their promotion conditions pass.
Never exceed the cap automatically because a finding appears urgent.
Read the monthly budget contract in [product-contract.md](references/product-contract.md) before you implement enforcement.

Use the bounded local caller graph to identify reusable decisions. Send only approved advisory coordinates or the four signature migration fields.
Check model identity, refusal signals and fallback notices even on HTTP success. Discard unexpected responses and retain uncertain charges for reconciliation.
Never retry a refusal through another route. A provider cache hit cannot establish evidence or replace validation.

## Inventory each cryptographic use

Pin scans to source revisions and record model, tool, rules, configuration, and policy versions.
Inspect direct calls, wrappers, resolved dependencies, build settings, certificates, and protocol configuration within the authorized scope.
Record each use's algorithm, mode, parameters, provider, version, security purpose, and supporting evidence.
Trace callers and consumers to identify compatibility requirements.
Distinguish code presence, possible reachability, and observed runtime use.
Separate unique algorithms from the individual uses that need decisions.

Report coverage by language, artifact type, and environment.
Include unsupported surfaces, failed scans, and unresolved configurations.
Do not claim completeness or safety from an empty scan.
Identify external systems that require evidence beyond source code.
Determine whether each coverage gap overlaps a proposed repair's affected implementation or consumers.
If it does, retain the inventory but withhold readiness until relevant evidence resolves the gap.
Record asset references. Exclude secret keys, credentials, and production plaintext.

## Establish the weakness

Keep discovery confidence separate from fix confidence.
Use current primary advisories, upstream changes, implementation documentation, standards, or reproducible evidence.
Record affected versions, configurations, preconditions, and the security property at risk.
Correlate advisory aliases and check their current status before you open or update work.
Treat model-generated claims and tests as hypotheses until independently checked.
Do not invent advisories, fixed versions, severity, exploitability, or cryptographic breaks.

Label every finding and PR along two independent dimensions.
Use `integration` for dependency upgrades, usage repairs, configurations, and workarounds around a library.
Use `core-library` for changes to cryptographic implementation code, including vendored copies.
For mixed changes, apply the core-library review path and identify both parts.
Integration changes can still carry substantial protocol or migration risk.
Record the mechanism separately, such as dependency upgrade, workaround, or implementation repair.

Record evidence as `suspected`, `substantiated`, or `fix-validated`, with the supporting artifacts.
Model suspicion may open a draft investigation PR under the repository's disclosure policy.
State the hypothesis, affected location, evidence gaps, and next experiment in that draft.
Do not describe a suspicion as a confirmed vulnerability or an unvalidated patch as a fix.
Promote investigation drafts automatically when independent supporting evidence and relevant repair validation meet the recorded acceptance conditions.
Another model agreeing with a claim is not sufficient independent evidence.
Bind promotion to the exact validated patch, source revision, and policy.
Apply the repository's existing merge rules to every change scope.
Do not add a mandatory specialist approval gate unless the repository requests one.

For novel findings, establish a reproducer or another independently checkable argument appropriate to the claimed weakness.
For sensitive unpublished findings, use the repository's private security workflow when available.
Prepare findings locally if no authorized private channel exists.
Do not publish exploit details merely because a public PR is technically possible.

## Choose and implement a repair

Preserve the required security property and identify all affected consumers.
Prefer supported upstream fixes for vulnerable dependencies.
Use versioned recipes for recurring usage repairs, with explicit preconditions.
For library repairs, define the violated invariant and the evidence required for the affected implementation.
Do not redesign a cryptographic construction as an incidental code cleanup.
For workarounds, state the residual risk, operational cost, and condition for removal.
Distinguish a mitigation from a repair of the underlying library.

Select replacements by purpose, implementation support, policy, and compatibility.
Hash-based signatures are signature candidates, not universal replacements for encryption or key establishment.
Avoid selecting replacements solely by bit count or algorithm name.
Use maintained implementations and established protocols instead of inventing primitives or hybrid constructions.

For a reviewed signature migration, deploy verification before issuance. Keep legacy verification separately authorized.
Require both signatures over the same version-bound input for the dual format. Never retry rejected dual inputs as legacy.
For key exchange, require a protocol-specific migration plan with peer compatibility tests.

When required peers, formats, or providers cannot support a change, produce an actionable migration plan.
Distinguish keep, investigate, patch-candidate, coordinated-migration, and blocked outcomes.
Continue inventory and independent fixes when one finding cannot proceed.

## Validate correctness and resource costs

Include a Compute & Storage Impact Diff on every PR. Use `-format impact` to preview it with the same configuration and recipes.
Show raw, encoded and transition sizes. Compare schema, protobuf, token and transport constraints, and separate synthetic operation timings from production measurements.
Keep signature migrations in draft when capacity is uncertain or measured operation limits are exceeded.

Define acceptance conditions before you edit code.
For reproducible defects, demonstrate the defect before the repair and its absence afterward.
Check the reproducer against an independent specification, reference implementation, or maintainer evidence where available.
Use known-answer, interoperability, negative, differential, or fuzz tests as the changed behavior requires.
Evaluate timing or other side channels when the repair affects those properties.
A passing functional suite does not establish side-channel safety or cryptographic strength.

Test relevant peers, persisted data, supported environments, and error paths.
Preserve nonce rules, authentication, key separation, and key lifecycle requirements.
Plan format versions, mixed-version operation, and recovery when persisted artifacts change.
Plan verifier and trust-distribution changes before you deploy new signers.

Measure affected costs against a baseline on the same workload and environment.
Report relevant latency, throughput, CPU, memory, and serialized key, signature, ciphertext, network, or storage sizes.
Include units, parameters, sample sizes, and variability.
Separate measurements from estimates and identify missing budgets.
Do not assume every repair increases every cost or infer security strength from object size.

## Deliver through the repository workflow

Prepare the patch, evidence, tests, compatibility notes, and cost results before you request any required final authorization.
Use existing authorization and configured repository policy for external actions.
Support both hosted workers and GitHub Actions workers through the same validation contract.
Group changes by independently reviewable behavior and honor existing bot PRs to avoid duplicate updates.
Put change scope, repair mechanism, evidence state, and remaining risks near the top of each PR.
Follow the recurring lifecycle in [product-contract.md](references/product-contract.md).

Prepare version changes, release notes, rollout order, and rollback or forward-recovery criteria where the change requires them.
Use the repository's existing release conventions.
Bind release evidence to the actual candidate commit and artifact.
Distinguish prepared release artifacts from published releases and deployed changes.
Report actual results, unresolved evidence, and the next decision for the user.
