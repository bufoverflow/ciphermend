# Ciphermend v2 research preview

This source release is for evaluation. Start with the [local example](../README.md#try-the-preview) or [scheduled inventory](native-inventory.md). The GitHub App requires an operator. Keep repair publication disabled during initial evaluation. A production advisory registry, hosted controller, model weights and deployment credentials are outside this distribution.

The [specification](ciphermend-v2.md) defines the target. This table maps the ten feature commits to working paths and the evidence still needed for deployment. Reproduce local checks with `go mod verify` and `make fmt-check vet test-race`. See [worker setup](../internal/worker/README.md) for the additional image-dependent integration tests.

| Feature | Implemented and tested | Boundary or remaining evidence |
| --- | --- | --- |
| 1. Promotion | [Independent core attestation](github.md#independent-verification-for-core-repairs), expiry, subject binding and withdrawal | A trusted verifier must run the checks and sign evidence. Ciphermend cannot establish their quality from a signature. |
| 2. Registry | [Signed releases](registry.md), expiry, generation checks and persisted rollback protection | Operators supply the registry, signing process and trust roots. No production recommendation feed ships here. |
| 3. Inventory | [80 suffixes](portable-coverage.md), [Python import analysis](python-inventory.md), [eight manifest ecosystems](manifest-coverage.md), in-process reuse, stable occurrence IDs, CycloneDX and public SARIF export | Lexical hints require confirmation. Validate representative recall, false positives and full downstream schema interoperability before making coverage claims. |
| 4. Policy | [Registry decisions](../internal/migration), deadlines, constraints, evidence and source-bound proposals | Unsupported migrations remain recommendations. Automatic changes need a matching supported repair. |
| 5. GitHub workflow | [Native inventory](native-inventory.md), dashboard, optional alerts, [owner controls](updates.md), command authorization and PR reconciliation | Standalone Actions runs inventory. Paid reviews and repair writes need a controller. Groups label individual plans. Local doctor checks need live permission and worker checks alongside them. |
| 6. Generation | Local source edits for [Go](model.md#repository-specific-go-source-edits), [JavaScript](model.md#repository-specific-javascript-source-edits), [TypeScript and TSX](model.md#repository-specific-typescript-and-tsx-source-edits) and [Python](model.md#repository-specific-python-source-edits), typed goals, separately metered contract review and regression tests | Controlled generation covers those contracts. Validate the actual provider model, route, billing caps and refusal handling in a pilot. |
| 7. Cost and compatibility | [Impact checks](impact.md), operation benchmarks, storage bounds and [versioned verification](signature-migrations.md) | Synthetic workloads cannot predict production latency. Compare both validator backends on the selected project. Unknown costs stay unknown. |
| 8. Disclosure | [Private destinations](disclosure.md), access checks, redaction, draft advisories and holds | Operators must provision and synchronize authorized mirrors. Confirm permissions and visibility using an isolated private fixture. |
| 9. Releases | [Verified post-merge preparation](github.md#opt-in-post-merge-preparation), changelog and version PR, advisory drafts | Opt-in urgent core repairs with a supported root VERSION and CHANGELOG.md convention only. A human handles publication. |
| 10. Operations | [Installation metrics, isolation, bounded audit, pause and revocation](github.md#operate-an-installation), [encrypted storage and backup verification](state-encryption.md) | Single-writer storage. Value encryption is opt-in on a new file. Rehearse a restore and reconcile external state before enabling writes. |

## Rollout evidence

Use three consenting owners in separate installations. Have each owner follow the [onboarding guide](github.md#start-with-one-owner) without assistance. Record scheduled inventory coverage and gaps, first-pass validations divided by supported attempted application repairs, repeats with duplicate PRs, and public output checks using synthetic private canaries. Require the thresholds in the [release criteria](ciphermend-v2.md#verification-and-rollout). Keep unsupported cases and skipped tests visible.

Mock GitHub responses, synthetic fixtures, simulated provider receipts and local storage checks cover failure paths. They cannot establish live onboarding, a real model invoice, production data quality, a working private mirror, or a successful deployment. Keep writes disabled wherever required evidence is missing.
