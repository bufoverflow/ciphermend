# Connect Ciphermend to GitHub.com

For per-repository onboarding without running a service, [install Ciphermend PRs on Actions](quickstart.md). This guide covers the persistent GitHub App.

Start with one test repository that contains no sensitive data. Keep `publish` off until you verify the first review and audit the repository’s CI.
The App reads a full source snapshot. A scope exclusion affects the scan. The validator still receives the full snapshot.
With `publish: false`, the controller can still run validation, dispatch Actions and contact configured services.

## 1. Register the App

1. [Register a GitHub App](https://docs.github.com/en/apps/creating-github-apps/registering-a-github-app/registering-a-github-app) under the account that operates the controller. Use **Ciphermend** as the App name if available. The controller uses the registered App's bot identity.
2. Set the webhook URL to `https://controller.example.org/v1/github/webhooks`. Replace the example host with your HTTPS endpoint.
3. Generate a random webhook secret of at least 24 bytes. Set the same value in `CIPHERMEND_WEBHOOK_SECRET` on the controller.
4. Record the numeric App ID in `app_id`. [Generate a private key](https://docs.github.com/en/apps/creating-github-apps/authenticating-with-a-github-app/managing-private-keys-for-github-apps) for the App.
5. Mount the RSA PEM file where only the controller can read it. Pass its path through `-key-file`.

Keep the App key, webhook secret and controller database outside all checkouts and runners.
Keep TLS verification on. Configure the reverse proxy to preserve the request body and the GitHub headers.
The controller [verifies the signature](https://docs.github.com/en/webhooks/using-webhooks/validating-webhook-deliveries) on the original bytes before it parses JSON.

### Repository permissions

Choose the minimum [GitHub App permissions](https://docs.github.com/en/rest/authentication/permissions-required-for-github-apps) for the enabled features.

| Permission | Level | Purpose |
| --- | --- | --- |
| Metadata | Read | Check the repository ID, full name and default branch. |
| Contents | Read | Fetch source for a pilot with publication off. |
| Contents | Read and write | Replace the read grant when the App publishes branches. |
| Pull requests | Read and write | Create and maintain PRs, add scope labels and change draft status. |
| Checks | Read and write | Report reviews and validation results. |
| Actions | Read and write | Dispatch the caller for the Actions backend only. |
| Dependabot alerts | Read, optional | Receive repository alert events. |
| Repository security advisories | Read, optional | Receive repository advisory events. |

For a pilot without publication, omit Checks and Pull requests write access.
Use Pull requests read access if you subscribe to PR events during the pilot.
Leave Workflows, Secrets, Administration, Deployments and branch protection bypass off.
The controller requests [installation tokens](https://docs.github.com/en/rest/apps/apps#create-an-installation-access-token-for-an-app) for one numeric repository ID and the permissions for each operation.

### Webhook events

Select the events that correspond to your permissions. GitHub documents their names and payloads in the [webhook reference](https://docs.github.com/en/webhooks/webhook-events-and-payloads).

| Event | Controller behavior |
| --- | --- |
| `installation`, `installation_repositories` | GitHub sends these automatically. The controller handles suspension, removal and changes to repository access. |
| `repository` | Deletion, archive, rename or transfer disables the grant. Review the installation and repository identity before you resume. |
| `push` | A push to the default branch queues a review. |
| `pull_request` | Closure, reopening or a human update to a managed branch queues reconciliation. |
| `security_advisory` | A global advisory can queue every enrolled repository with advisory reviews on. |
| `dependabot_alert`, `repository_advisory` | Optional repository events queue an advisory review for the affected grant. |

Advisory events trigger a fresh scan. Configure the advisory source separately. A remote OSV query can disclose module names and versions.
For restricted code, review these transfers before enrollment. Use an approved local catalog if necessary.

## 2. Enroll one repository

1. [Install the App](https://docs.github.com/en/apps/using-github-apps/installing-your-own-github-app) on the selected repository.
2. Copy the [controller example](examples/controller.json) to a private settings file. Set `app_id` to the numeric App ID.
3. Replace the example grant under `repositories` with the values from the installation delivery. Use the field map below.
4. Set the environment variable named in `api_token_env` to a unique random value of at least 24 bytes.
5. Merge the [repository configuration](examples/ciphermend.yml) at `.github/ciphermend.yml` on the default branch. Match the grant’s profile and backend. Keep `budget.monthly_usd` within the authorized ceiling.

| Grant field | Value |
| --- | --- |
| `installation_id` | Numeric `installation.id` |
| `id` | Numeric ID of the selected repository |
| `name` | The repository’s `full_name` in `owner/repository` form |
| `api_token_env` | Name of the variable that holds the controller API token for this repository |

The example grant enables hosted validation and disables publication.
For an offline pilot, set `model.profile` to `offline` and `budget.monthly_usd` to `'0.00'` in the repository configuration. For paid reviews, follow the [company onboarding guide](signature-migrations.md) and protect the controller's persistent ledger.
The example still queries `api.osv.dev`. To use a local catalog, replace `osv_url` with `catalog_file`.

The bearer token grants access to the repository report, review requests and suppressions. Keep it separate from GitHub credentials.

Use the same pinned image per language on both backends. For hosted validation, preload each configured image on the worker host.
For [Python](model.md#repository-specific-python-source-edits), set `python_image` to the reviewed CPython 3.13 image digest. [Inventory](python-inventory.md) uses a trusted host interpreter and never imports the target repository.

For [JavaScript](javascript.md) and [TypeScript including TSX](typescript.md), set `js_image` and supply reviewed npm metadata in `npm_catalog_file` for dependency repairs. Typed projects require an image with the TypeScript compiler and esbuild.
The Docker engine must enforce cgroup v2 limits of two CPUs, 2 GiB of memory and 256 processes.
The validator runs offline. Supply the approved Go dependency graphs in `/opt/proxy` inside the Go image.
The [example build](examples/build-proxy.sh) covers a small fixture. The stock Go image lacks the project’s dependency cache.
If you only use hosted validation, skip to step 4.

## 3. Install the Actions caller if needed

The operator supplies one reusable workflow for all enrolled Actions repositories. Each adopting repository supplies its own caller.
Protect both default branches and review changes to either workflow.

1. Set `public_url` to the HTTPS origin of the controller, with no path or trailing slash.
2. Set `CIPHERMEND_URL` to that origin in the [reusable workflow](../.github/workflows/worker.yml).
3. Set `CIPHERMEND_IMAGE` for Go and `CIPHERMEND_JS_IMAGE` for JavaScript and TypeScript to match the controller’s `image` and `js_image` fields. For Python set `CIPHERMEND_PYTHON_IMAGE` to match `python_image` and forward the boolean `python` input from the [caller workflow](examples/worker.yml). Allow the runner to pull the required images.
4. Commit the reviewed workflow and the supervisor source together in the operator repository. Record the full 40-character commit SHA.
5. Set `workflow_ref` to `OWNER/REPO/.github/workflows/worker.yml@SHA` with the actual owner, repository and SHA.
6. Copy the [caller](examples/worker.yml) to `.github/workflows/ciphermend.yml` in the adopting repository. Replace the entire `uses` value with that exact `workflow_ref`.
7. Keep `id-token: write` for the caller and reusable workflow. Merge the caller on the default branch.
8. Enable `allow_actions` on the grant. Set `execution.backend` to `github-actions` in the repository configuration.

The reusable workflow builds its supervisor from [its own commit](https://docs.github.com/en/actions/reference/workflows-and-actions/contexts#example-usage-of-job-context-workflow-identity).
Use an operator repository with public read access when possible.
The visibility of the **operator repository** determines whether the fetch needs a token.

For a private operator repository, complete these steps before you merge the caller.

1. Allow the caller under [GitHub’s workflow access rules](https://docs.github.com/en/actions/reference/workflows-and-actions/reusing-workflow-configurations).
2. Grant access only to repositories whose maintainers you trust with the operator source.
3. Create a [fine-grained token](https://docs.github.com/en/authentication/keeping-your-account-and-data-secure/managing-your-personal-access-tokens) with Contents read access only to the operator repository.
4. Store it as the [Actions secret](https://docs.github.com/en/actions/how-tos/write-workflows/choose-what-workflows-do/use-secrets) `OPERATOR_READ_TOKEN` in the caller repository.
5. Uncomment the two `secrets` lines in the caller example. Pass only this secret. Do not use `secrets: inherit`.

The reusable workflow exposes this token only to its Git fetch step.
Anyone who can change the caller workflow could use that credential to read the operator repository.

The controller calls [workflow dispatch](https://docs.github.com/en/rest/actions/workflows#create-a-workflow-dispatch-event) on the default branch with an opaque `job_id`. JavaScript and TypeScript jobs also set the boolean input `javascript` to preload the correct image. The authenticated job specifies whether compiler evidence is required. Update both workflows and pin their new revision when enabling this feature.
The pinned REST version `2026-03-10` must return HTTP 200 and `workflow_run_id`.
The controller checks the [OIDC identity](https://docs.github.com/en/actions/reference/security/oidc) against that run, the repository, both workflows and the exact source commit.
It accepts the first attempt on a GitHub-hosted runner. A manual dispatch or rerun cannot claim the job.
The verifier expects GitHub’s default branch subject. Custom OIDC subjects can cause `identity_rejected`.
The reusable job has a 22-minute limit. The controller waits up to 25 minutes for its result.

Expose these routes to the runner through HTTPS. Keep bearer tokens and request bodies out of proxy logs.

| Method and route | Function |
| --- | --- |
| `POST /v1/worker-sessions/exchange` | Exchange the GitHub identity for a single job token. |
| `GET /v1/jobs/{job}/source` | Download the controller snapshot with the job token. |
| `POST /v1/jobs/{job}/results` | Return one result for that job. |

## 4. Verify the pilot

1. Start the controller with your settings file. Startup queues a review for each active grant.
2. Check `GET /v1/repositories/{id}/status` with the grant’s bearer token. Compare `repository.source_sha` with the default branch commit.
3. Inspect coverage and failures. If you use Actions, test a known candidate that requires validation.
4. Check the App’s recent webhook deliveries. A valid delivery returns HTTP 202. [Redeliver failed requests](https://docs.github.com/en/webhooks/testing-and-troubleshooting-webhooks/redelivering-webhooks) after you fix the cause.

The controller accepts webhook bodies up to 10 MiB. HTTP 401 indicates a signature problem.
HTTP 409 means the same delivery ID carried a different event type or payload.
Repeated identical deliveries with the same ID do not queue duplicate work.

## 5. Audit CI before you enable publication

**Warning** — The App pushes branches into the repository itself. [App tokens can trigger workflows](https://docs.github.com/en/actions/how-tos/write-workflows/choose-when-workflows-run/trigger-a-workflow) before a maintainer reviews the changes.

- Audit both `push` and `pull_request` workflows. Treat candidate code and dependencies as untrusted, even in draft PRs.
- Keep sensitive findings out of public proposals. A draft exposes the branch and its diff to everyone with repository access.
- Give ordinary test jobs only the permissions they need. Keep credentials, privileged runners and deployment environments out of these jobs.
- Keep privileged `pull_request_target` and `workflow_run` jobs separate from untrusted code and artifacts. Follow [GitHub’s secure use guidance](https://docs.github.com/en/actions/reference/security/secure-use).
- Keep deployment and release workflows on trusted refs. Pin actions and [reusable workflows](https://docs.github.com/en/actions/how-tos/reuse-automations/reuse-workflows) to full commit SHAs.

After the audit, grant the publication permissions and set `publish` to `true`. Restart the controller.
To pause new PRs while the App maintains existing work, set `pull_requests.open_limit` to zero. The default limit counts five open App PRs, including drafts.

### What maintainers will see

The App opens drafts from `ciphermend/<digest>`. The title and label identify `integration` or `core-library` repairs.
Write maintainer notes outside the marked section. The App replaces that section with current evidence and release notes.
The App recognizes matching Dependabot or Renovate Go upgrades and identical npm lockfile updates. It leaves their branches and PRs untouched.

The App uses [conditional ref updates](https://docs.github.com/en/graphql/reference/git#updaterefs) to replace only the recorded branch head.
A human commit stops automatic replacement. Close an unmerged App PR to dismiss that repair target. Reopen it to resume review.

`Ciphermend` reports the overall review. `Ciphermend / validation` applies to the candidate SHA.
The App checks the head before and after promotion. If it detects a race, it attempts to restore draft status and cancel the check.
A merge can still win that race. The App leaves the repository’s merge rules unchanged.

The controller does not validate [merge groups](https://docs.github.com/en/actions/reference/workflows-and-actions/events-that-trigger-workflows#merge_group).
Keep merge queue checks in CI that tests the actual group SHA. The App never merges, tags, publishes or deploys a release.

## Current limits

| Stage | Supported input |
| --- | --- |
| GitHub source | Up to 20,000 Git tree entries, 16 MiB per file, 64 MiB compressed and 256 MiB expanded. Links, submodules or archive content that differs from Git stop the review. |
| Repository configuration | One YAML document up to 64 KiB. |
| Validation | Linux amd64, one root Go module with cgo off or one [JavaScript](javascript.md) or [TypeScript](typescript.md) project. Up to 20,000 files, 8 MiB each and 64 MiB total. See [worker limits](../internal/worker/README.md) for excluded layouts. |
| Publication | Up to 20 UTF-8 file additions or replacements and 4 MiB total. Repair PRs also have an 800-line limit based on the changed span of each file. The publisher rejects deletions and changes under `.github`. |

### Independent verification for core repairs

Core repairs stay in draft until ordinary validation and independent checks pass. The local CLI can run functional checks. Only the controller can promote. An operator may configure two optional fields on a repository grant.

- `core_verifier_key` holds the trusted verifier's standard base64 Ed25519 public key.
- `core_evidence_file` names a controller-local JSON array of signed reports. Keep this file and the signing service outside the checkout. Replace the file atomically and request a fresh review. The controller reads it on each review. Missing or invalid evidence holds the change.

Read `core_gates.subject` from the authenticated repository status. The verifier independently checks the exact source, repair key, candidate file digest, runtime image, profile and policy. It must reproduce the candidate and review it separately from generation. It must run known-answer checks, applicable negative vectors and differential tests and complete constant-time and independent patch reviews. A pass for negative vectors requires an applicability check. Do not sign a result on the strength of the controller's ordinary tests.

Use the [Go evidence contract](../internal/gates) to construct an attestation with that subject, UTC issue and expiry times at most seven days apart, and the five check statuses. Sign `Attestation.SigningBytes()` with the verifier's private key and serialize a JSON array of `Entry` values. Use `pass`, `fail` or `not-run` for each check. Maximum 256 entries and 1 MiB per file. The controller never needs the private key. A key change invalidates earlier reviews. Expired reviews trigger reconciliation. The authenticated release queue also checks validity on read.

The publisher limits each proposal to 20 files and 4 MiB total content and blocks common CI, build and ownership paths. Branch rules still apply to all PRs.

### Maintainer commands

Subscribe to issue comment creation events for PR commands. Ciphermend checks the webhook signature, installation, repository, sender, current write access, bot ownership, managed section and exact branch head. The only accepted input is one command on its own line.

| Comment | Effect |
| --- | --- |
| `@ciphermend review` | Recheck the current default branch and validation evidence. |
| `@ciphermend rebase` | Regenerate against the current default branch and respect any human edits. |
| `@ciphermend recreate` | Request review and reopen only an unchanged bot-owned closed draft whose branch still exists. |
| `@ciphermend ignore` | Persist suppression of every finding covered by this PR. |
| `@ciphermend unignore` | Clear the PR's stored suppressions. Configuration rules still apply. |

Edited comments, bots, commands from readers and unrelated issues have no effect. A repeated comment ID has no second effect. Obsolete drafts are closed after a complete review with a matching head. Ciphermend keeps the branch. The publication guard counts the changed span after trimming shared leading and trailing lines, including deletions. Distant edits can exceed the conservative 800-line limit. The guard rejects common private-key and credential markers. Use repository secret scanning for broader coverage.

### Operation budgets

Apply these optional per-operation settings separately from relative build limits and the monthly model budget. Values below illustrate a policy for a measured project. Calibrate them against the target worker before enabling promotion.

```yaml
validation:
  limits:
    operation_latency_us: 20000
    operation_cpu_us: 25000
    require_operations: true
```

A positive ceiling is inclusive and requires complete measurements. Zero removes that ceiling. With `require_operations` enabled, a repair without a supported benchmark stays in draft even when no ceiling is set. Values above 60,000,000 microseconds are invalid. Each candidate workload and transitional path must pass independently. The comparison uses the median batch cost per operation and rounds up to whole microseconds. Generic build timings cannot satisfy these limits. The [impact scanner](impact.md) checks storage constraints separately.

The Go generated tag fixture measures 1 KiB synthetic messages and reports encoded and binary output sizes. JavaScript digest measurements cover both small and large byte views. The signature profile measures legacy, replacement and dual operations. All measurements describe the worker and benchmark workload. Calibrate deployment capacity separately.

### Disclosure

[Configure private investigations and mirror pairing](disclosure.md) before handling unpublished issues. Public repairs require substantiated public evidence. A private recipe requires an explicit private grant, a confirmed private destination and hosted validation. A model suggestion alone never authorizes public disclosure.

### Opt-in post-merge preparation

For an enrolled library with a compatible versioning convention, set `prepare_releases: true` and an operator-reviewed `release_severity` of `low`, `medium`, `high` or `critical` on its grant. The severity applies to every eligible release in that grant. Enable this only when the same value is appropriate. Provide repository advisory write permission and leave draft creation enabled.

An urgent, ready core repair must have unexpired independent approval. When the next default branch review sees a new head, the controller verifies the exact merged bot PR, branch, source commit, tested tree and file contents. A webhook alone grants no authority. The merge or squash must still be the tip, with the validated base as first parent. A different merge shape, unrelated subsequent commit, ambiguous response, expired approval or changed policy cannot trigger a release.

The supported convention is one `major.minor.patch` line (optional `v`) in root `VERSION` and a root `CHANGELOG.md` beginning with `# Changelog`. Current plain version headings and one-line compatibility and recovery notes are required when present. Only opt in for patch-compatible repairs. The controller prepares a separate draft PR incrementing the patch version, prepends the migration and rollback note and requests a draft advisory. It never tags or publishes. Review the proposed patch increment, affected version range, fixed version and severity before publication. Other release conventions require manual preparation.

Read `prepared_releases` on the authenticated repository status for the merge SHA, repair and release PRs, advisory identifier and hold reason. Check the target if an advisory remains pending after an uncertain write. Retrying uses the same release identity. A later default-branch change requires manual reconciliation.

## Operate an installation

### Start with one owner

1. Choose a synthetic repository, copy the [owner configuration](examples/ciphermend-updates.yml), check the directories and run `ciphermend doctor -root .`. For inventory alone, follow the [standalone workflow](native-inventory.md). For repair automation, follow steps 1–4 above with the offline profile and publication disabled.
2. Before starting a fresh controller, configure [encrypted storage and recovery](state-encryption.md). Give each repository its own random API token. Keep the provider key, App key, state key and webhook secret separate.
3. For an installation reader, add `"portfolios": [{"installation_id": 67890, "api_token_env": "COMPANY_INVENTORY_KEY"}]` to the settings. Supply a new random secret of at least 24 bytes in that environment variable. Require TLS on every route. This credential can read only `GET /v1/installations/67890/inventory`.
4. Verify a scheduled scan, a default branch change and a repeat review. Compare the reported commit to GitHub, inspect exclusions and confirm a different installation's token gets HTTP 403. Inspect the repository budget with its own token. An offline run should consume no model budget.
5. Complete the CI audit before enabling a single ordinary repair. Confirm a second review updates the same PR, the baseline regression fails, the candidate passes and a fresh worker check binds to the PR head. Test revocation, recovery and a paused restart. Introduce paid requests, core evidence, private handling and release preparation separately. Keep operator approvals and redacted observations for each pilot.

### Interpret the reports

The installation response includes scan status, age, adoption health, backlog, known open actions, fixed categories of holds and gate outcomes. The ready ratio uses current backlog as the denominator. Stale scans have no current action counts. Private destinations, unpublished investigations and mirror work never contribute to public action counts. A zero cannot establish that private work is complete.

The UTC month covers model spending and reservations for enabled, enrolled, non-mirror repositories, including stale scans. Values are integer nanodollars. Disabled repositories disappear from spend totals. This view cannot replace provider invoices.

Use the repository token for `GET /v1/repositories/{id}/audit`. The log contains up to 256 review summaries from the last 90 days. Older rows are hidden on reads and pruned on the next write. Counts are snapshots, so adding ready counts across rows overcounts long-lived PRs. Only aggregate timing and replay data from that same window contribute to the following installation metrics.

| Metric | Interpretation |
| --- | --- |
| `mean_public_advisory_review_seconds` | Time from receipt of the oldest coalesced GitHub security advisory webhook to a completed review, including queue and retry delays. Concurrent arrivals go to the next review. This excludes private notices and time before webhook delivery. |
| `possible_duplicate_rate` | Fraction of repeated public bot deliveries where an open PR number changed for the same repair key, source revision, policy and repair basis. Inspect GitHub before concluding a duplicate exists. Closed, private, recreated and externally managed work is excluded. |

Both rates are null without observations. Check `public_advisory_samples` and `public_pr_replays` first. The audit contains no paths, PR identifiers, operator text or raw model responses.

### Pause and recover

Set top-level `"paused": true` in the operator settings and restart the controller. The scheduler stays stopped, commands in new comments are ignored and old jobs lose authorization. Reads and event ingestion remain available, including uninstall and revocation. Review requests may queue. Separately disable standalone workflows or revoke the App installation for emergency containment. A pause cannot undo a completed external write.

Stop the service before taking or restoring a snapshot. Follow the [backup checks](state-encryption.md), restart paused, compare the latest commit, approval state, spending and pending charges with independent records, then resume by clearing the flag and restarting. Confirm the new review finishes before accepting evidence.

On a signed removal the controller disables access, clears repository state and audit rows, and purges stored model answers. It keeps minimal identity and deduplication records, including accounting and unresolved reservations so a reinstall cannot spend twice. An in-flight response can settle a charge without restoring its content. A repository with a retained ledger cannot be assigned to a different installation in the same database. Reconcile the old owner's charges separately and isolate the new owner's deployment. Deleting a local settings entry alone does not send a removal event. Apply your own storage retention policy to free pages and previous backups.
