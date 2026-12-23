# Install Ciphermend PRs on GitHub.com

Use this research preview in a test repository first. A maintainer installs two files and supplies the secrets for that repository. A scheduled GitHub-hosted job scans the default branch, validates supported changes in offline containers and maintains PRs as `github-actions[bot]`. No server, webhook or App private key is needed.

## 1. Generate the files

Use Go 1.25 or later and an authenticated [GitHub CLI](https://cli.github.com/) from the target checkout. Review the Ciphermend commit before trusting it with credentials. This example selects the current main commit, prints its URL and pins the installer and workflow to that same commit. For a company rollout, distribute one reviewed SHA to all maintainers.

```sh
REV=$(gh api repos/bufoverflow/ciphermend/commits/main --jq .sha)
echo "https://github.com/bufoverflow/ciphermend/commit/$REV"
```

For OpenAI with a $5 monthly model budget and published dependency checks, run

```sh
go run github.com/bufoverflow/ciphermend/cmd/ciphermend@"$REV" init \
  -ref "$REV" -provider openai -monthly-usd 5.00 -interval weekly -osv
```

| Provider | API secret | Scope |
| --- | --- | --- |
| `openai` | `OPENAI_API_KEY` | Standard Chat Completions, `gpt-5.4-mini-2026-03-17` |
| `anthropic` | `ANTHROPIC_API_KEY` | Standard Messages, `claude-haiku-5-5`, workspace-scoped key |
| `runner-qwen` | None | Verified Qwen3 4B on the runner, typed digest reviews only. Omit `-osv` and use a positive budget such as `1.00`. |
| `offline` (default) | None | Deterministic planning, `-monthly-usd 0.00`. Optional `-osv` still contacts OSV. |

The installer writes `.github/ciphermend.yml` and `.github/workflows/ciphermend-prs.yml`. It never commits, configures credentials or overwrites files. Use `-existing` for a compatible policy. Keep a single publisher for each repair. The policy's `hosted` backend means local Docker validation on the job running the controller. The separately dispatched worker is unnecessary here.

## 2. Configure GitHub

Protect the default branch and require review of workflow and policy changes. Check the repository's other workflows before enabling writes. In **Settings → Actions → General → Workflow permissions**, enable [Allow GitHub Actions to create and approve pull requests](https://docs.github.com/en/repositories/managing-your-repositorys-settings-and-features/enabling-features-for-your-repository/managing-github-actions-settings-for-a-repository). This repository-wide setting also affects other workflows. The job requests Contents, Pull requests and Checks write permissions. Ciphermend never approves or merges changes. If your organization prohibits that setting, use the [GitHub App](github.md).

Run `gh repo view` and `gh secret list` to confirm the destination and existing secrets. **Only for a fresh installation**, generate the checkpoint secret once. Replacing it loses access to prior state.

```sh
openssl rand -base64 32 | gh secret set CIPHERMEND_REVIEW_KEY
```

For paid reviews, use a dedicated key scoped to this project. Supply only the selected provider's key through the [Actions secrets](https://docs.github.com/en/actions/security-for-github-actions/security-guides/using-secrets-in-github-actions) UI or the hidden prompt for `gh secret set OPENAI_API_KEY` or `gh secret set ANTHROPIC_API_KEY`. Keep keys out of flags, Git, logs and issue comments. Skip this step for local or offline reviews.

Review and merge the generated files into the default branch. Start the first review with **Actions → Ciphermend PRs → Run workflow** and check **initialize**, or run

```sh
gh workflow run ciphermend-prs.yml -f initialize=true
gh run list --workflow ciphermend-prs.yml --limit 3
```

Read the job summary for coverage, repairs, PR numbers and spend. Subsequent manual runs use `gh workflow run ciphermend-prs.yml`. Repeat runs reuse settled model decisions and reconcile existing PRs. Repository CI on a new bot PR [can require a maintainer to approve the workflow run](https://docs.github.com/en/actions/concepts/security/github_token).

If GitHub returns 403 after creating a branch, the summary shows a pending PR commit. Check the Actions setting in step 2 and rerun without initialization. Leave the repair branch untouched. Ciphermend validates it again and stops if someone changed the head.

## What creates a PR

* In a private repository, Ciphermend can infer a candidate from a standalone Node.js `.mjs` helper that hashes a Uint8Array's entire backing buffer. It retains the algorithm and encoding. A model must propose a checked operation and pass a separate contract review when enabled. The job verifies a failing baseline, passing regression, unchanged ordinary suite and cost measurements. The PR stays **draft** because callers might intend to hash the entire buffer. Confirm that behavior before marking it ready.
* With `-osv`, supported public Go and npm package coordinates go to OSV. The existing planner can prepare a published-advisory upgrade where ownership, graph, offline dependencies and tests permit it. The pinned JavaScript validator's package catalog limits available npm versions. Validation and disclosure rules still apply. Inferred repairs are withheld on public repositories.
* A clean or unsupported repository can produce zero PRs. For a first private test, copy [the sample helper](../examples/generation/checksum.mjs) into a disposable Node.js repository and run the workflow twice. Expect one draft containing a fix, a regression and a Compute & Storage Impact Diff. The second run should reuse that PR. Broader source-edit goals, signed core approvals, webhook handling and private mirrors use the [App controller](github.md).

## Schedule, spending and state

The default is weekly on Monday at 09:00 UTC. `-interval daily` and `-interval monthly` generate daily and first-of-month schedules. After installation the caller's cron is the actual Actions schedule. Update it together with `updates[].schedule.interval`. The workflow's `monthly-usd` is the maximum permitted setting for `budget.monthly_usd`. Lower the policy alone to reduce spending. Raising the ceiling requires reviewing the workflow. Model and policy profiles must match. Review [provider contracts](model.md) when updating the workflow pin or switching providers.

The budget covers **model requests only**, per repository and UTC calendar month. GitHub Actions minutes, storage and network usage are separate. Paid adapters send bounded public advisory coordinates or typed digest metadata. They do not send source. Confirm standard token-only pricing and account limits before enabling them. The [pinned prices](../internal/model/onboarding.go) reserve at most $0.003840 per OpenAI request or $0.0012288 per Anthropic request. Estimates use [OpenAI pricing](https://developers.openai.com/api/docs/models/gpt-5.4-mini) and [Anthropic pricing](https://platform.claude.com/docs/en/about-claude/pricing). The ledger accounts for verified usage at those rates. Use provider-side limits too, since rates, other clients and billing terms can affect the invoice. Local Qwen reserves $0.01 for admission, settles at zero, and downloads verified model weights on every job.

Ciphermend creates an orphan branch named `ciphermend-state-v1`. Protect it against deletion, force-pushes and unrelated writes. Permit normal fast-forward updates by the job. Encrypted snapshots contain review history, inventory, cached decisions, PR heads and spending. The key stays in Actions secrets. Jobs serialize per repository and save reservations before contacting a provider. Missing state on a scheduled run, failed authentication and stale writes stop the job. The encrypted snapshot limit is 8 MiB, with a 128 MiB local database limit. Shared Actions credentials and repository administrators are part of the trust boundary.

If a job reports an unresolved request, pause the workflow and check provider receipts. A lost reply can leave its reservation held. Never use initialization, branch rewinds or key replacement as a budget reset. This preview has no automated receipt reconciliation for Actions. For operator-managed reconciliation use the persistent controller. To pause or remove the integration, disable the caller first. Preserve the key and state for audit or resumption and revoke any dedicated provider key when retiring the installation.
