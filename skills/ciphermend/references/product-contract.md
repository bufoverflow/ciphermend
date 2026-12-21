# Product contract

## Settled user intent

- Any frontier model can supply reasoning. Fable is not a required product or scanner.
- Current weak cryptography is the initial focus.
- Faster AI-assisted crypto breakages motivate continuous maintenance.
- Any repository that adopts the bot is a potential target.
- Installation, PRs, maintenance, and repository controls should feel like Dependabot.
- Each company selects its repositories and supplies its own provider credentials. Each repository controls its model budget within the installation grant.
- Treat refusal and fallback as review outcomes. Use local call-graph context and bounded caching to control repeat charges.
- Prefer staged verification for incompatible migrations. Include a Compute & Storage Impact Diff in every PR.
- Changes should include resource costs and prepare the normal release workflow.
- Cover integration repairs and repairs inside core cryptographic libraries.
- Clearly label the two scopes because core-library repairs have greater correctness risk.
- Model suspicion may open a draft investigation PR.
- Automatically promote drafts after independent supporting evidence and relevant repair validation.
- Apply each repository's existing merge rules to all changes.
- Support hosted workers and GitHub Actions workers from the first version.
- Use one monthly budget per repository for model usage only, shared across both worker backends.
- Default deeper reviews to weekly and make their schedule configurable per repository.
- Develop the skill and product through successive questions and concrete iterations.

## Decisions still open

Source-code processing boundaries, retention, supported ecosystems, and application resource limits remain open.
Each repository chooses its monthly model budget. The implementation uses UTC calendar months.
The exact automated checks depend on each repair type and supported implementation.
Do not treat proposed defaults below as user-approved answers.

## Proposed repository experience

1. Install the GitHub App for selected repositories. Register company credentials in the controller and select a profile, budget and schedule per repository.
2. Detect supported ecosystems and build an evidence-backed inventory.
3. Reassess on relevant changes, advisory updates, policy changes, and a configured schedule.
4. Prepare focused patches and run relevant checks in isolation.
5. Open eligible PRs with rationale, evidence, compatibility effects, and resource costs.
6. Maintain those PRs as the base changes and respect repository review policy.
7. Prepare release changes through the repository's existing pipeline.

Normal PRs are the output for validated routine fixes.
Model suspicion can produce a draft investigation PR with an explicit hypothesis and evidence gaps.
Promote the draft automatically when independent evidence and relevant validation satisfy its recorded acceptance conditions.
Merging and publication remain separate capabilities controlled by repository policy.
Use existing repository merge rules for both scopes. Add no special crypto-maintainer gate.

Installing the App should not require a conversational approval for every authorized routine PR.
An unsupported ecosystem produces a clear coverage result, not a claim of safety.

## Review schedule

Deeper reviews run weekly by default. Each repository can override that schedule.
The effective schedule must be visible in the repository's bot configuration and consistent across hosted and GitHub Actions workers.
Checks triggered by relevant code changes and advisory updates remain independent of the deeper-review schedule.

Every trigger shares the repository's monthly model budget.
If the budget defers a review, record the deferral rather than reporting a completed review.
Coalesce overlapping scheduled work so backend changes or duplicate triggers do not create duplicate reviews.

## Monthly repository budget

The user chose one monthly budget per repository for model usage only.
Both worker backends share that budget. There is no separate user-facing spending limit per scan.
Runner compute, GitHub Actions minutes, and storage charges sit outside this cap.
The budget is also distinct from the repaired application's performance and storage limits.
The repository's model budget amount must be explicit before paid model operation starts.

Proposed enforcement reserves an upper-bound model charge before each request and reconciles it against actual usage afterward.
Use known provider rates and bounded request usage to calculate that reservation.
Concurrent workers and retries use the same ledger, keyed by repository, budget period, and billable operation.
Repeated event delivery must not double-count an existing operation. A retry that incurs a new charge still consumes budget.
Keep uncertain charges reserved until reconciled and assign late charges to the operation's original budget period.

Apply the same accounting to customer-provided model credentials. A backend or key change does not reset the repository's budget.
Defer model requests whose maximum charge cannot be bounded. Do not promise control over unrelated use of shared credentials.

When the remaining budget cannot cover a model request, save progress and defer that request.
Tests and other work without model calls can continue within normal worker limits.
Show spending, remaining funds, the reset date, and work deferred by the budget.
Keep incomplete validation visible and preserve investigation drafts until their promotion conditions pass.
Resume eligible work after the monthly reset or an authorized budget increase, and revalidate stale inputs.
Urgency does not authorize automatic overspending.

## Two independent classifications

| Field | Values and meaning |
| --- | --- |
| Change scope | `integration`: upgrade, usage repair, configuration, or workaround around a library. `core-library`: cryptographic implementation changes, including vendored copies. |
| Mechanism | Dependency upgrade, configuration change, usage repair, workaround, or implementation repair |
| Evidence | `suspected`: hypothesis. `substantiated`: affected conditions and security defect supported by evidence. `fix-validated`: specified repair checks passed, with limitations stated. |
| Readiness | Investigation draft, patch awaiting checks, ready for review, or blocked |

Proposed GitHub labels mirror scope and evidence. Neither label proves release readiness.
Mixed PRs follow the core-library review path and describe both scopes.
Workarounds explain residual exposure, removal criteria, and any operational restrictions.
Keep evidence transitions separate from reviewer approval and actual merge state.

## Automatic promotion contract

Define acceptance conditions before you evaluate the proposed repair.
At promotion time, record these facts:

- The weakness has support beyond the originating model's assertion or agreement from another model.
- Evidence identifies the affected implementation, configuration, and security property.
- The patch addresses the supported weakness and passes the relevant regression and compatibility checks.
- Relevant scan gaps, failed checks, and stale results no longer undermine that conclusion.
- Resource measurements and remaining risks are visible and meet any configured acceptance limits.
- Results bind to the candidate patch, source revision, tool versions, and policy version.

Independent support can include an applicable advisory, an independently checked reproducer, published test vectors, or a specification-backed argument.
Select evidence appropriate to the claim. Timing claims need evidence about timing, not only functional output.
Promotion means ready for review, not merged, certified secure, or released.

## Minimal architecture

Use a GitHub App, a durable queue, persisted run state, and isolated workers.
Keep model choice independent of deterministic evidence collection and validation.
Separate publication credentials from workers that execute repository code.
These are logical boundaries and do not require separate services initially.

Implement two worker backends from the start: hosted and GitHub Actions.
Give both the same job inputs, execution policy, artifact format, and validation-result contract.
Keep credentials for GitHub publication in the controller instead of the untrusted build or test process.
For Actions, use minimal workflow token permissions and an isolated execution boundary for repository-controlled commands.

Do not place model-provider secrets in the environment of untrusted commands.
The controller must validate worker identity, job identity, revisions, and artifacts before it accepts a result.
Do not assume runner location determines whether a model provider receives source code.

Persist these records:

| Record | Required content |
| --- | --- |
| Scan | Repository, commit, scope, tools, model, policy, time, and coverage gaps |
| Use | Stable identity, source or artifact evidence, purpose, construction, parameters, provider, and consumers |
| Finding | Weakness, affected conditions, advisory aliases or reproducer, confidence, and disclosure state |
| Repair | Scope, mechanism, recipe or proposal version, prerequisites, patch digest, compatibility effects, and residual risk |
| Validation | Exact source and patch, executed checks, results, benchmark method, budgets, and limitations |
| Delivery | Branch, PR, human edits, dismissal state, release artifacts, and observed publication state |
| Budget | Repository, period, model-usage limit, spent and reserved amounts, request identity, and deferred work |

## Recurring behavior

Verify webhooks and deduplicate deliveries. Allow failed processing to retry.
Deduplicate PRs by repository, finding, and repair target independently of line numbers or the current base revision.
Invalidate affected validation when source, candidate patch, relevant policy, or recipe inputs change.
Rebase or regenerate bot-owned patches and rerun validation before you restore readiness.

Preserve human edits and stop automatic replacement when maintainers take control of a branch.
Honor dismissals, configured ignores, and PR limits.
Coordinate with existing Dependabot or Renovate PRs for the same dependency repair.
Confirm that CI actually ran rather than inferring success from PR creation.

## Execution boundary

Use repository-scoped installation tokens with permissions limited to configured capabilities.
Run builds, dependency installation, tests, and benchmarks without the App private key or publication tokens.
Treat repository text, model output, tool responses, and build scripts as untrusted inputs.
Apply deployment limits for worker filesystem access, network access, runtime, and cost.

Validate patch paths and artifact contents before a publishing checkout consumes worker output.
Keep results bound to exact input revisions and patch digests.
Keep source code, findings, and logs within the selected processing and retention policy.

## Novel findings and private validation

A draft PR can expose a suspected vulnerability even before a working exploit exists.
Follow the repository's disclosure policy and prepare sensitive evidence privately.
GitHub integrations and CI cannot access advisory temporary private forks under the currently documented behavior.
Therefore, that path requires a separately authorized private validation environment or a maintainer handoff.
Do not claim that ordinary App automation or Actions checks will run there.

## First implementation acceptance

Use a representative fixture or consenting test repository for each supported repair path.
Adoption should not depend on a hard-coded customer repository.

- Find a real weakness with traceable evidence and honest coverage.
- Prepare a compatible repair with relevant validation and resource results.
- Run the same fixture and artifact contract through hosted and Actions backends.
- Open a suspicion as a draft and promote it only after the recorded evidence and validation conditions pass.
- Repeat an event without duplicate PRs.
- Apply the weekly default and honor repository schedule overrides across both worker backends.
- Enforce the shared monthly model budget across concurrent workers, retries, and backend changes.
- Defer model requests at the cap and retain unfinished validation as incomplete.
- Allow work without model calls to continue within normal worker limits after model budget exhaustion.
- Advance the base and invalidate stale validation.
- Preserve human branch edits and configured dismissals.
- Route an unsupported migration to an actionable plan.
- Prepare release changes. Claim publication only after it occurs.

## Primary references

Recheck these sources before implementation because platform behavior can change.

- [Dependabot security updates](https://docs.github.com/en/code-security/concepts/supply-chain-security/dependabot-security-updates).
- [Manage Dependabot PRs](https://docs.github.com/en/code-security/how-tos/secure-your-supply-chain/manage-your-dependency-security/manage-dependabot-prs).
- [GitHub App security practices](https://docs.github.com/en/apps/creating-github-apps/about-creating-github-apps/best-practices-for-creating-a-github-app).
- [Webhook practices](https://docs.github.com/en/webhooks/using-webhooks/best-practices-for-using-webhooks).
- [Release API](https://docs.github.com/en/rest/releases/releases#create-a-release).
- [Private advisory forks and integration limits](https://docs.github.com/en/code-security/tutorials/fix-reported-vulnerabilities/collaborate-in-a-fork).
- [OSV affected-version and commit format](https://ossf.github.io/osv-schema/).
- [Wycheproof tests for known cryptographic attacks and implementation defects](https://github.com/C2SP/wycheproof).
- [NIST FIPS 205](https://csrc.nist.gov/pubs/fips/205/final), for the distinction between hash-based signatures and other cryptographic purposes.
