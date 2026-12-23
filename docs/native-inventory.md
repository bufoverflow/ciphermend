# Run inventory on GitHub.com

The [reusable workflow](../.github/workflows/inventory.yml) scans the default branch, maintains one issue named **Ciphermend inventory** and optionally submits public advisory matches to code scanning. It needs neither a controller nor an App or model credential. It creates no repair branches or pull requests. For validation, fixes and model budgets use [Ciphermend PRs](quickstart.md) or [the controller](github.md).

## Install

1. Enable Actions and Issues. Review and protect the default branch, caller and operator workflow. Pick an immutable, reviewed commit in the operator repository.
2. Commit [the configuration](examples/ciphermend.yml) as `.github/ciphermend.yml`. Keep the offline model and zero budget. Set the backend to `github-actions`. This mode reads scope and registry cost limits. No update grouping, model jobs, repository tests, PRs or automatic repairs run.
3. Copy [the caller](examples/native-inventory.yml) into `.github/workflows/ciphermend-inventory.yml`. Replace the repository if using a fork and replace the placeholder with the full 40-character workflow commit. Set your default branch in the push filter.
4. For a private operator, allow the caller to use the reusable workflow, give it a dedicated Contents-read credential for the operator repository alone, and pass it as `OPERATOR_READ_TOKEN` using the commented block. Only trust callers whose maintainers may read the operator source. Never inherit all secrets.
5. Run **Ciphermend** manually on the default branch. Confirm that the issue names the expected commit and that rerunning updates it. The caller also runs daily at 08:17 UTC and on pushes to the selected branch. Change that schedule in the caller. Each run uses a fresh checkout.

## Enable advisories

The default is local static inventory without advisory queries. A zero advisory count in this mode means no advisory feed was checked.

- Set `osv: true` to query OSV for supported public Go and npm dependencies. This sends selected package names and versions outside GitHub.
- Set `registry: true` to evaluate a signed registry stored at `.github/ciphermend-registry.json`. Set Actions variables `CIPHERMEND_REGISTRY_KEY` and `CIPHERMEND_REGISTRY_DIGEST` independently, using the trusted base64 Ed25519 public key and lowercase SHA-256 digest of the signed message. Verify the expected digest with the registry operator before updating the pin. Missing pins, invalid signatures, expired releases and mismatches stop the run. Native jobs are stateless. Approve each new pin explicitly. Keep the signing key outside the repository and Actions.
- For [GitHub code scanning](https://docs.github.com/en/rest/code-scanning/code-scanning#upload-an-analysis-as-sarif-data), enable at least one of those sources, set `alerts: true` and grant `security-events: write` in the caller. Only the optional alerts job requests this permission. SARIF includes relative paths, advisory identifiers and affected public packages or algorithm names. It omits private investigations, source text and unconfirmed decisions. Submission success indicates acceptance by the upload endpoint. Verify processing separately in the Security tab.

## Trust boundaries and failure handling

The read job builds the scanner from the [called workflow commit](https://docs.github.com/en/actions/reference/workflows-and-actions/contexts#job-context) before checking out the target. It reads the target as data. Neither publisher checks out the target. The dashboard receives counts only, plus run, registry and payload metadata. The alert job also receives a bounded compressed report. Publication checks the run identity, repository ID and current default branch head. Serialize callers using the built-in concurrency group. A branch move during an API write remains possible.

The issue body belongs to Ciphermend. Leave maintainer notes in comments. The publisher looks for its repository marker on issues owned by the Actions bot, searches closed issues too and preserves their state. Ambiguous ownership, more than 100 full pages or stale results stop publication. Removing the marker permits creation of a replacement issue. Other trusted workflows with issue write access share the Actions bot identity.

Incomplete scans, missing feeds or compressed base64 reports over 96 KiB block alert upload, so an empty replacement cannot silently clear earlier alerts in these cases. Inspect unsupported and excluded counts separately. Removing a feed or changing scope changes which alerts may disappear on the next successful submission. The dashboard can still update if uploading alerts fails. Disable the caller to stop future runs.

Run `go test -race -count=1 ./tools/native/...` for offline scan and publication tests.
