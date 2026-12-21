# Enable Ciphermend for a company

A company chooses the repositories, provider and model spending limits. Each repository receives its own findings, budget and pull requests. Start with one repository and an offline review. The pilot requires a company operator to register the installation and connect credentials.

## Enroll a repository

1. Follow [GitHub App setup](github.md) for the company's selected repositories. Use a company-controlled controller and persistent database. Keep the database and backups private. The controller owns the spending ledger even when GitHub Actions runs validation. Expiring workflow artifacts are unsuitable as the only billing record.
2. Copy the [controller settings](examples/controller.json) outside the checkout. Set the installation ID, repository ID, name, unique repository API token variable and worker image digests. Start with `publish: false`. This blocks GitHub writes to PRs, checks and branches. A paid profile can still incur charges.
3. For paid review, register a [model profile](model.md) such as `company-review`. Inject the company's provider credential from its secret manager into the controller environment variable named by `token_env`. Use a separate credential for every installation. Never put provider keys in repository YAML, PRs or validation jobs. Restart the controller after rotating a key.
4. Set the repository grant's `profile` to the approved name and set `max_monthly_usd`, for example `"25.00"`. The repository owner sets an equal or lower budget in `.github/ciphermend.yml`. The following example chooses a weekly deep review and allows up to $10 of model calls each UTC calendar month. Push and advisory checks remain separate. Both worker backends share the same cap.
5. Check the repository's `/status`, `/inventory`, `/findings` and `/budget` under [the controller API](../README.md#repository-api). Audit the repository's CI before enabling `publish`. The bot respects existing merge rules and prepares release notes. Deployment and release publication remain with the company.

```yaml
version: 1
execution:
  backend: hosted
model:
  profile: company-review
budget:
  monthly_usd: '10.00'
reviews:
  deep:
    enabled: true
    cron: '0 9 * * 1'
    timezone: UTC
validation:
  profile: auto
  javascript: node
pull_requests:
  investigation_drafts: true
  auto_promote: true
```

Use `offline` and `'0.00'` for the free local path. Compute, storage, GitHub Actions minutes and independent use of the company's API key fall outside the model budget.

## Preview a migration without credentials

From the project root, run the following commands. The first preview uses static estimates. The second runs tests and adds measured signing and verification costs. Building the pinned worker image requires network access. Validation runs offline.

```sh
make build
set -- -root examples/signatures -config examples/signatures/.github/ciphermend.yml -recipes docs/examples/signatures.json
bin/ciphermend scan "$@" -format impact
image=$(sh docs/examples/build-js.sh)
bin/ciphermend validate "$@" -js-image "$image" -format impact
```

[Read a measured preview](examples/signature-impact.md). The fixture deliberately has a 512-byte binary column, an 8 KiB header limit, a 1,024-character API value and a protobuf field without a verified cap. A successful test run with a rollout hold returns `needs-review` in JSON. Check `repairs[].state` when automating validation. The exit code alone reports test failures, not rollout readiness.

## Authorize the verifier stage

The first adapter targets a Node.js `.mjs` artifact verifier. Choose the Node-only validation policy for this adapter and a pinned image whose [Node.js crypto library](https://nodejs.org/api/crypto.html) supports the selected SLH-DSA variant. Browser, JWT, TLS and key exchange changes need their own protocol-specific integrations.

An operator reviews the artifact contract and prepares a [recipe](examples/signatures.json) outside the target repository. Set the source path, SHA-256 digest of the full original file and a new test path in the same directory. Set the grant's `recipes_file` to that bundle. A changed source digest, existing regression file or incompatible runtime prevents generation. The fixture is offline by default. To require an explicit model proposal and apply example median timing ceilings, use this block inside the recipe.

```json
"signature": {
  "from": "ES256",
  "to": "SLH-DSA-SHA2-128s",
  "require_model": true,
  "max_dual_sign_us": 750000,
  "max_dual_verify_us": 1000
}
```

Choose actual ceilings on representative hardware. Omission or zero disables that ceiling. Measurements are mandatory for this recipe. A failed budget reservation, refusal, unverified model route or missing proposal stops a model-required migration before publication. Local commands do not make model calls. A matching proposal lets the controller expand an audited template and run independent tests. Only the template supplies code. The [routing and receipt rules](model.md#refusals-and-model-identity) describe what a provider can disclose.

### Rollout order

1. Deploy readers first. The patch adds `verifyDualArtifact` and leaves legacy verification unchanged. Resolve the expected version and trusted key pair from application policy. Bind issuer, audience and artifact identity into the canonical payload. The caller owns this integration.
2. Verify v2 with both signatures on the same version- and suite-bound message. Reject a missing component or invalid result. Never retry a rejected v2 artifact on the legacy path. Legacy inputs remain separately authorized. The wrapper does not route callers or start signing.
3. Confirm the schema, API, framing, proxy, peer support and workload latency before canarying issuance. To roll back, pause v2 issuance and keep both reader paths for outstanding artifacts. Retire the old path only after all authorized v1 inputs expire.

### Read the impact diff

[ES256 in fixed-width form](https://www.rfc-editor.org/rfc/rfc7518.html#section-3.4) uses 64 bytes. [FIPS 205, Table 2](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.205.pdf#page=53) specifies twelve SLH-DSA parameter sets with signatures between 7,856 and 49,856 bytes. The fixture's pair totals 7,920 bytes before framing, or 10,561 unpadded Base64url characters if encoded separately. Key size alone cannot predict these costs.

The scanner checks common SQL and Prisma column widths, protobuf fields, API schemas, header and token indicators, and literal payload and MTU settings. It reports possible constraints, including unrelated matches. A protobuf field number is a tag. It says nothing about the deployment's maximum message size. Unsupported formats, excluded files, deployed configuration and remote peers need independent review. Missing limits, non-exact fits, truncation, unreadable inputs or exceeded operation ceilings hold automatic promotion for this adapter. Ordinary repairs without width metadata show the size change as unknown.

### Keep repeat reviews within budget

Local parsers group Go, JavaScript, TypeScript and TSX crypto uses with direct callers. Each chunk has at most 32 uses and 16 caller edges across three levels. The scan keeps up to 512 chunks. Go resolves same-package functions and scripts resolve same-file calls. Cross-module JavaScript, dynamic dispatch and runtime reachability remain unresolved.

Only the four approved migration fields reach a provider. The local graph helps decide whether a settled decision can be reused. Changed relevant context, target, impact or pricing invalidates it. Missing or truncated context binds the decision to the commit. Cached decisions still require fresh validation. Optional provider prompt caching covers just the stable system instruction, which can be too short for a discount. Budget for a cache miss.
