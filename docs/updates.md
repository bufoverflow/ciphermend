# Repository update policy

Copy [the owner example](examples/ciphermend-updates.yml) to `.github/ciphermend.yml` on the default branch. Confirm the hosting operator authorized this repository for the selected backend and model profile. Test the file with `ciphermend scan -root . -config .github/ciphermend.yml`. The [JSON Schema](schemas/ciphermend.schema.json) checks structure. The runtime also validates paths, schedules, duplicate fields and policy combinations.

## Defaults and authority

The owner example uses hosted validation, the offline profile and a monthly model budget of USD 0.00. These defaults apply only when `updates` is present and the respective block is omitted. Existing [version 1 configurations](examples/ciphermend.yml) still require `execution`, `model` and `budget`. To enable a paid profile, explicitly configure the operator-approved profile and budget. Credentials stay outside the repository.

The only supported policy name is `nist`. It selects the operator's policy. It neither downloads a registry nor certifies compliance. Registry-driven recommendations require a separate trusted registry. `disclosure.public-repo` defaults to `private` and accepts only that value. The optional `disclosure.private-mirror` identifies an intended destination as `owner/name`. The operator must authorize the private path independently. This setting alone grants no publication rights.

## Multiple directories

```yaml
version: 1
cooldown-days: 3
urgent-limit: 10
updates:
  - directory: /api
    schedule: {interval: monthly}
    exclude-paths: ["fixtures/**"]
    open-pull-requests-limit: 2
    groups:
      transport:
        applies-to: planned
        rules: ["proto.tls.*"]
    ignore:
      - rule: "archive.*"
        paths: ["compat/**"]
        reason: "Legacy import fixtures are retained for compatibility."
  - directory: /web
    schedule: {interval: monthly}
    open-pull-requests-limit: 5
```

- Choose 1 to 64 literal, non-overlapping directories. Use `/` alone for the entire repository. Exclusions and ignore paths use directory-relative globs. Existing `scope.include` and `scope.exclude` further restrict the scan.
- Every directory shares the same deep review schedule. Reviews run at 09:00 UTC daily, on Monday for weekly (default), or on day one for monthly. Omit `reviews.deep` with `updates`. Push and advisory triggers remain independent.
- The planned PR limit defaults to five. A directory can set its own opening threshold, subject to an explicit `pull_requests.open_limit`. The threshold is checked against open planned PRs in the repository. Urgent changes have a separate threshold of ten. Zero disables the corresponding new PRs. A legacy `pull_requests.open_limit: 0` disables both unless `urgent-limit` is explicitly configured. Planned registry changes have a three-day cooldown by default. Set `cooldown-days` to 0 through 3650.
- A group assigns metadata when exactly one group matches the rule and priority (`planned` or `now`). Patches keep their individual PRs and evidence. Grouping does not combine patches.
- An ignore requires a reason and at least one of `algorithm`, `rule` or `paths`. All supplied selectors must match. Paths within a list are alternatives. An algorithm selector requires an identified algorithm. Rules support `*` and `?`. Ignore decisions affect repair proposals while inventory remains visible.
- Unsupported fields cause a configuration error. Use the existing top-level `ignore` list for a finding-specific or expiring exception.
