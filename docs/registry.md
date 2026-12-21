# Signed algorithm registry

A controller uses one operator-managed registry for its enrolled repositories. It is separate from OSV package data and the independent core verifier. Registry entries carry policy, never executable repairs. The project does not ship a production signing key or an authoritative set of algorithm ratings.

## Publish a generation

1. Review each source and the intended policy with two maintainers. Use a dedicated Ed25519 release key held outside the controller and target repositories. Limit each signing request to a reviewed payload.
2. Construct a [registry.Payload](../internal/registry/registry.go). Set a positive generation and a future UTC expiry. Algorithm IDs are unique uppercase tokens. The classical and quantum fields are policy ranks from 0 through 3, higher preferred. Use an ordered replacement list, a family identifier, languages with approved implementations and a size in bytes. Zero bytes means unknown. An empty language list permits no automated replacement.
3. Give each advisory a unique ID, a matching algorithm, an HTTPS source, state (`reported`, `confirmed` or `withdrawn`), priority (`now` or `planned`), effect (`replace` or `review`) and an optional UTC date in `YYYY-MM-DD` form. Keep withdrawn records to preserve history. No source URL is fetched.
4. Sign `payload.SigningBytes()` with the release key. Serialize `registry.Envelope{Payload: payload, Signature: signature}` using Go's standard JSON encoder. Every field must be present in struct order, including empty fields. The message is the ASCII prefix `ciphermend:registry:v1` followed by a newline and the compact payload JSON. The pin is the lowercase SHA-256 hex digest of the signed message. The controller accepts regular files up to 1 MiB with at most 1,024 algorithms and 4,096 advisories.
5. Stage a verified file outside the checkout and atomically rename it over the previous release. Keep the private key offline. Authenticated operators distribute the base64 public key separately. For key rotation update the operator trust root and sign a higher generation. Restore prior content by issuing a higher generation too.

## Install and verify

Set `registry_file` and `registry_public_key` at the top level of controller settings. Both may be omitted for installations which have never adopted a registry. The controller persists the highest verified generation and digest in its database, checks for changes every minute, reviews at startup and rechecks before publication. Removing the setting after adoption, expiry, an older generation or different content with the same generation blocks planning. Back up the database together with the approved generation. A restored or empty database cannot attest to newer releases it has never seen.

For a stateless scan, pin an independently obtained digest. Omitting the digest checks authenticity and expiry only. The JSON inventory records the verified generation, digest and expiry.

```sh
bin/ciphermend scan -root examples/javascript \
  -registry "$REGISTRY_FILE" -registry-key "$REGISTRY_PUBLIC_KEY" \
  -registry-digest "$REGISTRY_DIGEST"
```

The operator owns two-person review and signing. One valid signature authenticates the release. A publisher key cannot attest independent core checks unless explicitly reused as a verifier key, which operators must avoid.

## From advisory to repair

The scanner evaluates signed advisories against stable inventory occurrences. Inspect `inventory.decisions` for the evidence source, selection, priority, deadline, impact radius, context requirement and rejection reasons. An observation can have unknown intent. The system does not infer a security use from a hash call. Reports need review, withdrawals leave the active plan, and a due deadline moves work into the urgent queue. A confirmed issue without an eligible implementation produces a design recommendation.

A candidate must preserve both signed policy ranks, have a language approval, have no active advisory against its target and meet `max-replacement-bytes` when configured. A zero limit means no configured cap. A missing estimate fails a positive cap. These ratings and size estimates come from the registry maintainer. They are inputs to planning, separate from validation measurements.

For a reviewed code change, add a `policy` object to the operator's source-hash-pinned recipe. Use the actual occurrence and approved target from the plan. The following values are illustrative.

```json
{"policy":{"advisory":"EXAMPLE-001","occurrence":"CP-ABCDEFGHIJ","replacement":"SHA-512"}}
```

The operator confirms the intended use, including any unknown context, when authorizing the recipe. It remains inactive until the matching signed advisory is confirmed. Ciphermend reparses the replacement, checks that the expected algorithm count goes down by one and its approved replacement goes up by one, and requires normal regression evidence. A changed source hash, policy, occurrence or unrelated algorithm count blocks the edit. Protocol and stored-format changes need a separate staged migration. Unbound edits in files covered by confirmed advisories are deferred. Registry updates cannot introduce executable content.

Set `library-upgrades` to `auto` (default), `always` or `never`. Automatic mode defers root package updates covered by Dependabot. Unsupported ownership settings also defer edits. Package findings remain visible. The CLI SARIF export includes live, confirmed public registry matches and supported OSV findings only.
