# Model review and billing

Use `offline` as both the installation grant's `profile` and the repository's
`model.profile` to run without a provider. Keep `budget.monthly_usd` at
`'0.00'` to prohibit paid requests. The local `scan` and `validate` commands
never call a model.

When enabled, the controller asks for a short maintenance note about an
applicable public package advisory. It sends the advisory identifier, public Go
module or npm package, current version, and proposed version. It withholds source code,
repository names, logs, recipes, and keys. The note is untrusted text.
It cannot run tools, supply verification evidence, or authorize publication.

## Register a profile

Add one approved profile to the controller's operator settings. Set the
repository grant's `profile` and the repository YAML's `model.profile` to
the same name. Keep the provider credential in the controller environment
variable named by `token_env`. Use a separate credential for repository API
access. Grant a positive `max_monthly_usd` and repository monthly budget
only after checking the chosen provider's pricing and processing policy.

Both examples use fictional endpoints and illustrative prices. The adapter
posts to the exact HTTPS URL. Embedded credentials, query strings and
redirects are rejected.

### Default metered endpoint

```json
{
  "profiles": {
    "review": {
      "url": "https://meter.example.invalid/review",
      "model": "review-v1",
      "token_env": "CIPHERMEND_PROVIDER_KEY",
      "max_charge_nanos": 4000000
    }
  }
}
```

The default adapter also accepts `"adapter": "metered"`. The endpoint must
enforce the entire per-request ceiling including retries, cache charges,
reasoning, and fixed fees. The controller sends a bearer token, an
`Idempotency-Key`, and a JSON body shaped like this example.

```json
{
  "operation_id": "operation-01",
  "model": "review-v1",
  "maximum_charge_nanos": 4000000,
  "instruction": "Explain this published maintenance advisory and the compatibility checks for its proposed update.",
  "context": {
    "module": "golang.org/x/crypto",
    "from": "v0.30.0",
    "to": "v0.35.0",
    "advisory": "GO-2025-3487"
  }
}
```

The endpoint must echo the operation ID and report the entire charge as an
integer number of nanodollars in the HTTP 200 response.

```json
{
  "operation_id": "operation-01",
  "total_charge_nanos": 145000,
  "note": "Check compatibility with the Go version in the build matrix.",
  "investigation": false
}
```

### Chat Completions

Use the direct text adapter only when the operator can enforce both token
ceilings and has a fixed, all-inclusive price per prompt and completion
token. The example below uses a contract with no fees outside these counters.
The configured model must match the model identifier returned in the receipt.

```json
{
  "profiles": {
    "review": {
      "adapter": "chat-completions",
      "url": "https://chat.example.invalid/v1/chat/completions",
      "model": "review-v1",
      "token_env": "CIPHERMEND_PROVIDER_KEY",
      "max_charge_nanos": 3072000,
      "chat": {
        "max_prompt_tokens": 2048,
        "max_completion_tokens": 256,
        "prompt_nanos_per_token": 1000,
        "completion_nanos_per_token": 4000,
        "enforced_token_only_billing": true
      }
    }
  }
}
```

**The operator must enforce the input cap outside the request.** The
[Chat Completions request](https://developers.openai.com/api/reference/resources/chat/subresources/completions/methods/create/)
sets `max_completion_tokens`, including reasoning tokens, and requests a
single nonstreaming text answer with `store: false`. It has no corresponding
hard prompt limit. The adapter counts each serialized request byte as one
token and adds 256 tokens for framing. It declines requests above the
configured prompt cap. This conservative check depends on the provider's
tokenizer and template. It cannot enforce provider billing by itself.

Setting `enforced_token_only_billing` attests that the provider or an
operator-controlled proxy enforces the limits, rejects over-limit requests
before charging, and performs no separately billed retries. Use the metered
endpoint instead for unbounded fees, variable pricing, add-ons, or extra
billable units. Leave direct billing disabled if these terms cannot be
guaranteed.

The adapter accepts up to 65,536 prompt tokens and 4,096 completion tokens.
Both rates must be positive integers. One US dollar equals 1,000,000,000
nanodollars. The example reserves 2,048 × 1,000 + 256 × 4,000 = 3,072,000
nanodollars per operation. The profile's `max_charge_nanos` must cover this
amount. The ledger settles actual usage from the provider's
`usage.prompt_tokens` and `usage.completion_tokens` after checking their sum
against `usage.total_tokens`. It keeps the provider completion ID, counts,
and original prices. A truncated answer, refusal, or tool call with a valid
receipt is charged and discarded.

## Reconcile charges

The controller reserves the full upper bound before dispatch. All workers
share one repository ledger per UTC calendar month. Model calls have a
one-minute timeout and a 16 KiB response limit. A known operation reuses its
settled answer. A timeout, HTTP error or incomplete receipt keeps the entire
reservation pending. The gateway makes no automatic retry. A new billable
operation requires a separate reservation.

1. Request `GET /v1/repositories/{id}/budget` with the repository API bearer
   token. Check `period` and the `ID` of each operation in `unresolved`.
2. Match the operation to an independently verified provider receipt using
   its idempotency key. Keep the reservation when billing remains uncertain.
3. Stop the controller before opening its database offline. Use the verified
   **total** nanodollars for the operation, including any fees. Use zero only
   when the provider confirms no charge. The example uses placeholders.

```sh
ciphermend reconcile -db controller.db -repo 123 -operation operation-01 -version 1 -nanos 145000
```

Restart the controller and recheck the original period. Use a higher
receipt version for corrections, including corrections to automatically
settled version 1. The ledger applies only the change in cost. Offline
settlement cannot create a missing model answer. A confirmed overcharge
or token-limit violation suspends further model admissions for that
repository, including in later months. Investigate the billing contract
before restoring service. The CLI provides no automatic suspension reset.
