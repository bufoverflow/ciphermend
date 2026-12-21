# Reading the Compute & Storage Impact Diff

Run the following preview from the repository root.

```sh
go run ./cmd/ciphermend scan -root examples/signatures -recipes docs/examples/signatures.json -config examples/signatures/.github/ciphermend.yml -format impact
```

Omit `-format impact` for JSON. Each proposed repair has an `impact` object. The `before`, `after` and `rollout` fields show raw, unpadded Base64url, padded Base64 and hexadecimal widths per value. In the example, the 64-byte and 7,856-byte signatures occupy 7,920 raw bytes together. Their unpadded Base64url representations need 10,560 bytes when combined before encoding and 10,561 bytes when encoded separately. Neither estimate includes a payload, wrappers, indexes or replicas.

## Interpreting checks

Each check names its location, constraint, unit, result and reason. `before`, `target`, `target_delta` and `required` describe the baseline, candidate, signed change and rollout in that unit. A missing measurement is unknown. A delta of zero means both widths are known and equal.

- Binary SQL columns and recognized protobuf byte-field limits compare the literal field capacity with the raw rollout width. `fits field` is local evidence. It does not establish that a containing message, deployed database or remote peer will accept the change.
- Text fields assume unpadded Base64url by default. Explicit Base64, Base64url and hex hints come from API format or content encoding fields and conventional field suffixes. `separately_encoded` shows the sum of the individual widths for dual issuance. Conflicting or unfamiliar encodings require review.
- `protobuf_wire_bytes` includes one field tag, a length prefix and the value. The field number is never used as capacity. A custom validator, an ambiguous option list or an unresolved expression provides no verified limit.
- `compact_bearer_floor_bytes` illustrates an HTTP bearer token with one unpadded signature segment, two separators and the bearer prefix. The actual protected header, claims, identifiers and transport framing require additional space. Token columns keep review status even if their width looks sufficient.
- Payload and MTU checks use the uncompressed raw bytes as a lower bound. The packet estimate does not account for transport headers or compression.

The scanner reads bounded, in-scope regular files and does not resolve schema references, render templates, connect to services or inspect live tokens. Field names are hints about usage. A missing hint cannot establish compatibility. A migration with unknown limits, uncertain encoding, unreadable inputs, truncation or insufficient capacity remains held. Ordinary fixes without a declared signature-width change report unknown costs. Timings require separate isolated validation.
