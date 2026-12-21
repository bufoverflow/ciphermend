# Example draft for dual verification

This preview comes from [the signature fixture](../../examples/signatures) and [the reviewed recipe](signatures.json).
The Node.js 26.15.0 tests passed. The rollout stays in draft because the column is too narrow and the transport limits need review. The timings are from one local Linux amd64 Docker run on a development machine. They serve as a worked example. Repeat the measurements on the deployment hardware before setting thresholds.

## Compute & Storage Impact Diff

| Bytes per value | Before | Target | Target delta | Rollout |
|---|---:|---:|---:|---:|
| Raw | 64 | 7856 | +7792 | 7920 |
| Base64url, unpadded | 86 | 10475 | +10389 | 10560 |
| Base64, padded | 88 | 10476 | +10388 | 10560 |
| Hex | 128 | 15712 | +15584 | 15840 |

Each estimate assumes one encoded value. Encoding each signature separately requires 10561 B in unpadded Base64url or 10564 B in padded Base64. Allow additional space for framing, claims, identifiers and indexes. Check the deployed path MTU and peer limits.

**Migration needs review.** Verify missing widths, capacity, encoding and rollout limits before promotion.

Static hints from 7 files. 0 excluded, 0 unsupported, 0 unreadable or invalid. Field use, runtime configuration and remote limits are unverified.

| Location | Constraint | Limit | Rollout estimate | Result |
|---|---|---:|---:|---|
| `schema.sql:3` | SQL binary column | 512 | 7920 | exceeds |
| `nginx.conf:1` | HTTP header / token | 8192 | 10560 | likely over limit |
| `openapi.yaml:13` | API string (characters) | 1024 | 10560 | likely over limit |
| `artifact.proto:3` | Protobuf bytes field | unknown | 7920 B (7923 B on wire) | review |

Limits are in bytes unless marked as characters. Text and bearer estimates use unpadded Base64url unless explicitly marked Base64. Uncompressed payload estimates exclude transport overhead.

Production CPU, peak memory and latency require paired workload benchmarks, including both verification paths during rollout.

Signature migration from ES256 to SLH-DSA-SHA2-128s. The rollout format requires both signatures.

Measured DER public key storage (SPKI) is 91 B for ES256, 50 B for SLH-DSA-SHA2-128s, and 141 B for the pair. This is per key set, separate from signature storage.

At one million artifacts, raw signatures occupy 0.064 GB before migration, 7.856 GB for the target and 7.920 GB during dual issuance. These decimal estimates exclude indexes, encoding and replicas.

Median of three operations on a 1 KiB payload with ephemeral keys in an isolated Node.js worker. Wall time and process CPU in microseconds. Key generation, transport, storage and production latency are excluded.

|Operation|ES256|SLH-DSA-SHA2-128s|Both during rollout|Rollout delta|
|---|---:|---:|---:|---:|
|Sign wall|195.71|614942.67|613875.29|+613679.58|
|Sign CPU|199|614761|613666|+613467|
|Verify wall|140.58|597.67|678.58|+538.00|
|Verify CPU|240|646|680|+440|

Resolve the storage and transport limits in the impact diff.
