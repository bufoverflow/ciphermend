# HMAC interoperability fixture

This directory stands in for a repository root. Its Go module has no external
dependencies. The sample configuration selects a hosted worker and a zero
model budget.

`RawTag` promises 32 raw bytes. The checked-in implementation intentionally
returns 64 ASCII hexadecimal bytes. The existing test covers determinism and
input preservation. The sample operator recipe in
[`docs/examples/interop.json`](../../docs/examples/interop.json) adds a test
against [RFC 4231, case 1](https://www.rfc-editor.org/rfc/rfc4231.html#section-4.2)
and removes the extra encoding step. Both versions use Go's HMAC and SHA-256
implementations.

Run the following from the Ciphermend project root.

```sh
go test -C examples/interop ./...
go test ./internal/repair -run '^TestInteropRecipe$' -v
```

The first command runs the example's original test. The second loads the
recipe, checks that it applies only to the reviewed source, and constructs a
validation job. For an isolated run on a supported Docker host with the pinned
Go image preloaded, use the following command.

```sh
CIPHERMEND_TEST_DOCKER=1 go test ./internal/repair -run '^TestInteropRecipe$' -count=1 -v
```

The worker applies the same regression test to both snapshots. The original
must fail only the new test. The candidate must pass both tests. The source
in this directory stays unchanged.
