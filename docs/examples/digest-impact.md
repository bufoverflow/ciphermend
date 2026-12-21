# Generated digest repair measurements

The [Node fixture](../../examples/generation) and [generation contract](goals.json) produced these values during one local Linux amd64 Docker validation with Node 26.15.0. The regression and ordinary tests passed on the candidate.

Synthetic Node.js digest benchmark (sha384, base64url). Encoded output measured 64 B before and 64 B after. The original hashes the whole backing buffer. The patch hashes the selected view directly. The original processes twice as many bytes, so these measurements cannot establish an equal-work speedup or predict production latency.

Median wall time and process CPU per operation in microseconds across three batches after warm-up.

|View|Backing|Batch|Metric|Before|After|Delta|
|---|---|---:|---|---:|---:|---:|
|1 KiB|2048 B|1024|Wall|13.283|2.764|-10.519|
|1 KiB|2048 B|1024|CPU|18.965|5.542|-13.423|
|1 MiB|2097152 B|8|Wall|2608.469|1317.125|-1291.344|
|1 MiB|2097152 B|8|CPU|2609.000|1339.125|-1269.875|
