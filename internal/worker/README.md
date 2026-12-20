# Go validation workers

Hosted and Actions supervisors use the same `go-linux-amd64-v1` profile.
The controller supplies a pinned source snapshot, candidate files, immutable
job digest, image digest, and optional resource limits. Each attempt gets a
fresh job ID. Only the controller decides whether to publish a change.

## Run the local checks

The unit tests use an in-memory HTTP transport for Actions, local signed test
tokens and simulated process output. The Docker checks additionally run both a
seeded regression and an offline module upgrade with real Go tools.

```sh
go test -race ./internal/worker ./internal/controller
docker pull --platform linux/amd64 docker.io/library/golang@sha256:c268a04d59aea0b180ed9946a658cfab9e7b3391dc90eed6e4969ccff98c851f
CIPHERMEND_TEST_DOCKER=1 go test -count=1 -timeout=33m -run '^TestDocker' ./internal/worker
```

The image above is Go 1.25.14 on Debian Bookworm. It handles standard-library
projects. The dependency test supplies an isolated proxy fixture containing
two synthetic versions of one module. No test needs a GitHub or model token.

## Configure a worker

1. Use a disposable host with a local Docker engine, cgroup v2, an amd64 Linux
   toolchain and support for the limits in [docker.go](docker.go). The supervisor
   needs Docker access. Keep it separate from untrusted workloads and do not
   point it at a shared production daemon. A Docker container shares a kernel
   with its host. Use dedicated hosts or VMs per trust boundary.
2. Choose an image by repository and SHA-256 manifest digest in the controller's
   `image` setting. Preload it for hosted validation. The worker never pulls an
   image itself. Select a trusted image without embedded credentials or volumes.
   It must provide Go, a POSIX shell, tar, awk, xargs, cmp and GNU coreutils.
3. For dependencies, build an image with the complete reviewed baseline and
   candidate graphs in a Go file proxy under `/opt/proxy`. Populate it in a
   separate trusted fetch phase with checksum verification enabled. Include
   every needed .info, .mod and .zip file, readable by UID 65534. The
   [example builder](../../docs/examples/build-proxy.sh) handles two historical
   versions of one dependency. The worker uses `GOPROXY=file:///opt/proxy`
   and disables online checksum lookups inside the offline sandbox. The
   approved image and existing go.sum files are trust inputs.
4. For GitHub Actions, set the HTTPS controller origin and the same immutable
   image in the operator's [reusable workflow](../../.github/workflows/worker.yml).
   Use an image the GitHub-hosted runner can pull by digest. Pin this workflow's
   commit both in the controller's `workflow_ref` and in the enrolled repository's
   [caller](../../docs/examples/worker.yml). Install the caller at
   `.github/workflows/ciphermend.yml` on the default branch. The operator
   workflow builds the supervisor from its own [job context](https://docs.github.com/en/actions/reference/workflows-and-actions/contexts#job-context).
   For a private operator repository, enable workflow sharing and pass
   `OPERATOR_READ_TOKEN` as shown in the caller, scoped to read that repository.
   Only the supervisor checkout step uses this optional secret.
5. The controller must have permission to dispatch the caller. The supervisor
   requests an [OIDC token](https://docs.github.com/en/actions/reference/security/oidc)
   with the exact controller origin as audience. The verifier checks GitHub.com's
   signing key, time window, numeric repository and run IDs, source and caller,
   default branch subject, and [reusable workflow identity](https://docs.github.com/en/actions/how-tos/secure-your-work/security-harden-deployments/oidc-with-reusable-workflows).
   This profile accepts the initial GitHub-hosted workflow dispatch with a
   legacy or immutable default subject. Retries need a new controller dispatch.
   The job capability permits source retrieval and result submission only.

## What passes

The snapshot may contain up to 20,000 regular files, 8 MiB per file and 64 MiB
in total. This profile covers one root Go module with cgo disabled. Workspaces,
nested modules, vendor trees and symlinks fail validation. The supervisor streams
a normalized archive to a non-root, network-disabled container with an immutable
image and private scratch space. It never mounts a host directory or the Docker
socket. Each command has four minutes, each validation has fifteen minutes,
and command output is capped at 8 MiB. Raw test output stays out of service logs.

- Dependency updates first resolve the baseline graph and verify that the
  selected module matches `from`. The candidate graph must select `version`.
  Either graph using a replacement blocks acceptance. The resolver verifies
  the module cache, preserves go.mod, and returns only the candidate's refreshed
  go.sum. Both suites must pass and execute tests.
- Registered regressions add the same new test file to both inputs. The named
  top-level test must fail on the baseline and pass in the same package on the
  candidate. A build failure, unrelated failed test, or skipped regression leaves
  validation incomplete. The supervisor checks structured Go test events.
  Repository-controlled tests alone cannot prove arbitrary behavior.
- Each side gets three alternating cold builds with no warm-up. A sample records
  wall time for `go list -export ./...`, cgroup CPU time and peak memory through
  the build, and total compiled package archive bytes. Limits compare medians
  for wall time and peak memory, and absolute growth for archive bytes. Missing
  or inconsistent samples block acceptance. Production request latency, protocol
  sizes, network traffic, and other platforms remain outside this workload.
