package worker

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

// The image and commands come from the controller and trusted supervisor.
// All repository files arrive over stdin. No bind mounts or Docker socket.
const sandboxSetup = `
set -eu
umask 077
cd /tmp
mkdir src
cd src
# Require effective cgroup v2 limits and the requested Linux toolchain.
[ "$(cat /sys/fs/cgroup/memory.max)" = 2147483648 ] &&
[ "$(cat /sys/fs/cgroup/pids.max)" = 256 ] &&
[ "$(awk '{print $1/$2}' /sys/fs/cgroup/cpu.max)" = 2 ] &&
[ -r /sys/fs/cgroup/memory.peak ] || exit 125
tar -xf -
`

const setup = sandboxSetup + `
[ "$(go env GOHOSTOS GOHOSTARCH | xargs)" = "linux amd64" ] || exit 125
`

const resolveScript = setup + `
cp go.mod /tmp/original
go mod download "$1" > /dev/null
go list -mod=mod -buildvcs=false -deps -test ./... > /dev/null
go mod verify > /dev/null
cmp -s /tmp/original go.mod
go list -mod=readonly -m -f '{{if not .Replace}}{{.Path}} {{.Version}}{{end}}' "$1"
cat go.sum
`

// Measure builds separately from repository test execution. Each sample
// starts with a fresh build cache and cgroup. Only the image's tools run here.
const measureScript = setup + `
start=$(date +%s%N)
go list -mod=readonly -buildvcs=false -export -f '{{.Export}}' ./... >/tmp/exports
end=$(date +%s%N)
peak=$(cat /sys/fs/cgroup/memory.peak)
cpu=$(awk '$1=="usage_usec"{print $2}' /sys/fs/cgroup/cpu.stat)
size=0
while IFS= read -r file; do
  size=$((size + $(stat -c %s -- "$file")))
done </tmp/exports
printf '%s %d %s %s %d\n' "$(go env GOVERSION)" "$((end-start))" "$cpu" "$peak" "$size"
`

const testScript = setup + `
exec go test -mod=readonly -buildvcs=false -json -count=1 -timeout=2m ./...
`

var errBackend = errors.New("unsupported_backend_capability")

type executor func(ctx context.Context, image string, source []byte, script string, args ...string) ([]byte, int, error)

func dockerArgs(name, image, script string, args ...string) []string {
	cmd := []string{
		"run", "--rm", "--name", name, "--pull=never", "--platform=linux/amd64",
		"--network=none", "--cap-drop=ALL", "--security-opt=no-new-privileges",
		"--read-only", "--no-healthcheck", "--log-driver=none", "--cgroupns=private",
		"--pids-limit=256", "--cpus=2", "--memory=2g", "--memory-swap=2g",
		"--ulimit=core=0", "--user=65534:65534", "--tmpfs=/tmp:rw,nosuid,nodev,exec,size=1536m,mode=1777",
		"--env=HOME=/tmp", "--env=GOCACHE=/tmp/cache", "--env=GOPATH=/tmp/go",
		"--env=GOPROXY=file:///opt/proxy", "--env=GOSUMDB=off", "--env=GOTOOLCHAIN=local",
		"--env=GOENV=off", "--env=GOWORK=off", "--env=CGO_ENABLED=0",
		"--entrypoint=/bin/sh", "-i", image, "-c", script, "harness",
	}
	return append(cmd, args...)
}

// Only a trusted supervisor environment may select the local daemon. Neither
// the job envelope nor the repository controls this setting.
func dockerClientEnv(cfg string) ([]string, error) {
	env := []string{"PATH=" + os.Getenv("PATH"), "DOCKER_CONFIG=" + cfg, "HOME=" + cfg}
	if host := os.Getenv("CIPHERMEND_DOCKER_HOST"); host != "" {
		socket, ok := strings.CutPrefix(host, "unix://")
		if !ok || !filepath.IsAbs(socket) || socket == "/" || filepath.Clean(socket) != socket ||
			strings.ContainsAny(socket, "?#%:\\\r\n\t") {
			return nil, errBackend
		}
		env = append(env, "DOCKER_HOST="+host)
	}
	return env, nil
}

func docker(ctx context.Context, image string, source []byte, script string, args ...string) ([]byte, int, error) {
	ctx, cancel := context.WithTimeout(ctx, 4*time.Minute)
	defer cancel()
	// A fresh CLI profile prevents ambient registry or proxy credentials
	// from being injected into the container by Docker's client config.
	cfg, err := os.MkdirTemp("", "validation-client-*")
	if err != nil {
		return nil, -1, errBackend
	}
	defer os.RemoveAll(cfg)
	env, err := dockerClientEnv(cfg)
	if err != nil {
		return nil, -1, err
	}
	command := func(ctx context.Context, argv ...string) *exec.Cmd {
		cmd := exec.CommandContext(ctx, "docker", argv...)
		cmd.Env = env
		cmd.WaitDelay = 3 * time.Second
		return cmd
	}
	name := fmt.Sprintf("ciphermend-%x", rand.Text())
	cmd := command(ctx, dockerArgs(name, image, script, args...)...)
	cmd.Stdin = bytes.NewReader(source)
	stdout, err := cmd.StdoutPipe()
	if err != nil || cmd.Start() != nil {
		return nil, -1, errBackend
	}
	const maxOutput = 8 << 20
	out, readErr := io.ReadAll(io.LimitReader(stdout, maxOutput+1))
	if readErr != nil || len(out) > maxOutput {
		cancel()
	}
	err = cmd.Wait()
	if ctx.Err() != nil {
		// Killing an attached docker client does not stop its container.
		cleanup, stop := context.WithTimeout(context.Background(), 10*time.Second)
		defer stop()
		_ = command(cleanup, "rm", "-f", name).Run()
		return nil, -1, errors.New("sandbox timeout or output limit")
	}
	if err != nil {
		if exit, ok := err.(*exec.ExitError); ok && exit.ExitCode() > 0 && exit.ExitCode() < 125 {
			return out, exit.ExitCode(), nil
		}
		return nil, -1, errBackend
	}
	return out, 0, nil
}
