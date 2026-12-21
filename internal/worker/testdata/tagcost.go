// The trusted worker compiles this standalone program in an empty sandbox.
// Measure representative standard library calls, never repository code.
package main

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"runtime"
	"syscall"
	"time"
)

const batch = 1024

var key [32]byte
var message [1024]byte

func tag(encoded bool) []byte {
	h := hmac.New(sha256.New, key[:])
	h.Write(message[:])
	if encoded {
		return []byte(hex.EncodeToString(h.Sum(nil)))
	}
	return h.Sum(nil)
}

func cpuUS() int64 {
	var used syscall.Rusage
	if syscall.Getrusage(syscall.RUSAGE_SELF, &used) != nil {
		os.Exit(1)
	}
	return (used.Utime.Nano() + used.Stime.Nano()) / 1000
}

type sample struct {
	NS  int64 `json:"latency_ns"`
	CPU int64 `json:"cpu_us"`
}

func measure(encoded bool) (sample, uint64, int) {
	var startMem, endMem runtime.MemStats
	runtime.ReadMemStats(&startMem)
	cpu := cpuUS()
	start := time.Now()
	var result []byte
	for range batch {
		result = tag(encoded)
	}
	elapsed := time.Since(start).Nanoseconds()
	cost := cpuUS() - cpu
	runtime.ReadMemStats(&endMem)
	runtime.KeepAlive(result)
	return sample{elapsed, cost}, endMem.Mallocs - startMem.Mallocs, len(result)
}

func main() {
	for range 64 {
		tag(true)
		tag(false)
	}
	var before, after [3]sample
	var beforeAllocs, afterAllocs [3]uint64
	var hexBytes, rawBytes int
	for i := range before {
		// Alternate the order of adjacent trials to reduce ordering effects.
		if i%2 == 0 {
			before[i], beforeAllocs[i], hexBytes = measure(true)
			after[i], afterAllocs[i], rawBytes = measure(false)
		} else {
			after[i], afterAllocs[i], rawBytes = measure(false)
			before[i], beforeAllocs[i], hexBytes = measure(true)
		}
	}
	if err := json.NewEncoder(os.Stdout).Encode(map[string]any{
		"toolchain": runtime.Version(), "batch": batch, "before_bytes": hexBytes, "after_bytes": rawBytes,
		"before": before, "after": after, "before_allocs": beforeAllocs, "after_allocs": afterAllocs,
	}); err != nil {
		os.Exit(1)
	}
}
