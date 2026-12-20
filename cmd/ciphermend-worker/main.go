// Command ciphermend-worker is the trusted Actions supervisor.
package main

import (
	"context"
	"fmt"
	"os"
	"os/signal"
	"syscall"

	"github.com/bufoverflow/ciphermend/internal/worker"
)

func main() {
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	if err := worker.Actions(ctx); err != nil {
		// No job, repository, or error details in public Actions logs.
		fmt.Fprintln(os.Stderr, "Validation incomplete. Check the controller for details.")
		os.Exit(1)
	}
}
