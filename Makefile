GO ?= go
GOFMT ?= gofmt
ROOT ?= .
GO_DIRS := cmd internal examples tools/native

.PHONY: build help check verify fmt fmt-check vet test test-race examples scan cbom test-docker clean

build: ## Build the CLI and worker in bin/ (default)
	$(GO) build -o bin/ ./cmd/ciphermend ./cmd/ciphermend-worker

help: ## List available targets
	@awk -F ':[^#]*## ' '/^[a-z-]+:.*## / {printf "  %-14s %s\n", $$1, $$2}' Makefile

check: verify fmt-check vet test-race examples ## Run the non-Docker CI checks

verify: ## Verify downloaded Go modules
	$(GO) mod verify

fmt: ## Format Go source files
	$(GOFMT) -w $(GO_DIRS)

fmt-check: ## Report formatting differences without editing files
	@$(GOFMT) -d $(GO_DIRS)
	@test -z "$$($(GOFMT) -l $(GO_DIRS))"

vet: ## Run Go static checks
	$(GO) vet ./...

test: ## Test the main and nested example modules
	$(GO) test ./...
	$(GO) test -C examples/interop ./...

test-race: ## Run uncached tests with the race detector
	$(GO) test -race -count=1 ./...
	$(GO) test -C examples/interop -race -count=1 ./...

examples: build ## Scan the Go, JavaScript, TypeScript and Python examples
	bin/ciphermend scan -root examples/interop -recipes docs/examples/interop.json
	bin/ciphermend scan -root examples/javascript -recipes docs/examples/webcrypto.json -config examples/javascript/.github/ciphermend.yml
	bin/ciphermend scan -root examples/typescript -recipes docs/examples/typescript.json -config examples/typescript/.github/ciphermend.yml
	bin/ciphermend scan -root examples/python -goals docs/examples/python-source-goals.json -config examples/python/.github/ciphermend.yml
	bin/ciphermend scan -root examples/signatures -recipes docs/examples/signatures.json -config examples/signatures/.github/ciphermend.yml -format impact
	bin/ciphermend scan -root examples/generation -goals docs/examples/goals.json -config examples/generation/.github/ciphermend.yml

scan: ## Write a local inventory as JSON (ROOT defaults to .)
	@$(GO) run ./cmd/ciphermend scan -root "$(ROOT)"

cbom: ## Write a CycloneDX inventory for ROOT
	@$(GO) run ./cmd/ciphermend scan -root "$(ROOT)" -format cbom

test-docker: ## Run integration tests with preloaded Go and JS images, plus Python when configured
	@test -n "$$CIPHERMEND_JS_IMAGE" || { echo 'Set CIPHERMEND_JS_IMAGE to the preloaded image digest. See internal/worker/README.md.' >&2; exit 1; }
	CIPHERMEND_TEST_DOCKER=1 $(GO) test -p 1 -count=1 -timeout=33m ./internal/worker ./internal/repair ./internal/controller

clean: ## Remove the two built binaries
	$(RM) bin/ciphermend bin/ciphermend-worker
