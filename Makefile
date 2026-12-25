.PHONY: help build test test-static lint check install clean

help:
	@grep -E '^[a-zA-Z_-]+:.*?## .*$$' $(MAKEFILE_LIST) | awk 'BEGIN {FS = ":.*?## "}; {printf "  %-14s %s\n", $$1, $$2}'

build: ## Build static CGO-free bin/cortex binary
	mkdir -p bin
	CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o bin/cortex ./cmd/cortex

test: ## Run test suite with race detector
	go test -race -count=1 ./...

test-static: ## Run test suite with CGO_ENABLED=0
	CGO_ENABLED=0 go test -count=1 ./...

lint: ## Run go vet static checks
	go vet ./...

check: lint test test-static build ## Run all verification checks

install: build ## Symlink bin/cortex and .agents/skills/agent-cortex
	mkdir -p ~/.local/bin ~/.agents/skills
	ln -sf $(CURDIR)/bin/cortex ~/.local/bin/cortex
	ln -sfn $(CURDIR)/.agents/skills/agent-cortex ~/.agents/skills/agent-cortex

clean: ## Remove build and coverage artifacts
	rm -rf bin cortex coverage.out
