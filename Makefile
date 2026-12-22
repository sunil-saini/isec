VERSION := $(shell v=$$(git describe --tags --always --dirty 2>/dev/null); echo $${v:-dev})
# ~/.local/bin is on PATH in most setups, unlike Go's ~/go/bin; override with BINDIR=...
BINDIR  ?= $(HOME)/.local/bin

PKG     := github.com/sunil-saini/isec/internal/version
LDFLAGS := -X $(PKG).Version=$(VERSION) -X $(PKG).Commit=$(shell git rev-parse --short HEAD) -X $(PKG).Date=$(shell git log -1 --format=%cs)

.PHONY: help install uninstall test vet fmt sonar-up sonar-down

help: ## Show this help
	@grep -E '^[a-z-]+:.*## ' $(MAKEFILE_LIST) | awk -F':.*## ' '{printf "  %-12s %s\n", $$1, $$2}'

install: ## Build this clone and install it into $(BINDIR)
	@mkdir -p $(BINDIR)
	go build -ldflags "$(LDFLAGS)" -o $(BINDIR)/isec .
	@echo "installed $(BINDIR)/isec $(VERSION); next: isec doctor"

uninstall: ## Remove the isec command (SonarQube data stays: isec sonar purge)
	rm -f $(BINDIR)/isec

test: ## Unit tests
	go test ./...

vet: ## go vet
	go vet ./...

fmt: ## gofmt
	gofmt -w .

sonar-up: ## Start the local SonarQube
	go run . sonar up

sonar-down: ## Stop the local SonarQube (data kept)
	go run . sonar down
