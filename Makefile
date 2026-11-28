GO ?= go
GOTOOLCHAIN ?= local
TOOLS_BIN_DIR ?= $(CURDIR)/.tools/bin
GOVULNCHECK_VERSION := v1.10.0
GOVULNCHECK := $(TOOLS_BIN_DIR)/govulncheck
GO_SOURCE_DIRS := cmd internal
GO_FILES := $(shell find $(GO_SOURCE_DIRS) -type f -name '*.go' -print)

.PHONY: help fmt-check vet test test-race tidy-check lint check tools vulncheck

help:
	@printf '%s\n' \
		'Local quality targets:' \
		'  fmt-check  Check Go formatting without rewriting files.' \
		'  vet        Run go vet with the local Go toolchain.' \
		'  test       Run the whole Go test suite.' \
		'  test-race  Run the whole Go test suite with race detection.' \
		'  tidy-check Check module tidiness offline without rewriting files.' \
		'  lint       Run fmt-check and vet.' \
		'  check      Run the ordinary offline quality baseline.' \
		'  tools      Install govulncheck@$(GOVULNCHECK_VERSION) locally (network/download).'
	@printf '%s\n' \
		'  vulncheck  Run the local govulncheck binary (may query the vulnerability database).' \
		'' \
		'check does not install tools, run race detection, or access a network.'

fmt-check:
	@go_root="$$(env GOTOOLCHAIN=$(GOTOOLCHAIN) $(GO) env GOROOT)"; \
	unformatted="$$("$$go_root/bin/gofmt" -l $(GO_FILES))"; \
	if [ -n "$$unformatted" ]; then \
		printf '%s\n' 'Go files require gofmt:' >&2; \
		printf '%s\n' "$$unformatted" >&2; \
		exit 1; \
	fi

vet:
	@env GOTOOLCHAIN=$(GOTOOLCHAIN) GOPROXY=off $(GO) vet ./...

test:
	@env GOTOOLCHAIN=$(GOTOOLCHAIN) GOPROXY=off $(GO) test ./...

test-race:
	@env GOTOOLCHAIN=$(GOTOOLCHAIN) GOPROXY=off $(GO) test -race ./...

tidy-check:
	@env GOTOOLCHAIN=$(GOTOOLCHAIN) GOPROXY=off $(GO) mod tidy -diff

lint: fmt-check vet

check: fmt-check vet test tidy-check

tools:
	@mkdir -p "$(TOOLS_BIN_DIR)"
	@env GOTOOLCHAIN=$(GOTOOLCHAIN) GOBIN="$(TOOLS_BIN_DIR)" $(GO) install golang.org/x/vuln/cmd/govulncheck@$(GOVULNCHECK_VERSION)

vulncheck:
	@test -x "$(GOVULNCHECK)" || { \
		printf '%s\n' 'govulncheck is not installed; run make tools after authorizing its network download.' >&2; \
		exit 1; \
	}
	@printf '%s\n' 'Running govulncheck; its vulnerability-database lookup may use the network.'
	@"$(GOVULNCHECK)" ./...
