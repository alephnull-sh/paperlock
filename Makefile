BIN     := paperlock
VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
LDFLAGS := -s -w -X github.com/alephnull-sh/paperlock/internal/cli.Version=$(VERSION)
DIST    := dist
GOVULNCHECK_VERSION := v1.10.0
GO_BIN  := $(shell go env GOROOT)/bin/go

RELEASE_TARGETS := darwin-arm64 darwin-amd64 linux-amd64 linux-arm64 windows-amd64 windows-arm64

.PHONY: build static-build test race vet fmt fmt-check check tidy-check cross-build validate vuln release

build:
	CGO_ENABLED=0 "$(GO_BIN)" build -trimpath -ldflags '$(LDFLAGS)' -o bin/$(BIN) ./cmd/paperlock

static-build:
	CGO_ENABLED=0 "$(GO_BIN)" build -trimpath -ldflags '$(LDFLAGS)' -o /dev/null ./cmd/paperlock

test:
	"$(GO_BIN)" test ./...

race:
	"$(GO_BIN)" test -race ./...

vet:
	"$(GO_BIN)" vet ./...

fmt:
	gofmt -l -w .

fmt-check:
	@test -z "$$(gofmt -l .)" || (echo "gofmt needed:"; gofmt -l .; exit 1)

check: fmt-check vet test race

tidy-check:
	@set -eu; \
	tmpmod=.paperlock-tidy.$$$$.mod; \
	tmpsum=$${tmpmod%.mod}.sum; \
	trap 'rm -f "$$tmpmod" "$$tmpsum"' EXIT HUP INT TERM; \
	cp go.mod "$$tmpmod"; \
	if [ -f go.sum ]; then cp go.sum "$$tmpsum"; fi; \
	"$(GO_BIN)" mod tidy -modfile="$$tmpmod"; \
	diff -u go.mod "$$tmpmod"; \
	if [ -f go.sum ]; then \
		diff -u go.sum "$$tmpsum"; \
	elif [ -s "$$tmpsum" ]; then \
		echo "go mod tidy would create go.sum"; \
		exit 1; \
	fi

cross-build:
	@for t in $(RELEASE_TARGETS); do \
		goos=$${t%-*}; goarch=$${t#*-}; \
		echo "verifying $$goos/$$goarch"; \
		GOTOOLCHAIN=local CGO_ENABLED=0 GOOS=$$goos GOARCH=$$goarch "$(GO_BIN)" build -trimpath -ldflags '$(LDFLAGS)' -o /dev/null ./cmd/paperlock || exit 1; \
	done

validate: check static-build cross-build tidy-check

vuln:
	"$(GO_BIN)" run golang.org/x/vuln/cmd/govulncheck@$(GOVULNCHECK_VERSION) ./...

fuzz:
	"$(GO_BIN)" test -fuzz=FuzzLoadCandidateAndDialects -fuzztime=10s ./internal/candidate

release:
	mkdir -p $(DIST)
	@for t in $(RELEASE_TARGETS); do \
		goos=$${t%-*}; goarch=$${t#*-}; ext=""; \
		[ "$$goos" = "windows" ] && ext=".exe"; \
		out="$(DIST)/$(BIN)_$(VERSION)_$$t$$ext"; \
		echo "building $$out"; \
		GOTOOLCHAIN=local CGO_ENABLED=0 GOOS=$$goos GOARCH=$$goarch "$(GO_BIN)" build -trimpath -ldflags '$(LDFLAGS)' -o "$$out" ./cmd/paperlock || exit 1; \
	done
	(cd $(DIST) && sha256sum $(BIN)_$(VERSION)_* > checksums.txt)
