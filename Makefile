# =============================================================================
# Makefile for ipgaze
# =============================================================================
# NEVER run Go or binaries locally - ALL builds use Docker containers
# =============================================================================

# PROJECT_NAME and PROJECT_ORG: IDEA.md project variables first, then git remote, then directory path.
PROJECT_NAME := $(strip $(shell sed -n 's/^project_name:[[:space:]]*//p' IDEA.md 2>/dev/null | head -n1))
ifeq ($(PROJECT_NAME),)
PROJECT_NAME := $(shell remote=$$(git remote get-url origin 2>/dev/null); if [ -n "$$remote" ]; then printf '%s\n' "$$remote" | sed -E 's|.*/([^/]+)$$|\1|; s|\.git$$||'; else basename "$$(pwd)"; fi)
endif
PROJECT_ORG := $(strip $(shell sed -n 's/^project_org:[[:space:]]*//p' IDEA.md 2>/dev/null | head -n1))
ifeq ($(PROJECT_ORG),)
PROJECT_ORG := $(shell remote=$$(git remote get-url origin 2>/dev/null); if [ -n "$$remote" ]; then printf '%s\n' "$$remote" | sed -E 's|.*/([^/]+)/[^/]+(\.git)?$$|\1|'; else basename "$$(dirname "$$(pwd)")"; fi)
endif

# INTERNAL_NAME is frozen at first-time setup (IDEA.md ## Project variables) - used for
# every on-disk identifier so a later PROJECT_NAME rename never orphans paths (PART 3)
INTERNAL_NAME := $(strip $(shell sed -n 's/^internal_name:[[:space:]]*//p' IDEA.md | head -n1))
ifeq ($(INTERNAL_NAME),)
INTERNAL_NAME := $(PROJECT_NAME)
endif

# Local builds only: VERSION env (user override) > non-empty release.txt > short commit id > devel outside git
VERSION ?= $(shell v=; [ ! -r release.txt ] || v=$$(tr -d '[:space:]' < release.txt); if [ -n "$$v" ]; then echo "$$v"; else git rev-parse --short=7 HEAD 2>/dev/null || echo devel; fi)

# Build info - BUILD_EPOCH is the Unix timestamp injected via ldflags; the app
# derives the human-readable build date from it at runtime (never embed a
# pre-formatted date via ldflags - AI.md "Build Info Variables"). BUILD_DATE
# is derived from BUILD_EPOCH in ISO8601 UTC for Docker OCI labels only.
BUILD_EPOCH := $(shell date -u +%s)
BUILD_DATE := $(shell date -u -d @$(BUILD_EPOCH) +"%Y-%m-%dT%H:%M:%SZ" 2>/dev/null || date -u -r $(BUILD_EPOCH) +"%Y-%m-%dT%H:%M:%SZ")
COMMIT_ID := $(shell git rev-parse --short=7 HEAD 2>/dev/null || echo "N/A")

# The reset policy and specification version are embedded into each server build.
SPEC_VERSION := $(shell sed -n '1s/.*\([0-9]\{12\}\)$$/\1/p' AI.md)
SPEC_APP_RESET := $(shell awk '/^## App reset$$/ { section=1; next } /^## / { section=0 } section && /^app_reset:/ { sub(/^[^:]*:[[:space:]]*/, ""); print; exit }' SPEC.md)
SPEC_APP_RESET_ENABLED := $(shell value=$$(printf '%s' '$(SPEC_APP_RESET)' | tr '[:upper:]' '[:lower:]' | tr -d '[:space:]'); result=false; for truth in 1 y t yes true on ok okay ja agree approve permit include active confirm always enable enabled yep yup yeah aye si oui da hai affirmative accept allow grant sure totally; do if [ "$$value" = "$$truth" ]; then result=true; fi; done; printf '%s' "$$result")
SPEC_RESET_CUTOFF_OVERRIDE := $(shell awk '/^## App reset$$/ { section=1; next } /^## / { section=0 } section && /^reset_cutoff:/ { sub(/^[^:]*:[[:space:]]*/, ""); print; exit }' SPEC.md)
SPEC_RESET_FLOOR := $(shell awk '/^## App reset$$/ { section=1; next } /^## / { section=0 } section && /^reset_floor:/ { sub(/^[^:]*:[[:space:]]*/, ""); print; exit }' SPEC.md)
AI_RESET_CUTOFF := $(shell sed -n '/^### No Migrations$$/,/^### Secrets File$$/{/reset cutoff/s/.*`\([0-9]\{12\}\)`.*/\1/p;}' AI.md | head -n1)
SPEC_RESET_CUTOFF := $(shell base='$(AI_RESET_CUTOFF)'; override='$(SPEC_RESET_CUTOFF_OVERRIDE)'; if [ '$(SPEC_APP_RESET_ENABLED)' = true ] && [ -n "$$override" ] && [ "$$override" -gt "$$base" ] 2>/dev/null; then printf '%s' "$$override"; else printf '%s' "$$base"; fi)
ifeq ($(SPEC_APP_RESET_ENABLED),true)
ifneq ($(strip $(SPEC_RESET_CUTOFF_OVERRIDE)),)
ifneq ($(shell printf '%s' '$(SPEC_RESET_CUTOFF_OVERRIDE)' | grep -Eq '^[0-9]{12}$$' && printf valid),valid)
$(error SPEC.md reset_cutoff must be a 12 digit YYYYMMDDHHMM value when app_reset is enabled)
endif
endif
endif
ifneq ($(strip $(SPEC_RESET_FLOOR)),)
ifneq ($(shell printf '%s' '$(SPEC_RESET_FLOOR)' | grep -Eq '^[0-9]{12}$$' && printf valid),valid)
$(error SPEC.md reset_floor must be a 12 digit YYYYMMDDHHMM value)
endif
endif
ifeq ($(shell printf '%s' '$(SPEC_RESET_CUTOFF)' | grep -Eq '^[0-9]{12}$$' && printf valid),valid)
else
$(error AI.md/SPEC.md reset cutoff must be a 12 digit YYYYMMDDHHMM value)
endif

# Official site URL (OPTIONAL - never guess or assume)
# Sources in order of precedence: site.txt > OFFICIAL_SITE env var > empty
OFFICIAL_SITE := $(shell [ -f site.txt ] && head -n 1 site.txt || echo "${OFFICIAL_SITE:-}")

# Linker flags to embed build info. Release recipes add stripping explicitly.
# -trimpath is a go build flag (not an ldflag) and is passed directly on each go build invocation below.
LDFLAGS := \
	-X main.Version=$(VERSION) \
	-X main.CommitID=$(COMMIT_ID) \
	-X main.BuildEpoch=$(BUILD_EPOCH) \
	-X main.OfficialSite=$(OFFICIAL_SITE) \
	-X main.ipgaze_SPEC_VERSION=$(SPEC_VERSION) \
	-X main.AppReset=$(SPEC_APP_RESET) \
	-X main.AppResetCutoff=$(SPEC_RESET_CUTOFF) \
	-X main.AppResetBaseCutoff=$(AI_RESET_CUTOFF) \
	-X main.AppResetFloor=$(SPEC_RESET_FLOOR) \
	-X github.com/apimgr/ipgaze/src.ipgaze_SPEC_VERSION=$(SPEC_VERSION) \
	-X github.com/apimgr/ipgaze/src.AppReset=$(SPEC_APP_RESET_ENABLED) \
	-X github.com/apimgr/ipgaze/src.AppResetCutoff=$(SPEC_RESET_CUTOFF) \
	-X github.com/apimgr/ipgaze/src.AppResetFloor=$(SPEC_RESET_FLOOR)

# Stable project-scoped outputs and caches required by AI.md.
TMP_ROOT ?= $(if $(TMPDIR),$(TMPDIR),$(HOME)/.local/tmp)
PROJECT_TMP_DIR := $(TMP_ROOT)/$(PROJECT_ORG)/$(INTERNAL_NAME)
BINDIR := $(PROJECT_TMP_DIR)/go/bin
RELDIR := $(PROJECT_TMP_DIR)/go/release
BUILD_BINDIR := $(PROJECT_TMP_DIR)/go/bin
BUILD_OUTPUT_MOUNT := -v $(PROJECT_TMP_DIR):$(PROJECT_TMP_DIR)

# Build targets (8 platforms)
PLATFORMS ?= linux/amd64,linux/arm64,darwin/amd64,darwin/arm64,windows/amd64,windows/arm64,freebsd/amd64,freebsd/arm64

# Docker - Set REGISTRY based on your platform (ghcr.io, registry.gitlab.com, git.example.com)
REGISTRY ?= ghcr.io/$(shell printf '%s' '$(PROJECT_ORG)/$(INTERNAL_NAME)' | tr '[:upper:]' '[:lower:]')

# Go cache directories (persistent across builds, bind-mounted into Docker)
GO_CACHE  ?= $(PROJECT_TMP_DIR)/go/mod
GO_BUILD  ?= $(PROJECT_TMP_DIR)/go/build
GO_BUILD_MAX_MB ?= 20480

# Resource limits for build containers
# 8g leaves room for govulncheck while GOMEMLIMIT bounds the Go heap at 4 GiB.
DOCKER_MEM  ?= 8g
DOCKER_CPUS ?= 2
DOCKER_CPU_SHARES ?= 256
DOCKER_TIMEOUT ?= 3600

# GO_DOCKER_RUN: shared docker run prefix (no image) so targets can add mounts before the image
GO_DOCKER_RUN := timeout -k 30 $(DOCKER_TIMEOUT) docker run --rm --no-healthcheck \
	--name $(PROJECT_NAME)-$$(head -c6 /dev/urandom | od -An -tx1 | tr -d ' \n' | cut -c1-8) \
	--memory=$(DOCKER_MEM) --cpus=$(DOCKER_CPUS) --cpu-shares=$(DOCKER_CPU_SHARES) \
	$(BUILD_OUTPUT_MOUNT) \
	-v $(PWD):/app:ro \
	-v $(GO_CACHE):/usr/local/share/go/pkg/mod \
	-v $(GO_BUILD):/usr/local/share/go/cache \
	-w /app \
	-e CGO_ENABLED=0 \
	-e PROJECT_TMP_DIR=$(PROJECT_TMP_DIR) \
	-e PROJECT_ORG=$(PROJECT_ORG) \
	-e INTERNAL_NAME=$(INTERNAL_NAME) \
	-e GOMODCACHE=/usr/local/share/go/pkg/mod \
	-e GOCACHE=/usr/local/share/go/cache \
	-e GOMEMLIMIT=4GiB \
	-e GOFLAGS=-buildvcs=false
GO_TEST_REMOTE_DB_ENV := $(foreach name,IPGAZE_TEST_POSTGRES_URL IPGAZE_TEST_MYSQL_URL IPGAZE_TEST_MSSQL_URL,$(if $(value $(name)),-e $(name)))
GO_DOCKER := $(GO_DOCKER_RUN) casjaysdev/go:latest
GO_TEST_TIMEOUT ?= 30m
# CGO_ENABLED=0 and GOFLAGS=-buildvcs=false are casjaysdev/go:latest defaults; set explicitly for clarity

.DEFAULT_GOAL := help
.PHONY: build test lint release docker clean help

# =============================================================================
# BUILD - Build all platforms + local binary (via Docker with cached modules)
# =============================================================================
build: clean
	@mkdir -p $(BINDIR) $(GO_CACHE) $(GO_BUILD)
	@echo "Building version $(VERSION)..."
	@$(GO_DOCKER_RUN) -e BUILD_LDFLAGS="$(LDFLAGS)" casjaysdev/go:latest sh -c ' \
		set -e; \
		BUILD_CACHE_MB=$$(du -sm "$$GOCACHE" | cut -f1); \
		if [ "$$BUILD_CACHE_MB" -ge "$(GO_BUILD_MAX_MB)" ]; then go clean -cache; fi; \
		go mod download; \
		bash scripts/check-api-snapshots.sh; \
		echo "Building $(PROJECT_NAME) (local platform)..."; \
		GOOS=$$(go env GOOS) GOARCH=$$(go env GOARCH) go build -buildvcs=false -gcflags="all=-N -l" -ldflags "$$BUILD_LDFLAGS" -o $(BUILD_BINDIR)/$(PROJECT_NAME) ./src; \
		if [ -d src/client ]; then \
			echo "Building $(PROJECT_NAME)-cli (local platform)..."; \
			GOOS=$$(go env GOOS) GOARCH=$$(go env GOARCH) go build -buildvcs=false -gcflags="all=-N -l" -ldflags "$$BUILD_LDFLAGS" -o $(BUILD_BINDIR)/$(PROJECT_NAME)-cli ./src/client; \
		fi; \
		for platform in $$(echo "$(PLATFORMS)" | tr "," " "); do \
			OS=$${platform%/*}; ARCH=$${platform#*/}; EXT=""; \
			if [ "$$OS" = "windows" ]; then EXT=".exe"; fi; \
			echo "Building server $$OS/$$ARCH..."; \
			GOOS=$$OS GOARCH=$$ARCH go build -buildvcs=false -gcflags="all=-N -l" -ldflags "$$BUILD_LDFLAGS" -o $(BUILD_BINDIR)/$(PROJECT_NAME)-$$OS-$$ARCH$$EXT ./src; \
			if [ -d src/client ]; then \
				echo "Building CLI $$OS/$$ARCH..."; \
				GOOS=$$OS GOARCH=$$ARCH go build -buildvcs=false -gcflags="all=-N -l" -ldflags "$$BUILD_LDFLAGS" -o $(BUILD_BINDIR)/$(PROJECT_NAME)-cli-$$OS-$$ARCH$$EXT ./src/client; \
			fi; \
		done'

	@test -s "$(BINDIR)/$(PROJECT_NAME)" || { echo "ERROR: missing local server binary" >&2; exit 1; }
	@if [ -d src/client ]; then test -s "$(BINDIR)/$(PROJECT_NAME)-cli" || { echo "ERROR: missing local CLI binary" >&2; exit 1; }; fi
	@for platform in $$(echo "$(PLATFORMS)" | tr "," " "); do \
		OS=$${platform%/*}; ARCH=$${platform#*/}; EXT=""; [ "$$OS" != windows ] || EXT=.exe; \
		test -s "$(BINDIR)/$(PROJECT_NAME)-$$OS-$$ARCH$$EXT" || { echo "ERROR: missing server binary for $$platform" >&2; exit 1; }; \
		if [ -d src/client ]; then test -s "$(BINDIR)/$(PROJECT_NAME)-cli-$$OS-$$ARCH$$EXT" || { echo "ERROR: missing CLI binary for $$platform" >&2; exit 1; }; fi; \
	done
	@echo "Build complete: $(BINDIR)/"

# =============================================================================
# RELEASE - Build production artifacts without publishing
# =============================================================================
release:
	@if [ -L "$(RELDIR)" ]; then echo "ERROR: refusing to remove symlink: $(RELDIR)" >&2; exit 1; fi
	@if [ -d "$(RELDIR)" ]; then rm -r -- "$(RELDIR)"; fi
	@mkdir -p $(RELDIR) $(GO_CACHE) $(GO_BUILD)
	@echo "Building production artifacts for $(VERSION)..."
	@$(GO_DOCKER_RUN) -e BUILD_LDFLAGS="-s -w $(LDFLAGS)" casjaysdev/go:latest sh -c ' \
		set -e; \
		BUILD_CACHE_MB=$$(du -sm "$$GOCACHE" | cut -f1); \
		if [ "$$BUILD_CACHE_MB" -ge "$(GO_BUILD_MAX_MB)" ]; then go clean -cache; fi; \
		go mod download; \
		for platform in $$(echo "$(PLATFORMS)" | tr "," " "); do \
			OS=$${platform%/*}; ARCH=$${platform#*/}; EXT=""; [ "$$OS" != windows ] || EXT=.exe; \
			GOOS=$$OS GOARCH=$$ARCH go build -buildvcs=false -trimpath -ldflags "$$BUILD_LDFLAGS" -o $(RELDIR)/$(PROJECT_NAME)-$$OS-$$ARCH$$EXT ./src; \
			if [ -d src/client ]; then GOOS=$$OS GOARCH=$$ARCH go build -buildvcs=false -trimpath -ldflags "$$BUILD_LDFLAGS" -o $(RELDIR)/$(PROJECT_NAME)-cli-$$OS-$$ARCH$$EXT ./src/client; fi; \
		done'
	@printf '%s\n' "$(VERSION)" > $(RELDIR)/version.txt
	@tar --exclude='.git' --exclude='.github' --exclude='.gitea' --exclude='.forgejo' \
		--exclude='.claude/settings.local.json' --exclude='.claude/*.lock' --exclude='.claude/backups' --exclude='.claude/cache' --exclude='.claude/history.jsonl' \
		--exclude='.cursor/settings.json' --exclude='.windsurf/settings.json' --exclude='CLAUDE.local.md' \
		--exclude='./volumes' --exclude='binaries' --exclude='releases' --exclude='*.tar.gz' \
		-czf $(RELDIR)/$(PROJECT_NAME)-$(VERSION)-source.tar.gz .
	@cd $(RELDIR) && \
		FILES="$$(find . -maxdepth 1 -type f ! -name 'sha256.txt' ! -name 'sha512.txt' -printf '%f\n' | LC_ALL=C sort)" && \
		printf '%s\n' "$$FILES" | xargs sha256sum > sha256.txt && \
		printf '%s\n' "$$FILES" | xargs sha512sum > sha512.txt
	@echo "Production artifacts complete: $(RELDIR)/"

# =============================================================================
# DOCKER - Build the container for the local platform
# =============================================================================
# Uses multi-stage Dockerfile - Go compilation happens inside Docker
# No pre-built binaries needed
docker:
	@echo "Building Docker image $(VERSION)..."

	# Ensure buildx is available
	@docker buildx version > /dev/null 2>&1 || (echo "docker buildx required" && exit 1)

	# Create/use the ONE shared builder (never one per project: every builder is long-lived)
	@docker buildx create --name multiarch-builder --use 2>/dev/null || \
		docker buildx use multiarch-builder

	# Build for the local platform; CI publishes multi-architecture images.
	@docker buildx build \
		-f docker/Dockerfile \
		--load \
		--build-arg VERSION="$(VERSION)" \
		--build-arg BUILD_DATE="$(BUILD_DATE)" \
		--build-arg COMMIT_ID="$(COMMIT_ID)" \
		--build-arg BUILD_EPOCH="$(BUILD_EPOCH)" \
		--build-arg OFFICIAL_SITE="$(OFFICIAL_SITE)" \
		--label "maintainer=apimgr <apimgr@casjay.pro>" \
		--label "org.opencontainers.image.vendor=$(PROJECT_ORG)" \
		--label "org.opencontainers.image.authors=$(PROJECT_ORG)" \
		--label "org.opencontainers.image.title=$(PROJECT_NAME)" \
		--label "org.opencontainers.image.base.name=$(PROJECT_NAME)" \
		--label "org.opencontainers.image.description=$(PROJECT_NAME) - self-hosted IP lookup service with GeoIP information" \
		--label "org.opencontainers.image.licenses=GPL-3.0-or-later" \
		--label "org.opencontainers.image.created=$(BUILD_DATE)" \
		--label "org.opencontainers.image.version=$(VERSION)" \
		--label "org.opencontainers.image.schema-version=$(VERSION)" \
		--label "org.opencontainers.image.revision=$(COMMIT_ID)" \
		--label "org.opencontainers.image.url=https://github.com/apimgr/ipgaze" \
		--label "org.opencontainers.image.source=https://github.com/apimgr/ipgaze" \
		--label "org.opencontainers.image.documentation=https://github.com/apimgr/ipgaze/tree/main/docs" \
		--label "org.opencontainers.image.vcs-type=Git" \
		--label "com.github.containers.toolbox=false" \
		--annotation "manifest:maintainer=apimgr <apimgr@casjay.pro>" \
		--annotation "manifest:org.opencontainers.image.vendor=$(PROJECT_ORG)" \
		--annotation "manifest:org.opencontainers.image.authors=$(PROJECT_ORG)" \
		--annotation "manifest:org.opencontainers.image.title=$(PROJECT_NAME)" \
		--annotation "manifest:org.opencontainers.image.base.name=$(PROJECT_NAME)" \
		--annotation "manifest:org.opencontainers.image.description=$(PROJECT_NAME) - self-hosted IP lookup service with GeoIP information" \
		--annotation "manifest:org.opencontainers.image.licenses=GPL-3.0-or-later" \
		--annotation "manifest:org.opencontainers.image.created=$(BUILD_DATE)" \
		--annotation "manifest:org.opencontainers.image.version=$(VERSION)" \
		--annotation "manifest:org.opencontainers.image.schema-version=$(VERSION)" \
		--annotation "manifest:org.opencontainers.image.revision=$(COMMIT_ID)" \
		--annotation "manifest:org.opencontainers.image.url=https://github.com/apimgr/ipgaze" \
		--annotation "manifest:org.opencontainers.image.source=https://github.com/apimgr/ipgaze" \
		--annotation "manifest:org.opencontainers.image.documentation=https://github.com/apimgr/ipgaze/tree/main/docs" \
		--annotation "manifest:org.opencontainers.image.vcs-type=Git" \
		--annotation "manifest:com.github.containers.toolbox=false" \
		-t $(REGISTRY):$(VERSION) \
		-t $(REGISTRY):latest \
		.
	@tests/image.sh $(REGISTRY):$(VERSION)

	@echo "Docker build complete: $(REGISTRY):$(VERSION)"

# =============================================================================
# TEST - Run CI quality gates, Go tests, and basic binary checks
# =============================================================================
# Coverage gate: >= 60% required. Never skip with -short or -count=0.
# Test output goes to a disposable child of the stable project temp root.
test:
	@mkdir -p $(GO_CACHE) $(GO_BUILD)
	@echo "Running lint, vulnerability, CSS, and Go checks..."
	@$(GO_DOCKER_RUN) -e BUILD_LDFLAGS="$(LDFLAGS)" $(GO_TEST_REMOTE_DB_ENV) casjaysdev/go:latest sh -c " \
		TEST_ROOT= && \
		TEST_BASE=\"$(PROJECT_TMP_DIR)/runs\" && \
		cleanup() { \
			if [ -n \"\$$TEST_ROOT\" ] && [ -d \"\$$TEST_ROOT\" ] && [ ! -L \"\$$TEST_ROOT\" ]; then \
				case \"\$$TEST_ROOT\" in \"\$$TEST_BASE/$(INTERNAL_NAME)-\"*) rm -r -- \"\$$TEST_ROOT\" ;; esac; \
			fi; \
		} && \
		trap cleanup EXIT && \
		mkdir -p \"\$$TEST_BASE\" && \
		TEST_ROOT=\$$(mktemp -d \"\$$TEST_BASE/$(INTERNAL_NAME)-XXXXXX\") && \
		export TMPDIR=\$$TEST_ROOT && \
		BUILD_CACHE_MB=\$$(du -sm "\$$GOCACHE" | cut -f1) && \
		if [ "\$$BUILD_CACHE_MB" -ge "$(GO_BUILD_MAX_MB)" ]; then go clean -cache; fi && \
		go mod download && \
		bash scripts/check-api-snapshots.sh && \
		go vet ./... && \
		staticcheck ./... && \
		govulncheck ./... && \
		shellcheck tests/*.sh && \
		shfmt -d -i 2 -ci tests/*.sh && \
		mkdir -p \$$TEST_ROOT/data && \
		go test -timeout $(GO_TEST_TIMEOUT) -v -cover -ldflags \"\$$BUILD_LDFLAGS\" ./... -args -test.gocoverdir=\$$TEST_ROOT/data && \
		go tool covdata textfmt -i=\$$TEST_ROOT/data -o=\$$TEST_ROOT/coverage.out && \
		COVERAGE=\$$(go tool cover -func=\$$TEST_ROOT/coverage.out | grep total | awk '{print \$$3}' | sed 's/%//') && \
		echo \"Coverage: \$$COVERAGE%\" && \
		if [ \$$(echo \"\$$COVERAGE < 60\" | bc -l) -eq 1 ]; then \
			echo \"ERROR: Coverage is \$$COVERAGE%, must be >= 60%\"; exit 1; \
		fi && \
		echo \"Tests complete - Coverage: \$$COVERAGE% (>= 60% required) ✓\""
	@./tests/run_tests.sh

# =============================================================================
# LINT - Run Go and shell linters without tests
# =============================================================================
lint:
	@mkdir -p $(GO_CACHE) $(GO_BUILD)
	@echo "Running Go and shell lint checks..."
	@$(GO_DOCKER_RUN) casjaysdev/go:latest sh -c ' \
		set -e; \
		go mod download; \
		go vet ./...; \
		staticcheck ./...; \
		shellcheck tests/*.sh; \
		shfmt -d -i 2 -ci tests/*.sh'

# =============================================================================
# CLEAN - Remove build artifacts
# =============================================================================
clean:
	@for target in "$(BINDIR)" "$(RELDIR)"; do \
		if [ -L "$$target" ]; then echo "ERROR: refusing to remove symlink: $$target" >&2; exit 1; fi; \
		if [ -d "$$target" ]; then rm -r -- "$$target"; fi; \
	done

# =============================================================================
# HELP - List the supported targets
# =============================================================================
help:
	@printf "Targets: build test lint release docker clean help\n"
