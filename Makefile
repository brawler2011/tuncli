GO ?= go
BUILD_DIR ?= build
DIST_DIR ?= dist
VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
LDFLAGS := -s -w -X main.version=$(VERSION)
# mihomo used by tests; override MIHOMO to test against another binary.
MIHOMO_VERSION ?= v1.19.34
MIHOMO ?= $(BUILD_DIR)/mihomo

.PHONY: build test test-e2e check fmt release install clean help

build: ## Build build/tuncli
	CGO_ENABLED=0 $(GO) build -trimpath -ldflags '$(LDFLAGS)' -o $(BUILD_DIR)/tuncli .

$(BUILD_DIR)/mihomo:
	mkdir -p $(BUILD_DIR)
	curl -fsSL https://github.com/MetaCubeX/mihomo/releases/download/$(MIHOMO_VERSION)/mihomo-linux-amd64-$(MIHOMO_VERSION).gz | gunzip >$@.tmp
	chmod +x $@.tmp
	mv $@.tmp $@

test: $(MIHOMO) ## Unit tests, generated configs validated by mihomo -t
	MIHOMO_BIN=$(abspath $(MIHOMO)) $(GO) test ./...

test-e2e: build $(MIHOMO) ## End-to-end test in throwaway network namespaces (no root)
	test/netns-test.sh $(BUILD_DIR)/tuncli $(MIHOMO)

check: ## gofmt, vet, unit tests
	@test -z "$$(gofmt -l .)" || { gofmt -l .; exit 1; }
	$(GO) vet ./...
	$(MAKE) test

fmt: ## Format sources
	gofmt -w .

release: ## Build dist/tuncli-linux-{amd64,arm64}.tar.gz
	mkdir -p $(DIST_DIR)
	for arch in amd64 arm64; do \
		CGO_ENABLED=0 GOOS=linux GOARCH=$$arch $(GO) build -trimpath -ldflags '$(LDFLAGS)' -o $(DIST_DIR)/tuncli-linux-$$arch . && \
		tar -C $(DIST_DIR) -czf $(DIST_DIR)/tuncli-linux-$$arch.tar.gz tuncli-linux-$$arch || exit 1; \
	done

install: build ## Install binary and systemd units (sudo)
	sudo $(BUILD_DIR)/tuncli service install

clean: ## Remove build output
	rm -rf $(BUILD_DIR) $(DIST_DIR)

help: ## List targets
	@grep -E '^[a-z-]+:.*##' $(MAKEFILE_LIST) | awk -F':.*## ' '{printf "  %-10s %s\n", $$1, $$2}'
