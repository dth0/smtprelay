# smtprelay - run `make help` for the list of targets.

BINARY      ?= smtprelay
BIN_DIR     ?= bin
IMAGE       ?= dtheodoro/smtprelay
TAG         ?= dev
CHART       ?= deployment/smtprelay
RELEASE     ?= smtprelay

# Static binaries by default (same as the Dockerfile); the race detector needs cgo.
export CGO_ENABLED ?= 0

# Used by `make run`, `make docker-run` and `make smoke`.
SMTP_LISTEN   ?= 127.0.0.1:2525
SMTP_HOSTNAME ?= relay.local.test
SMOKE_PORT  ?= 2525
SMOKE_NAME  ?= smtprelay-smoke

GO          ?= go
GOVULNCHECK_VERSION ?= v1.10.0
GOFILES     := $(shell find . -name '*.go' -not -path './vendor/*')

.DEFAULT_GOAL := help

##@ Development

.PHONY: build
build: ## Build the binary into bin/
	$(GO) build -trimpath -o $(BIN_DIR)/$(BINARY) ./cmd/smtprelay

.PHONY: run
run: build ## Run locally on SMTP_LISTEN (default 127.0.0.1:2525)
	SMTP_LISTEN=$(SMTP_LISTEN) SMTP_HOSTNAME=$(SMTP_HOSTNAME) ./$(BIN_DIR)/$(BINARY)

.PHONY: test
test: ## Run the tests
	$(GO) test -count=1 ./...

.PHONY: test-race
test-race: ## Run the tests with the race detector (needs a C compiler)
	CGO_ENABLED=1 $(GO) test -race -count=1 ./...

.PHONY: test-race-docker
test-race-docker: ## Run test-race inside a golang container (no local C compiler needed)
	docker run --rm -v "$(CURDIR)":/src:ro -w /src -e GOFLAGS=-buildvcs=false \
		golang:$$(sed -n 's/^go \([0-9]*\.[0-9]*\).*/\1/p' go.mod) \
		go test -race -count=1 ./...

.PHONY: cover
cover: ## Run the tests and print coverage per function
	@mkdir -p $(BIN_DIR)
	$(GO) test -count=1 -coverprofile=$(BIN_DIR)/coverage.out ./...
	$(GO) tool cover -func=$(BIN_DIR)/coverage.out

.PHONY: cover-html
cover-html: cover ## Open the coverage report in a browser
	$(GO) tool cover -html=$(BIN_DIR)/coverage.out

.PHONY: fmt
fmt: ## Format the code with gofmt
	gofmt -w $(GOFILES)

.PHONY: fmt-check
fmt-check: ## Fail if any file needs gofmt
	@unformatted=$$(gofmt -l $(GOFILES)); \
	if [ -n "$$unformatted" ]; then echo "Files need gofmt:"; echo "$$unformatted"; exit 1; fi

.PHONY: vet
vet: ## Run go vet
	$(GO) vet ./...

.PHONY: lint
lint: fmt-check vet ## Run fmt-check and vet

.PHONY: vuln
vuln: ## Scan code and dependencies for known CVEs (govulncheck)
	$(GO) run golang.org/x/vuln/cmd/govulncheck@$(GOVULNCHECK_VERSION) ./...

.PHONY: outdated
outdated: ## List modules that have newer versions
	@$(GO) list -m -u -f '{{if .Update}}{{.Path}} {{.Version}} -> {{.Update.Version}}{{end}}' all

.PHONY: tidy
tidy: ## Tidy go.mod and go.sum
	$(GO) mod tidy

.PHONY: clean
clean: ## Remove build output
	rm -rf $(BIN_DIR)

##@ Container

.PHONY: docker-build
docker-build: ## Build the image as IMAGE:TAG
	docker build --tag $(IMAGE):$(TAG) .

.PHONY: docker-run
docker-run: docker-build ## Run the image, exposed on 127.0.0.1:2525
	docker run --rm -it --read-only --cap-drop ALL --security-opt no-new-privileges \
		-e SMTP_HOSTNAME=$(SMTP_HOSTNAME) -p 127.0.0.1:$(SMOKE_PORT):2525 $(IMAGE):$(TAG)

.PHONY: smoke
smoke: docker-build ## Start the image hardened, check it is non-root and greets with 220
	@docker rm -f $(SMOKE_NAME) >/dev/null 2>&1 || true
	@docker run -d --name $(SMOKE_NAME) --read-only --cap-drop ALL \
		--security-opt no-new-privileges -e SMTP_HOSTNAME=$(SMTP_HOSTNAME) \
		-p 127.0.0.1:$(SMOKE_PORT):2525 $(IMAGE):$(TAG) >/dev/null
	@trap 'docker rm -f $(SMOKE_NAME) >/dev/null' EXIT; \
	banner=""; \
	for i in $$(seq 1 20); do \
		banner=$$(echo QUIT | nc -w 2 127.0.0.1 $(SMOKE_PORT) 2>/dev/null | head -1); \
		[ -n "$$banner" ] && break; sleep 0.5; \
	done; \
	echo "banner: $$banner"; \
	docker logs $(SMOKE_NAME); \
	if [ "$$(docker exec $(SMOKE_NAME) id -u)" = "0" ]; then echo "FAIL: container runs as root"; exit 1; fi; \
	echo "$$banner" | grep -q '^220 $(SMTP_HOSTNAME)' || { echo "FAIL: unexpected banner"; exit 1; }; \
	echo "smoke test passed"

##@ Helm

.PHONY: helm-lint
helm-lint: ## Lint the Helm chart
	helm lint $(CHART)

.PHONY: helm-template
helm-template: ## Render the Helm chart to stdout
	helm template $(RELEASE) $(CHART)

.PHONY: helm-install
helm-install: ## Install or upgrade the chart in the current kube context (VALUES=file.yaml)
	helm upgrade --install $(RELEASE) $(CHART) $(if $(VALUES),-f $(VALUES))

.PHONY: helm-test
helm-test: ## Run `helm test` against the installed release
	helm test $(RELEASE)

.PHONY: dev
dev: ## Build and deploy into the current kube context with Skaffold
	skaffold dev

##@ All

.PHONY: check
check: lint test helm-lint ## Everything that needs no Docker: lint, test, helm-lint

.PHONY: ci
ci: lint test-race vuln helm-lint smoke ## Everything CI runs

.PHONY: help
help: ## Show this help
	@awk 'BEGIN {FS = ":.*##"; printf "Usage: make \033[36m<target>\033[0m\n"} \
		/^[a-zA-Z_-]+:.*?##/ { printf "  \033[36m%-14s\033[0m %s\n", $$1, $$2 } \
		/^##@/ { printf "\n\033[1m%s\033[0m\n", substr($$0, 5) }' $(MAKEFILE_LIST)
