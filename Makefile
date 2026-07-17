# livekit-secure-twin — command interface.
#
# This Makefile is the canonical way to build, run, and test the project. It is
# meant to be read: run `make` (or `make help`) to see every target. Targets are
# thin wrappers around plain go/docker/python commands so nothing is hidden.
#
# NOTE: the vulnerable/ server is intentionally insecure. Do not deploy it.

# Load .env if present (real secrets live here and it is git-ignored).
ifneq (,$(wildcard .env))
include .env
export
endif

# Defaults target the local livekit-server dev credentials (see docker-compose.yml).
# These are public dev creds, NOT real secrets. Override in .env for other setups.
LIVEKIT_URL        ?= ws://localhost:7880
LIVEKIT_API_KEY    ?= devkey
LIVEKIT_API_SECRET ?= secret
TOKEN_SERVER_PORT  ?= 8080
export LIVEKIT_URL LIVEKIT_API_KEY LIVEKIT_API_SECRET TOKEN_SERVER_PORT

.DEFAULT_GOAL := help

## ----- Help -----

.PHONY: help
help: ## Show this help
	@grep -hE '^[a-zA-Z0-9_-]+:.*?## ' $(MAKEFILE_LIST) \
		| awk 'BEGIN{FS=":.*?## "}{printf "  \033[36m%-18s\033[0m %s\n", $$1, $$2}'

## ----- Local LiveKit server (the only runtime environment) -----

.PHONY: up
up: ## Start the local livekit-server (dev creds) in the background
	docker compose up -d

.PHONY: down
down: ## Stop the local livekit-server
	docker compose down

## ----- Run a variant -----

.PHONY: vulnerable
vulnerable: up ## Build and run the INSECURE token server (do not deploy)
	@echo "============================================================"
	@echo " WARNING: vulnerable/ is intentionally insecure. Demo only."
	@echo "============================================================"
	go run ./vulnerable/server

.PHONY: secure
secure: up ## Build and run the hardened token server
	go run ./hardened/server

# `hardened` is an alias for `secure`.
.PHONY: hardened
hardened: secure ## Alias for `secure`

.PHONY: agent
agent: ## Run the shared voice agent (needs the Python venv installed)
	python -m agent

.PHONY: frontend
frontend: ## Run the frontend dev server (points at TOKEN_SERVER_URL)
	@if [ ! -f frontend/package.json ]; then \
		echo "No frontend app yet — see frontend/README.md to add the LiveKit React starter."; \
		exit 1; \
	fi
	cd frontend && npm install && npm run dev

## ----- Build -----

.PHONY: build
build: ## Compile all Go (servers, tokenlint, exploits)
	go build ./...

.PHONY: install-agent
install-agent: ## Create the Python venv and install the agent
	python -m venv .venv && . .venv/bin/activate && pip install -r agent/requirements.txt

## ----- Token linter -----

.PHONY: tokenlint
tokenlint: ## Build the tokenlint CLI to ./bin/tokenlint
	go build -o bin/tokenlint ./tokenlint

.PHONY: fixtures
fixtures: ## Regenerate the tokenlint JWT fixtures (uses a documented fake secret)
	go run ./tokenlint/gen

## ----- Exploits (prove each finding) -----

.PHONY: exploit-vulnerable
exploit-vulnerable: ## Run every exploit against the vulnerable server (expect SUCCEEDED)
	go run ./exploits -target=$(or $(TOKEN_SERVER_URL),http://localhost:$(TOKEN_SERVER_PORT))

.PHONY: exploit-secure
exploit-secure: ## Run every exploit against the hardened server (expect BLOCKED)
	go run ./exploits -target=$(or $(TOKEN_SERVER_URL),http://localhost:$(TOKEN_SERVER_PORT))

## ----- Security audit & tests (mirrors CI) -----

.PHONY: audit
audit: tokenlint ## Run the full security audit: linter over fixtures, govulncheck, pip-audit, gitleaks
	@echo "==> tokenlint over fixtures (asserts exit codes + findings)"
	go test ./tokenlint/...
	@echo "==> govulncheck (Go dependency vulnerabilities)"
	@command -v govulncheck >/dev/null 2>&1 && govulncheck ./... || echo "  govulncheck not installed — run 'make tools'; skipping"
	@echo "==> pip-audit (agent dependencies)"
	@command -v pip-audit >/dev/null 2>&1 && pip-audit -r agent/requirements.txt || echo "  pip-audit not installed; skipping"
	@echo "==> gitleaks (secret scan)"
	@command -v gitleaks >/dev/null 2>&1 && gitleaks detect --config .gitleaks.toml --no-banner || echo "  gitleaks not installed; skipping"
	@echo "==> audit complete"

.PHONY: test
test: ## Run all Go tests
	go test ./...

.PHONY: vet
vet: ## Run go vet
	go vet ./...

.PHONY: tools
tools: ## Install the Go security tools used by `make audit`
	go install golang.org/x/vuln/cmd/govulncheck@latest

## ----- Housekeeping -----

.PHONY: clean
clean: ## Remove build artifacts
	rm -rf bin
