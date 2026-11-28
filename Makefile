# SECRA v2 Monorepo Root Makefile

APP_VERSION := $(shell git describe --tags --always --dirty 2>/dev/null || echo "dev")
BUILD_DATE := $(shell date -u +"%Y-%m-%dT%H:%M:%SZ")
GIT_COMMIT := $(shell git rev-parse --short HEAD 2>/dev/null || echo "none")
BUILT_BY := $(shell echo "$${USER}@$$(hostname)")
HOSTNAME := $(shell hostname)
REPO_ROOT := $(shell pwd)

GO_IMAGE ?= golang:1.26
BUF_IMAGE ?= bufbuild/buf:latest
HAS_GO := $(shell command -v go 2>/dev/null)
HAS_BUF := $(shell command -v buf 2>/dev/null)

export APP_VERSION
export BUILD_DATE
export GIT_COMMIT
export BUILT_BY
export HOSTNAME

.PHONY: help version proto proto-lint backend-build backend-test frontend-build frontend-test build test build-server build-frontend docker-up docker-down migrate-up migrate-status clean

help: ## Show this help message
	@echo "SECRA v2 Monorepo Commands"
	@echo ""
	@echo "Protobuf / API:"
	@echo "  make proto               - Lint and generate Go, OpenAPI, and TypeScript code from api/v2"
	@echo "  make proto-lint          - Run buf lint on api/v2"
	@echo ""
	@echo "Backend:"
	@echo "  make backend-build       - Build backend binaries (uses local go or $(GO_IMAGE))"
	@echo "  make backend-test        - Run backend tests (uses local go or $(GO_IMAGE))"
	@echo ""
	@echo "Frontend:"
	@echo "  make frontend-build      - Build frontend"
	@echo "  make frontend-test       - Run frontend tests"
	@echo ""
	@echo "Aggregate:"
	@echo "  make build               - Build backend and frontend"
	@echo "  make test                - Run backend and frontend tests"
	@echo ""
	@echo "Docker:"
	@echo "  make build-server        - Build server Docker image"
	@echo "  make build-frontend      - Build frontend Docker image"
	@echo "  make docker-up           - Start all services"
	@echo "  make docker-down         - Stop all services"
	@echo ""
	@echo "Maintenance:"
	@echo "  make version             - Display build version information"
	@echo "  make clean               - Clean all build artifacts"

version: ## Display build version information
	@echo "======================================"
	@echo "SECRA Build Information"
	@echo "======================================"
	@echo "Version:    $(APP_VERSION)"
	@echo "Build Date: $(BUILD_DATE)"
	@echo "Git Commit: $(GIT_COMMIT)"
	@echo "Built By:   $(BUILT_BY)"
	@echo "======================================"

proto-lint: ## Lint secra.v2 protobuf definitions
	@if [ -n "$(HAS_BUF)" ]; then \
		cd api && buf lint; \
	else \
		docker run --rm --user $$(id -u):$$(id -g) -e HOME=/tmp \
			-v "$(REPO_ROOT):/workspace" -w /workspace/api \
			$(BUF_IMAGE) lint; \
	fi

proto: ## Generate Go, OpenAPI, and TypeScript code from secra.v2 protobuf definitions
	@if [ -n "$(HAS_BUF)" ]; then \
		cd api && buf lint && buf generate; \
	else \
		docker run --rm --user $$(id -u):$$(id -g) -e HOME=/tmp \
			-v "$(REPO_ROOT):/workspace" -w /workspace/api \
			$(BUF_IMAGE) lint && \
		docker run --rm --user $$(id -u):$$(id -g) -e HOME=/tmp \
			-v "$(REPO_ROOT):/workspace" -w /workspace/api \
			$(BUF_IMAGE) generate; \
	fi

backend-build: ## Build backend binaries
	@if [ -n "$(HAS_GO)" ]; then \
		cd backend && $(MAKE) build; \
	else \
		mkdir -p "$(HOME)/go/pkg" "$(HOME)/.cache/go-build"; \
		docker run --rm --user $$(id -u):$$(id -g) \
			-v "$(REPO_ROOT):/workspace" \
			-v "$(HOME)/go/pkg:/go/pkg" \
			-v "$(HOME)/.cache/go-build:/tmp/gocache" \
			-e GOCACHE=/tmp/gocache \
			-w /workspace/backend \
			$(GO_IMAGE) make build; \
	fi

backend-test: ## Run backend tests
	@if [ -n "$(HAS_GO)" ]; then \
		cd backend && $(MAKE) test; \
	else \
		mkdir -p "$(HOME)/go/pkg" "$(HOME)/.cache/go-build"; \
		docker run --rm --user $$(id -u):$$(id -g) \
			-v "$(REPO_ROOT):/workspace" \
			-v "$(HOME)/go/pkg:/go/pkg" \
			-v "$(HOME)/.cache/go-build:/tmp/gocache" \
			-e GOCACHE=/tmp/gocache \
			-w /workspace/backend \
			$(GO_IMAGE) go test -v ./...; \
	fi

frontend-build: ## Build frontend
	@cd frontend && npm run build

frontend-test: ## Run frontend tests
	@cd frontend && npm test

build: backend-build frontend-build ## Build backend and frontend

test: backend-test frontend-test ## Run backend and frontend tests

build-server: version ## Build server Docker image
	docker compose build server

build-frontend: version ## Build frontend Docker image
	docker compose build frontend

docker-up: ## Start all services with Docker Compose
	@cd backend && $(MAKE) docker-up

docker-down: ## Stop all Docker services
	@cd backend && $(MAKE) docker-down

migrate-up: ## Run database migrations
	@cd backend && $(MAKE) migrate-up

migrate-status: ## Check migration status
	@cd backend && $(MAKE) migrate-status

clean: ## Clean all build artifacts
	@cd backend && $(MAKE) clean
	@cd frontend && rm -rf .next out
	@echo "All build artifacts cleaned"
