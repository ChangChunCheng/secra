# SECRA v2 Backend Makefile

APP_NAME := secra
VERSION := $(shell git describe --tags --always --dirty 2>/dev/null || echo "dev")
BUILD_DATE := $(shell date -u +'%Y-%m-%dT%H:%M:%SZ')
GIT_COMMIT := $(shell git rev-parse --short HEAD 2>/dev/null || echo "none")
BUILT_BY := $(shell hostname)
GO_OS := $(shell go env GOOS 2>/dev/null || echo "linux")
GO_ARCH := $(shell go env GOARCH 2>/dev/null || echo "amd64")

PKG := github.com/ChangChunCheng/secra/internal/config

LDFLAGS := -X $(PKG).Version=$(VERSION) \
           -X $(PKG).BuildDate=$(BUILD_DATE) \
           -X $(PKG).Commit=$(GIT_COMMIT) \
           -X $(PKG).BuiltBy=$(BUILT_BY) \
           -X $(PKG).OS=$(GO_OS) \
           -X $(PKG).Arch=$(GO_ARCH) \
           -s -w

.PHONY: all build gen clean test docker-up docker-down migrate-up migrate-status help

all: build

help: ## Show this help message
	@echo "Usage: make [target]"
	@echo ""
	@echo "Targets:"
	@grep -E '^[a-zA-Z_-]+:.*?## .*$$' $(MAKEFILE_LIST) | sort | awk 'BEGIN {FS = ":.*?## "}; {printf "\033[36m%-20s\033[0m %s\n", $$1, $$2}'

gen: ## Generate Protobuf Go code from api/v2 .proto files
	cd ../api && buf lint && buf generate

build: ## Build SECRA v2 server and CLI binaries
	@mkdir -p ../bin
	go build -ldflags="$(LDFLAGS)" -o ../bin/secra-server ./cmd/server/main.go
	go build -ldflags="$(LDFLAGS)" -o ../bin/secra ./cmd/cli/secra.go

docker-up: ## Build and start services in Docker
	cd .. && \
	APP_VERSION=$(VERSION) \
	BUILD_DATE=$(BUILD_DATE) \
	GIT_COMMIT=$(GIT_COMMIT) \
	HOSTNAME=$(BUILT_BY) \
	docker compose up -d --build

docker-down: ## Stop and remove all containers
	cd .. && docker compose down

migrate-up: ## Run database migrations
	cd .. && docker compose exec server secra migrate up

migrate-status: ## Check migration status
	cd .. && docker compose exec server secra migrate status

clean: ## Remove build artifacts
	rm -rf ../bin/

test: ## Run all backend tests
	go test -v ./...
