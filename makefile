# ==============================================================================
# User Management Service - Makefile
# ==============================================================================

APP_NAME := user-management
CMD_PATH := ./cmd/api
BUILD_DIR := ./bin

# Database connection, used by migrate targets. Override on the command
# line if needed, e.g.:
#   make migrate-up DB_DSN="postgres://user:pass@localhost:5432/otherdb?sslmode=disable"
DB_DSN := postgres://postgres:pirates1999+++@localhost:5432/userdb?sslmode=disable
MIGRATIONS_PATH := ./migrations

.PHONY: help build run test test-verbose test-coverage cover-html \
        tidy fmt vet lint clean migrate-up migrate-down migrate-force \
        docker-build docker-run

## help: Show this help message
help:
	@echo "Available targets:"
	@grep -E '^## ' $(MAKEFILE_LIST) | sed 's/## /  /'

## build: Compile the binary into ./bin
build:
	@echo "Building $(APP_NAME)..."
	@mkdir -p $(BUILD_DIR)
	go build -o $(BUILD_DIR)/$(APP_NAME) $(CMD_PATH)

## run: Run the app directly with go run (no binary produced)
run:
	go run $(CMD_PATH)

## test: Run all unit tests
test:
	go test ./... -count=1

## test-verbose: Run all tests with verbose (-v) output
test-verbose:
	go test ./... -v -count=1

## test-coverage: Run tests and print a per-package coverage summary
test-coverage:
	go test ./... -count=1 -coverprofile=coverage.out
	go tool cover -func=coverage.out

## cover-html: Generate and open an HTML coverage report
cover-html: test-coverage
	go tool cover -html=coverage.out -o coverage.html
	@echo "Coverage report written to coverage.html"

## tidy: Clean up go.mod / go.sum
tidy:
	go mod tidy

## fmt: Format all Go source files
fmt:
	go fmt ./...

## vet: Run go vet static analysis
vet:
	go vet ./...

## lint: Run fmt + vet together (basic pre-commit check)
lint: fmt vet

## clean: Remove build artifacts and coverage files
clean:
	rm -rf $(BUILD_DIR) coverage.out coverage.html

## migrate-up: Apply all pending migrations (requires golang-migrate CLI)
migrate-up:
	migrate -path $(MIGRATIONS_PATH) -database "$(DB_DSN)" up

## migrate-down: Roll back the last migration
migrate-down:
	migrate -path $(MIGRATIONS_PATH) -database "$(DB_DSN)" down 1

## migrate-force: Force the migration version (use to fix a dirty state)
migrate-force:
	migrate -path $(MIGRATIONS_PATH) -database "$(DB_DSN)" force $(VERSION)

## docker-build: Build a Docker image for the service
docker-build:
	docker build -t $(APP_NAME):latest .

## docker-run: Run the built Docker image, mapping port 8080
docker-run:
	docker run --rm -p 8080:8080 --env-file .env $(APP_NAME):latest