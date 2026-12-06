# ============================================================================
# AegisCore XDR & Unified Firewall Command Center — GitHub Developer Makefile
# Supports local Node/Vite dev, PostgreSQL 16 (Docker & psql), Drizzle Kit,
# Firestore Security Rules linting, and GraphQL schema verification.
# ============================================================================

SHELL := /bin/bash
PG_CONTAINER ?= aegiscore-postgres16
SQL_HOST ?= localhost
SQL_PORT ?= 5432
SQL_DB_NAME ?= aegiscore_xdr
SQL_ADMIN_USER ?= postgres
SQL_ADMIN_PASSWORD ?= aegiscore_local_dev

.PHONY: help install dev build lint lint-rules db-docker-up db-docker-down db-compose-up db-compose-down db-sql-init db-seed db-drizzle-push db-backup graphql-sdl clean

help: ## Show available Makefile targets
	@echo "AegisCore XDR — Available Commands:"
	@grep -E '^[a-zA-Z0-9_-]+:.*?## .*$$' $(MAKEFILE_LIST) | awk 'BEGIN {FS = ":.*?## "}; {printf "  \033[36m%-20s\033[0m %s\n", $$1, $$2}'

install: ## Install npm dependencies
	npm install

dev: ## Start unified Express + Vite development server on port 3000
	npm run dev

build: ## Build production Vite frontend bundle
	npm run build

lint: ## Run TypeScript type check (tsc --noEmit)
	npm run lint

lint-rules: ## Validate firestore.rules using @firebase/eslint-plugin-security-rules
	npx eslint firestore.rules

db-docker-up: ## Launch a local PostgreSQL 16 container for GitHub development
	docker run -d --name $(PG_CONTAINER) \
		-e POSTGRES_USER=$(SQL_ADMIN_USER) \
		-e POSTGRES_PASSWORD=$(SQL_ADMIN_PASSWORD) \
		-e POSTGRES_DB=$(SQL_DB_NAME) \
		-p $(SQL_PORT):5432 \
		postgres:16-alpine
	@echo "PostgreSQL 16 started on $(SQL_HOST):$(SQL_PORT)/$(SQL_DB_NAME)"

db-docker-down: ## Stop and remove local PostgreSQL 16 Docker container
	docker rm -f $(PG_CONTAINER) || true

db-compose-up: ## Start tuned PostgreSQL 16 forensic stack via docker-compose.postgres.yml
	docker compose -f docker-compose.postgres.yml up -d

db-compose-down: ## Stop PostgreSQL 16 Docker Compose stack
	docker compose -f docker-compose.postgres.yml down

db-sql-init: ## Apply version-controlled sql/schema.sql DDL to PostgreSQL
	PGPASSWORD=$(SQL_ADMIN_PASSWORD) psql -h $(SQL_HOST) -p $(SQL_PORT) -U $(SQL_ADMIN_USER) -d $(SQL_DB_NAME) -f sql/schema.sql

db-seed: ## Seed baseline relational assets, forensic entries, and Red Team exercises
	PGPASSWORD=$(SQL_ADMIN_PASSWORD) psql -h $(SQL_HOST) -p $(SQL_PORT) -U $(SQL_ADMIN_USER) -d $(SQL_DB_NAME) -f sql/seed_relational_assets.sql

db-drizzle-push: ## Push Drizzle ORM schema (src/db/schema.ts) to PostgreSQL
	npx drizzle-kit push --config=src/db/drizzle.config.ts

db-backup: ## Export compressed PostgreSQL pg_dump backup archive
	mkdir -p backups
	PGPASSWORD=$(SQL_ADMIN_PASSWORD) pg_dump -h $(SQL_HOST) -p $(SQL_PORT) -U $(SQL_ADMIN_USER) -Fc $(SQL_DB_NAME) > backups/aegiscore_$$(date +%Y%m%d_%H%M%S).dump
	@echo "Backup written to backups/"

graphql-sdl: ## Fetch live GraphQL Schema Definition Language from running server
	curl -fsS http://localhost:3000/api/graphql/sdl

clean: ## Clean build artifacts
	npm run clean
