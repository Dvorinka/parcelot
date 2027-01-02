set shell := ["bash", "-cu"]
set dotenv-load := true

default: test

backend-build:
	mkdir -p .cache/tmp .cache/go-tmp bin
	COMMIT="$(git rev-parse HEAD 2>/dev/null || true)"; \
	BUILD_TIME="$(date -u +%Y-%m-%dT%H:%M:%SZ)"; \
	LDFLAGS="-X github.com/dvorinka/parcelot/internal/buildinfo.Commit=${COMMIT} -X github.com/dvorinka/parcelot/internal/buildinfo.BuildTime=${BUILD_TIME}"; \
	TMPDIR=$PWD/.cache/tmp GOTMPDIR=$PWD/.cache/go-tmp GOCACHE=$HOME/.cache/go-build go build -ldflags="${LDFLAGS}" -o bin/parcelot-api ./cmd/parcelot-api & p1=$!; \
	TMPDIR=$PWD/.cache/tmp GOTMPDIR=$PWD/.cache/go-tmp GOCACHE=$HOME/.cache/go-build go build -ldflags="${LDFLAGS}" -o bin/parcelot ./cmd/parcelot & p2=$!; \
	wait "$p1" && wait "$p2"; \
	TMPDIR=$PWD/.cache/tmp GOTMPDIR=$PWD/.cache/go-tmp GOCACHE=$HOME/.cache/go-build go build -ldflags="${LDFLAGS}" -o bin/parcelot-scan-worker ./cmd/parcelot-scan-worker & p1=$!; \
	TMPDIR=$PWD/.cache/tmp GOTMPDIR=$PWD/.cache/go-tmp GOCACHE=$HOME/.cache/go-build go build -ldflags="${LDFLAGS}" -o bin/parcelot-update-worker ./cmd/parcelot-update-worker & p2=$!; \
	wait "$p1" && wait "$p2"; \
	TMPDIR=$PWD/.cache/tmp GOTMPDIR=$PWD/.cache/go-tmp GOCACHE=$HOME/.cache/go-build go build -ldflags="${LDFLAGS}" -o bin/parcelot-agent-worker ./cmd/parcelot-agent-worker & p1=$!; \
	TMPDIR=$PWD/.cache/tmp GOTMPDIR=$PWD/.cache/go-tmp GOCACHE=$HOME/.cache/go-build go build -ldflags="${LDFLAGS}" -o bin/parcelot-mcp ./cmd/parcelot-mcp & p2=$!; \
	wait "$p1" && wait "$p2"; \
	TMPDIR=$PWD/.cache/tmp GOTMPDIR=$PWD/.cache/go-tmp GOCACHE=$HOME/.cache/go-build go build -ldflags="${LDFLAGS}" -o bin/parcelot-sandbox ./cmd/parcelot-sandbox & p1=$!; \
	TMPDIR=$PWD/.cache/tmp GOTMPDIR=$PWD/.cache/go-tmp GOCACHE=$HOME/.cache/go-build go build -ldflags="${LDFLAGS}" -o bin/parcelot-sensor ./cmd/parcelot-sensor & p2=$!; \
	wait "$p1" && wait "$p2"

backend-test:
	mkdir -p .cache/tmp .cache/go-tmp
	TMPDIR=$PWD/.cache/tmp GOTMPDIR=$PWD/.cache/go-tmp GOCACHE=$HOME/.cache/go-build go test ./...
	TMPDIR=$PWD/.cache/tmp GOTMPDIR=$PWD/.cache/go-tmp GOCACHE=$HOME/.cache/go-build go vet ./...

backend-dbtest:
	mkdir -p .cache/tmp .cache/go-tmp
	docker exec parcelot-postgres sh -lc 'psql -U parcelot -d postgres -Atc "select 1 from pg_database where datname='"'"'parcelot_dbtest'"'"'" | grep -q 1 || createdb -U parcelot parcelot_dbtest'
	TMPDIR=$PWD/.cache/tmp GOTMPDIR=$PWD/.cache/go-tmp GOCACHE=$HOME/.cache/go-build DATABASE_URL_TEST=postgres://parcelot:parcelot@localhost:15432/parcelot_dbtest?sslmode=disable go test -race -tags=dbtest -p 1 ./internal/store ./internal/api -count=1

web-install:
	cd apps/web && pnpm install

web-generate:
	cd apps/web && pnpm generate

web-test:
	cd apps/web && pnpm typecheck && pnpm lint && pnpm build

settings-e2e:
	cd apps/web && node scripts/verify-runtime-settings.mjs

web-e2e:
	cd apps/web && pnpm exec playwright test

parser-corpus:
	mkdir -p bin .cache/tmp .cache/go-tmp
	TMPDIR=$PWD/.cache/tmp GOTMPDIR=$PWD/.cache/go-tmp GOCACHE=$HOME/.cache/go-build go build -o bin/parcelot ./cmd/parcelot
	python3 scripts/verify-parser-corpus

bench-compare:
	mkdir -p bin .cache/tmp .cache/go-tmp
	TMPDIR=$PWD/.cache/tmp GOTMPDIR=$PWD/.cache/go-tmp GOCACHE=$HOME/.cache/go-build go build -o bin/parcelot ./cmd/parcelot
	python3 scripts/bench-compare

bench-low-resource:
	mkdir -p bin .cache/tmp
	TMPDIR=$PWD/.cache/tmp GOTMPDIR=$PWD/.cache/go-tmp GOCACHE=$HOME/.cache/go-build go build -o bin/parcelot ./cmd/parcelot
	python3 scripts/bench-low-resource

test: backend-test web-test

compose-up:
	docker compose -f deployments/docker-compose.yml up -d postgres

api:
	GOTMPDIR=$PWD/.cache/go-tmp GOCACHE=$HOME/.cache/go-build go run ./cmd/parcelot-api

web:
	cd apps/web && pnpm dev

migrate:
	docker exec -i parcelot-postgres psql -U parcelot -d parcelot -c 'select * from goose_db_version order by id desc limit 5'
