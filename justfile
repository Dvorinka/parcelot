set shell := ["bash", "-cu"]

default: test

backend-build:
	mkdir -p .cache/go-tmp bin
	COMMIT="$(git rev-parse HEAD 2>/dev/null || true)"; \
	BUILD_TIME="$(date -u +%Y-%m-%dT%H:%M:%SZ)"; \
	LDFLAGS="-X github.com/dvorinka/parcelot/internal/buildinfo.Commit=${COMMIT} -X github.com/dvorinka/parcelot/internal/buildinfo.BuildTime=${BUILD_TIME}"; \
	GOTMPDIR=$PWD/.cache/go-tmp GOCACHE=$HOME/.cache/go-build go build -ldflags="${LDFLAGS}" -o bin/parcelot-api ./cmd/hexu-api && \
	GOTMPDIR=$PWD/.cache/go-tmp GOCACHE=$HOME/.cache/go-build go build -ldflags="${LDFLAGS}" -o bin/parcelot ./cmd/hexu && \
	GOTMPDIR=$PWD/.cache/go-tmp GOCACHE=$HOME/.cache/go-build go build -ldflags="${LDFLAGS}" -o bin/parcelot-scan-worker ./cmd/hexu-scan-worker && \
	GOTMPDIR=$PWD/.cache/go-tmp GOCACHE=$HOME/.cache/go-build go build -ldflags="${LDFLAGS}" -o bin/parcelot-update-worker ./cmd/hexu-update-worker && \
	GOTMPDIR=$PWD/.cache/go-tmp GOCACHE=$HOME/.cache/go-build go build -ldflags="${LDFLAGS}" -o bin/parcelot-agent-worker ./cmd/hexu-agent-worker && \
	GOTMPDIR=$PWD/.cache/go-tmp GOCACHE=$HOME/.cache/go-build go build -ldflags="${LDFLAGS}" -o bin/parcelot-mcp ./cmd/hexu-mcp && \
	GOTMPDIR=$PWD/.cache/go-tmp GOCACHE=$HOME/.cache/go-build go build -ldflags="${LDFLAGS}" -o bin/parcelot-sandbox ./cmd/hexu-sandbox && \
	ln -sf parcelot-api bin/hexu-api && ln -sf parcelot bin/hexu && ln -sf parcelot-scan-worker bin/hexu-scan-worker && \
	ln -sf parcelot-update-worker bin/hexu-update-worker && ln -sf parcelot-agent-worker bin/hexu-agent-worker && \
	ln -sf parcelot-mcp bin/hexu-mcp && ln -sf parcelot-sandbox bin/hexu-sandbox

backend-test:
	mkdir -p .cache/go-tmp
	GOTMPDIR=$PWD/.cache/go-tmp GOCACHE=$HOME/.cache/go-build go test ./...
	GOTMPDIR=$PWD/.cache/go-tmp GOCACHE=$HOME/.cache/go-build go vet ./...

backend-dbtest:
	mkdir -p .cache/go-tmp
	docker exec hexu-postgres sh -lc 'psql -U hexu -d postgres -Atc "select 1 from pg_database where datname='"'"'hexu_dbtest'"'"'" | grep -q 1 || createdb -U hexu hexu_dbtest'
	GOTMPDIR=$PWD/.cache/go-tmp GOCACHE=$HOME/.cache/go-build DATABASE_URL_TEST=postgres://hexu:hexu@localhost:15432/hexu_dbtest?sslmode=disable go test -race -tags=dbtest -p 1 ./internal/store ./internal/api -count=1

web-install:
	cd apps/web && pnpm install

web-generate:
	cd apps/web && pnpm generate

web-test:
	cd apps/web && pnpm typecheck && pnpm lint && pnpm build

web-e2e:
	cd apps/web && pnpm exec playwright test

parser-corpus:
	mkdir -p bin .cache/go-tmp
	GOTMPDIR=$PWD/.cache/go-tmp GOCACHE=$HOME/.cache/go-build go build -o bin/parcelot ./cmd/hexu
	python3 scripts/verify-parser-corpus

test: backend-test web-test

compose-up:
	docker compose -f deployments/docker-compose.yml up -d postgres

api:
	GOTMPDIR=$PWD/.cache/go-tmp GOCACHE=$HOME/.cache/go-build go run ./cmd/hexu-api

web:
	cd apps/web && pnpm dev

migrate:
	docker exec -i hexu-postgres psql -U hexu -d hexu -c 'select * from goose_db_version order by id desc limit 5'
