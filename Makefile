.PHONY: up down install build dev test test-integration test-e2e benchmark benchmark-large roundtrip lint typecheck verify verify-oom
up:
	docker compose up --build -d
down:
	docker compose down
install:
	npm ci
	npm --prefix apps/web ci
build:
	npm run build
	npm --prefix apps/web run build
dev:
	npm run dev
test:
	npm test
test-integration:
	npx vitest run test/db.test.ts test/api.test.ts
test-e2e:
	E2E_URL=http://127.0.0.1:$${GUARDIAN_PORT:-3088} npm --prefix apps/web test
benchmark:
	npm run build
	npm run benchmark -- 500 10
benchmark-large:
	npm run build
	npm run benchmark -- 5120 10
roundtrip:
	npm run build
	node dist/scripts/roundtrip.js 500 1
lint:
	npm run lint
typecheck:
	npm run typecheck
verify: lint typecheck test build
verify-oom:
	npm run build
	node dist/scripts/verify-oom.js
