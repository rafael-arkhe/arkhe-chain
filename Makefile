.PHONY: validate compile test package verify install deploy pipeline-local doctor bootstrap verify-static check-contracts verify-kernel fmt cognition-conformance up down status live-verify node-install node-build wasm-check scaffold-rust scaffold-python scaffold-update scaffold-doctor pr-queue-audit
BASE_REF ?= origin/main
RUNTIME_ARGS ?= --engine docker
SCAFFOLD_ARGS ?=
PR_QUEUE_ARGS ?=
CARGO_COMPILE_CMD ?= cargo build --workspace --locked
CARGO_PACKAGE_ARGS ?= --workspace --list --allow-dirty

# Pipeline canônico sequencial fail-closed de 7 estágios:
# 1. validate -> 2. compile -> 3. test -> 4. package -> 5. verify -> 6. install -> 7. deploy
validate: verify-static check-contracts fmt

compile: validate
	$(CARGO_COMPILE_CMD)
	pnpm build:adapters

test: compile
	cargo test --workspace --locked
	python3 -m unittest discover -s scripts/tests -v

package: test
	cargo package $(CARGO_PACKAGE_ARGS)

verify: package
	$(MAKE) cognition-conformance
	$(MAKE) check-contracts

install: verify
	$(MAKE) doctor
	uv sync --frozen
	cargo fetch --locked

deploy: verify
	@if [ "$${RELEASE_LEDGER_VERIFIED:-0}" != "1" ]; then \
		echo "FAIL_CLOSED: deploy bloqueado — defina RELEASE_LEDGER_VERIFIED=1 após auditoria do release ledger." >&2; \
		exit 1; \
	fi
	@if [ -z "$${RELEASE_TAG:-}" ] || ! git tag -v "$${RELEASE_TAG}" >/dev/null 2>&1; then \
		echo "FAIL_CLOSED: deploy bloqueado — informe RELEASE_TAG apontando para uma tag Git assinada e verificável." >&2; \
		exit 1; \
	fi
	@echo "PASS: portão fail-closed de deploy aprovado para a tag $${RELEASE_TAG}."

# Agregador local obrigatório (estágios 1–6) enquanto o billing do GitHub Actions estiver bloqueado.
pipeline-local: validate compile test package verify install

doctor:
	python3 scripts/dev_doctor.py

# Auditoria local-first da fila de PRs (lê GITHUB_TOKEN com fallback para GH_TOKEN).
pr-queue-audit:
	python3 scripts/pr_queue_bottlenecks.py $(PR_QUEUE_ARGS)

scaffold-doctor:
	python3 scripts/scaffold.py doctor

scaffold-rust:
	python3 scripts/scaffold.py rust $(SCAFFOLD_ARGS)

scaffold-python:
	python3 scripts/scaffold.py python $(SCAFFOLD_ARGS)

scaffold-update:
	python3 scripts/scaffold.py update $(SCAFFOLD_ARGS)

bootstrap: doctor
	uv sync --frozen
	pnpm install --frozen-lockfile
	cargo fetch --locked

verify-static:
	python3 scripts/check_architecture.py
	python3 scripts/static_audit.py
	python3 scripts/check_boundaries.py
	python3 scripts/check_configs.py

check-contracts:
	python3 contracts/agievm/scripts/export_abis.py --check-breaking $(BASE_REF)
	python3 contracts/agi-n1/scripts/export_abis.py --check-breaking $(BASE_REF)
	python3 scripts/verify_federation_contract.py --check-breaking $(BASE_REF)

fmt:
	cargo fmt --all --check

cognition-conformance:
	python3 scripts/cognition_conformance.py

verify-kernel:
	cargo check --workspace --locked
	cargo test --workspace --locked
	cargo nextest run --workspace --locked
	python3 scripts/cognition_conformance.py

up:
	python3 scripts/live_runtime.py up $(RUNTIME_ARGS)

down:
	python3 scripts/live_runtime.py down $(RUNTIME_ARGS)

status:
	python3 scripts/live_runtime.py status $(RUNTIME_ARGS)

live-verify:
	python3 scripts/live_runtime.py verify $(RUNTIME_ARGS)

node-install:
	pnpm install --frozen-lockfile

node-build:
	pnpm build:apps
	pnpm build:adapters

wasm-check:
	pnpm verify:wasm
	pnpm build:adapters
	pnpm test:adapters
