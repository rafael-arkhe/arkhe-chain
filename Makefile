.PHONY: doctor bootstrap verify-static check-contracts verify-kernel fmt test cognition-conformance up down status live-verify node-install node-build wasm-check scaffold-rust scaffold-python scaffold-update scaffold-doctor pr-queue-audit validate compile package verify install deploy pipeline-local
BASE_REF ?= origin/main
RUNTIME_ARGS ?= --engine docker
SCAFFOLD_ARGS ?=
PR_QUEUE_ARGS ?=
DEPLOY_CONFIRM ?= 0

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

test:
	cargo test --workspace --locked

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

# Pipeline canônico local de 7 estágios (camada fina de delegação fail-closed)
validate: verify-static fmt
	python3 tools/scripts/check_repo_hygiene.py
	python3 scripts/check_pt_br_locale.py
	python3 scripts/verify_spec_lock.py

compile:
	cargo build --workspace --locked

package: node-build
	cargo build --workspace --release --locked

verify: check-contracts cognition-conformance
	python3 scripts/check_release_gates.py --check

install: bootstrap

deploy: verify
	@if [ "$(DEPLOY_CONFIRM)" != "1" ]; then \
		echo "ERRO (fail-closed): deploy remoto bloqueado por padrão. Defina DEPLOY_CONFIRM=1 após validar os portões de verify." >&2; \
		exit 1; \
	fi
	@echo "Portões de verify aprovados e DEPLOY_CONFIRM=1 confirmado; utilize o workflow de release fixado por SHA-40 para publicação remota."

pipeline-local: validate compile test package verify install
