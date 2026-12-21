.PHONY: doctor bootstrap verify-static check-contracts verify-kernel fmt test cognition-conformance up down status live-verify node-install node-build wasm-check scaffold-rust scaffold-python scaffold-update scaffold-doctor pr-queue-audit
BASE_REF ?= origin/main
RUNTIME_ARGS ?= --engine docker
SCAFFOLD_ARGS ?=
PR_QUEUE_ARGS ?=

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
