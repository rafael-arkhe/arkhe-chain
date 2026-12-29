.PHONY: validate compile test package verify install deploy pipeline-local doctor bootstrap verify-static check-contracts verify-kernel fmt cognition-conformance agi-preflight up down status live-verify node-install node-build wasm-check scaffold-rust scaffold-python scaffold-update scaffold-doctor pr-queue-audit release-smoke stage2-cuda-regression check-hub-drift verify-usf-p7
BASE_REF ?= origin/main
PYTEST ?= pytest
RUNTIME_ARGS ?= --engine docker
SCAFFOLD_ARGS ?=
PR_QUEUE_ARGS ?=
AGI_PREFLIGHT_ARGS ?=
CARGO_COMPILE_CMD ?= cargo build --workspace --locked
CARGO_PACKAGE_ARGS ?= --workspace --list --allow-dirty
DEPLOY_CONFIRM ?= 0
RELEASE_TIER ?= commercial_ga

# Pipeline canônico sequencial fail-closed de 7 estágios:
# 1. validate -> 2. compile -> 3. test -> 4. package -> 5. verify -> 6. install -> 7. deploy
validate: verify-static check-contracts fmt
	python3 tools/scripts/check_repo_hygiene.py
	python3 scripts/check_pt_br_locale.py
	python3 scripts/verify_spec_lock.py
	python3 scripts/check_eu_ai_act_gpai.py --check
	pnpm test:seo

compile: validate
	$(CARGO_COMPILE_CMD)
	pnpm build:adapters
	(cd evidence/aaca-evidence-api && go vet ./...)

test: compile
	cargo test --workspace --locked
	python3 -m unittest discover -s scripts/tests -p "test_*release_*.py" -v
	python3 -m unittest scripts/tests/test_evidence_harnesses.py -v
	python3 -c "import fnmatch, pathlib, sys, unittest; files = sorted(p.name for p in pathlib.Path('scripts/tests').glob('test_*.py') if not fnmatch.fnmatch(p.name, 'test_*release_*.py') and p.name != 'test_evidence_harnesses.py'); suite = unittest.TestSuite(unittest.defaultTestLoader.discover('scripts/tests', pattern=f) for f in files); sys.exit(0 if unittest.TextTestRunner(verbosity=2).run(suite).wasSuccessful() else 1)"
	(cd evidence/aaca-evidence-api && go test -race -count=1 ./...)

package: test node-build
	cargo package $(CARGO_PACKAGE_ARGS)
	cargo build --workspace --release --locked

verify: package check-contracts cognition-conformance
	python3 scripts/check_release_gates.py --check
	python3 scripts/unified_release_packaging.py --check

release-smoke:
	python3 scripts/unified_release_packaging.py --check --smoke

install: verify bootstrap

deploy: verify
	@if [ "$(DEPLOY_CONFIRM)" != "1" ]; then \
		echo "FAIL_CLOSED (fail-closed): deploy remoto bloqueado por padrão — defina DEPLOY_CONFIRM=1 após validar os portões de verify." >&2; \
		exit 1; \
	fi
	@if ! python3 scripts/verify_release_evidence.py --evaluate-release-train --tier "$(RELEASE_TIER)" --tag "$${RELEASE_TAG}"; then \
		echo "FAIL_CLOSED (fail-closed): deploy bloqueado — evidências assinadas de release-ledger não verificadas para tier $(RELEASE_TIER)." >&2; \
		exit 1; \
	fi
	@if [ -z "$${RELEASE_TAG:-}" ] || ! git tag -v "$${RELEASE_TAG}" >/dev/null 2>&1; then \
		echo "FAIL_CLOSED (fail-closed): deploy bloqueado — informe RELEASE_TAG apontando para uma tag Git assinada e verificável." >&2; \
		exit 1; \
	fi
	@echo "PASS: portão fail-closed de deploy aprovado para a tag $${RELEASE_TAG}; utilize o workflow de release fixado por SHA-40 para publicação remota."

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
	python3 scripts/check_nist_ai_rmf_matrix.py

check-contracts:
	python3 contracts/agievm/scripts/export_abis.py --check-breaking $(BASE_REF)
	python3 contracts/agi-n1/scripts/export_abis.py --check-breaking $(BASE_REF)
	python3 scripts/verify_federation_contract.py --check-breaking $(BASE_REF)
	python3 scripts/verify_federated_sovereignty_contract.py --self-check
	python3 scripts/check_openapi_breaking.py --check-breaking $(BASE_REF)
	python3 -m unittest scripts/tests/test_failure_modes_table_parity.py -v
	npm run test:load:budgets
	pnpm test:e2e:lint
	PYTHONPATH=cognition/arkhe-runtime:python/arkhe-attestation/src python3 -m arkhe_runtime.patchwork_audit --check

fmt:
	cargo fmt --all --check

cognition-conformance:
	PYTHONPATH=cognition/arkhe-runtime:python/arkhe-attestation/src python3 -m arkhe_runtime.patchwork_audit --check
	python3 scripts/cognition_conformance.py

# Preflight unificado cross-repo fail-closed para validação local da AGI.
agi-preflight:
	python3 scripts/cognition_ci.py agi-preflight $(AGI_PREFLIGHT_ARGS)

verify-kernel:
	cargo check --workspace --locked
	cargo test --workspace --locked
	cargo nextest run --workspace --locked
	python3 scripts/cognition_conformance.py

up:
	python3 scripts/dev_doctor.py --check-runtime-ports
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

# Contrato de gate fail-closed (CPU-only, <30s) para as suítes de regressão Stage 2 GPU/CUDA/DeepInfer
stage2-cuda-regression:
	python3 -m unittest scripts/tests/test_gpu_rental_kit.py -v
	PYTHONPATH=cognition/arkhe-main/DeepInfer-main $(PYTEST) cognition/arkhe-main/DeepInfer-main/tests/test_cuda_utils_*.py -v

# Verificação local de drift de pins SHA-40 do Guardrail Hub (executa quando ARKHE_HUB_DIR estiver definido)
check-hub-drift:
	@if [ -z "$(ARKHE_HUB_DIR)" ]; then \
		echo "Aviso: ARKHE_HUB_DIR não definido; pulando verificação local de drift do Guardrail Hub (defina ARKHE_HUB_DIR=/caminho/para/arkhe)." >&2; \
	elif [ ! -f "$(ARKHE_HUB_DIR)/tools/scripts/check_guardrail_hub_drift.py" ]; then \
		echo "FAIL_CLOSED: script check_guardrail_hub_drift.py não encontrado em $(ARKHE_HUB_DIR)/tools/scripts/check_guardrail_hub_drift.py." >&2; \
		exit 1; \
	else \
		python3 "$(ARKHE_HUB_DIR)/tools/scripts/check_guardrail_hub_drift.py" \
			--repo-root "$(ARKHE_HUB_DIR)" \
			--workspace-root "$$(dirname "$$(pwd -P)")" \
			--source local \
			--repos rafael-arkhe/arkhe-chain; \
	fi

# Verificação fail-closed da superfície, núcleo, paridade cross-repo e Checklist AGI 48/O-06 USF P7 (schemas/usf, canon_v1_rc4 e tríade F5)
verify-usf-p7:
	PYTHONPATH=python $(PYTEST) python/usf_mvp/tests -q
	PYTHONPATH=python python3 -O -m pytest python/usf_mvp/tests -q
	PYTHONPATH=python python3 -m usf_mvp.mvp_runner --verify-p7
	PYTHONPATH=python python3 -m usf_mvp.mvp_runner --verify-cross-repo-parity
	PYTHONPATH=python python3 -m usf_mvp.mvp_runner --verify-agi-checklist-o06
