# CLI de Scaffolding Interativo (`copier` + `cargo-generate`)

Este guia descreve como criar novos **pacotes Python** (no workspace `uv`) e novos **crates Rust** (no workspace Cargo unificado) em `rafael-arkhe/arkhe-chain` com registro automático em `Cargo.toml`, `pyproject.toml` e `architecture-registry.toml`.

## Pré-requisitos de Toolchain

Além do toolchain padrão validado por `make doctor`, o fluxo interativo requer duas ferramentas externas:

```bash
# 1. Copier (>= 9.0.0) para pacotes Python e atualizações de template via `copier update`
uv tool install copier

# 2. cargo-generate (>= 0.20.0) para crates Rust com hooks Rhai pós-geração
cargo install cargo-generate --locked
```

Para verificar se ambas estão instaladas corretamente:

```bash
make scaffold-doctor
# ou via diagnóstico completo fail-closed:
python3 scripts/dev_doctor.py --require-scaffolding
```

## Criando um Novo Crate Rust (`cargo-generate`)

O template canônico reside em `templates/rust-crate/` e inclui o hook pós-geração `hooks/post-gen.rhai`, que chama `scripts/scaffold_register.py rust` automaticamente ao final da geração.

```bash
# Modo interativo guiado (destino padrão: integration/)
python3 scripts/scaffold.py rust --destination integration

# Modo não-interativo (útil para automação)
python3 scripts/scaffold.py rust \
  --name arkhe-meu-modulo \
  --destination integration \
  --define layer=integration \
  --define "description=Módulo de integração canônico do Arkhe Chain" \
  --define registry_section=domain_crates \
  --silent
```

O hook pós-geração atualiza automaticamente (com validação TOML fail-closed):

1. `Cargo.toml`: adiciona o caminho relativo em `[workspace].members` sob a camada escolhida (e, opcionalmente, em `[workspace.dependencies]`).
2. `architecture-registry.toml`: adiciona a entrada `[domain_crates.<crate>]` ou `[reserved_crates.<crate>]` com `min_rev` resolvido a partir de `git rev-parse HEAD`.

## Criando um Novo Pacote Python (`copier`)

O template canônico reside em `templates/python-package/` e utiliza `_tasks` do Copier para executar `scripts/scaffold_register.py python` ao final de `copier copy`.

```bash
# Modo interativo guiado
python3 scripts/scaffold.py python python/packages/arkhe-meu-pacote

# Modo não-interativo com respostas pré-definidas
python3 scripts/scaffold.py python python/packages/arkhe-meu-pacote \
  --data package_name=arkhe-meu-pacote \
  --data "description=Pacote Python canônico do Arkhe Chain" \
  --defaults
```

O hook pós-geração atualiza automaticamente:

1. `pyproject.toml`: adiciona o pacote em `[project].dependencies`, `[tool.uv.workspace].members` e `[tool.uv.sources]`.
2. `architecture-registry.toml`: adiciona a entrada `[reserved_python_packages.<pacote>]`.

### Atualizando Pacotes Python com `copier update`

Cada pacote gerado grava o arquivo `.copier-answers.yml`. Quando o template `templates/python-package/` evoluir, propague as melhorias para pacotes existentes sem recriá-los manualmente:

```bash
python3 scripts/scaffold.py update python/packages/arkhe-meu-pacote
```

O hook de registro pós-geração executa apenas durante `_copier_operation == 'copy'`, evitando duplicatas em execuções de `copier update`.

## Validação Pós-Scaffolding (Guardrails)

Após gerar um componente e atualizar os lockfiles (`cargo check --workspace` ou `uv lock`), valide os guardrails do repositório antes de abrir o pull request:

```bash
python3 scripts/check_single_workspace.py --repo-root .
python3 scripts/check_architecture_registry.py --repo rafael-arkhe/arkhe-chain
python3 tools/scripts/check_repo_hygiene.py
```

## Trade-offs Registrados

- **Prós:** Experiência interativa guiada (`copier copy ...` e `cargo generate ...`) com suporte nativo a evolução incremental de templates Python via `copier update` e registro automático fail-closed no workspace e no `architecture-registry.toml`.
- **Contras:** Introduz duas ferramentas externas (`copier` e `cargo-generate`) ao toolchain local de desenvolvimento e exige manutenção sincronizada dos templates com os guardrails do repositório.
