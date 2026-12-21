# Template Canônico de Pacote Python (`templates/python-package`)

Este diretório fornece a única fonte canônica (*golden path*) baseada em **Copier** (`copier.yml` + `template/`) para criar e atualizar pacotes Python gerenciados com `uv` em `rafael-arkhe/arkhe-chain`.

## Conteúdo

- `copier.yml`: perguntas, validações *fail-closed* e hook pós-geração (`scripts/scaffold_register.py python`).
- `template/pyproject.toml.jinja`: manifesto padrão compatível com workspace `uv` (`requires-python`, `pytest>=8.0`, `ruff>=0.4` e layout `src/`).
- `template/src/{{ module_name }}/__init__.py.jinja`: módulo inicial com `PACKAGE_NAME` e `healthcheck()`.
- `template/tests/test_{{ module_name }}.py.jinja`: teste consumidor inicial em `pytest`.
- `template/.copier-answers.yml.jinja`: registro de respostas para atualizações futuras via `copier update`.

## Como instanciar

1. Execute a CLI unificada de scaffolding na raiz do repositório:

```bash
python3 scripts/scaffold.py python python/packages/meu-pacote \
  --data package_name=meu-pacote \
  --data "description=Pacote Python canônico do Arkhe Chain" \
  --defaults
```

2. Atualize `uv.lock` com `uv lock` e execute os testes do pacote gerado.
3. Para propagar atualizações futuras do template base, execute `python3 scripts/scaffold.py update python/packages/meu-pacote`.
4. Acione o workflow reutilizável `.github/workflows/reusable-python-package-ci.yml` fixado por SHA de commit de 40 caracteres:

```yaml
jobs:
  meu-pacote-ci:
    uses: rafael-arkhe/arkhe-chain/.github/workflows/reusable-python-package-ci.yml@<SHA-40-CARACTERES>
    with:
      package_dir: python/packages/meu-pacote
      tests_path: tests
      python_version: "3.12"
```
