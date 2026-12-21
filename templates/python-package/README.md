# Template Mínimo de Pacote Python (`templates/python-package`)

Este diretório fornece o caminho canônico (*golden path*) para criar novos pacotes Python gerenciados com `uv` em `rafael-arkhe/arkhe-chain` e `rafael-arkhe/quadratic-agi`.

## Conteúdo

- `pyproject.toml`: manifesto padrão compatível com workspace `uv` (`requires-python = ">=3.11,<3.14"`, layout `src/`).
- `src/arkhe_service_template/__init__.py`: módulo inicial *fail-closed* pronto para renomeação.
- `tests/test_contract.py`: teste consumidor em `pytest` cobrindo o caminho feliz e a rejeição *fail-closed*.

## Como instanciar

1. Copie `templates/python-package/` para o destino desejado (ex.: `python/packages/meu-pacote/` em `arkhe-chain` ou `packages/meu-pacote/` em `quadratic-agi`).
2. Substitua `{{package_name}}` e `{{package_description}}` em `pyproject.toml` e renomeie `src/arkhe_service_template/` para o nome do módulo Python correspondente.
3. Registre o pacote em `[tool.uv.workspace].members` no `pyproject.toml` raiz e atualize `uv.lock` com `uv lock`.
4. Acione o workflow reutilizável `.github/workflows/reusable-python-package-ci.yml` fixado por SHA de commit de 40 caracteres:

```yaml
jobs:
  meu-pacote-ci:
    uses: rafael-arkhe/arkhe-chain/.github/workflows/reusable-python-package-ci.yml@<SHA-40-CARACTERES>
    with:
      package_dir: packages/meu-pacote
      tests_path: tests
      python_version: "3.12"
```
