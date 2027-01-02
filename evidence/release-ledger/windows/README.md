# Ledger de Evidências de Release — `windows/`

## Release Windows Assinada (Authenticode + Cosign OIDC)

- **Schema canônico:** `arkhe-evidence-windows-release/v1`
- **Arquivo de schema:** [`schemas/release-evidence/windows-signed-release.v1.schema.json`](../../../schemas/release-evidence/windows-signed-release.v1.schema.json)
- **Trilha aplicável:** `Technical Preview e Commercial GA`
- **Verificador offline:** [`scripts/verify_release_evidence.py`](../../../scripts/verify_release_evidence.py)

## Contrato Fail-Closed de Ingestão

1. Este subdiretório recebe exclusivamente pacotes JSON criptograficamente assinados e verificados offline via `python3 scripts/intake_release_evidence.py` ou workflow `.github/workflows/evidence-intake.yml`.
2. Nenhum payload sintético, fatura `draft`, fixture de laboratório (`gate0-lab`) ou autoauditoria do autor (`rafael-arkhe`) deve ser gravado neste diretório.
3. Enquanto não houver evidência externa real admitida, este diretório mantém apenas este documento normativo (`0` pacotes `.json`), preservando transparência epistêmica em `config/release-gates.json` e `docs/STATUS.md`.
