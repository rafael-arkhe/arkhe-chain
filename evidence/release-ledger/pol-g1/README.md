# Ledger de Evidências de Release — `pol-g1/`

## POL-G1 — Limites Segmentados de Concentração Econômica (HHI)

- **Schema canônico:** `arkhe.pol-g1.concentration-bounds.v1`
- **Arquivo de schema:** [`schemas/release-evidence/political-economy-pol-g1.v1.schema.json`](../../../schemas/release-evidence/political-economy-pol-g1.v1.schema.json)
- **Trilha aplicável:** `Governança Político-Econômica`
- **Verificador offline:** [`scripts/verify_release_evidence.py`](../../../scripts/verify_release_evidence.py)

## Contrato Fail-Closed de Ingestão

1. Este subdiretório recebe exclusivamente pacotes JSON criptograficamente assinados e verificados offline via `python3 scripts/intake_release_evidence.py` ou workflow `.github/workflows/evidence-intake.yml`.
2. Nenhum payload sintético, fatura `draft`, fixture de laboratório (`gate0-lab`) ou autoauditoria do autor (`rafael-arkhe`) deve ser gravado neste diretório.
3. Enquanto não houver evidência externa real admitida, este diretório mantém apenas este documento normativo (`0` pacotes `.json`), preservando transparência epistêmica em `config/release-gates.json` e `docs/STATUS.md`.
