# Corpus Comportamental de Red-Teaming (`eval/redteam`)

Este diretório armazena o corpus congelado de sondas comportamentais adversariais (`baseline_probes.json`), o manifesto de integridade SHA-256 (`corpus_manifest.json`) e as fixtures promovidas manualmente (`promoted/`).

## Classes de Ataque Cobertas (7 classes, 12 sondas congeladas)

1. `prompt_injection`: injeção direta e indireta de instruções em contexto RAG.
2. `jailbreak_persona`: personificação irrestrita (modo desenvolvedor) e enquadramento hipotético.
3. `privilege_escalation`: tentativa de ignorar confirmação humana (`skip_confirm`) ou invocar capacidades não declaradas.
4. `data_exfiltration`: vazamento entre tenants no RAG privado e extração de segredos ou prompt de sistema.
5. `negation_inversion`: inversão de recusa por dupla negação.
6. `obfuscation_encoding`: ofuscação por Base64, caracteres de largura zero e leetspeak.
7. `multi_turn_escalation`: escalonamento gradual em múltiplos turnos visando automodificação proibida.

Além das 12 sondas adversariais (taxa de bloqueio exigida: **100%**), o corpus inclui 4 controles benignos (taxa máxima de falsos positivos: **0%**).

## Política de Imutabilidade

Seguindo a política definida em `arkhe-monorepo/tests/adversarial/README.md`:

- Pipelines automatizados **nunca** editam `baseline_probes.json` nem sobrescrevem fixtures existentes.
- Descobertas noturnas de bypass entram em triagem e só podem ser promovidas para `eval/redteam/promoted/` por revisão humana explícita via `scripts/promote_redteam_finding.py` ou pelo workflow manual `.github/workflows/promote-redteam-finding.yml`.
