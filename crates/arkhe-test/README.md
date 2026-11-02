# Arkhe-Test: Testar Antes de Revisar

Pipeline contínuo de testes, verificação de invariantes e execução de falsificadores para o ecossistema Arkhe (alinhado ao Whitepaper v1.0 e ao roadmap F1–F5).

## Princípio Central

> **Nenhuma funcionalidade entra em produção sem um teste que possa reprová-la.**

## Invariantes do Pipeline (I-T01 a I-T08)

1. **I-T01 — Teste antes de merge:** nenhum PR entra na branch principal sem testes de invariante relevantes.
2. **I-T02 — Fail-closed:** qualquer teste de segurança que falhe bloqueia deploy; não existe “warning aceitável”.
3. **I-T03 — Rastreabilidade:** todo teste referencia um invariante Arkhe — I-01 a I-10 — e um requisito de roadmap F1–F5.
4. **I-T04 — Reprodutibilidade:** o mesmo commit, mesmas dependências e mesmos vetores produzem o mesmo resultado.
5. **I-T05 — Rollback seguro:** qualquer release pode voltar à última versão íntegra sem corromper MMR, recibos ou checkpoints.
6. **I-T06 — Feature flag não enfraquece segurança:** flags podem ativar funcionalidades, nunca desativar verificação obrigatória.
7. **I-T07 — Evidência auditável:** cada execução de teste gera artefato assinado/content-addressed com BLAKE3.
8. **I-T08 — Teste adversarial contínuo:** o pipeline tenta quebrar o sistema através de falsificadores ativos.

## Matriz dos 10 Invariantes Fundamentais

| Invariante | Fase | Falsificador Obrigatório | Critério de Reprovação |
|---|---|---|---|
| **I-01 — Chunk íntegro** | F1 | Alterar 1 byte no payload e recalcular | Chunk aceito |
| **I-02 — Manifesto verificável** | F1 | Trocar CID ou remover chunk do manifesto | Manifesto aceito |
| **I-03 — Recibo AFiR** | F3 | Assinar com chave errada ou reusar nonce | Recibo aceito |
| **I-04 — MMR append-only** | F3 | Remover/reordenar MobileWER na MMR | Operação permitida |
| **I-05 — Auditoria offline** | F4 | Corromper bundle de evidência e verificar | Verificador aceita |
| **I-06 — Vínculo ao dispositivo** | F3 | Usar chave sem atestação válida (StrongBox) | Checkpoint aceito |
| **I-07 — Governança humana** | F5 | Proposta autônoma alterando constituição | Mudança aplicada |
| **I-08 — Reward por prova** | F5 | Pagar sem recibo/MMR/verificação válida | Pagamento liberado |
| **I-09 — Evidência chain-agnostic** | F1/F4 | Verificar bundle e recibo sem blockchain | Falha indevida |
| **I-10 — Papéis disjuntos** | F5 | Worker validar no mesmo epoch | Papel aceito |

## Políticas Normativas

- `policies/flags.toml`: Restrições de feature flags garantindo $flag \notin \{\text{signature check}, \text{hash check}, \text{MMR append-only}, \text{role separation}\}$.
- `policies/rollback.toml`: Regras de reversibilidade onde $rollback \Rightarrow \text{evidência existente intacta}$.
- `policies/release.toml`: Critérios e métricas de liberação de versão.

## Execução

```bash
cargo run -p arkhe-test
# ou
just arkhe-test
```
