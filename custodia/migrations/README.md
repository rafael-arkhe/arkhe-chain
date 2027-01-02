# Esquema Relacional de Custódia (`custodia/migrations/`)

As migrações SQL executáveis do serviço ativo de custódia residem canonicamente em [`apps/arkhe-custody/migrations/`](../../apps/arkhe-custody/migrations/) para preservar a sequência única auditada por `scripts/check_architecture.py` e `config/migrations.lock.json`.

Qualquer evolução do modelo de domínio validado em [`custodia/src/domain_state_machine.py`](../src/domain_state_machine.py) deve ser promovida via migração aditiva zero-downtime naquele diretório após fechamento das decisões pendentes em [`custodia/docs/DECISOES-PENDENTES.md`](../docs/DECISOES-PENDENTES.md).
