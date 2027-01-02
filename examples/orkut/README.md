# arkhe-orkut

Candidato local de integração; nenhum contrato de API ou relação com `orkut.com` é
assumido. `propose` verifica um token de acesso e evidência de humanidade verificada pelo host e
retorna uma proposta selada para `CommunityJoin` ou `CommunityPost`. O token, a humanidade
e a proveniência opcional de conteúdo aparecem apenas como referências tipadas de digest. O host
escolhe seu recurso e pontuação mínima (20 para a política de exemplo da especificação).

A porta `HumanityVerifier` deve verificar dados reais de prova Passport/ZK. Nenhuma pontuação falsa
ou implementação de produção permissiva é fornecida. A evidência deve vincular o sujeito
e a audiência do token e não estar expirada. Um digest de proveniência é uma referência, nunca
um selo C2PA verificado automaticamente. O conteúdo da publicação permanece texto não confiável; uma UI deve
escapá-lo/sanitizá-lo para seu contexto de saída.

`executor::Executor` reutiliza as portas existentes `Journal`/`Kernel` e o `ContainmentGate`:

1. Reservar identidade da operação e detectar conflitos de parâmetros ou replay concluído.
2. Vincular todo o snapshot da proposta a um registro de validação de worker.
3. Exigir admissão do kernel e permissão explícita de módulo/operação pela governança.
4. Exigir revalidação pelo host contra o estado atual de token/humanidade/revogação.
5. Marcar `DISPATCHED` antes da escrita no backend.
6. Admitir evidência de execução e concluir o journal.

Falha exige reconciliação manual; o executor não retenta escritas incertas.
Cancelamento deixa pendente a entrada de reserva/despacho no journal, o que
também bloqueia retentativa automática. Forneça `PgOperations` para journaling durável e um
kernel apoiado por `WorkerVerifier` assinado independente. As portas compartilhadas atualmente vivem
em `arkhe-bugbounty`; elas são reutilizadas em vez de introduzir um journal divergente.
A análise usa `ContextKind::SourceReport` como o slot genérico existente de snapshot;
seu digest aqui descreve toda a proposta comunitária, não um relatório de bug.

O backend e o revalidador são portas obrigatórias do host. Nenhuma escrita upstream concreta no Orkut,
chave de verificação Passport, circuito ZK ou custódia de assinatura de produção foi
inventada. A governança de desenvolvimento continua negando todas essas transições protegidas.

```powershell
cargo test -p arkhe-orkut --locked
```

Os testes usam humanidade/admissão/backends explicitamente sintéticos. Eles verificam rejeição
de credencial e humanidade, execução admitida, replay concluído e falha de revalidação
antes do despacho; não estabelecem autorização upstream real.
