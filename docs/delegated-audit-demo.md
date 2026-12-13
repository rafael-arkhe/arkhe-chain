# Auditoria delegada de repositório

## Tarefa real

Auditar um checkout limpo e explicitamente identificado de `arkhe-chain`, executar sua suíte
completa de testes da chain, produzir um relatório, assinar um recibo, fazer commit do digest desse recibo
em uma transação de valor zero, sincronizar um segundo nó local, trocar um
precommit sobre libp2p, reabrir ambos os snapshots e verificar a evidência exportada em
um novo processo usando apenas chaves públicas.

A tarefa foi escolhida porque opera sobre o repositório real e possui um
resultado objetivo. Não exige compra, pagamento externo nem implantação em
produção. O formato existente de transferência nativa da chain é preservado. O
destinatário `audit/<SHA-256 of receipt.json>` vincula exatamente o recibo assinado. A
delegação é avaliada pelo executor da demonstração; a chain avalia `chain-v1` e
as assinaturas da transação. Essa distinção faz parte do modelo de confiança.

## Invariantes, ameaças, aplicação e verificação

| Invariante | Ameaça | Aplicação | Verificação |
| --- | --- | --- | --- |
| Somente tarefa, ação, commit, árvore, delegado e diretório de saída autorizados podem executar | Delegação forjada ou ampliada | Assinatura da autoridade e verificações exatas de esquema em `validate_grant` | Assinatura forjada, autoridade substituída, outro commit/árvore/delegado/saída, ação desconhecida e campo de comando extra |
| Tentativas não podem exceder o orçamento assinado | Replay, concorrência, novas tentativas após conclusão incerta | Transação imediata SQLite reserva antes do despacho; tarefas em execução falham em modo fechado após reinício | Testes de concorrência com vencedor único, reinício, orçamento de tentativa falha e replay de tarefa concluída |
| Cancelamento e timeout interrompem o processo despachado | Execução ilimitada | Supervisor verifica antes do despacho e durante a execução, depois encerra a árvore de processos | Testes de cancelamento pré-despacho, cancelamento em execução e timeout |
| Sucesso exige evidência consistente de gate | Falso sucesso ou substituição de artefato | Comando de gate, código de saída, checkout limpo, hashes e totais de resultado verificados antes do recibo | Testes de log, relatório e recibo assinado alterados |
| O recibo exato é incluído em um resultado autenticado do ledger | Recibo trocado, transação inválida, checkpoint forjado ou prova de inclusão inválida | Vínculo de destinatário na transação, replay público, assinatura do proponente, ambas as assinaturas de precommit e inclusão MMR | Testes de digest de recibo alterado, bloco, voto, quórum ausente, chaves de validador duplicadas e prova MMR |
| Verificação pública não exige chaves de execução | Verificação atrelada ao estado secreto do executor | Modo `verify` aceita raiz de confiança pública, artefatos e binário verificador confiável | Verificação completa da fixture exportada sem as seeds privadas geradas |

## Reproduzir

Use Python 3.10 ou posterior, a toolchain Rust do repositório e um checkout limpo.
A dependência Python de assinatura está fixada em `scripts/requirements-demo.txt`.

```sh
python -m pip install -r scripts/requirements-demo.txt
cargo build --locked --example delegated_audit_ledger
python -B -m unittest discover -s tests -p test_delegated_audit.py -v
python -B scripts/delegated_audit.py run \
  --output ../delegated-audit-result \
  --ledger-binary target/debug/examples/delegated_audit_ledger
```

No Windows o nome do binário termina com `.exe`. O diretório de saída deve ser novo
e fora do checkout. A variável de ambiente `CARGO_TARGET_DIR` é suportada
pelos testes Python ao compartilhar um diretório de build Cargo existente.

A execução grava `trust.json`, `verification.json`, o `bundle/` público e um
banco de reservas `runtime/`. Chaves privadas são geradas para esta demonstração controlada,
mantidas em memória e não exportadas. `bundle/gate/manifest.json` identifica exatamente o
commit e a árvore de origem. O log bruto original é retido, incluindo suas
quebras de linha, e verificado por SHA-256.

O operador pode criar `runtime/cancel` para solicitar cancelamento. O supervisor
sonda a cada 50 milissegundos enquanto o gate executa, encerra sua árvore de processos
e verifica o cancelamento novamente antes de emitir o recibo e despachar a
operação no ledger. Uma queda do host ou encerramento forçado do próprio supervisor
é tratado como reserva em dúvida, não como cancelamento concluído.

Obtenha o SHA-256 de `trust.json` com o operador por um canal confiável.
Copie o pacote público e o arquivo de confiança para outro diretório e verifique-os.

```sh
python -B scripts/delegated_audit.py verify \
  --bundle ../delegated-audit-result/bundle \
  --trust ../delegated-audit-result/trust.json \
  --trust-sha256 OPERATOR_PINNED_SHA256 \
  --ledger-binary target/debug/examples/delegated_audit_ledger
```

A verificação histórica valida a delegação no instante de execução registrado no
recibo. Ela não exige que a delegação original permaneça ativa
quando o auditor verifica o pacote exportado. O recibo e o carimbo de tempo do ledger
ainda devem estar dentro dessa janela original.

A execução exige o caminho canônico de saída assinado no host de execução.
A verificação histórica preserva essa string assinada sem resolvê-la no
sistema operacional do auditor. Conexões SQLite são fechadas explicitamente após suas
transações, incluindo exceções e tentativas concorrentes de reserva.

## Fronteiras de confiança e limites

A autoridade, o delegado e as duas identidades de validador são controlados pelo mesmo
operador do experimento. São identidades criptográficas separadas, não
operadores administrativos separados. A implementação verificadora é um novo processo usando
os codecs públicos e bibliotecas criptográficas do repositório, não uma pilha
criptográfica implementada de forma independente. Uma raiz de confiança fixada é obrigatória; substituir todas as
chaves e artefatos juntos não deve estabelecer um novo histórico confiável.

A allowlist de subprocessos restringe o ponto de entrada do supervisor. Ela não é uma
sandbox de sistema operacional para os testes Rust ou seus descendentes. O checkout limpo
de código-fonte e o executável verificador são entradas confiáveis. Esta demonstração não
prova integridade de host, atestação remota ou que um executor malicioso não possa
fabricar um log assinado. Ela verifica a consistência e a autorização da
evidência reportada ao executar o comando real sob o host controlado.

A execução em loopback com dois nós demonstra sincronização e o caminho atual de quórum
sem falhas. Ela não estabelece convergência BFT, tolerância a um
validador bizantino nem recuperação de partições arbitrárias de rede. Limites existentes de
durabilidade em queda de energia de diretório e tamanho de snapshot permanecem aplicáveis.
Delegações e recibos usam Ed25519; a admissão de transações também verifica
ML-DSA-65. O fluxo completo não é um protocolo pós-quântico.

Após uma queda, uma reserva que permanece `running` fica intencionalmente em dúvida
e não é repetida automaticamente. O operador deve reconciliar o estado externo
e emitir uma nova delegação se apropriado. A demonstração não implementa commit
atômico entre efeitos de subprocesso, SQLite e o ledger.

## Reconciliar um resultado concluído após interrupção

Pare o supervisor antigo e preserve seu diretório de saída. Se a concessão assinada,
o recibo, o relatório, o manifesto/log do gate, o bloco do ledger, o certificado e a prova de inclusão
estiverem todos disponíveis, reconcilie usando o digest público de confiança fixado pelo operador.

```sh
python -B scripts/delegated_audit.py reconcile \
  --output ../delegated-audit-result \
  --trust-sha256 OPERATOR_PINNED_SHA256 \
  --ledger-binary target/debug/examples/delegated_audit_ledger
```

O comando executa verificação pública, associa a reserva existente à
delegação exata e ao orçamento assinado de tentativas e então a marca como concluída em uma
transação imediata SQLite. Ele despacha apenas a operação pública `verify` do ledger.
Não executa o gate original nem cria um novo bloco. Uma segunda
chamada retorna o mesmo resultado verificado com `reservation_changed=false`.

Um pacote incompleto ou alterado, reserva ausente, delegação diferente ou
contagem de tentativas inválida deixa a reserva incompleta. Uma reserva anteriormente falha
pode ser reconciliada somente quando evidência completa e válida prova que
o resultado da tarefa já foi produzido. Sucesso é terminal e não pode ser
rebaixado por uma atualização posterior de falha. Uma conclusão bem-sucedida repetida é idempotente,
inclusive quando outro verificador já reconciliou a mesma reserva.

Os testes encerram abruptamente um processo filho após o commit de sua reserva e
depois verificam que outro processo recusa um replay. Testes de recuperação exercitam adicionalmente
reconciliação somente pública, novas tentativas, artefatos inválidos, divergências de identidade e
orçamento e o ponto de entrada da CLI. As fixtures de artefatos nesses testes
permanecem sintéticas. Um exercício separado de recuperação de pacote real pode copiar um
pacote de auditoria concluído e reconstruir sua reserva como `running` para modelar a janela
após a publicação no ledger e antes da conclusão da reserva. Isso modela uma janela de
queda; não simula uma falha de energia de sistema inteiro.

Execute essa janela modelada contra uma auditoria real concluída com o comando a seguir.
O auxiliar trabalha sobre uma cópia, verifica cada hash de artefato público antes e
depois, preserva a contagem de tentativas e invoca a CLI de reconciliação duas vezes.

```sh
python -B scripts/exercise_reconciliation.py \
  --source-run ../delegated-audit-result \
  --output ../reconciliation-exercise \
  --ledger-binary target/debug/examples/delegated_audit_ledger
```

Seu resumo identifica tanto o commit de origem original do recibo quanto o
commit da implementação de reconciliação. Isso também permite verificar a recuperação de
pacotes compatíveis mais antigos após uma atualização da implementação. A CI executa este exercício
após a auditoria real tanto no Linux quanto no Windows.

## Status da avaliação cognitiva

| Capacidade | Evidência deste experimento | Experimento pendente |
| --- | --- | --- |
| Planejamento e uso de ferramentas | Assistente externo ChatGPT selecionou e implementou o fluxo; o executor despacha uma ação fixa | Uma interface versionada de inferência Arkhe precisa gerar planos para tarefas não vistas |
| Controle de execução | Executor determinístico e testes adversariais | Avaliar tipos adicionais de ação e isolamento de sistema operacional |
| Resultado verificável | Gate real, recibo assinado, replay de estado, verificações de quórum e inclusão | Testemunhas operadas de forma independente e uma implementação verificadora independente |
| Recuperação de longo horizonte | Reinício de reserva, cancelamento e timeout são testados de forma restrita | Tarefas em múltiplos passos com falhas injetadas, intervenções medidas e recuperação durável |
| Aprendizado e retenção | Não avaliado | Ensinar regras previamente não vistas e depois medir uso posterior e regressão |
| Transferência entre domínios | Não avaliado | Tarefas reservadas em múltiplos domínios, com o mesmo modelo e orçamento de recursos |
| Calibração de incerteza | Não avaliado | Pontuar confiança e alegações de falso sucesso contra respostas avaliadas independentemente |
| Valor cognitivo agregado do Arkhe | Não avaliado | Comparar um modelo base fixo, esse modelo com ferramentas e o sistema Arkhe completo sob orçamentos equivalentes |

Nenhum endpoint nativo de inferência de modelo Arkhe nem conjunto reservado de avaliação multidomínio
é fornecido por este repositório. A demonstração portanto reporta resultados de engenharia
e deixa essas medições cognitivas explicitamente não avaliadas. A suíte unitária Python
usa fixtures sintéticas rotuladas para injeção de falhas. Somente o gate do comando separado
`run` é uma auditoria real de checkout de código-fonte.

## Como auditar este código

Comece por `validate_grant`, `Reservations.reserve`, `run_process` e
`verify_bundle` em `scripts/delegated_audit.py`. Verifique o replay somente público e a
verificação de certificado em `examples/delegated_audit_ledger.rs`. As pequenas
APIs públicas adicionadas ao núcleo expõem o preimage existente do proponente e a inicialização
pública de contas, sem alterar o formato de transação nem a regra de quórum.
Inspecione `tests/test_delegated_audit.py` para cada caso negativo e então verifique o
commit da execução real, a flag de checkout limpo, assinaturas, digest do log, vínculo de digest
do recibo, prova MMR e o resultado de verificação em processo separado.
