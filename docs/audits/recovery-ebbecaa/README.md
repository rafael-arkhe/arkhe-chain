# Evidência de recuperação de auditoria interrompida

Commit de origem `ebbecaa4cbf83641837526c85d89a8d874d90fab`.
Árvore de origem `dc5919e849eb14bbe8a5397706d0797304eebf23`.

Esta etapa adiciona `reconcile`, que verifica um resultado já publicado e encerra sua reserva existente. A operação valida a concessão assinada, o recibo, os hashes de artefatos, o replay de estado, o certificado e a prova MMR, e então casa a delegação reservada exata e o orçamento assinado de tentativas em uma transação SQLite imediata. Reconciliação repetida é idempotente. A conclusão bem-sucedida é terminal.

| Ambiente | Testes da cadeia | Testes de controle | Falhas | Ignorados | Exercício real de auditoria e recuperação |
| --- | --- | --- | --- | --- | --- |
| Local Linux | 157 | 42 | 0 | 0 | Aprovado |
| GitHub Ubuntu | 157 | 42 | 0 | 0 | Aprovado |
| GitHub Windows | 157 | 42 | 0 | 0 | Aprovado |

A execução de CI https://github.com/rafael-arkhe/arkhe-chain/actions/runs/42959105301 foi concluída com sucesso em ambos os jobs. Os artefatos foram baixados, os hashes brutos conferidos e ambos os pacotes públicos verificados novamente no Linux. Os pins de confiança em `metadata.json` foram conferidos contra a respectiva saída padrão (`stdout`) dos jobs de CI.

## O que foi exercitado

Um processo filho real confirmou uma reserva, sinalizou prontidão e foi encerrado abruptamente. Abrir o mesmo banco de dados em outro processo recusou um replay. Trata-se de um teste de queda de processo, não de perda de energia.

A janela de conclusão após a publicação no livro-razão foi modelada separadamente. Uma saída completa de auditoria real foi copiada e apenas sua reserva copiada foi definida como `running`. A CLI normal de reconciliação alterou-a para `completed` preservando uma única tentativa. A segunda invocação da CLI retornou `reservation_changed=false`. Todos os dez artefatos públicos, incluindo bloco, assinaturas e snapshots, mantiveram seus hashes. A execução original foi preservada. O `reconciliation/summary.json` de cada ambiente identifica a injeção com precisão e registra os hashes originais dos artefatos.

Os 42 testes de controle incluem evidência ausente/alterada, outra reserva ou delegação, contagens inválidas de tentativas, troca de identidade após verificação, segurança de estado terminal, idempotência, operação via CLI, morte de processo, cancelamento, timeout e os casos existentes de autorização/quórum/prova. Seus fixtures sintéticos de artefatos são rotulados no código de teste. O recibo de 157 testes da auditoria real e o log separado de 42 testes de controle têm proveniência distinta; o recibo vincula o portão da cadeia, enquanto o artefato de CI e este dossiê preservam o log de controle.

O novo reconciliador também recuperou uma cópia de pacote real produzido pelo commit de origem `52d508d6ee971f812a0a7aee3e1e1a2b6a8efb8f`. Consulte `older-bundle-compatibility/` e o dossiê anterior de auditoria delegada para os artefatos públicos originais desse pacote. Isso testa verificação histórica compatível sem as chaves de assinatura antigas.

## Registros

Cada ambiente retém sua concessão assinada, plano, recibo, relatório, log bruto de portão, manifesto, evidências do livro-razão, raiz de confiança pública, snapshots binários, verificação pública e resultados da primeira/segunda reconciliação. Bancos de dados de reserva em tempo de execução são excluídos deste dossiê permanente. O exercício é reproduzível usando o auxiliar documentado. Bytes brutos de arquivos do Windows e quebras de linha são preservados. Os nomes de artefatos no resumo do Windows usam a sintaxe de caminho do produtor; a reverificação no Linux interpretou esses nomes como caminhos Windows ao verificar os bytes originais.

## Escopo

A ação original de auditoria não é despachada pela reconciliação. Os testes verificam que ambas as reconciliações chamam apenas a operação pública `verify` do livro-razão. A integridade do host e o executável verificador permanecem confiáveis. Isso não estabelece commit atômico entre efeitos externos, SQLite e o livro-razão. Evidências incompletas permanecem em dúvida e requerem revisão operacional.

O planejador continua sendo o ChatGPT externo e o executor despacha uma ação fixa. Inferência nativa de modelos não está configurada neste repositório. Aprendizado, retenção, calibração de incerteza, linhas de base com modelos pareados e generalização cognitiva permanecem não avaliados. Duas identidades validadoras compartilham um operador, e convergência BFT, sandboxing de SO e durabilidade de diretório pai sob perda de energia permanecem fora das alegações verificadas.

## Como auditar este código

Leia o código-fonte exato e os passos de reprodução em https://github.com/rafael-arkhe/arkhe-chain/blob/ebbecaa4cbf83641837526c85d89a8d874d90fab/docs/delegated-audit-demo.md. Inspecione `reconcile_task`, `Reservations.complete_verified` e o comportamento terminal/idempotente de `finish`. Confira `scripts/exercise_reconciliation.py` e os testes correspondentes, depois compare cada digest de artefato com os resumos. A branch de evidências adiciona apenas registros à árvore `main` anterior e não altera o código-fonte testado.
