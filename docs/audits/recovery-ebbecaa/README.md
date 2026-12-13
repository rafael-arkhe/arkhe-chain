# Evidências de recuperação de auditoria interrompida

Commit de origem `ebbecaa4cbf83641837526c85d89a8d874d90fab`.
Árvore de origem `dc5919e849eb14bbe8a5397706d0797304eebf23`.

Esta etapa adiciona `reconcile`, que verifica um resultado já publicado e encerra sua reserva existente. A operação valida a concessão assinada, recibo, hashes de artefatos, replay de estado, certificado e prova MMR, e então associa exatamente a delegação reservada e o orçamento assinado de tentativas em uma transação imediata SQLite. A reconciliação repetida é idempotente. A conclusão bem-sucedida é terminal.

| Ambiente | Testes da chain | Testes de controle | Falhas | Ignorados | Exercício real de auditoria e recuperação |
| --- | --- | --- | --- | --- | --- |
| Linux local | 157 | 42 | 0 | 0 | Aprovado |
| GitHub Ubuntu | 157 | 42 | 0 | 0 | Aprovado |
| GitHub Windows | 157 | 42 | 0 | 0 | Aprovado |

A execução de CI https://github.com/rafael-arkhe/arkhe-chain/actions/runs/42959105301 foi concluída com sucesso em ambos os jobs. Os artefatos foram baixados, os hashes brutos foram verificados e ambos os pacotes públicos foram verificados novamente no Linux. Os pinos de confiança em `metadata.json` foram conferidos contra a saída padrão (stdout) dos respectivos jobs de CI.

## O que foi exercitado

Um processo filho real confirmou uma reserva, sinalizou prontidão e foi encerrado abruptamente. Abrir o mesmo banco de dados em outro processo recusou replay. Trata-se de um teste de queda de processo, não de perda de energia.

A janela de conclusão após a publicação no registro imutável foi modelada separadamente. Uma saída real completa de auditoria foi copiada, e apenas sua reserva copiada foi definida como `running`. A CLI normal de reconciliação alterou-a para `completed` preservando uma tentativa. A segunda invocação da CLI retornou `reservation_changed=false`. Todos os dez artefatos públicos, incluindo bloco, assinaturas e snapshots, mantiveram seus hashes. A execução original foi preservada. O arquivo `reconciliation/summary.json` de cada ambiente identifica a injeção com precisão e registra os hashes originais dos artefatos.

Os 42 testes de controle incluem evidência ausente/alterada, outra reserva ou delegação, contagens inválidas de tentativas, troca de identidade após verificação, segurança de estado terminal, idempotência, operação CLI, morte de processo, cancelamento, timeout e os casos existentes de autorização/quórum/prova. Suas fixtures sintéticas de artefatos são rotuladas no código de teste. O recibo de 157 testes da auditoria real e o log separado de 42 testes de controle têm proveniências distintas: o recibo vincula o portão da chain, enquanto o artefato de CI e este dossiê preservam o log de controle.

O novo reconciliador também recuperou uma cópia de pacote real produzida pelo commit de origem `52d508d6ee971f812a0a7aee3e1e1a2b6a8efb8f`. Consulte `older-bundle-compatibility/` e o dossiê anterior de auditoria delegada para os artefatos públicos originais desse pacote. Isso testa verificação histórica compatível sem as antigas chaves de assinatura.

## Registros

Cada ambiente retém sua concessão assinada, plano, recibo, relatório, log bruto do portão, manifesto, evidências do registro imutável, raiz de confiança pública, snapshots binários, verificação pública e resultados da primeira/segunda reconciliação. Bancos de reservas de runtime são excluídos deste dossiê permanente. O exercício é reproduzível usando o auxiliar documentado. Bytes brutos e quebras de linha do Windows são preservados. Os nomes de artefatos no resumo do Windows usam a sintaxe de caminho do produtor; a reverificação no Linux interpretou esses nomes como caminhos Windows ao conferir os bytes originais.

## Escopo

A ação original de auditoria não é despachada pela reconciliação. Os testes afirmam que ambas as reconciliações chamam apenas a operação pública `verify` do registro imutável. A integridade do host e o executável verificador permanecem confiáveis. Isso não estabelece commit atômico entre efeitos externos, SQLite e o registro imutável. Evidência incompleta permanece em dúvida e exige revisão do operador.

O planejador permanece o ChatGPT externo e o executor despacha uma ação fixa. Inferência nativa de modelo não está configurada neste repositório. Aprendizado, retenção, calibração de incerteza, linhas de base com modelos pareados e generalização cognitiva permanecem não avaliados. Duas identidades de validador compartilham um único operador, e convergência BFT, sandboxing de sistema operacional e durabilidade de diretório pai sob perda de energia permanecem fora das alegações verificadas.

## Como auditar este código

Leia o código-fonte exato e os passos de reprodução em https://github.com/rafael-arkhe/arkhe-chain/blob/ebbecaa4cbf83641837526c85d89a8d874d90fab/docs/delegated-audit-demo.md. Inspecione `reconcile_task`, `Reservations.complete_verified` e o comportamento terminal/idempotente de `finish`. Verifique `scripts/exercise_reconciliation.py` e os testes correspondentes e, em seguida, compare cada digest de artefato com os resumos. A branch de evidências adiciona registros apenas à árvore `main` anterior e não altera o código-fonte testado.
