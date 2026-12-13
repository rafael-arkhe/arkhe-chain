# Evidências da demonstração de auditoria delegada

Commit de origem `52d508d6ee971f812a0a7aee3e1e1a2b6a8efb8f`.
Árvore de origem `0ccc362673e555937395a71ad5f9a3689f8e5f26`.

A tarefa real audita o repositório limpo real, executa sua suíte da chain, produz um relatório e recibo assinado, vincula o digest do recibo em uma transação de valor zero, sincroniza dois nós locais sobre libp2p, troca precommits, reabre ambos os snapshots e verifica a exportação pública em processo separado.

| Ambiente | Testes da chain aprovados | Testes adversariais aprovados | Falhas | Ignorados | Fluxo completo |
| --- | --- | --- | --- | --- | --- |
| Linux local | 157 | 31 | 0 | 0 | Verificado |
| GitHub Ubuntu | 157 | 31 | 0 | 0 | Verificado |
| GitHub Windows | 157 | 31 | 0 | 0 | Verificado |

A execução de CI https://github.com/rafael-arkhe/arkhe-chain/actions/runs/42955812894 foi concluída com sucesso em ambos os jobs. Os artefatos foram baixados e conferidos contra o commit e a árvore de origem exatos. Seus digests de log bruto e o resultado dos 31 testes adversariais foram verificados. Os pinos de confiança abaixo também foram conferidos contra a saída padrão (stdout) dos jobs de CI.

| Ambiente | SHA-256 fixado de `trust.json` |
| --- | --- |
| Linux local | `27588de8caf4e1b42ca90b3604e3f7b5f750a6245e1206bd23ad184a0fe1276b` |
| GitHub Ubuntu | `d5f0b1998323173a806b69124e3e3b1b3f7bffab09df47e2dd761a36f41edfcd` |
| GitHub Windows | `c66ee9948103023fccc85dcad1aed3877ef5de553312923a90ca5f9ad86ca7df` |

## Verificação pública e injeção de falhas

Uma cópia local somente-pública do pacote foi verificada a partir de outro diretório de trabalho após o encerramento do processo executor original. Acrescentar um byte ao relatório dessa cópia fez a verificação falhar com `receipt artifact mismatch`. O pacote original foi preservado. O banco local de reservas registrou uma tentativa concluída.

O pacote produzido no Windows foi verificado novamente pelo verificador Linux usando apenas os artefatos públicos exportados e sua raiz de confiança fixada. O resultado é retido em `github-windows/verified-again-in-linux.json`. Isso mede portabilidade de evidências entre plataformas; não mede transferência cognitiva.

Cada diretório de ambiente retém a concessão assinada, plano limitado, recibo assinado, relatório, log bruto dos testes da chain, manifesto do portão, evidências de bloco e voto, prova MMR, dois snapshots binários, raiz de confiança pública e resultado de verificação. Quebras de linha do Windows são preservadas para que os hashes dos logs brutos permaneçam reproduzíveis. Sementes privadas de assinatura foram geradas em memória e não são exportadas. Bancos de reservas de runtime são excluídos deste dossiê permanente.

A primeira tentativa no Windows em `69793ddd026c37385336abc58c54c3d40795d183` encontrou cinco erros envolvendo limpeza de banco de dados e comparação de caminho de saída. Seu log sem edição é retido como `prior-windows-unit-69793dd.log`. O código-fonte corrigido fecha explicitamente conexões SQLite e preserva caminhos assinados de hosts estrangeiros durante a verificação histórica. Todos os resultados atuais acima referem-se ao commit corrigido.

## Escopo cognitivo

O assistente ChatGPT externo selecionou e implementou este workflow fixo de auditoria. O executor em si despacha uma ação predeterminada. Inferência nativa de modelo do Arkhe, aprendizado, retenção, calibração de incerteza, generalização entre domínios e benchmarks cognitivos com modelos pareados não foram avaliados. `assessment.json` registra essa distinção explicitamente.

Duas identidades de validador compartilham um único operador. O verificador reutiliza a pilha criptográfica do projeto. Integridade do host, sandboxing de sistema operacional, atestação remota, convergência BFT e durabilidade de diretório pai sob perda de energia permanecem fora das alegações verificadas. O experimento não certifica AGI nem homologação em produção.

## Como auditar este código

Leia o código-fonte, invariantes, modelo de ameaças e comandos de reprodução em https://github.com/rafael-arkhe/arkhe-chain/blob/52d508d6ee971f812a0a7aee3e1e1a2b6a8efb8f/docs/delegated-audit-demo.md.

Verifique o commit/árvore de origem e a flag de checkout inalterado em cada manifesto do portão, calcule o hash de seu log bruto, verifique as assinaturas da concessão e do recibo com a raiz de confiança pública fixada e invoque o verificador público no pacote correspondente. Esta branch de evidências baseia-se no commit `main` anterior e adiciona apenas arquivos de evidência, de modo que publicar evidências não altera o commit de origem testado.
