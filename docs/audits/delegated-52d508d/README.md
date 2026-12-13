# Evidência da demonstração de auditoria delegada

Commit de origem `52d508d6ee971f812a0a7aee3e1e1a2b6a8efb8f`.
Árvore de origem `0ccc362673e555937395a71ad5f9a3689f8e5f26`.

A tarefa real audita o repositório limpo efetivo, executa sua suíte de cadeia, produz um relatório e recibo assinado, vincula o digest do recibo em uma transação de valor zero, sincroniza dois nós locais via libp2p, troca precommits, reabre ambos os snapshots e verifica a exportação pública em um processo separado.

| Ambiente | Testes da cadeia aprovados | Testes adversariais aprovados | Falhas | Ignorados | Fluxo completo |
| --- | --- | --- | --- | --- | --- |
| Local Linux | 157 | 31 | 0 | 0 | Verificado |
| GitHub Ubuntu | 157 | 31 | 0 | 0 | Verificado |
| GitHub Windows | 157 | 31 | 0 | 0 | Verificado |

A execução de CI https://github.com/rafael-arkhe/arkhe-chain/actions/runs/42955812894 foi concluída com sucesso em ambos os jobs. Os artefatos foram baixados e conferidos contra o commit e árvore de origem exatos. Seus digests de log bruto e o resultado adversarial de 31 testes foram verificados. Os pins de confiança abaixo também foram conferidos contra a saída padrão (`stdout`) dos jobs de CI.

| Ambiente | SHA-256 fixado de `trust.json` |
| --- | --- |
| Local Linux | `27588de8caf4e1b42ca90b3604e3f7b5f750a6245e1206bd23ad184a0fe1276b` |
| GitHub Ubuntu | `d5f0b1998323173a806b69124e3e3b1b3f7bffab09df47e2dd761a36f41edfcd` |
| GitHub Windows | `c66ee9948103023fccc85dcad1aed3877ef5de553312923a90ca5f9ad86ca7df` |

## Verificação pública e injeção de falhas

Uma cópia local somente pública do pacote foi verificada a partir de outro diretório de trabalho após o encerramento do processo executor original. Anexar um byte ao relatório dessa cópia fez a verificação falhar com `receipt artifact mismatch`. O pacote original foi preservado. O banco local de reservas registrou uma tentativa concluída.

O pacote produzido no Windows foi verificado novamente pelo verificador Linux usando apenas artefatos públicos exportados e sua raiz de confiança fixada. O resultado é retido em `github-windows/verified-again-in-linux.json`. Isso mede portabilidade multiplataforma de evidências. Não mede transferência cognitiva.

Cada diretório de ambiente retém a concessão assinada, o plano limitado, o recibo assinado, o relatório, o log bruto de testes da cadeia, o manifesto de portão, as evidências de bloco e voto, a prova MMR, dois snapshots binários, a raiz de confiança pública e o resultado da verificação. Quebras de linha do Windows são preservadas para que os hashes dos logs brutos permaneçam reproduzíveis. Sementes privadas de assinatura foram geradas em memória e não são exportadas. Bancos de dados de reserva em tempo de execução são excluídos deste dossiê permanente.

A primeira tentativa no Windows em `69793ddd026c37385336abc58c54c3d40795d183` encontrou cinco erros envolvendo limpeza de banco de dados e comparação de caminhos de saída. Seu log não editado é retido como `prior-windows-unit-69793dd.log`. O código-fonte corrigido fecha explicitamente conexões SQLite e preserva caminhos assinados de hosts estrangeiros durante a verificação histórica. Todos os resultados atuais acima referem-se ao commit corrigido.

## Escopo cognitivo

O assistente externo ChatGPT selecionou e implementou este fluxo fixo de auditoria. O próprio executor despacha uma ação predeterminada. Inferência nativa de modelos Arkhe, aprendizado, retenção, calibração de incerteza, generalização entre domínios e benchmarks cognitivos com modelos pareados não foram avaliados. `assessment.json` registra essa distinção explicitamente.

Duas identidades validadoras compartilham um único operador. O verificador reutiliza a pilha criptográfica do projeto. Integridade do host, sandboxing de SO, atestação remota, convergência BFT e durabilidade de diretório pai sob perda de energia permanecem fora das alegações verificadas. O experimento não certifica AGI nem homologação de produção.

## Como auditar este código

Leia o código-fonte, invariantes, modelo de ameaças e comandos de reprodução em https://github.com/rafael-arkhe/arkhe-chain/blob/52d508d6ee971f812a0a7aee3e1e1a2b6a8efb8f/docs/delegated-audit-demo.md.

Confira o commit/árvore de origem e a flag de checkout inalterado de cada manifesto de portão, calcule o hash de seu log bruto, verifique as assinaturas da concessão e do recibo com a raiz de confiança pública fixada e invoque o verificador público no pacote correspondente. Esta branch de evidências baseia-se no commit anterior da `main` e adiciona apenas arquivos de evidência, de modo que publicar evidências não altera o commit de origem testado.
