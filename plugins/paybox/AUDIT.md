# Como auditar este código

| Invariante / condição | Ameaça | Imposição | Evidência |
|---|---|---|---|
| A soma dos lamports alocados é igual ao total | Perda ou criação indevida de fundos | `allocateSplit`: aritmética `BigInt`, 10000 bps, resto final | 298 totais gerados mais alocação explícita 33/68 |
| Apenas valores positivos <= 1 SOL | Pagamento excessivo ou ambíguo | Conversão decimal exata e teto máximo | Testes de rejeição para zero, negativo, expoente, precisão e teto |
| A proposta contém apenas transferências nativas pretendidas | Instruções ocultas ou assinatura indevida | Serializador legado restrito, uma assinatura zerada, sem API de assinador | SDK independente decodifica remetente, destinatário, valores, papéis de conta, programa e assinatura |
| A proposta nunca declara sucesso de pagamento | Alegação financeira enganosa | Helper PayBox sem assinatura e mensagens explícitas de MAINNET | Resposta de proposta MCP e ausência de dependência de rede na construção |
| Evidência de devnet não pode autorizar gasto em mainnet | Confusão de autoridade entre redes | Ferramentas separadas; pagamento não aceita recibo nem alegação de direitos | Pagamento em rede errada rejeitado; saída de capacidades distingue redes |
| A evidência pertence à referência solicitada | Recibo substituído | Vinculação de esquema, domínio, gênese, tipo e referência exata | Testes de referência/status/gênese/tipo incorretos |
| A comparação de arquivo limita-se à igualdade da impressão digital fornecida | Alegar autoria ou diferenças exatas de bytes | Rótulos explícitos `match`/`different`/`not_requested` | Testes de comparação em três estados; sem implementação de upload de arquivo |
| Sem URLs de destino arbitrárias | SSRF ou encaminhamento de credenciais | URLs fixas e lista de hosts permitidos, HTTPS, sem redirecionamentos, timeout de cinco segundos | Testes de host, protocolo, credenciais e tamanho de resposta |
| Corpos remotos e saídas são limitados | Exaustão de memória/log | Limite de streaming de 128 KiB na resposta e esquemas compactos | Corpo acima do limite rejeitado; limites de saída do starter |
| Credenciais permanecem fora do código-fonte e do artefato | Vazamento de segredos | Cabeçalho `Authorization` intermediado opcional por host; sem leitura de variáveis secretas de ambiente | Inspeção do código-fonte; operação com credencial hospedada NÃO TESTADA |
| O mesmo código-fonte produz artefato idêntico | Lançamento irreproduzível | Lockfile oficial fixado; dois builds | `evidence/conformance.json` |
| A variante com preenchimento preserva o prefixo executável | Fixture de upload altera ferramentas | Bytes originais exatos seguidos por um comentário inerte | Verificações de prefixo, sintaxe, tamanho exato em bytes e conformidade separada |

## Fronteiras de confiança

A releitura confia no serviço Arkhe e no caminho HTTPS configurado; ela não é um
segundo verificador criptográfico independente. Um provedor malicioso ainda pode
mentir dentro do seu esquema. Declarações públicas não estabelecem titularidade.

O PayBox é responsável pela disponibilidade da carteira, correspondência do
remetente, simulação, aprovação, assinatura, proteção contra replay e execução
final da transação. Este plugin é um gerador de propostas. Uma proposta, simulação
ou recibo bem-sucedido não deve ser interpretado como prova de direito econômico.

Nenhuma operação financeira é repetida automaticamente. Uma proposta explícita
posterior pode representar outro pagamento; inspecione o resultado terminal do
PayBox antes de tentar novamente.

O rascunho de preenchimento anexado foi corrigido: o orçamento exato em bytes
evita sua discrepância de quebra de linha; comentários não têm custo zero;
deslocamentos de código-fonte na AST e comprimento raiz podem diferir mesmo quando
a sintaxe executável permanece inalterada. Nenhuma prova formal genérica de
equivalência semântica de JavaScript é reivindicada.

## Escopo das evidências

- Starter oficial 1.0.2: todas as 14 verificações SHA-256 conferiram antes da personalização.
- Requisitos: `pnpm` 11.11.0; Node 24.19.0 (versão principal suportada, não o patch de referência da CI).
- Nove testes de lógica; dois casos independentes com o SDK Solana.
- Verificações locais de capacidade/proposta/rejeição MCP.
- Leitura ao vivo de metadados públicos do GitHub aprovada sem segredo.
- Referência Arkhe inválida falhou sem confirmação fabricada.
- A correspondência positiva de recibo utiliza uma fixture sintética de teste unitário,
  e não uma transação real confirmada produzida nesta execução.
- Injeção de credenciais, limites hospedados, validação de carteira e pagamentos
  permanecem NÃO EXECUTADOS. Configure e teste essas fronteiras no portal.
