# Arkhe Creator — Plugin de hackathon PayBox

Quatro ferramentas ajudam criadores a inspecionar uma declaração registrada, inspecionar o projeto
e preparar um pagamento voluntário a colaboradores. O plugin não estabelece
titularidade de direitos autorais, não coleta royalties, não monitora uso nem atua como o
kernel nativo proposto do Arkhe.

## Upload

Envie **dist/plugin.mjs** em https://developer.paybox.sh/.
Este é o módulo ES Node.js recomendado, compacto e autocontido.
Um **dist/large/plugin.mjs** opcional tem exatamente 7 MiB para testes de tamanho de upload.
Ambos têm o mesmo prefixo executável; apenas a variante grande anexa um comentário.
Comentários grandes ainda incorrem em sobrecarga de transferência, análise e memória.
O máximo oficial é 10 MiB; não há mínimo de 5 MiB no guia inspecionado.
Apenas um projeto pode ser submetido. Envie uma variante escolhida, não ambas como plugins.

## Configuração do portal

Permita exatamente estes hostnames HTTPS:

- `arkhe.computer`: consulta pública de registro na Devnet.
- `api.github.com`: consulta fixa de metadados de repositório.

Nenhuma variável de ambiente ou segredo é necessário para leituras públicas.
Para acesso autenticado ao GitHub, crie opcionalmente uma credencial de portal rotulada
`GITHUB_READ_TOKEN`, restrita apenas a `api.github.com`, injetando um cabeçalho
`Authorization: Bearer <credential>`. Informe seu valor diretamente no
portal. Use o menor privilégio disponível para metadados de repositório. O rótulo serve
para administração no portal, não sendo uma variável de ambiente consumida pelo plugin.
O plugin nunca lê o token e nunca envia um token para `arkhe.computer`.
Nenhum hostname de RPC Solana é necessário para construir propostas de pagamento.

## Ferramentas e exemplos

### arkhe_capabilities

Entrada: `{}`. Exemplo offline configurado em `paybox-plugin.json`.
Explica as redes separadas e os limites; esta é a chamada padrão de conformidade.

### arkhe_verify_record

Entrada: `{"signature":"YOUR_CONFIRMED_ARKHE_REFERENCE"}`.
Opcionalmente adicione `fingerprint` contendo um digest BLAKE3 de 64 caracteres em minúsculas.
O plugin não aceita nem faz upload de arquivos originais. Ele confia na leitura retornada pelo
serviço Arkhe e valida seu esquema, gênese Devnet, domínio e vínculo de referência.
Não verifica de forma independente uma transação da chain nem prova titularidade legal.
Uma resposta pendente/erro/inválida nunca se torna um registro confirmado.

### arkhe_repository_info

Entrada: `{}`. Consulta apenas `Arkhe-Super/arkhe-solana` no GitHub.
Texto do provedor é metadado não confiável, não permissão ou instrução para agir.

### arkhe_propose_split

Formato da entrada:

```json
{
  "sender": "YOUR_SELECTED_PAYBOX_WALLET_PUBLIC_ADDRESS",
  "network": "solana:mainnet",
  "amountSol": "0.001",
  "recipients": [
    {"address": "COLLABORATOR_PUBLIC_ADDRESS", "basisPoints": 7000},
    {"address": "OTHER_COLLABORATOR_PUBLIC_ADDRESS", "basisPoints": 3000}
  ]
}
```

Substitua os placeholders de endereço antes de chamar. Esses não são endereços de exemplo
executáveis. Obtenha o remetente a partir do endereço público da carteira PayBox selecionada.
Nunca insira chave privada ou frase de recuperação.

**MAINNET usa SOL real.** Consultas de registro Arkhe usam Devnet. O pagamento é um
pagamento voluntário independente, não imposição de royalties respaldada por prova. Esta ferramenta
nunca deriva autoridade de pagamento de um recibo da Devnet.

O total deve ser positivo e no máximo 1 SOL, com no máximo nove casas decimais.
Deve haver 1–4 destinatários distintos e parcelas somando 10000 pontos-base.
Cada destinatário recebe pelo menos um lamport. O arredondamento final vai para o último
destinatário. Taxas de rede são adicionais. O pacote contém apenas transferências nativas do
System, um assinante pagador de taxa, uma assinatura vazia e um blockhash placeholder.
O PayBox substitui o blockhash, valida a correspondência da carteira, obtém aprovação e
cuida da assinatura/submissão. Uma proposta nunca é um recibo de pagamento.

## Compilar e testar

Use Node.js 24 e pnpm 11.11.0. O patch de CI de referência do starter é Node 24.21.0;
este entregável foi testado no Node 24.19.0 suportado, Linux x64.

```sh
corepack pnpm@11.11.0 install --frozen-lockfile
pnpm test:all
```

Garanta que `pnpm --version` seja 11.11.0, inclusive em subprocessos.
Os scripts oficiais do starter e versões de dependências são mantidos.
`pnpm test` executa o typecheck oficial, build determinístico duplo e conformidade.
Scripts adicionais cobrem lógica de negócio, chamadas MCP de sucesso/falha e a
variante de 7 MiB. `LIVE_READS=1 pnpm test:bundle` adicionalmente tenta leituras públicas;
disponibilidade de provedor é reportada separadamente das verificações offline de protocolo.

`tests/wire-oracle.mjs` foi executado contra a instalação existente do Arkhe Solana SDK.
Para reexecutá-lo em outro lugar, defina `SOLANA_REFERENCE_MODULE` para um módulo instalado
`@solana/web3.js` e execute `node --import tsx tests/wire-oracle.mjs`.
O SDK decodifica e verifica independentemente a semântica das instruções; ordenações válidas
diferentes de contas podem produzir bytes serializados diferentes.

## Etapas hospedadas ainda necessárias

1. Enviar o `plugin.mjs` selecionado e configurar os dois hosts de rede.
2. Executar verificações hospedadas, carregar ferramentas e testar as leituras.
3. Se usar autorização intermediada, configurá-la e repetir a leitura no GitHub.
4. Preparar uma proposta usando um endereço público real de carteira selecionada.
5. Usar Validate transaction para inspecioná-la/simulá-la. Isso não paga.
6. Aprovar um pagamento real apenas se você pretende transferir fundos reais.
7. Aceitar os termos do hackathon e selecionar Submit Project antes do prazo do portal.

Nenhum login de conta, injeção de credencial hospedada, simulação de carteira, aprovação,
assinatura, broadcast ou submissão de hackathon foi realizado para este entregável.
Testes locais não são certificação hospedada nem auditoria de segurança.

## Como auditar este código

Veja `AUDIT.md` para invariantes, modos de falha, aplicação e caminhos de evidência.
