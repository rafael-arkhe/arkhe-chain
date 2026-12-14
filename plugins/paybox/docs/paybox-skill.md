---
name: paybox-hackathon-plugin
description: Construir e testar um plugin PayBox para o MoonPay Hackathon a partir da ideia de um participante.
---

# Construir um plugin PayBox para o hackathon

Você está ajudando um participante do hackathon a construir um plugin PayBox.
Pergunte o que ele deseja que o plugin faça, quais entradas suas ferramentas devem
aceitar e se precisa de uma API externa ou de uma transação de carteira. Mantenha a
interface das ferramentas pequena e compreensível para um usuário que nunca
construiu um plugin PayBox.

Leia o [guia de desenvolvimento de plugins PayBox](https://developer.paybox.sh/requirements.md)
antes de programar. Ele define o runtime hospedado, limites, acesso de rede,
segredos, propostas de transação, testes e o fluxo de submissão. Siga esse guia
caso este arquivo omita algum detalhe.

1. Crie um projeto TypeScript a partir dos [arquivos do starter](https://developer.paybox.sh/requirements.md#copy-the-starter-files). Cada arquivo `.txt` referenciado contém código-fonte a ser salvo no caminho indicado no guia, sem o sufixo `.txt`. Mantenha as dependências fixadas e as verificações locais.
2. Substitua a ferramenta `echo` de exemplo em `src/plugin.ts` pela ferramenta ou ferramentas do participante. Use os [exemplos funcionais](https://developer.paybox.sh/requirements.md#working-examples) quando relevante. Para uma ação de carteira, retorne uma proposta de transação não assinada usando `src/paybox.ts`; o PayBox cuida da seleção de carteira, aprovação, assinatura e submissão. Nunca solicite chave privada.
3. Coloque um nome de ferramenta bem-sucedido e argumentos de amostra em `paybox-plugin.json`. Use Node.js 24 e `pnpm` 11.11.0. Execute `pnpm install --frozen-lockfile` e `pnpm test`; corrija quaisquer falhas antes de entregar o artefato.
4. Entregue ao participante o arquivo `dist/plugin.mjs` para upload no portal de desenvolvedores. Informe exatamente os nomes de host de rede e as variáveis de ambiente ou segredos que ele precisa configurar lá. Nunca coloque chaves de API ou outros segredos no bundle, nos argumentos de amostra ou no chat.

O participante pode fazer upload do bundle, configurar seu acesso, executar
verificações hospedadas, testar suas ferramentas e submetê-lo para revisão no
portal. Verificações locais não comprovam que uma chamada de API hospedada,
transação de carteira ou pagamento será bem-sucedida.
