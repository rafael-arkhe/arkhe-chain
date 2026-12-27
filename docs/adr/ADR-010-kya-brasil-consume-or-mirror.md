# ADR-010 — Consumir biblioteca KYA Brasil na v0, sem espelhar PKI

Data: 2026-10-23. Estado: decisão de arquitetura aceite; integração **não realizada**.
Escopo: futuro adaptador de principal real. Não altera o E02 congelado, o mandato
sintético ou os outcomes atuais de identidade.

## Decisão

Preferir consumir **localmente** `@kya-brasil/core`, com versão exata e lockfile
transitivo, em vez de copiar/reimplementar validação ICP-Brasil. Não adotar o
serviço hospedado, MCP, pagamentos ou atualizações automáticas neste ADR.
`0.11.0` é a versão identificada para avaliação, **não dependência instalada**.
Integração exige primeiro inspeção do tarball e testes do contrato abaixo.

## Evidência identificada

`npm view @kya-brasil/core@0.11.0 ... --json` confirmou pacote MIT, Node >=18,
repositório `github.com/celfons/kya-brasil`, diretório `packages/core`, gitHead
`7d0e7b630a9e80ff0d5830564e0a7f9ace21acd2` e integridade:

```text
sha512-Ey/P12KVBPHj4OuroluGMvc2IUkuSj4QORw0uyUyOZbIyrYiDDaTRVnQGu8nVFrxlWMRgF/o/IEn8y8h9kqDhQ==
```

O README upstream descreve cadeia ICP-Brasil, CRL, cadastro e credenciais
Ed25519; o entrypoint exporta módulos separados para essas funções. Isto é
evidência de documentação/publicação externa, **não** execução de certificados,
interoperabilidade com Arkhe ou auditoria independente. Não se instalou o
pacote nem se executaram scripts do fornecedor.

## Alternativas e confiança

| Opção | Código e operação | Confiança criptográfica |
|---|---|---|
| Biblioteca local — escolhida para avaliação | Arkhe executa dependências upstream e mantém policy, fetching, limites e cache | ACs autenticadas, chave/prova do titular, issuer de credencial explicitamente confiável |
| Serviço hospedado — não escolhido | Operador externo emite/asserta resultados; verificar a sua assinatura e contrato | Acrescenta chave do issuer/serviço e confiança nos seus resultados |
| Espelho/fork — não escolhido | Arkhe mantém parser, validação, patches e testes | Continua a depender das ACs e policy; copiar código não remove risco de supply chain ou bugs |

Mantenedores/npm são uma dependência de **supply chain**, não substitutos das
ACs como trust anchors. Consumir e espelhar ambos exigem raízes PKI confiáveis;
o que muda é quem mantém o código e, no caso hospedado, quem valida/atesta.
A versão exata não fixa transitivas: o pacote declara intervalos para várias
dependências (`pkijs`, `asn1js`, `@peculiar/*`, `viem`); lockfile e integridade
devem cobrir a resolução completa. Não há estimativa comprovada de “horas”.

## Contrato exigido antes de ativar o adaptador

- Obter/autenticar âncoras por canal próprio e fixar issuer/policy; não confiar
  em cadeia ou raiz incluídas pelo agente como bootstrap de confiança.
- Validar assinatura de posse da chave vinculada a desafio, agente e mandato;
  validar apenas o certificado público não demonstra autorização.
- Validar cadeia, validade/usos, CRL assinada/issuer/período e ligação ao serial.
- Tratar cadastro, revogação de certificado e estado da credencial como eixos
  separados. Falha de rede/cache não significa certificado inválido ou revogado.
- Expor origem, instante da observação assinada, obtenção local e `max_age`
  por eixo. `fetched_at` não substitui `observed_at`; ausência de tempo confiável
  ou resultado fresco impede upgrade do eixo para verificado.
- Indisponibilidade produz `NOT_CHECKED` naquele eixo; assinatura/cadeia inválida
  produz falha de validação. Se o consumidor exige o eixo, ambos bloqueiam aceitação.
- Não publicar CPF/CNPJ ou hash enumerável em logs públicos; usar fixtures sem
  dados reais. Testar válido, revogado, expirado, issuer errado, mandato trocado,
  replay, fonte indisponível e snapshot obsoleto, com evidência verificável.

## Premissas & Incertezas

- **Premissas verificadas:** o pacote `@kya-brasil/core@0.11.0` está publicado sob licença MIT com integridade `sha512` e código-fonte inspecionável no repositório upstream (`celfons/kya-brasil`), evitando reimplementação prematura de parsing ASN.1/ICP-Brasil.
- **Incertezas declaradas:** o pacote ainda não foi instalado, auditado nem executado contra certificados reais ICP-Brasil; suas dependências transitivas (`pkijs`, `asn1js`, `@peculiar/*`, `viem`) declaram intervalos semver que exigem fixação completa em lockfile e auditoria de supply chain antes de ativação.

## Tensões / Paradoxos Aceitos

- **Reuso de biblioteca externa vs. autonomia total de supply chain:** aceitamos a dependência controlada de `@kya-brasil/core` com fixação estrita de versão/hash e validação local de âncoras PKI para evitar o custo e risco de bugs de manter um parser ICP-Brasil próprio desde a v0.

## Critério de Falsificação / Gatilho de Revisão

- **Critério de falsificação:** descoberta na inspeção do tarball ou testes de contrato de que `@kya-brasil/core` exige serviço hospedado, confia em raízes fornecidas pelo agente, não separa cadastro/revogação/credencial, ou introduz vulnerabilidade crítica sem correção upstream.
- **Gatilho de revisão:** conclusão da inspeção do tarball e dos testes do contrato obrigatório antes da ativação do adaptador, atualização de major version upstream, ou revisão semestral em `2027-06-30`.

## Responsável pela Revisão

- **Equipe responsável:** Segurança KYA Brasil & Cadeia de Suprimentos (`integration/arkhe-kya`), com revisão semestral.

## Consequências

Não existe ainda `AuthorizedBy` operacional ou `VERIFIED_ICP_BRASIL` no Arkhe.
O passaporte e o recibo não serão fundidos para acomodar a dependência. A escolha
entre contêiner e referência por digest permanece gate próprio de produto/schema.
Anúncio de mercado ou semelhança de campos não demonstra aceitação por provider.

## Contexto Geopolítico, Histórico e de Sistemas de Poder

| Dimensão | Exposição e Atores / Jurisdições | Mecanismo de Falha ou Captura | Mitigação Arquitetural / Limite Assumido |
| --- | --- | --- | --- |
| **Jurisdição e Conflito de Leis** | ICP-Brasil (ITI / MP 2.200-2/2001), Receita Federal/Serpro e LGPD em potencial conflito com operadores estrangeiros sob GDPR ou CLOUD Act. | Exigência de validação cadastral (CPF/CNPJ) colidindo com minimização de dados e sigilo transfronteiriço. | Validação estritamente local, separação de eixos (cadastro, revogação, credencial) e proibição de publicar CPF/CNPJ ou hashes enumeráveis em logs públicos. |
| **Adversários Estatais e Captura Institucional** | Autoridades Certificadoras (ACs) credenciadas, ITI ou operador de serviço hospedado sujeitos a coerção regulatória ou revogação seletiva. | Comprometimento de raiz PKI, adulteração de CRL ou captura de oráculo hospedado que atesta identidades. | Âncoras obtidas e fixadas por canal próprio (jamais fornecidas pelo agente), recusa de serviço hospedado e tratamento distinto entre indisponibilidade (`NOT_CHECKED`) e revogação. |
| **Sanções, Controles de Exportação e Cadeia de Suprimentos** | Pacote `@kya-brasil/core@0.11.0` e transitivas (`pkijs`, `asn1js`, `@peculiar/*`, `viem`) distribuídos via npm/GitHub sob jurisdição dos EUA. | Takedown por sanções, comprometimento de mantenedor ou injeção maliciosa em dependência transitiva. | Versão exata com integridade `sha512`, lockfile transitivo completo, inspeção prévia do tarball e ausência de atualizações automáticas. |
| **Dinâmica Macro-Histórica e Assimetria de Poder** | Centralização histórica da identidade digital brasileira em PKI estatal/cartorial e oligopólio de ACs credenciadas. | Barreiras de entrada para participantes periféricos e *lock-in* em uma única autoridade nacional de identidade. | Desacoplamento entre passaporte, recibo e adaptador `VERIFIED_ICP_BRASIL`, preservando interoperabilidade com múltiplos emissores futuros. |

Fontes primárias: [repositório upstream](https://github.com/celfons/kya-brasil),
[pacote npm](https://www.npmjs.com/package/@kya-brasil/core/v/0.11.0).
