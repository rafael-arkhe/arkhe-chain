# Demonstração executável do verificador/carregador Arkhe

## Continuação de produção, 25 de outubro de 2026

O WASM de produção e ambos os eixos de política já foram implementados e executados:
[workflow público bem-sucedido](https://github.com/rafael-arkhe/arkhe/actions/runs/40177979432),
[PR #2 mesclado](https://github.com/rafael-arkhe/arkhe/pull/2).
O commit `b444c79a13fec25b7b944f3c8a7e39ab3f34f3dc` compila o `arkhe-verify-wasm` real de produção,
assina-o publicamente usando GitHub OIDC/Cosign e Rekor, verifica
offline com Cosign e Rust 0.6.6 e executa um controle positivo e quinze ataques
de política rejeitados dentro do módulo admitido. As fixtures locais anteriores `answer-42`
permanecem um domínio separado de regressão e não foram rerrotuladas como produção.

O SHA-256 do WASM de produção é
`049672c75c9e96391d004a61f998c2893ffaa5ec0f8117d3ad03777b7b5b28de`.
`production::ReleaseTrust` implementa seu caminho de admissão; `verify_self` permanece
como o perfil de fixture local. A confiança de produção é adquirida via Cosign/TUF separadamente
da verificação offline. O caminho de aquisição TUF do Rust 0.6.6 falhou na validação de
limiar de assinatura localmente, portanto não é usado como fallback permissivo.

A verificação local independente usa o artefato de produção baixado e um
snapshot local de confiança pública capturado separadamente. Seis controles offline adicionais
rejeitam adulteração, identidade incorreta de workflow, caminho Merkle inválido, SET forjado,
checkpoint forjado e captura obsoleta pelos motivos esperados.
Veja `evidence/public-release/`.

O módulo nativo de política de produção é
`verification/crates/arkhe-verify-core/src/policy.rs` em `D:/arkhe` e o snapshot público isolado
de código-fonte. Os testes nativos aprovam nove testes, incluindo duas propriedades independentes
de 10.000 casos geradas a partir do domínio real de ações permitidas da v1. O
cenário 10 original com digest alterado rejeita explicitamente. A relação de compatibilidade
de ações não implica reutilização de intenções antigas assinadas sob um novo digest de política:
elas precisam ser reautorizadas. Motivos de migração não concedem autoridade em tempo de execução.

Cinco mutações da política de produção são exercitadas com **diretórios de build separados
por mutante**, evitando reutilização de binários de teste de workspace copiado. Elas visam vínculo
de intenção, vínculo worker/chave, codificação ambígua de delimitador, regras de módulo/versão
e aceitação injustificada de migração. Seus hashes de código-fonte e `Cargo.lock` estão
registrados em `evidence/policy-mutations/result.json`; o código-fonte original permanece inalterado
e a suíte original final passa. Tentativas diagnósticas anteriores com cache compartilhado são
explicitamente excluídas do resultado final de mutação.

Admissão pura de política não substitui consumo de nonce em journal,
despacho transacional, configuração de confiança do host nem migração de todos os perfis
legados de governança. Nenhuma prova formal ou certificação SLSA é reivindicada. As seções
abaixo descrevem a demonstração original de fixtures; suas declarações originais de produção/política
pendentes são históricas, substituídas por esta continuação de produção.

Projeto Cargo autônomo; não altera o workspace Arkhe pai. Rust 1.96.0 nativo
no Windows, versões exatas `sigstore-verify`, `sigstore-types`, `sigstore-trust-root`
e `sigstore-merkle` 0.6.6; a resolução de dependências está registrada em `Cargo.lock`.

```powershell
cd D:\arkhe\arkhe-verify-self-demo
cargo build --locked
cargo test --locked
```

## O que significam as fixtures

Dois domínios de evidência deliberadamente separados são exercitados:

1. `fixtures/arkhe_verify.wasm` e `other.wasm` são pequenos módulos WASM válidos de smoke,
   **não o verificador de produção do Arkhe**. `answer()` retorna 42; o
   segundo módulo adiciona uma seção customizada. Seus pacotes no formato Sigstore usam assinaturas
   P-256 reais, uma CA de teste, CT SCT assinado, SET/checkpoint Rekor assinado e
   uma árvore RFC6962 de duas folhas. Essas fixtures são geradas localmente, não emitidas pela
   Fulcio pública nem ancoradas no Rekor público. Nenhum verificador é mockado ou stubado.
2. `fixtures/public-cosign` contém uma fixture real upstream de blob Cosign v3
   e raiz pública de confiança. Seu teste invoca o verificador nativo de alto nível 0.6.6
   com identidade e emissor exatos de certificado e todas as flags de verificação habilitadas.
   Ele verifica um blob de texto, **não um release público WASM do Arkhe**. Este teste
   de regressão ignora o perfil de domínio local e a política de atualidade do carregador de demonstração.

A raiz local, seus metadados de captura e o assinante exato esperado são compilados a partir de
arquivos de fixture revisados. `build.rs` calcula independentemente o hash do WASM usando suas próprias
dependências de build e declara `rerun-if-changed`. Isso cria um pin de build;
nem `env!` nem o cálculo de hash constituem assinatura independente ou reivindicação de proveniência.
A confiança no binário do carregador, em seu código-fonte/configuração e em seu build permanece externa.

DAG de build: gerar WASM/confiança de teste/pacotes -> compilar carregador embutindo essas
entradas -> verificar pacote sobre buffer de entrada -> compilar o mesmo buffer -> instanciar
sem imports no teste de execução. Nenhum arquivo é reaberto entre verificação e compilação.

## Gates de verificação

`verify_self` aceita apenas bytes WASM não confiáveis e JSON do pacote. Ele obtém a
raiz, identidade e emissor da configuração embutida. `Ok(report)` é a única
representação de sucesso; não existe caso `Ok(valid=false)`.

A demonstração exige adicionalmente exatamente uma entrada Rekor, um SET e prova de inclusão,
uma origem exata de checkpoint e tamanho/raiz coincidentes de checkpoint/prova. Verifica
o caminho de auditoria usando `sigstore-merkle` 0.6.6 (o verificador de alto nível também valida
inclusão via `sigstore-bundle`). Em seguida chama `Verifier::verify` de alto nível,
incluindo certificado/SCT, identidade/emissor, tempo, assinaturas e vínculo `hashedrekord`.
Todos os avisos causam rejeição. Nenhum índice de log é reivindicado;
`integrated_time` é um carimbo de tempo, não um índice.

`load_verified_module` verifica primeiro o digest fixado no build, depois a atestação e então
`Module::new` no mesmo slice. Um WASM alterado retorna o erro tipado `HashMismatch`
antes da compilação. Capacidades de import em tempo de execução/política de sandbox são trabalho da aplicação.

O limite de 30 dias de captura de raiz é uma **política de aplicação solicitada para esta demonstração**,
não uma expiração universal de raízes Sigstore. Capturas futuras também falham. Os metadados
comprometem o conteúdo local da raiz, mas não autenticam criptograficamente seu
instante de captura fora do build confiável. Os testes cobrem exatamente 30 dias e 30 dias +
um segundo, bem como obsolescência através do verificador completo com um relógio privado
de teste injetado. A API pública usa o relógio do sistema.

Fixtures locais positivas param intencionalmente de verificar quando sua captura embutida
tem mais de 30 dias. Atualize gerando e revisando um novo conjunto completo de fixtures
locais, não apenas redefinindo a idade de captura de um snapshot antigo inalterado:

```powershell
python -m pip install cryptography==50.0.1
python scripts/generate_fixtures.py
cargo test --locked
```

Chaves privadas do gerador são efêmeras e nunca armazenadas. A regeneração altera
assinaturas e raiz. Nenhuma dependência Python é necessária para testes Rust comuns.

## Testes discriminantes e limites

- WASM positivo e pacote verificam; módulo verificado compila e executa retornando 42.
- B verifica com o pacote de B antes de rejeitar esse pacote para A.
- Uma alteração de byte falha o gate de hash do carregador antes da compilação WASM.
- Uma alteração válida de instrução WASM falha na verificação de atestação.
- A entrada/prova/SET Rekor **completa e válida** de B substitui a entrada de A enquanto a
  assinatura/certificado de mensagem de A permanecem intactos. A rejeição esperada identifica
  especificamente o vínculo de hash do artefato, em vez de uma assinatura de log quebrada.
- Irmão Merkle modificado, SET, assinatura de checkpoint e tamanho de árvore são rejeitados.
- Capturas de raiz obsoletas/futuras falham na política configurada de atualidade.
- Blob público upstream do Cosign verifica com seu assinante e emissor exatos.

Casos aprovados estabelecem comportamento observado para essas entradas, não corretude formal,
nível SLSA, garantias de build reproduzível, compatibilidade de política ou assinatura pública
do Arkhe. Publicar/assinar o WASM real do Arkhe via GitHub OIDC permanecia pendente naquele momento.
Nenhum login, publicação remota ou workflow do GitHub foi executado por esta demonstração.

Veja `evidence/` para saídas de comandos da execução local registrada.

## Verificações de mutação

```powershell
python scripts/run_gate_mutations.py
```

O executor exige primeiro que a suíte inalterada passe e então copia o projeto
para diretórios descartáveis. Nunca edita o registro Cargo instalado nem o
verificador entregue. Um mutante aplica patch de caminho a uma cópia de `sigstore-verify` 0.6.6 e
remove sua chamada de alto nível `verify_hashedrekord_entries`. Isso remove aquele
grupo validador (consistência artefato/certificado/assinatura e verificação criptográfica
de assinatura), não apenas uma comparação de digest. O teste de entrada não relacionada
deve então falhar porque o pacote misturado é aceito.

O outro mutante desabilita apenas a comparação de hash fixado no build do carregador. Sua
suíte negativa deve falhar no teste de hash pré-compilação e em um controle mais forte:
um WASM válido diferente com atestação válida do mesmo assinante ainda precisa
ser rejeitado pelo pin de artefato. Sem esse pin, este último módulo consegue carregar.

Somente falhas nomeadas de asserção em tempo de execução contam como mutantes mortos; falhas de compilação ou
dependência não contam. O lock do mutante preserva cada versão e aresta de dependência,
alterando apenas a origem de registro do verificador para o patch local pretendido.
Flags do compilador Rust são idênticas para linha de base e mutantes. O executor registra logs, substituições exatas, hashes
do código-fonte original e mutado e uma execução final aprovada do original
intocado. Veja `evidence/mutations/result.json` e seus logs complementares.

O executor estendido exercita dez mutações: o grupo validador `hashedrekord` original
e o pin de artefato, mais atualidade de captura, avisos, resultado sem sucesso,
validação Merkle, SET, checkpoint, identidade exata e emissor. Mutações em nível de
dependência desabilitam verificações em cópias temporárias das crates upstream chamadas pela
demonstração; elas não alegam que esses algoritmos sejam implementados na própria demonstração.
A mutação Merkle desabilita a dependência compartilhada usada tanto pelo gate explícito
quanto pelo verificador de alto nível, de modo que nenhum caminho redundante consegue ocultar a mudança.

Avisos e `success=false` são **testes unitários de guarda de aplicação com entradas
construídas**. Eles não são saídas observadas das fixtures criptográficas reais e
não constituem evidência de que 0.6.6 emita um aviso específico ou resultado `Ok` sem sucesso.
Mutações de identidade e emissor são testadas contra a fixture pública positiva de blob
pela mesma API de alto nível usada pela demonstração, com restrições divergentes.
O relatório registra o conjunto exato de testes que falharam; falhas de compilador nunca contam.
O executor original de duas mutações permanece disponível como `scripts/run_mutations.py`.

## Auditoria histórica de contagem de logs

`evidence/archive-15-tests.txt` preserva a execução anterior antes de os testes de gate
serem estendidos. Contém 1 + 11 + 2 + 1 = **15** testes aprovados (mais zero doc
tests), tem 1872 bytes e possui SHA-256
`578ff0b05456d7d052d339f54e05a0d2042c4df05e4c3f7af8b5b228919eae54`.
Seus hashes iguais em `cargo-test.txt` e `mutations/final-original.txt` foram
intencionais: `snapshot_evidence.py` copia o último para o primeiro. Hashes iguais
desses dois caminhos não implicam que esta tenha sido a execução mais antiga de 14 testes.
Veja `evidence/log-audit-before-extension.json` para as contagens analisadas de forma independente.

`scripts/snapshot_evidence.py` calcula o hash de código-fonte, fixtures e logs em um novo manifesto.
O manifesto fornece verificação de integridade do snapshot salvo, não proveniência
assinada, prova de que os logs foram produzidos honestamente ou corretude formal.

## Escopo ainda aberto

Esta é apenas a demonstração de `VerifierVerification`. Ela não implementa `IntentBinding`
autenticado, autorização worker-para-chave, codificação canônica de requisição de política,
geradores de compatibilidade de versão de política nem o cenário adversarial 10 original
de política. Substituir um pacote não substitui testar esse cenário.
Testes determinísticos do verificador não resolvem um `proptest` de política vazio.

A toolchain **está** fixada em `rust-toolchain.toml`; isso não estabelece
builds reproduzíveis. Nenhum registro é usado: pacotes são arquivos JSON locais destacados.
A demonstração exercita esse formato e não estabelece uma decisão geral Sigil vs. Cosign.
Um WASM de produção do Arkhe assinado publicamente via OIDC e seu workflow executável
permaneciam pendentes na versão inicial. Nenhum resultado de teste neste projeto é um teorema formal.

## Proveniência das fixtures públicas

Artefato e pacote copiados sem alteração da crate publicada
[`sigstore-verify` 0.6.6](https://crates.io/crates/sigstore-verify/0.6.6):
`test_data/bundles/cosign-v3-blob.txt` e `cosign-v3-blob.sigstore.json`.
Raiz copiada de [`sigstore-trust-root` 0.6.6](https://crates.io/crates/sigstore-trust-root/0.6.6),
`src/trusted_root.json` (a raiz usada pelos testes `production_root()` do upstream).
Upstream: [prefix-dev/sigstore-rust](https://github.com/prefix-dev/sigstore-rust),
Apache-2.0. Os hashes de conteúdo das fixtures estão registrados em `evidence/fixture-hashes.json`.
