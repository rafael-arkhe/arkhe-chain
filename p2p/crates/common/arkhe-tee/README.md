# `arkhe-tee`

Primitivas de atestação TDX / RTMR para a árvore do Arkhe OS.

Este crate é um **workspace autônomo**: ele declara sua própria tabela `[workspace]`
em `Cargo.toml`, seguindo o precedente existente em
`arkhe-monorepo/packages/arkhe-core`. Ele deliberadamente **não** está listado em
`members` de `safe-core-monorepo/Cargo.toml`, porque esse workspace não resolve hoje —
sua lista de membros confirmada cita crates ausentes em disco
(`arkhe-geometric-verifier`, `arkhe-security`, `arkhe-buzz-relay`,
`arkhe-web-gateway`, `arkhe-mcp-server`, `arkhe-orcid`, `arkhe-change`), fazendo com que
`cargo metadata` falhe na raiz. Nada fora deste diretório foi modificado.

## O que há aqui

| Módulo | Finalidade |
|---|---|
| `report_data` | `report_data = BLAKE3("ARKHE-TEE" \|\| payload)` preenchido com zeros até 64 bytes. Puro e determinístico. |
| `quote_meta` | Extrai `MRTD`, `MR_CONFIG_ID`, `MR_OWNER`, `MR_OWNER_CONFIG`, `RTMR0..3`, `report_data` e `MR_SERVICE_TD` de um quote. |
| `collateral_cache` | Armazena `QuoteCollateralV3` em disco com TTL e proveniência explícita (`Fresh` / `LocalCache` / `StaleCache`). |
| `verifier` | Obtém colateral de um PCCS, recorre ao cache como fallback e verifica com `dcap_qvl::verify::verify`. |
| `rtmr` | Estende RTMRs através da interface sysfs TSM do Linux ou `/dev/tdx-guest`. |
| `binding` | `ProvenanceBinding`: GDID + hash do binário + versão do quote + `MRTD` + RTMRs + `report_data`. |
| `invariant` | Invariantes locais ao crate `TEE-01..TEE-04` com verificações executáveis. |

## Dependências

* **`dcap-qvl` 0.6.3** (MIT) — decodificação de quote e caminho completo de verificação DCAP.
  As APIs usadas são sua superfície pública real:
  * `dcap_qvl::collateral::CollateralClient::with_default_http(url)` + `.fetch(quote)`
  * `dcap_qvl::PHALA_PCCS_URL`
  * `dcap_qvl::verify::verify(raw_quote, collateral, now_secs)`
  * `dcap_qvl::quote::Quote::parse` e `Report::as_td10()` / `Report::as_td15()`
* **`tdx-quote` está deliberadamente ausente.** Sua licença real é
  `AGPL-3.0-or-later`; depender dele contaminaria os termos `MIT OR Apache-2.0`
  deste crate. Tudo o que o design original queria dele — parsing de quote v4/v5,
  `report_data`, RTMRs e `MRTD` — já é acessível por meio de `dcap-qvl`. Caso venha a
  se tornar genuinamente necessário, deverá ser adicionado atrás de uma feature
  **desabilitada por padrão** (ex.: `agpl-tdx-quote`) com a consequência de licença
  documentada no manifesto; ele não está presente hoje em nenhuma configuração de feature.

### Troca de backend: `rustcrypto` em vez de `ring`

As features padrão do `dcap-qvl` incluem `ring`, um backend criptográfico cujo script de
build compila C e assembly para o *alvo*. Isso compila nativamente no MSVC, mas faz qualquer
compilação cruzada depender de uma toolchain C cruzada. O crate, portanto, fixa
`default-features = false, features = ["std", "rustcrypto", "default-x509"]`.
Com `ring` desabilitado, `dcap_qvl::verify::verify` resolve para o backend `rustcrypto` em
Rust puro — a escolha previsível recomendada pela própria documentação do `dcap-qvl`.
O comportamento de verificação permanece inalterado.

### Feature flags

| Feature | Padrão | Efeito |
|---|---|---|
| `pccs` | ativada | Compila o cliente de colateral PCCS ao vivo. É o **único** elemento no grafo que puxa uma pilha TLS: `dcap-qvl/report` → `reqwest` → `rustls` → `aws-lc-sys`, uma biblioteca em C. |

Desativar `pccs` produz um verificador offline baseado apenas em cache: a verificação de quote
permanece totalmente disponível, o caminho de rede retorna um erro claro `CollateralFetch` e
o build não exige nenhuma toolchain C. É isso que torna a verificação cruzada para Linux
reproduzível:

```console
$ cargo check --target x86_64-unknown-linux-gnu --all-targets --no-default-features   # exit 0
$ cargo check --target x86_64-unknown-linux-gnu --all-targets                         # exit 101 (see below)
```

O segundo comando falha **antes mesmo de `arkhe-tee` ser compilado**, dentro do script de
build do `aws-lc-sys` (`cc-rs: failed to find tool "x86_64-linux-gnu-gcc"`), porque este host
não possui compilador C cruzado para Linux. Features Cargo são aditivas, logo habilitar `pccs`
não pode ser impedido desse lado; a execução com `--no-default-features` é a prova honesta de
que o código exclusivo para Linux deste crate compila.

## O que os testes realmente provam

`cargo test` cobre, inteiramente sem hardware e sem acesso à rede:

* **Lógica pura** — derivação de `report_data` (determinismo, digest de 32 bytes mais
  32 bytes zero, sensibilidade à carga útil e ao domínio); a lei de extensão RTMR
  `SHA-384(previous || new)` incluindo um vetor conhecido publicado de SHA-384;
  o digest de artefato do agente; validação de índice; e aritmética de número de requisição ioctl.
* **Caminhos reais de parsing** — quotes são sintetizados localmente com `scale` (o mesmo
  codec com o qual `dcap-qvl` decodifica) e enviados pelo `dcap_qvl::quote::Quote::parse` real,
  para TD10 (quote v4), TD15 (quote v5) e SGX (que deve ser rejeitado com erro explícito).
  Divergências em `report_data` são detectadas nesses quotes analisados.
* **Comportamento do cache** — round-trips JSON de escrita/leitura, limites de TTL, classificação
  obsoleto vs. recente, reescrita de proveniência ao carregar, cache ausente e cache corrompido
  (reportado, nunca confiado).
* **Modos de falha de verificação** — `dcap_qvl::verify::verify` retorna `Err` para entrada
  inválida e para um quote bem-formado mas não assinado; nunca entra em pânico.
* **Comportamento fail-closed** — sem PCCS acessível e sem cache, a verificação retorna um erro
  tipado em vez de um resultado.

## O que **não** é verificado aqui

**Nenhuma linha deste crate foi executada em hardware TDX.** Especificamente, nenhum dos
itens abaixo foi observado em funcionamento:

* gerar um quote TDX real ou verificar um contra a cadeia de confiança ativa da Intel;
* obter colateral real de um PCCS real (`pccs.phala.network` ou qualquer outro) —
  todo teste falha antes de atingir a rede ou usa colateral sintético sem assinatura válida;
* estender um RTMR em um TD real ou ler um de volta;
* a ABI de kernel do caminho de extensão RTMR. `TDX_EXTEND_RTMR_IOCTL` é *calculado* a partir
  de `size_of::<TdxExtendRtmrReq>()` em vez de transcrito, e o layout da struct (`data[64]` +
  índice `u64`, 72 bytes) é uma suposição. O valor fixo `0x40085403` da nota de design original
  decompõe-se como `_IOW('T', 3, 8)` — um campo de tamanho de 8 bytes, inconsistente com qualquer
  carga útil de 56 ou 72 bytes. Um teste fixa essa decomposição para que a discrepância não seja
  esquecida, mas **a ABI correta deve ser confirmada nos cabeçalhos do kernel alvo**;
* se escrever em `/sys/kernel/tsm/mr/rtmrN` estende o registrador ou o substitui. O código
  assume *estender* e envia o digest bruto;
* se a política de TCB do `dcap_qvl::verify` aceita uma determinada plataforma de produção.

Consequentemente, `RtmrExtension` separa três alegações distintas — `submitted`,
`expected` (a lei SHA-384 calculada localmente) e `observed` (lido de volta do registrador) —
para que o chamador possa distingui-las em vez de confiar em uma escrita bem-sucedida. Fora
do Linux, toda operação de hardware retorna `TeeError::RtmrUnsupportedPlatform`; o crate compila
e sua lógica pura é testada tanto no Windows quanto no Linux.

## Invariantes

Os identificadores são locais ao crate (`TEE-*`) e intencionalmente **não** reutilizam os
espaços de IDs canônicos governados do repositório (`I6xx`, `I-xx`).

| ID | Declaração |
|---|---|
| `TEE-01` | `report_data` tem exatamente 64 bytes: BLAKE3 com tag de domínio nos primeiros 32 e zeros nos últimos 32, derivado deterministicamente. |
| `TEE-02` | Uma extensão RTMR é `SHA-384(previous \|\| new)` sobre operandos completos de 48 bytes — nunca truncada, nunca reordenada. |
| `TEE-03` | Colateral que não veio de uma busca PCCS ao vivo é reportado como `degraded` e nunca é classificado como `Fresh`. |
| `TEE-04` | Um quote cujos `MRTD`, RTMRs ou `report_data` divirjam de um `ProvenanceBinding` registrado é rejeitado, nomeando o campo que mudou. |

## Uso

```rust,no_run
use std::time::Duration;
use arkhe_tee::{parse_tdx_quote, TdxVerifier};

# fn main() -> Result<(), Box<dyn std::error::Error>> {
let quote = std::fs::read("quote.bin")?;

// Offline inspection needs no collateral and no hardware.
let metadata = parse_tdx_quote(&quote)?;
println!("MRTD   = {}", metadata.mr_td_hex());
println!("RTMR1  = {}", metadata.rtmr(1).unwrap());

// Verification does need collateral; the cache is optional.
let verifier = TdxVerifier::production()
    .with_cache_dir("/var/cache/arkhe-tee")
    .with_collateral_ttl(Duration::from_secs(6 * 3600));

match verifier.verify(&quote) {
    Ok(v) => println!(
        "valid={} tcb={} via {} (degraded={}, age={:?})",
        v.valid, v.tcb_status, v.collateral_source.describe(), v.degraded, v.collateral_age
    ),
    Err(e) => eprintln!("verification failed: {e}"),
}
# Ok(())
# }
```

`TdxVerifier` também expõe `verify_async` para uso dentro de um runtime assíncrono existente;
o método síncrono `verify` retorna `TeeError::NestedRuntime` em vez de entrar em pânico quando
chamado dentro de um. Um `network_timeout` igual a zero desabilita completamente o caminho de
rede, expressando operação estritamente offline.

## Licença

`MIT OR Apache-2.0`, acompanhando o restante da árvore.
