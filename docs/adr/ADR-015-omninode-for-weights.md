# ADR-015 — OmniNode para Endereçamento de Pesos por Conteúdo

Status: Aceito
Data: 2026-11-01
Escopo: GLOBAL (P2P)
Reversibilidade: 1-way

Origem legada: `p2p/docs/adr/ADR-002-omninode-for-weights.md`.

## Contexto

Em redes P2P descentralizadas, pesos de modelos de IA não podem depender de URLs estáticas, CDNs proprietárias ou hosts centralizados, pois qualquer mutação silenciosa ou indisponibilidade de origem compromete a reprodutibilidade e a integridade da inferência. Além disso, arquivos GGUF grandes exigem verificação incremental por bloco antes do carregamento em memória ou NPU.

## Decisão

Adotar o padrão de endereçamento por conteúdo do **OmniNode** para distribuição e verificação de pesos de modelos:

- Utilizar **BLAKE3** com código multihash `0x1e`, encapsulado em **CIDv1** com multicodec `raw` (`0x55`).
- Fragmentar tensores GGUF alinhados aos limites de *transformer blocks*, permitindo verificação determinística e carregamento seletivo de chunks.
- Exigir verificação de digest de cada chunk antes do mapeamento na memória/NPU (*fail-closed*).

## Alternativas Rejeitadas

- **URLs HTTP/S3 estáticas com checksum SHA-256 monolítico do arquivo inteiro:** rejeitada por depender de disponibilidade centralizada e impedir verificação incremental por camada antes de baixar gigabytes completos.
- **IPFS CIDv0 com SHA-256 e chunking fixo de 256 KiB (UnixFS):** rejeitada por ser mais lenta que BLAKE3 em verificação paralela e por fragmentar tensores no meio de blocos de atenção/MLP, degradando o carregamento direto em memória/NPU.

## Premissas & Incertezas

- **Premissas verificadas:** BLAKE3 (`0x1e`) oferece paralelismo SIMD nativo e throughput superior ao SHA-256 para arquivos multi-gigabyte; CIDv1 com `raw` (`0x55`) é autodescritivo e interoperável com ferramentas multiformats.
- **Incertezas declaradas:** formatos de quantização futuros ou arquiteturas não-transformer (por exemplo, modelos de espaço de estados híbridos) podem exigir estratégia de fragmentação complementar além de *transformer blocks*.

## Tensões / Paradoxos Aceitos

- **Alinhamento semântico por *transformer block* vs. deduplicação universal de tamanho fixo:** chunks alinhados a blocos de tensor otimizam carregamento em NPU/GPU e inspeção por camada, mas reduzem a deduplicação entre modelos com dimensões de camada diferentes.

## Critério de Falsificação / Gatilho de Revisão

- **Critério de falsificação:** surgimento de formato de pesos dominante incompatível com fragmentação por *transformer blocks* ou vulnerabilidade criptográfica no BLAKE3.
- **Gatilho de revisão:** adoção de arquiteturas não-transformer no catálogo de modelos suportados ou revisão anual em `2027-11-01`.

## Responsável pela Revisão

- **Equipe responsável:** Infraestrutura P2P & Proveniência de Modelos (`p2p` / `arkhe-verify-core`), com revisão anual.

## Consequências

- **Positivas:** verificação determinística, paralela e rápida de integridade dos chunks antes do carregamento em memória/NPU; eliminação de dependência de hosts centralizados.
- **Negativas / Riscos:** exige mapeamento explícito de metadados GGUF para CIDs de blocos e manutenção de compatibilidade com a tabela multicodec/multihash (`0x55` / `0x1e`).

## Análise Estrutural, Pre-mortem e Vieses

- **Premissas de primeiros princípios:** a identidade de um peso de modelo deve ser derivada exclusivamente de seus bytes (endereçamento por conteúdo), jamais de sua localização de rede.
- **Steelman da melhor alternativa rejeitada:** registros OCI/Cosign com SHA-256 possuem ecossistema maduro em data centers, mas não atendem distribuição P2P descentralizada nem verificação por bloco de tensor.
- **Pre-mortem:** (1) variação de alinhamento em novos formatos GGUF quebrar o chunking por bloco (30%); (2) incompatibilidade com gateways IPFS que não suportem multihash `0x1e` (25%); (3) metadados de manifesto desatualizados causarem falhas de resolução (20%).
- **Efeitos de segunda ordem:** possibilita auditoria granular de quais camadas foram carregadas e facilita cache compartilhado entre nós P2P.
- **Gatilho objetivo de revisão:** falha de interoperabilidade CIDv1/BLAKE3 em clientes P2P ou mudança estrutural no formato GGUF.

## Validação e Testes Consumidores

- `python3 scripts/check_adr_epistemic.py`
- `python3 scripts/check_architecture.py`
