# arkhe-network

Tecido de composição para recibos DePIN do Arkhe, vereditos de atestação NRAS e observações
de distribuição P2P. Esta crate **não** é uma rede peer-to-peer, DHT ou
pilha libp2p.

Execute `cargo test -p arkhe-network` a partir da raiz do workspace.

## Camadas

| Camada | Origem | O que contribui |
| --- | --- | --- |
| Recibo DePIN | adaptadores `arkhe-depin` | `NativeReceipt` estrutural |
| Porta NRAS | `arkhe-depin::attestation` | `AttestationVerdict` explícito |
| Observação P2P | aquisição verificada `arkhe-p2p` | Digests + metadados do publicador |
| Âncora | MMR `CompositeProof` | Inclusão offline contra um checkpoint confiável |

`NetworkPipeline::compose` valida cada camada presente, anexa evidência de hardware
apenas quando a atestação é `Verified` e ancora um `AttestedReceipt`.
`RequireAttestation::Verified` recusa compor/verificar sem um veredito `Verified`;
`Optional` ainda permite âncoras apenas de recibo (ou recibo + distribuição)
quando NRAS é `Unsupported` ou `Denied`.

Identidade do publicador em uma `DistributionObservation` é metadado de distribuição, não
autoridade sobre o artefato. Integridade de bytes e disponibilidade de pares permanecem propriedades
distintas.

## Limites de confiança

- Nenhum cliente NVIDIA NRAS ao vivo nesta fatia.
- Nenhuma autenticação de assinatura DePIN upstream.
- Nenhum transporte direto libp2p / DHT / peer.
- Nenhum slashing ou política de admissão no kernel.

Veja também os READMEs de `arkhe-depin` e `arkhe-p2p`.
