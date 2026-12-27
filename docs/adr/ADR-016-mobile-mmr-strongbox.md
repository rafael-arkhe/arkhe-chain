# ADR-016 — MMR Local Selado no StrongBox com Assinatura Híbrida Distribuída

Status: Aceito
Data: 2026-11-01
Escopo: GLOBAL (P2P)
Reversibilidade: 1-way

Origem legada: `p2p/docs/adr/ADR-003-mobile-mmr-strongbox.md`.

## Contexto

Dispositivos móveis executando nós leves Arkhe precisam selar checkpoints do Merkle Mountain Range (MMR) local com proteção em elemento seguro de hardware e resistência pós-quântica. Entretanto, o hardware Android StrongBox (como o chip Titan M2 em dispositivos Pixel) passa a suportar ML-DSA a partir do Android 17, mas **não suporta Ed25519** em hardware (disponível apenas em software ou TEE).

## Decisão

Implementar o checkpoint do MMR local com uma **assinatura híbrida distribuída** que combina resiliência pós-quântica em hardware com compatibilidade clássica:

1. A chave privada **ML-DSA-65** reside no elemento seguro de hardware **Android StrongBox** (não exportável).
2. A chave privada **Ed25519** reside em software / TEE do dispositivo.
3. Ambas assinam independentemente o mesmo envelope canônico do checkpoint do MMR; a verificação do checkpoint exige validade simultânea de ambas as assinaturas (*fail-closed*).

## Alternativas Rejeitadas

- **Usar apenas Ed25519 em software/TEE:** rejeitada por abrir mão de resistência pós-quântica e da proteção física anti-extração do StrongBox.
- **Usar apenas ML-DSA-65 no StrongBox sem Ed25519:** rejeitada porque quebra a defesa em profundidade híbrida (caso surja vulnerabilidade na implementação inicial de ML-DSA em hardware) e impede verificação rápida por clientes legados que ainda validam a componente Ed25519.
- **Emular ML-DSA-65 apenas em software:** rejeitada por expor a chave pós-quântica à extração em memória caso o sistema operacional seja comprometido.

## Premissas & Incertezas

- **Premissas verificadas:** Android StrongBox isola chaves privadas contra extração física e lógica; exigir ambas as assinaturas sobre o mesmo digest de checkpoint impede ataques de downgrade.
- **Incertezas declaradas:** a disponibilidade real de ML-DSA-65 no StrongBox depende da adoção de Android 17 e de firmware compatível em fabricantes além da linha Pixel, podendo restringir a frota suportada inicialmente.

## Tensões / Paradoxos Aceitos

- **Defesa em profundidade híbrida vs. fragmentação de hardware móvel:** exigir StrongBox com ML-DSA-65 restringe dispositivos elegíveis ao perfil máximo de segurança, mas preserva garantias físicas de custódia em vez de degradar silenciosamente para chaves puramente em software.

## Critério de Falsificação / Gatilho de Revisão

- **Critério de falsificação:** atraso ou remoção do suporte a ML-DSA no Android 17 StrongBox, ou falha sistemática de latência/estabilidade do elemento seguro ao selar checkpoints MMR.
- **Gatilho de revisão:** lançamento estável do SDK Android 17 (CTS de StrongBox), incidência de erro de assinatura hardware >1% em frota piloto, ou revisão anual em `2027-11-01`.

## Responsável pela Revisão

- **Equipe responsável:** Segurança Mobile & Criptografia PQC (`p2p` / `arkhe-mobile`), com revisão anual ou no lançamento do Android 17.

## Consequências

- **Positivas:** resiliência pós-quântica ancorada em hardware sem violar as capacidades físicas do StrongBox; defesa em profundidade combinando ML-DSA-65 e Ed25519.
- **Negativas / Riscos:** aumenta a complexidade de gerenciamento de duas chaves por dispositivo (rotação, backup e revogação coordenadas) e exige política explícita para dispositivos sem StrongBox compatível.

## Análise Estrutural, Pre-mortem e Vieses

- **Premissas de primeiros princípios:** a segurança criptográfica de um nó móvel é limitada pelo elo mais fraco entre algoritmo e custódia física da chave privada.
- **Steelman da melhor alternativa rejeitada:** confiar exclusivamente no TEE para ambas as chaves unificaria a custódia em mais aparelhos Android hoje, mas sacrificaria o isolamento físico dedicado do StrongBox.
- **Pre-mortem:** (1) adoção lenta de Android 17 limitar dispositivos compatíveis (40%); (2) dessincronização na rotação entre chave StrongBox e chave TEE causar rejeição de checkpoints legítimos (30%); (3) latência elevada do StrongBox sob rajadas de checkpoints (15%).
- **Efeitos de segunda ordem:** incentiva o uso de intervalos determinísticos de checkpoint MMR em vez de assinar cada evento individual no elemento seguro.
- **Gatilho objetivo de revisão:** publicação da matriz final de suporte ML-DSA no Android 17 ou mudança na arquitetura de elementos seguros móveis.

## Validação e Testes Consumidores

- `python3 scripts/check_adr_epistemic.py`
- `python3 scripts/check_architecture.py`
