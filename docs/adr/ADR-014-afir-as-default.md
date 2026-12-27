# ADR-014 — AFiR como Mecanismo Padrão de Proveniência em L2

Status: Aceito
Data: 2026-11-01
Escopo: GLOBAL (P2P)
Reversibilidade: 1-way

Origem legada: `p2p/docs/adr/ADR-001-afir-as-default.md`.

## Contexto

A proveniência de inferência em redes P2P tradicionalmente requer ZKML (computacionalmente proibitivo para dispositivos móveis, com overhead da ordem de ~1000x) ou TEE (dependência estrita de fabricantes específicos como Intel/AMD e suas cadeias de atestação proprietárias). Em L2, o Arkhe necessita de um mecanismo padrão verificável rapidamente em clientes heterogêneos, resistente a ameaças pós-quânticas e interoperável com padrões abertos de atestação.

## Decisão

Adotar o perfil **AFiR (ML-DSA-65, FIPS 204)** como mecanismo padrão de proveniência de inferência em L2:

- Opera em modo *TEE-free*, sem exigir enclave proprietário no caminho padrão.
- Introduz overhead medido de ~0,785 ms por fragmento e gera assinaturas ML-DSA-65 de 3309 bytes.
- Emite recibos estruturalmente compatíveis com o modelo IETF SPICE.
- Separa responsabilidades: o AFiR comprova que a inferência foi assinada por uma instância autenticada, cabendo à camada L3 a consistência temporal e a medição de software.

## Alternativas Rejeitadas

- **ZKML como padrão universal de L2:** rejeitada pelo custo computacional (~1000x overhead) e latência incompatíveis com dispositivos móveis e inferência interativa.
- **TEE obrigatório (Intel SGX/TDX ou AMD SEV-SNP) como único padrão:** rejeitada por introduzir *vendor lock-in*, ponto único de falha na cadeia de atestação do fabricante e indisponibilidade em nós móveis heterogêneos.
- **Assinaturas clássicas apenas (Ed25519 sem PQC):** rejeitada por não oferecer resistência pós-quântica (FIPS 204) para recibos arquivados em ledger de longo prazo.

## Premissas & Incertezas

- **Premissas verificadas:** ML-DSA-65 (FIPS 204) possui especificação padronizada pelo NIST com assinaturas de 3309 bytes e verificação viável em sub-milissegundo em hardware moderno.
- **Incertezas declaradas:** o impacto de banda e armazenamento de assinaturas de 3309 bytes em enxames P2P de alta frequência sob redes móveis restritas ainda requer medição contínua em carga real; evolução do grupo IETF SPICE pode ajustar campos de envelope.

## Tensões / Paradoxos Aceitos

- **Atestação de origem autenticada vs. prova matemática de execução exata:** o AFiR não prova matematicamente cada multiplicação de matriz como o ZKML; aceitamos essa tensão para viabilizar latência de sub-milissegundo em L2, delegando verificação de integridade de execução e consistência temporal à camada L3 (e ZKML/TEE opcionais para cargas de altíssimo valor).

## Critério de Falsificação / Gatilho de Revisão

- **Critério de falsificação:** quebra criptográfica prática do ML-DSA-65, overhead de banda >25% inviabilizando sincronização móvel, ou viabilização de ZKML com overhead <5x em dispositivos móveis.
- **Gatilho de revisão:** publicação de revisão incompatível do FIPS 204/IETF SPICE, incidente de segurança em `arkhe-pqc-core`, ou revisão anual em `2027-11-01`.

## Responsável pela Revisão

- **Equipe responsável:** Criptografia PQC & Protocolo P2P (`arkhe-pqc-core` / `p2p`), com revisão anual.

## Consequências

- **Positivas:** verificação rápida e viável em dispositivos móveis; eliminação de dependência obrigatória de TEE; resiliência pós-quântica alinhada ao FIPS 204 e ao IETF SPICE.
- **Negativas / Riscos:** assinaturas de 3309 bytes ampliam o tamanho dos recibos em comparação a Ed25519 (64 bytes); não substitui provas de execução computacional em cenários que exijam ZKML.

## Análise Estrutural, Pre-mortem e Vieses

- **Premissas de primeiros princípios:** sem hardware confiável universal nem ZK barato, a autenticidade de instância combinada com ancoragem temporal em L3 é o melhor equilíbrio viável.
- **Steelman da melhor alternativa rejeitada:** TEE + atestação remota oferece garantia de integridade do código em execução sem o custo do ZKML, vencendo em data centers homogêneos, mas falha em redes abertas heterogêneas.
- **Pre-mortem:** (1) crescimento do tráfego P2P por assinaturas de 3309 bytes saturar enlaces móveis (30%); (2) comprometimento de chave de instância sem detecção rápida em L3 (35%); (3) desalinhamento com versão final do RFC IETF SPICE (20%).
- **Efeitos de segunda ordem:** incentiva agregação em lote e ancoragem MMR em L3 para amortizar o tamanho das assinaturas.
- **Gatilho objetivo de revisão:** degradação do overhead de verificação acima de 5 ms p99 ou falha de conformidade FIPS 204.

## Contexto Geopolítico, Histórico e de Sistemas de Poder

| Dimensão | Exposição e Atores / Jurisdições | Mecanismo de Falha ou Captura | Mitigação Arquitetural / Limite Assumido |
| --- | --- | --- | --- |
| **Jurisdição e Conflito de Leis** | Padronização pós-quântica aberta (NIST FIPS 204 / IETF SPICE) versus regimes nacionais de criptografia controlada ou mandatos locais (eIDAS, ICP-Brasil). | Restrições regulatórias à aceitação jurídica de assinaturas fora de esquemas estatais locais. | Uso de padrão aberto internacional (`ML-DSA-65`) desacoplado de provedores fechados, permitindo pontes jurisdicionais em camadas superiores. |
| **Adversários Estatais e Captura Institucional** | Atores estatais com poder de coerção sobre fabricantes de silício/TEE (Intel, AMD) ou capacidade de ataque *harvest now, forge later*. | Backdoors ou revogação unilateral de serviços de atestação remota de fabricantes de hardware, além de quebra futura de criptografia clássica. | Perfil estritamente *TEE-free* com segurança pós-quântica (`ML-DSA-65`), eliminando a dependência de autoridade de atestação de fabricante. |
| **Sanções, Controles de Exportação e Cadeia de Suprimentos** | Controles de exportação de semicondutores avançados e módulos TEE/HSM (EAR/BIS) que restringem acesso a hardware confidencial em regiões sancionadas ou emergentes. | Bloqueio geográfico de hardware capaz de gerar ou verificar atestações proprietárias. | Execução em software padrão verificável em dispositivos móveis comuns (~0,785 ms/fragmento), sem dependência de silício proprietário. |
| **Dinâmica Macro-Histórica e Assimetria de Poder** | Concentração oligopolista de silício confidencial e poder computacional ZKML em poucos polos geopolíticos e corporativos. | Exclusão de nós móveis e operadores do Sul Global da verificação independente de inferência. | Baixo custo computacional e assinaturas compactas (3309 bytes), reduzindo a barreira material para auditoria independente. |

## Validação e Testes Consumidores

- `python3 scripts/check_adr_epistemic.py`
- `python3 scripts/check_architecture.py`
- `cargo test --locked -p arkhe-pqc-core`
