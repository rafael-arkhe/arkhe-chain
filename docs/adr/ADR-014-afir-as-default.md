# ADR-014: AFiR como Mecanismo Padrão de Proveniência em L2

Origem legada: `p2p/docs/adr/ADR-001-afir-as-default.md`.

## Contexto
A proveniência de inferência em redes P2P tradicionalmente requer ZKML (computacionalmente proibitivo para mobile, ~1000x overhead) ou TEE (dependência estrita do fabricante como Intel/AMD).

## Decisão
Adotar o perfil AFiR (ML-DSA-65, FIPS 204) como padrão. Ele é TEE-free, introduz apenas ~0.785 ms de overhead por fragmento e gera assinaturas ML-DSA-65 de 3309 bytes em recibos estruturalmente compatíveis com o IETF SPICE.

## Consequências
- Verificação rápida e viável em dispositivos móveis.
- O AFiR prova que a inferência foi executada por uma instância autenticada, cabendo a L3 a consistência temporal e medição de software.

## Contexto Geopolítico, Histórico e de Sistemas de Poder

| Dimensão | Exposição e Atores / Jurisdições | Mecanismo de Falha ou Captura | Mitigação Arquitetural / Limite Assumido |
| --- | --- | --- | --- |
| **Jurisdição e Conflito de Leis** | Padronização pós-quântica aberta (NIST FIPS 204 / IETF SPICE) versus regimes nacionais de criptografia controlada ou mandatos locais (eIDAS, ICP-Brasil). | Restrições regulatórias à aceitação jurídica de assinaturas fora de esquemas estatais locais. | Uso de padrão aberto internacional (`ML-DSA-65`) desacoplado de provedores fechados, permitindo pontes jurisdicionais em camadas superiores. |
| **Adversários Estatais e Captura Institucional** | Atores estatais com poder de coerção sobre fabricantes de silício/TEE (Intel, AMD) ou capacidade de ataque *harvest now, forge later*. | Backdoors ou revogação unilateral de serviços de atestação remota de fabricantes de hardware, além de quebra futura de criptografia clássica. | Perfil estritamente *TEE-free* com segurança pós-quântica (`ML-DSA-65`), eliminando a dependência de autoridade de atestação de fabricante. |
| **Sanções, Controles de Exportação e Cadeia de Suprimentos** | Controles de exportação de semicondutores avançados e módulos TEE/HSM (EAR/BIS) que restringem acesso a hardware confidencial em regiões sancionadas ou emergentes. | Bloqueio geográfico de hardware capaz de gerar ou verificar atestações proprietárias. | Execução em software padrão verificável em dispositivos móveis comuns (~0,785 ms/fragmento), sem dependência de silício proprietário. |
| **Dinâmica Macro-Histórica e Assimetria de Poder** | Concentração oligopolista de silício confidencial e poder computacional ZKML em poucos polos geopolíticos e corporativos. | Exclusão de nós móveis e operadores do Sul Global da verificação independente de inferência. | Baixo custo computacional e assinaturas compactas (3309 bytes), reduzindo a barreira material para auditoria independente. |
