# ADR-013 — Signatário fixado no PoC

Status: Aceito (PoC)
Data: 2026-10-30
Escopo: GLOBAL (Pix)
Reversibilidade: 2-way

Origem legada: `integration/arkhe-pix/docs/adr/ADR-003-pinned-signer-poc.md`.

## Contexto

Durante a Prova de Conceito (PoC) da integração `arkhe-pix`, é necessário verificar recibos assinados de forma reproduzível sem acoplar o verificador a uma infraestrutura completa de PKI/KYA. Ao mesmo tempo, o design deve impedir que chaves autodeclaradas dentro do próprio recibo sejam aceitas como raiz de confiança ou que fixtures determinísticas de teste vazem para ambientes produtivos.

## Decisão

Adotar o modelo de **signatário fixado (*pinned signer*)** no escopo exclusivo de PoC, com os seguintes invariantes *fail-closed*:

- A chave pública de verificação é fornecida explicitamente pelo chamador, **fora do recibo** (nunca extraída de forma não confiável do payload).
- A fixture de teste utiliza seed pública `[7; 32]`, explicitamente insegura para produção por desenho.
- O campo `verificationMethod` usa o formato explícito `ed25519-pubkey-hex`, rejeitando `did:key` inválido ou não padronizado.
- Não há integração automática com políticas KYA nesta fase.
- Separação de domínio (*domain separation*) e verificação estrita (`verify_strict`) são obrigatórias em toda assinatura Ed25519.

## Alternativas Rejeitadas

- **Confiar em chave pública embutida no próprio recibo (TOFU / autoassinado):** rejeitada por permitir falsificação trivial de qualquer recibo por um atacante que gere seu próprio par de chaves.
- **Adotar `did:key` sintético ou integração KYA completa já na PoC:** rejeitada por introduzir superfície de parsing DID não padronizada e acoplamento prematuro com resolução de identidade externa antes da validação do contrato base.

## Premissas & Incertezas

- **Premissas verificadas:** `verify_strict` em Ed25519 previne maleabilidade de assinatura e chaves de baixa ordem; separar chave pública do payload impede escalação de confiança.
- **Incertezas declaradas:** o mecanismo definitivo de rotação de chaves e revogação em produção (HSM/KMS ou cadeia ICP-Brasil/KYA) ainda depende da definição do perfil produtivo do `arkhe-pix`.

## Tensões / Paradoxos Aceitos

- **Simplicidade e reprodutibilidade da PoC vs. prontidão de produção:** o uso de seed pública `[7; 32]` garante vetores determinísticos auditáveis, mas impõe risco crítico se habilitada acidentalmente fora de testes; a tensão é aceita mediante isolamento explícito de PoC.

## Critério de Falsificação / Gatilho de Revisão

- **Critério de falsificação:** promoção do módulo `arkhe-pix` de PoC para produção ou necessidade de múltiplos emissores com rotação dinâmica de chaves.
- **Gatilho de revisão:** início da fase de produção de `arkhe-pix`, qualquer detecção de uso da seed `[7; 32]` fora de testes, ou revisão obrigatória em `2027-06-30`.

## Responsável pela Revisão

- **Equipe responsável:** Segurança Criptográfica & Integrações (`arkhe-pix`), com revisão obrigatória antes de qualquer promoção para produção.

## Consequências

- **Positivas:** verificação criptográfica estrita e determinística sem dependências externas de PKI durante a PoC; elimina maleabilidade via `verify_strict` e *domain separation*.
- **Negativas / Riscos:** não suporta revogação nem descoberta dinâmica de chaves; exige substituição por custódia KMS/HSM/KYA antes de uso produtivo.

## Análise Estrutural, Pre-mortem e Vieses

- **Premissas de primeiros princípios:** toda verificação criptográfica requer uma âncora de confiança externa ao artefato verificado.
- **Steelman da melhor alternativa rejeitada:** integrar diretamente com `arkhe-kya` eliminaria uma migração futura, mas bloquearia a validação isolada da camada criptográfica Pix.
- **Pre-mortem:** (1) fixture `[7; 32]` ser copiada para configuração de staging/produção (30%); (2) atraso na migração para KMS/KYA perpetuar o modo PoC (35%); (3) divergência de *domain separation* entre produtores (15%).
- **Efeitos de segunda ordem:** mantém os testes de conformidade 100% reproduzíveis e auditáveis offline.
- **Gatilho objetivo de revisão:** abertura de marco de produção para `arkhe-pix`.

## Validação e Testes Consumidores

- `python3 scripts/check_adr_epistemic.py`
- `python3 scripts/check_architecture.py`
