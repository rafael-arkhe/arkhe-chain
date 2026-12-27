# ADR-001 — Cognição sem Autoridade de Transição Protegida

Status: Aceito
Data: 2026-10-30
Escopo: GLOBAL

## Contexto

Na arquitetura do Arkhe, a camada cognitiva (`cognition/`) executa inferência, planejamento e composição de propostas sobre modelos probabilísticos que não pertencem à Trusted Computing Base (TCB) determinística. Caso módulos cognitivos pudessem autorizar transições protegidas ou liberar efeitos externos diretamente, uma falha de raciocínio ou injeção de prompt comprometeria os invariantes de contenção do kernel.

## Decisão

A camada de cognição **não possui autoridade de transição protegida**:

- `cognition/` produz apenas artefatos declarativos e registros de execução (`WorkerExecutionRecord` / intenções propostas), sem poder emitir autorização (`PolicyVerdict::Allow`) nem assinar recibos finais.
- Toda autorização de transição protegida e liberação de efeito externo ocorre exclusivamente por meio do confinamento determinístico do kernel (`kernel/arkhe-kernel` e barreira mediada `barrier -> world`).

## Alternativas Rejeitadas

- **Permitir que agentes cognitivos aprovem transições de baixo risco diretamente:** rejeitada por introduzir autoridade implícita fora da TCB e quebrar o princípio *fail-closed* do portão único.
- **Delegar chaves de assinatura a produtores cognitivos:** rejeitada por impossibilitar separação verificável entre proposta não confiável e decisão autorizada.

## Premissas & Incertezas

- **Premissas verificadas:** modelos probabilísticos na camada `cognition/` são suscetíveis a erro semântico e injeção de prompt; apenas o kernel determinístico (`kernel/arkhe-kernel`) e a barreira `barrier -> world` integram a TCB auditável por `scripts/check_architecture.py`.
- **Incertezas declaradas:** o custo de latência da passagem obrigatória pela barreira mediada em fluxos interativos de alta frequência depende da granularidade das propostas geradas pelos agentes.

## Tensões / Paradoxos Aceitos

- **Segurança *fail-closed* vs. autonomia e latência cognitiva:** aceitamos o overhead de mediação determinística para toda transição protegida em vez de conceder atalhos de aprovação local à camada probabilística, evitando escalação silenciosa de privilégios.

## Critério de Falsificação / Gatilho de Revisão

- **Critério de falsificação:** demonstração de que um módulo em `cognition/` consegue emitir `PolicyVerdict::Allow`, assinar recibo final ou provocar efeito externo sem transitar por `barrier -> world`, ou prova formal de que um subcomponente cognitivo determinístico e verificado pode integrar a TCB sem ampliar a superfície de ataque.
- **Gatilho de revisão:** qualquer violação reportada por `scripts/check_architecture.py` (`dependency_walls`, `unsigned_producers`) ou revisão semestral programada em `2027-06-30`.

## Responsável pela Revisão

- **Equipe responsável:** Arquitetura Core & Segurança do Kernel (`kernel/arkhe-kernel`), com revisão semestral.

## Consequências

- **Positivas:** preserva fronteira clara entre geração probabilística e autorização determinística, reduzindo a superfície de ataque da TCB.
- **Negativas:** exige passagem explícita de propostas da camada cognitiva pelo kernel e pela barreira mediada antes de qualquer efeito no mundo externo.

## Validação e Testes Consumidores

- `scripts/check_architecture.py`: valida barreiras de dependência (`dependency_walls`), ausência de chaves de assinatura em produtores (`unsigned_producers`), proibição de `PolicyVerdict::Allow` em camadas silenciosas e unicidade da aresta `barrier -> world` em `config/architecture.json`.
- `python3 -m unittest scripts/tests/test_check_architecture.py -v`
