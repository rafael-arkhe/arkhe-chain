# 05 — Especificação da Interface CLI

## C1 — `arkhe status`
Exibe o estado global do sistema em exatamente 5 linhas de alto sinal.

**Exemplo de Output Humano:**
```bash
$ arkhe status
Status Global: VERIFIED
Trust Anchor: arkhe:anchor:v1:pubkey123 (Ativa)
Pipeline Gates: 4/4 verificados
WormGraph: 1.247 eventos gravados (íntegro)
Orçamento AI: $98.20 restante
```

**Exemplo com `--json`:**
```json
{
  "status": "VERIFIED",
  "trust_anchor": {
    "did": "arkhe:anchor:v1:pubkey123",
    "present": true
  },
  "gates_passed": 4,
  "total_gates": 4,
  "wormgraph_events": 1247,
  "budget_remaining": 98.20
}
```

---

## C2 — `arkhe verify <path>`
Executa a verificação completa do pipeline de 4 gates em um artefato e indica o código de saída semântico (`ExitCodeHint`).

**Exemplo de Output Humano:**
```bash
$ arkhe verify /var/imports/llama3-8b.safetensors
✓ Gate 0 · Sanitização      4.6 GB · 35 KV · 338 tensores
✓ Gate 1 · Hash BLAKE3      Digest: 3a4f5c8a9b7d6e3f…
✓ Gate 2 · Assinatura       Validação Sigstore confirmada
✓ Gate 3 · Inclusão         Prova Rekor verificada no WormGraph
─────────────────────────────────────────────────────────────
Resultado: VERIFIED
record_hash: 9822626ecb93d38a7c8a9b7d4a8b2c1f
Código de Saída: 0
```

**Exemplo com `--json`:**
```json
{
  "status": "VERIFIED",
  "artifact": "/var/imports/llama3-8b.safetensors",
  "record_hash": "9822626ecb93d38a7c8a9b7d4a8b2c1f",
  "exit_code": 0,
  "gates": [
    {"gate_id": 0, "name": "Sanitização", "status": "VERIFIED"},
    {"gate_id": 1, "name": "Hash", "status": "VERIFIED"},
    {"gate_id": 2, "name": "Assinatura", "status": "VERIFIED"},
    {"gate_id": 3, "name": "Inclusão", "status": "VERIFIED"}
  ]
}
```

---

## C3 — `arkhe infer <prompt>`
Executa inferência verificável exibindo a estimativa e validação prévia de custo antes da execução (`INV-AI-09`).

**Exemplo de Output Humano:**
```bash
$ arkhe infer "Verificar estado do quórum" --budget 1.00
Estimativa de Custo: $0.02 (Orçamento: $1.00) · Status: APROVADO
Executando inferência verificável…

Resposta: O quórum de governança está ativo em 4/7 assinaturas válidas.
record_hash: 7c8a9b7d4a8b2c1f9822626ecb93d38a
Código de Saída: 0
```

---

## C4 — `arkhe worm <query>`
Consulta registros e eventos no ledger append-only WormGraph.

**Exemplo de Output Humano:**
```bash
$ arkhe worm --last 2
[2025-02-28 14:22:01 UTC] Evento: VerifyOk
  CID: bafkr4i7x2y...
  Payload: artifact="llama3-8b.safetensors" status="VERIFIED"

[2025-02-28 14:20:00 UTC] Evento: Boot
  CID: bafkr2a3b1c...
  Payload: anchor="arkhe:anchor:v1:pubkey123"
```

---

## C5 — `arkhe invariants`
Lista o status contínuo de execução dos invariantes do sistema.

**Exemplo de Output Humano:**
```bash
$ arkhe invariants
ID           STATUS      CATEGORIA     ENUNCIADO
INV-AI-08    VERIFIED    Safety        Sem trust anchor inferência bloqueia
INV-AI-09    VERIFIED    Safety        Custo > budget bloqueia antes da execução
INV-AI-10    VERIFIED    Safety        Modelo não-verified não recebe tráfego
INV-EXEC-04  VERIFIED    Execution     Falha de criação de escopo é fail-closed
```

---

## C6 — `arkhe doctor`
Executa o diagnóstico completo de integridade do ambiente Arkhe OS.

**Exemplo de Output Humano:**
```bash
$ arkhe doctor
[✓] Trust Anchor configurada: arkhe:anchor:v1:pubkey123
[✓] Orçamento de inferência definido: $98.20
[✓] WormGraph local íntegro e sincronizado
[✓] Quórum de governança acessível (4/7)
Diagnóstico Geral: SISTEMA SAUDÁVEL (VERIFIED)
```
