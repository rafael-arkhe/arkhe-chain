# Arkhe OS — Modelo de Ameaça

## 1. Âmbito e propósito

Este documento formaliza o modelo de ameaça do Arkhe OS. O Arkhe OS não é um
sistema operativo de contenção — é um sistema operativo de **verificação
fail-closed** para artefatos de IA. O adversário não é um utilizador humano
que abre anexos maliciosos; é um **agente de IA potencialmente comprometido**
que tenta executar um artefato não verificado.

O modelo de ameaça responde a três perguntas:

1. **O que o adversário controla?** O agente, a rede entre o agente e o
   verificador, e possivelmente o storage onde os artefatos residem.
2. **O que o adversário quer?** Executar um artefato não verificado (modelo,
   dados, código) sem que o sistema detete a violação.
3. **O que o sistema garante?** Se um artefato não tem cadeia de proveniência
   verificável, não é executado. Se um gate não corre, o resultado é
   `Nonexistent`, nunca `Verified`.

## 2. Fronteira de confiança

```
┌─────────────────────────────────────────────────────────────────────┐
│  TCB do Arkhe OS (Trusted Computing Base)                           │
│                                                                     │
│  ┌─────────────┐  ┌─────────────┐  ┌─────────────┐                │
│  │ arkhe-      │  │ arkhe-      │  │ arkhe-      │                │
│  │ verify      │  │ wormgraph   │  │ governance  │                │
│  └──────┬──────┘  └──────┬──────┘  └──────┬──────┘                │
│         │                │                │                        │
│         └────────────────┼────────────────┘                        │
│                          ▼                                          │
│              ┌─────────────────────────┐                            │
│              │  Hardware Root of Trust  │                            │
│              │  TPM 2.0 / TEE / TrustZone│                            │
│              └─────────────────────────┘                            │
└─────────────────────────────────────────────────────────────────────┘
                              │
                    fronteira de confiança
                              │
┌─────────────────────────────▼───────────────────────────────────────┐
│  Fora da TCB (adversário potencial)                                 │
│                                                                     │
│  · Agente de IA (comprometido ou malicioso)                         │
│  · Rede entre agente e verificador                                  │
│  · Storage de artefatos (pode ser adulterado)                       │
│  · Modelos e dados não verificados                                  │
└─────────────────────────────────────────────────────────────────────┘
```

## 3. Adversário

**Capacidades:**
- Controla o agente de IA que solicita a execução de um artefato.
- Pode interceptar, modificar ou reordenar mensagens na rede.
- Pode adulterar artefatos no storage (hash mismatch, offsets inconsistentes).
- Pode tentar forjar assinaturas ou provas de inclusão.

**Limitações:**
- Não consegue quebrar primitivas criptográficas (SHA-256, Ed25519, BLAKE3).
- Não consegue comprometer o TPM/TEE/TrustZone (assumido honesto).
- Não consegue alterar o WormGraph sem quebrar a cadeia MMR.

## 4. Invariantes de segurança

### INV-OS-01: Assinatura inválida bloqueia antes da execução

**Enunciado:** Um artefato com assinatura inválida (ou ausente quando
exigida) é bloqueado antes que qualquer backend de inferência seja
chamado.

**Falsificador:** Backend de inferência é chamado com um artefato cuja
assinatura falhou na verificação.

**Verificação:** `cargo test -p arkhe-ai-verify --test inv_os_01`

### INV-OS-02: Gate não executado produz `Nonexistent`

**Enunciado:** Um gate que não corre (por ausência de bundle, input
inválido, ou falha de infraestrutura) produz `ArkheStatus::Nonexistent`,
nunca `Verified`.

**Falsificador:** Gate stub reporta `Verified` sem ter executado a
verificação.

**Verificação:** `cargo test -p arkhe-ai-verify --test inv_os_02`

### INV-OS-03: WormGraph é append-only

**Enunciado:** Nenhum evento inscrito no WormGraph pode ser removido ou
alterado. A recuperação de um WAL truncado produz um prefixo contíguo
dos eventos confirmados.

**Falsificador:** Evento N é removido sem quebra da cadeia MMR; ou a
recuperação produz um evento N sem os eventos 0..N.

**Verificação:** `cargo test -p arkhe-os-wormgraph --test wal_recovery`

### INV-OS-04: Trust anchor obrigatória

**Enunciado:** Nenhuma inferência é executada sem uma trust anchor
configurada e verificada.

**Falsificador:** Backend de inferência é chamado com `trust_anchor: None`.

**Verificação:** `cargo test -p arkhe-ai-core --test inv_os_04`

### INV-OS-05: Custo excedendo orçamento bloqueia antes da execução

**Enunciado:** Se o custo estimado da inferência excede o orçamento
disponível, o backend não é chamado.

**Falsificador:** Backend é chamado com custo > budget.

**Verificação:** `cargo test -p arkhe-ai-core --test inv_os_05`

## 5. O que o modelo de ameaça NÃO cobre

| Fora de âmbito | Razão |
|:---|:---|
| Ataques de canal lateral no TPM | Assumido honesto |
| Compromisso do hardware (evil maid) | Requer atestação remota contínua |
| Ataques de negação de serviço | Fora do escopo de verificação |
| Compromisso do próprio agente antes da verificação | O agente é não-confiável por definição |

## 6. Relação com Qubes OS

Qubes OS e Arkhe OS têm modelos de ameaça complementares:

| Dimensão | Qubes OS | Arkhe OS |
|:---|:---|:---|
| Modelo | Contenção | Verificação |
| Adversário | Utilizador humano | Agente de IA |
| Garantia | "Um qube comprometido não afeta o domínio" | "Um artefato não verificado não é executado" |
| Falha | Contida no qube | Bloqueia a execução |

Um sistema que combine ambos — compartimentação Xen com gates
fail-closed e auditoria MMR — seria o próximo passo arquitectural.

## 7. Fontes

- RFC 9334 (RATS Architecture)
- RFC-EG-0220 (Device Attestation Chain, Maio 2026)
- draft-mih-scitt-checkpointed-local-log-00 (IETF, Agosto 2026)
- Keylime v3.0 (push model, PoP)
- Athene Center (modular attestation)
