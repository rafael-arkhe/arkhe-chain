# Verificação Formal do Arkhe OS

Este diretório contém especificações formais e provas dos invariantes do Arkhe OS usando Lean 4.

## Pré-requisitos

- Toolchain Lean 4 (`elan`)
- Sistema de build Lake

## Executando a Verificação de Provas

```bash
cd formal
lake build
```

## Invariantes Provados

- `Invariants.lean`: `INV-AI-V-02` Máquina de Estados de Boot Verificado.
- `Defense.lean`: `INV-EGO-01` Controle de Acesso Fail-Closed.
- `Exec.lean`: `INV-EXEC-03` Isolamento de Cargas de Trabalho.
