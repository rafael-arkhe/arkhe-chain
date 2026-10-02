# Invariantes do Sistema Arkhe

## INV-SYS-01: Integridade da Cadeia
Falsificador: Alterar 1 byte de qualquer bloco invalida a raiz MMR.

## INV-SYS-02: Fail-Closed
Falsificador: Qualquer falha em gate ou regra de segurança deve retornar erro explícito e bloquear a ação.

## INV-SYS-03: Suporte e Reconhecimento de Formatos Canónicos
Falsificador: Operar sem os formatos de attestation, atestação hardware, logs WAL ou exportação de auditoria (ver `docs/EXTENSOES_E_FORMATOS.md`) invalida a afirmação de operabilidade e interoperabilidade.

## INV-STATE-04: Durabilidade do Ledger e Resiliência a Crashes
Falsificador: O encerramento abrupto do processo sem registo prévio em ficheiro `.wal` resulta em perda de transações ou corrupção da estrutura do WormGraph.
