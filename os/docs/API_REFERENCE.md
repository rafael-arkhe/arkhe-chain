# Referência da API e Protocolos — Arkhe OS

Este documento fornece a especificação completa das interfaces HTTP/REST, do protocolo MCP (Model Context Protocol), do formato de pacotes IPv7 e das funções C-ABI móveis do Arkhe OS.

---

## 1. Endpoints HTTP/REST — Arkhe Kernel OS (`arkhe-os`)

**Porta Padrão**: `8080`

### `GET /health`
Retorna o estado de saúde básico do nó.

- **Resposta de Sucesso (`200 OK`)**:
  ```text
  OK
  ```

---

## 2. Endpoints HTTP/REST — Servidor MCP de IA (`arkhe-mcp`)

**Porta Padrão**: `8081`

### `GET /health`
Retorna o estado de prontidão do servidor de contexto de IA.

- **Resposta de Sucesso (`200 OK`)**:
  ```text
  OK
  ```

---

## 3. Interfaces C-ABI / FFI Móveis (`libarkhe_mobile`)

Definidas em `crates/arkhe-mobile/src/lib.rs` e expostas em `arkhe_mobile.h`.

### `arkhe_mobile_init`
```c
char* arkhe_mobile_init(const char* config_json);
```
Inicializa o contexto do Arkhe OS na aplicação móvel.
- **Parâmetros**: `config_json` — String JSON com `trust_anchor`, `max_memory_mb` e `enable_pqc`.
- **Retorno**: Ponteiro para string JSON contendo resultado da inicialização. *(Deve ser liberada com `arkhe_mobile_free_string`)*.

### `arkhe_mobile_verify`
```c
int32_t arkhe_mobile_verify(const char* hash_ptr);
```
Verifica um hash criptográfico contra as regras zero-trust do Arkhe.
- **Retorno**: `1` em caso de sucesso, `0` para falha de verificação, `-1` para entrada inválida.

### `arkhe_mobile_execute_mcp`
```c
char* arkhe_mobile_execute_mcp(const char* prompt_json);
```
Executa um enquadramento e roteamento MCP diretamente no dispositivo móvel.
- **Retorno**: Ponteiro para resposta JSON da execução com proteção fail-closed.

### `arkhe_mobile_status`
```c
char* arkhe_mobile_status(void);
```
Retorna o estado atual da runtime móvel em formato JSON.

### `arkhe_mobile_free_string`
```c
void arkhe_mobile_free_string(char* ptr);
```
Libera a memória alocada por strings de retorno das funções FFI.

---

## 4. Protocolo IPv7 Wire Frame (`crates/arkhe-ipv7`)

O formato de pacotes IPv7 assegura comunicação com integridade de ponta a ponta:

```text
 0                   1                   2                   3
 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
| Versão (7)   |  Tipo Payload  |      Reservado (16 bits)      |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                      Origem Node ID (32 bytes)                |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                     Destino Node ID (32 bytes)                |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                    Assinatura ML-DSA / Hash BLAKE3             |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                          Payload Data                         |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
```

---

## 5. Variáveis de Ambiente e Flags CLI

| Variável de Ambiente | Descrição | Valor Padrão |
|---|---|---|
| `ARKHE_TRUST_ANCHOR` | Identificador da âncora de confiança do nó | `arkhe:reference-node-2026` |
| `ARKHE_DISK_BUDGET_BYTES` | Orçamento máximo de espaço em disco em bytes | `1073741824` (1GB) |
| `ARKHE_BUDGET` | Orçamento de cota para operações MCP | `100.0` |
| `RUST_LOG` | Nível de verbosidade de logs | `info` |
| `SOURCE_DATE_EPOCH` | Timestamp fixo para compilação reprodutível | `1787836800` |
