/*
 * Contrato C ABI AACA-PX (PX-INTEROP-001 / PX-C-001) para o airlock de fronteira
 * Runtime Python <-> C ABI acoplado ao harness D09-C01 (AACA-D09-EXP-001).
 *
 * Invariantes obrigatórios:
 * - Separação epistêmica: Competência != Substrato != Evidência.
 *   Este airlock verifica integridade de fronteira e invariantes inteiros de
 *   orçamento/métricas sem alterar a honestidade epistêmica nem o sinal de D09-C01.
 * - PX-I03: preservação exata byte-a-byte de `execution_id` através da fronteira C ABI.
 * - PX-I04: proveniência verificável via `LanguageSubstrateCard` (compilador, flags
 *   ASan/UBSan, versão do contrato ABI e digest SHA-256 real do binário compilado).
 * - PX-I05 / PX-I06: rejeição fail-closed de ponteiros nulos, payloads truncados,
 *   framing/versão inválida, bytes excedentes e campos fora de faixa sem UB.
 */

#ifndef ARKHE_PX_C_ABI_AIRLOCK_H
#define ARKHE_PX_C_ABI_AIRLOCK_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define PX_C_ABI_INTEROP_ID "PX-INTEROP-001"
#define PX_C_ABI_SUBSTRATE_ID "PX-C-001"
#define PX_C_ABI_CONTRACT_VERSION "arkhe.px.c.abi.v1"

#define PX_C_ABI_MAGIC_0 ((uint8_t)'A')
#define PX_C_ABI_MAGIC_1 ((uint8_t)'P')
#define PX_C_ABI_MAGIC_2 ((uint8_t)'X')
#define PX_C_ABI_MAGIC_3 ((uint8_t)'1')

#define PX_C_ABI_WIRE_VERSION ((uint16_t)1U)

#define PX_C_ABI_REQ_HEADER_BYTES ((size_t)16U)
#define PX_C_ABI_REQ_METRICS_BYTES ((size_t)44U)
#define PX_C_ABI_RESP_HEADER_BYTES ((size_t)20U)

#define PX_C_ABI_MIN_EXECUTION_ID_LEN ((size_t)1U)
#define PX_C_ABI_MAX_EXECUTION_ID_LEN ((size_t)64U)
#define PX_C_ABI_MAX_REQ_FRAME_BYTES \
    (PX_C_ABI_REQ_HEADER_BYTES + PX_C_ABI_REQ_METRICS_BYTES + PX_C_ABI_MAX_EXECUTION_ID_LEN)
#define PX_C_ABI_MAX_RESP_FRAME_BYTES \
    (PX_C_ABI_RESP_HEADER_BYTES + PX_C_ABI_MAX_EXECUTION_ID_LEN)

#define PX_C_ABI_BPS_SCALE ((uint32_t)10000U)
#define PX_C_ABI_MIN_BUDGET_B ((uint32_t)4U)

typedef enum px_c_abi_condition_code {
    PX_C_COND_INDIVIDUAL = 1U,
    PX_C_COND_COLLECTIVE = 2U,
    PX_C_COND_COLLECTIVE_DEGRADED = 3U
} px_c_abi_condition_code_t;

typedef enum px_c_abi_status {
    PX_C_STATUS_OK = 0U,
    PX_C_ERR_NULL_POINTER = 1U,
    PX_C_ERR_TRUNCATED_PAYLOAD = 2U,
    PX_C_ERR_INVALID_MAGIC = 3U,
    PX_C_ERR_INVALID_ABI_VERSION = 4U,
    PX_C_ERR_INVALID_RESERVED = 5U,
    PX_C_ERR_LENGTH_MISMATCH = 6U,
    PX_C_ERR_INVALID_EXECUTION_ID = 7U,
    PX_C_ERR_FIELD_OUT_OF_RANGE = 8U,
    PX_C_ERR_BUDGET_INVARIANT = 9U,
    PX_C_ERR_OUTPUT_TOO_SMALL = 10U
} px_c_abi_status_t;

typedef struct px_c_abi_request {
    uint16_t abi_version;
    uint16_t condition_code;
    uint16_t execution_id_len;
    uint32_t seed;
    uint32_t budget_b;
    uint32_t budget_allocated;
    uint32_t budget_spent;
    uint32_t coordination_calls;
    uint32_t execution_calls;
    uint32_t score_bps;
    uint32_t messages_attempted;
    uint32_t messages_delivered;
    uint32_t messages_dropped;
    uint32_t delivery_rate_bps;
    uint8_t execution_id[PX_C_ABI_MAX_EXECUTION_ID_LEN];
} px_c_abi_request_t;

typedef struct px_c_abi_response {
    uint16_t abi_version;
    uint16_t status_code;
    uint16_t execution_id_len;
    uint64_t boundary_tag;
    uint8_t execution_id[PX_C_ABI_MAX_EXECUTION_ID_LEN];
} px_c_abi_response_t;

/*
 * Decodifica um frame binário big-endian em `px_c_abi_request_t` com checagens
 * estritas de limites e framing (fail-closed: PX-I03, PX-I05, PX-I06).
 */
px_c_abi_status_t px_c_abi_decode_request(
    const uint8_t *in_buf,
    size_t in_len,
    px_c_abi_request_t *out_req
);

/*
 * Valida invariantes inteiros de orçamento, escala bps e contagem de mensagens
 * sem alterar qualquer valor epistêmico do experimento D09-C01.
 */
px_c_abi_status_t px_c_abi_validate_request(const px_c_abi_request_t *req);

/*
 * Calcula tag determinística de 64 bits (FNV-1a com separação de domínio) sobre
 * uma requisição já validada.
 */
uint64_t px_c_abi_compute_boundary_tag(const px_c_abi_request_t *req);

/*
 * Codifica `px_c_abi_response_t` em frame binário big-endian no buffer de saída.
 */
px_c_abi_status_t px_c_abi_encode_response(
    const px_c_abi_response_t *resp,
    uint8_t *out_buf,
    size_t out_cap,
    size_t *out_written
);

/*
 * Ponto de entrada completo do airlock C ABI: decodifica, valida, preserva
 * `execution_id` (PX-I03), gera tag determinística e serializa a resposta.
 * Em caso de rejeição fail-closed (exceto ponteiro nulo ou buffer insuficiente),
 * grava também um frame de resposta de erro estruturado em `out_buf`.
 */
px_c_abi_status_t px_c_abi_process_frame(
    const uint8_t *in_buf,
    size_t in_len,
    uint8_t *out_buf,
    size_t out_cap,
    size_t *out_written
);

/*
 * Retorna nome canônico ASCII imutável para um código `px_c_abi_status_t`.
 */
const char *px_c_abi_status_name(px_c_abi_status_t status);

#ifdef __cplusplus
}
#endif

#endif /* ARKHE_PX_C_ABI_AIRLOCK_H */
