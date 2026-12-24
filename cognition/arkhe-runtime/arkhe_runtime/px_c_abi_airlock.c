/*
 * Implementação C11 do airlock C ABI AACA-PX (PX-INTEROP-001 / PX-C-001)
 * compilado e verificado sob ASan/UBSan (-fsanitize=address,undefined).
 */

#include "px_c_abi_airlock.h"

#include <stdio.h>
#include <string.h>

static uint16_t read_be16(const uint8_t *p) {
    return (uint16_t)(((uint16_t)p[0] << 8U) | (uint16_t)p[1]);
}

static uint32_t read_be32(const uint8_t *p) {
    return ((uint32_t)p[0] << 24U) | ((uint32_t)p[1] << 16U) |
           ((uint32_t)p[2] << 8U) | (uint32_t)p[3];
}

static void write_be16(uint8_t *p, uint16_t v) {
    p[0] = (uint8_t)((v >> 8U) & 0xFFU);
    p[1] = (uint8_t)(v & 0xFFU);
}

static void write_be64(uint8_t *p, uint64_t v) {
    p[0] = (uint8_t)((v >> 56U) & 0xFFU);
    p[1] = (uint8_t)((v >> 48U) & 0xFFU);
    p[2] = (uint8_t)((v >> 40U) & 0xFFU);
    p[3] = (uint8_t)((v >> 32U) & 0xFFU);
    p[4] = (uint8_t)((v >> 24U) & 0xFFU);
    p[5] = (uint8_t)((v >> 16U) & 0xFFU);
    p[6] = (uint8_t)((v >> 8U) & 0xFFU);
    p[7] = (uint8_t)(v & 0xFFU);
}

static int is_valid_execution_id_bytes(const uint8_t *buf, size_t len) {
    size_t i;
    if (buf == NULL || len < PX_C_ABI_MIN_EXECUTION_ID_LEN ||
        len > PX_C_ABI_MAX_EXECUTION_ID_LEN) {
        return 0;
    }
    for (i = 0U; i < len; ++i) {
        if (buf[i] < 0x21U || buf[i] > 0x7EU) {
            return 0;
        }
    }
    return 1;
}

static uint64_t fnv1a_update(uint64_t state, const uint8_t *data, size_t len) {
    size_t i;
    for (i = 0U; i < len; ++i) {
        state ^= (uint64_t)data[i];
        state *= 1099511628211ULL;
    }
    return state;
}

static uint64_t fnv1a_update_be16(uint64_t state, uint16_t v) {
    uint8_t tmp[2];
    write_be16(tmp, v);
    return fnv1a_update(state, tmp, sizeof(tmp));
}

static uint64_t fnv1a_update_be32(uint64_t state, uint32_t v) {
    uint8_t tmp[4];
    tmp[0] = (uint8_t)((v >> 24U) & 0xFFU);
    tmp[1] = (uint8_t)((v >> 16U) & 0xFFU);
    tmp[2] = (uint8_t)((v >> 8U) & 0xFFU);
    tmp[3] = (uint8_t)(v & 0xFFU);
    return fnv1a_update(state, tmp, sizeof(tmp));
}

px_c_abi_status_t px_c_abi_decode_request(
    const uint8_t *in_buf,
    size_t in_len,
    px_c_abi_request_t *out_req
) {
    uint16_t abi_version;
    uint16_t condition_code;
    uint16_t exec_id_len;
    uint16_t reserved;
    uint32_t payload_len;
    size_t expected_payload_len;
    size_t expected_total_len;
    const uint8_t *metrics_ptr;
    const uint8_t *exec_id_ptr;

    if (in_buf == NULL || out_req == NULL) {
        return PX_C_ERR_NULL_POINTER;
    }
    memset(out_req, 0, sizeof(*out_req));

    if (in_len < PX_C_ABI_REQ_HEADER_BYTES) {
        return PX_C_ERR_TRUNCATED_PAYLOAD;
    }

    if (in_buf[0] != PX_C_ABI_MAGIC_0 || in_buf[1] != PX_C_ABI_MAGIC_1 ||
        in_buf[2] != PX_C_ABI_MAGIC_2 || in_buf[3] != PX_C_ABI_MAGIC_3) {
        return PX_C_ERR_INVALID_MAGIC;
    }

    abi_version = read_be16(in_buf + 4U);
    if (abi_version != PX_C_ABI_WIRE_VERSION) {
        return PX_C_ERR_INVALID_ABI_VERSION;
    }

    condition_code = read_be16(in_buf + 6U);
    exec_id_len = read_be16(in_buf + 8U);
    reserved = read_be16(in_buf + 10U);
    payload_len = read_be32(in_buf + 12U);

    if (reserved != 0U) {
        return PX_C_ERR_INVALID_RESERVED;
    }

    if ((size_t)exec_id_len < PX_C_ABI_MIN_EXECUTION_ID_LEN ||
        (size_t)exec_id_len > PX_C_ABI_MAX_EXECUTION_ID_LEN) {
        return PX_C_ERR_INVALID_EXECUTION_ID;
    }

    expected_payload_len = PX_C_ABI_REQ_METRICS_BYTES + (size_t)exec_id_len;
    if ((size_t)payload_len != expected_payload_len) {
        return PX_C_ERR_LENGTH_MISMATCH;
    }

    expected_total_len = PX_C_ABI_REQ_HEADER_BYTES + expected_payload_len;
    if (in_len < expected_total_len) {
        return PX_C_ERR_TRUNCATED_PAYLOAD;
    }
    if (in_len > expected_total_len) {
        return PX_C_ERR_LENGTH_MISMATCH;
    }

    metrics_ptr = in_buf + PX_C_ABI_REQ_HEADER_BYTES;
    exec_id_ptr = metrics_ptr + PX_C_ABI_REQ_METRICS_BYTES;

    if (!is_valid_execution_id_bytes(exec_id_ptr, (size_t)exec_id_len)) {
        return PX_C_ERR_INVALID_EXECUTION_ID;
    }

    out_req->abi_version = abi_version;
    out_req->condition_code = condition_code;
    out_req->execution_id_len = exec_id_len;
    out_req->seed = read_be32(metrics_ptr + 0U);
    out_req->budget_b = read_be32(metrics_ptr + 4U);
    out_req->budget_allocated = read_be32(metrics_ptr + 8U);
    out_req->budget_spent = read_be32(metrics_ptr + 12U);
    out_req->coordination_calls = read_be32(metrics_ptr + 16U);
    out_req->execution_calls = read_be32(metrics_ptr + 20U);
    out_req->score_bps = read_be32(metrics_ptr + 24U);
    out_req->messages_attempted = read_be32(metrics_ptr + 28U);
    out_req->messages_delivered = read_be32(metrics_ptr + 32U);
    out_req->messages_dropped = read_be32(metrics_ptr + 36U);
    out_req->delivery_rate_bps = read_be32(metrics_ptr + 40U);
    memcpy(out_req->execution_id, exec_id_ptr, (size_t)exec_id_len);

    return PX_C_STATUS_OK;
}

px_c_abi_status_t px_c_abi_validate_request(const px_c_abi_request_t *req) {
    uint64_t total_calls;
    uint64_t total_msgs;
    uint64_t expected_delivery_bps;

    if (req == NULL) {
        return PX_C_ERR_NULL_POINTER;
    }

    if (req->abi_version != PX_C_ABI_WIRE_VERSION) {
        return PX_C_ERR_INVALID_ABI_VERSION;
    }

    if (req->condition_code != PX_C_COND_INDIVIDUAL &&
        req->condition_code != PX_C_COND_COLLECTIVE &&
        req->condition_code != PX_C_COND_COLLECTIVE_DEGRADED) {
        return PX_C_ERR_FIELD_OUT_OF_RANGE;
    }

    if (!is_valid_execution_id_bytes(req->execution_id, (size_t)req->execution_id_len)) {
        return PX_C_ERR_INVALID_EXECUTION_ID;
    }

    if (req->budget_b < PX_C_ABI_MIN_BUDGET_B) {
        return PX_C_ERR_FIELD_OUT_OF_RANGE;
    }

    total_calls = (uint64_t)req->coordination_calls + (uint64_t)req->execution_calls;
    if (req->budget_allocated != req->budget_b ||
        req->budget_spent != req->budget_b ||
        total_calls != (uint64_t)req->budget_b) {
        return PX_C_ERR_BUDGET_INVARIANT;
    }

    if (req->score_bps > PX_C_ABI_BPS_SCALE ||
        req->delivery_rate_bps > PX_C_ABI_BPS_SCALE) {
        return PX_C_ERR_FIELD_OUT_OF_RANGE;
    }

    total_msgs = (uint64_t)req->messages_delivered + (uint64_t)req->messages_dropped;
    if (total_msgs > (uint64_t)req->messages_attempted) {
        return PX_C_ERR_FIELD_OUT_OF_RANGE;
    }

    if (req->messages_attempted == 0U) {
        if (req->delivery_rate_bps != 0U) {
            return PX_C_ERR_FIELD_OUT_OF_RANGE;
        }
    } else {
        expected_delivery_bps =
            ((uint64_t)req->messages_delivered * (uint64_t)PX_C_ABI_BPS_SCALE) /
            (uint64_t)req->messages_attempted;
        if ((uint64_t)req->delivery_rate_bps != expected_delivery_bps) {
            return PX_C_ERR_FIELD_OUT_OF_RANGE;
        }
    }

    if (req->condition_code == PX_C_COND_INDIVIDUAL) {
        if (req->coordination_calls != 0U || req->messages_attempted != 0U) {
            return PX_C_ERR_FIELD_OUT_OF_RANGE;
        }
    }

    return PX_C_STATUS_OK;
}

uint64_t px_c_abi_compute_boundary_tag(const px_c_abi_request_t *req) {
    static const uint8_t domain[] = "ARKHE:AACA:PX_C_001:BOUNDARY_TAG:v1";
    uint64_t state = 14695981039346656037ULL;

    if (req == NULL || req->execution_id_len > PX_C_ABI_MAX_EXECUTION_ID_LEN) {
        return 0ULL;
    }

    state = fnv1a_update(state, domain, sizeof(domain));
    state = fnv1a_update_be16(state, req->abi_version);
    state = fnv1a_update_be16(state, req->condition_code);
    state = fnv1a_update_be16(state, req->execution_id_len);
    state = fnv1a_update_be32(state, req->seed);
    state = fnv1a_update_be32(state, req->budget_b);
    state = fnv1a_update_be32(state, req->budget_allocated);
    state = fnv1a_update_be32(state, req->budget_spent);
    state = fnv1a_update_be32(state, req->coordination_calls);
    state = fnv1a_update_be32(state, req->execution_calls);
    state = fnv1a_update_be32(state, req->score_bps);
    state = fnv1a_update_be32(state, req->messages_attempted);
    state = fnv1a_update_be32(state, req->messages_delivered);
    state = fnv1a_update_be32(state, req->messages_dropped);
    state = fnv1a_update_be32(state, req->delivery_rate_bps);
    state = fnv1a_update(state, req->execution_id, (size_t)req->execution_id_len);
    return state;
}

px_c_abi_status_t px_c_abi_encode_response(
    const px_c_abi_response_t *resp,
    uint8_t *out_buf,
    size_t out_cap,
    size_t *out_written
) {
    size_t needed;

    if (resp == NULL || out_buf == NULL || out_written == NULL) {
        return PX_C_ERR_NULL_POINTER;
    }
    *out_written = 0U;

    if ((size_t)resp->execution_id_len > PX_C_ABI_MAX_EXECUTION_ID_LEN) {
        return PX_C_ERR_INVALID_EXECUTION_ID;
    }

    needed = PX_C_ABI_RESP_HEADER_BYTES + (size_t)resp->execution_id_len;
    if (out_cap < needed) {
        return PX_C_ERR_OUTPUT_TOO_SMALL;
    }

    out_buf[0] = PX_C_ABI_MAGIC_0;
    out_buf[1] = PX_C_ABI_MAGIC_1;
    out_buf[2] = PX_C_ABI_MAGIC_2;
    out_buf[3] = PX_C_ABI_MAGIC_3;
    write_be16(out_buf + 4U, resp->abi_version);
    write_be16(out_buf + 6U, resp->status_code);
    write_be16(out_buf + 8U, resp->execution_id_len);
    write_be16(out_buf + 10U, 0U);
    write_be64(out_buf + 12U, resp->boundary_tag);

    if (resp->execution_id_len > 0U) {
        memcpy(out_buf + PX_C_ABI_RESP_HEADER_BYTES, resp->execution_id, (size_t)resp->execution_id_len);
    }

    *out_written = needed;
    return PX_C_STATUS_OK;
}

px_c_abi_status_t px_c_abi_process_frame(
    const uint8_t *in_buf,
    size_t in_len,
    uint8_t *out_buf,
    size_t out_cap,
    size_t *out_written
) {
    px_c_abi_request_t req;
    px_c_abi_response_t resp;
    px_c_abi_status_t st;
    px_c_abi_status_t enc_st;

    if (in_buf == NULL || out_buf == NULL || out_written == NULL) {
        return PX_C_ERR_NULL_POINTER;
    }
    *out_written = 0U;

    if (out_cap < PX_C_ABI_RESP_HEADER_BYTES) {
        return PX_C_ERR_OUTPUT_TOO_SMALL;
    }

    memset(&resp, 0, sizeof(resp));
    resp.abi_version = PX_C_ABI_WIRE_VERSION;

    st = px_c_abi_decode_request(in_buf, in_len, &req);
    if (st == PX_C_STATUS_OK) {
        st = px_c_abi_validate_request(&req);
    }

    if (st != PX_C_STATUS_OK) {
        resp.status_code = (uint16_t)st;
        resp.execution_id_len = 0U;
        resp.boundary_tag = 0ULL;
        enc_st = px_c_abi_encode_response(&resp, out_buf, out_cap, out_written);
        return (enc_st == PX_C_STATUS_OK) ? st : enc_st;
    }

    resp.status_code = (uint16_t)PX_C_STATUS_OK;
    resp.execution_id_len = req.execution_id_len;
    resp.boundary_tag = px_c_abi_compute_boundary_tag(&req);
    memcpy(resp.execution_id, req.execution_id, (size_t)req.execution_id_len);

    enc_st = px_c_abi_encode_response(&resp, out_buf, out_cap, out_written);
    return enc_st;
}

const char *px_c_abi_status_name(px_c_abi_status_t status) {
    switch (status) {
        case PX_C_STATUS_OK:
            return "PX_C_STATUS_OK";
        case PX_C_ERR_NULL_POINTER:
            return "PX_C_ERR_NULL_POINTER";
        case PX_C_ERR_TRUNCATED_PAYLOAD:
            return "PX_C_ERR_TRUNCATED_PAYLOAD";
        case PX_C_ERR_INVALID_MAGIC:
            return "PX_C_ERR_INVALID_MAGIC";
        case PX_C_ERR_INVALID_ABI_VERSION:
            return "PX_C_ERR_INVALID_ABI_VERSION";
        case PX_C_ERR_INVALID_RESERVED:
            return "PX_C_ERR_INVALID_RESERVED";
        case PX_C_ERR_LENGTH_MISMATCH:
            return "PX_C_ERR_LENGTH_MISMATCH";
        case PX_C_ERR_INVALID_EXECUTION_ID:
            return "PX_C_ERR_INVALID_EXECUTION_ID";
        case PX_C_ERR_FIELD_OUT_OF_RANGE:
            return "PX_C_ERR_FIELD_OUT_OF_RANGE";
        case PX_C_ERR_BUDGET_INVARIANT:
            return "PX_C_ERR_BUDGET_INVARIANT";
        case PX_C_ERR_OUTPUT_TOO_SMALL:
            return "PX_C_ERR_OUTPUT_TOO_SMALL";
        default:
            return "PX_C_ERR_UNKNOWN";
    }
}

#ifndef PX_C_ABI_LIBRARY_ONLY
static int run_abi_guard_selftest(void) {
    uint8_t dummy[8] = {0};
    uint8_t out_buf[PX_C_ABI_MAX_RESP_FRAME_BYTES];
    px_c_abi_request_t req;
    px_c_abi_response_t resp;
    size_t written = 0U;

    memset(&req, 0, sizeof(req));
    memset(&resp, 0, sizeof(resp));

    if (px_c_abi_decode_request(NULL, sizeof(dummy), &req) != PX_C_ERR_NULL_POINTER) {
        return 1;
    }
    if (px_c_abi_decode_request(dummy, sizeof(dummy), NULL) != PX_C_ERR_NULL_POINTER) {
        return 2;
    }
    if (px_c_abi_validate_request(NULL) != PX_C_ERR_NULL_POINTER) {
        return 3;
    }
    if (px_c_abi_encode_response(NULL, out_buf, sizeof(out_buf), &written) != PX_C_ERR_NULL_POINTER) {
        return 4;
    }
    if (px_c_abi_encode_response(&resp, NULL, sizeof(out_buf), &written) != PX_C_ERR_NULL_POINTER) {
        return 5;
    }
    if (px_c_abi_encode_response(&resp, out_buf, sizeof(out_buf), NULL) != PX_C_ERR_NULL_POINTER) {
        return 6;
    }
    if (px_c_abi_process_frame(NULL, sizeof(dummy), out_buf, sizeof(out_buf), &written) !=
        PX_C_ERR_NULL_POINTER) {
        return 7;
    }
    if (px_c_abi_process_frame(dummy, sizeof(dummy), NULL, sizeof(out_buf), &written) !=
        PX_C_ERR_NULL_POINTER) {
        return 8;
    }
    if (px_c_abi_process_frame(dummy, sizeof(dummy), out_buf, sizeof(out_buf), NULL) !=
        PX_C_ERR_NULL_POINTER) {
        return 9;
    }
    if (px_c_abi_process_frame(dummy, sizeof(dummy), out_buf, 4U, &written) !=
        PX_C_ERR_OUTPUT_TOO_SMALL) {
        return 10;
    }

    (void)fputs("PX_C_ABI_SELFTEST_OK\n", stdout);
    return 0;
}

int main(int argc, char **argv) {
    uint8_t in_buf[PX_C_ABI_MAX_REQ_FRAME_BYTES + 2U];
    uint8_t out_buf[PX_C_ABI_MAX_RESP_FRAME_BYTES];
    size_t in_len = 0U;
    size_t out_written = 0U;
    px_c_abi_status_t st;

    if (argc == 2 && strcmp(argv[1], "--selftest-abi-guards") == 0) {
        return run_abi_guard_selftest();
    }

    while (in_len < sizeof(in_buf)) {
        size_t chunk = fread(in_buf + in_len, 1U, sizeof(in_buf) - in_len, stdin);
        if (chunk == 0U) {
            break;
        }
        in_len += chunk;
    }

    st = px_c_abi_process_frame(in_buf, in_len, out_buf, sizeof(out_buf), &out_written);
    if (out_written > 0U) {
        (void)fwrite(out_buf, 1U, out_written, stdout);
        (void)fflush(stdout);
    }

    return (st == PX_C_STATUS_OK) ? 0 : (int)st;
}
#endif /* PX_C_ABI_LIBRARY_ONLY */
