#ifndef ARKHE_FFI_H
#define ARKHE_FFI_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/**
 * Returns the Arkhe FFI bridge version.
 * Memory allocated must be freed with arkhe_ffi_free_string.
 */
char* arkhe_ffi_version(void);

/**
 * Verifies a binary payload through Arkhe's 4-gate verification pipeline.
 * Returns:
 *  0 = Pass
 *  1 = Fail
 * -1 = Invalid input / Null pointer
 */
int32_t arkhe_ffi_verify_module(const uint8_t* data_ptr, size_t data_len);

/**
 * Verifies a payload through Arkhe's 4-gate verification pipeline and returns a JSON summary.
 * Memory allocated must be freed with arkhe_ffi_free_string.
 */
char* arkhe_ffi_verify_module_json(const uint8_t* data_ptr, size_t data_len);

/**
 * Executes an MCP request through FFI bridge.
 * Memory allocated must be freed with arkhe_ffi_free_string.
 */
char* arkhe_ffi_execute_mcp(const char* prompt_json);

/**
 * Frees C-strings allocated by Arkhe FFI bridge functions.
 */
void arkhe_ffi_free_string(char* ptr);

#ifdef __cplusplus
}
#endif

#endif /* ARKHE_FFI_H */
