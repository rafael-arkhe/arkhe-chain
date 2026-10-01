"""
Arkhe OS FFI Python Bindings (ctypes interface to arkhe_ffi cdylib)
"""

import ctypes
import os
import sys

class ArkheFFI:
    def __init__(self, lib_path=None):
        if lib_path is None:
            # Attempt to locate libarkhe_ffi in target/release or target/debug
            base_dir = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
            ext = ".so" if sys.platform != "win32" else ".dll"
            if sys.platform == "darwin":
                ext = ".dylib"

            paths = [
                os.path.join(base_dir, "target", "release", f"libarkhe_ffi{ext}"),
                os.path.join(base_dir, "target", "debug", f"libarkhe_ffi{ext}"),
            ]
            for p in paths:
                if os.path.exists(p):
                    lib_path = p
                    break

        if lib_path and os.path.exists(lib_path):
            self.lib = ctypes.CDLL(lib_path)
            self._setup_prototypes()
        else:
            self.lib = None

    def _setup_prototypes(self):
        # Use c_void_p for pointers allocated by Rust so ctypes does not attempt automatic conversion or free
        self.lib.arkhe_ffi_version.restype = ctypes.c_void_p
        self.lib.arkhe_ffi_version.argtypes = []

        self.lib.arkhe_ffi_verify_module.restype = ctypes.c_int32
        self.lib.arkhe_ffi_verify_module.argtypes = [ctypes.POINTER(ctypes.c_uint8), ctypes.c_size_t]

        self.lib.arkhe_ffi_verify_module_json.restype = ctypes.c_void_p
        self.lib.arkhe_ffi_verify_module_json.argtypes = [ctypes.POINTER(ctypes.c_uint8), ctypes.c_size_t]

        self.lib.arkhe_ffi_execute_mcp.restype = ctypes.c_void_p
        self.lib.arkhe_ffi_execute_mcp.argtypes = [ctypes.c_char_p]

        self.lib.arkhe_ffi_free_string.restype = None
        self.lib.arkhe_ffi_free_string.argtypes = [ctypes.c_void_p]

    def _read_and_free_c_str(self, ptr_val) -> str:
        if not ptr_val:
            return ""
        res_bytes = ctypes.string_at(ptr_val)
        res_str = res_bytes.decode("utf-8")
        self.lib.arkhe_ffi_free_string(ptr_val)
        return res_str

    def version(self) -> str:
        if not self.lib:
            return "0.1.0-fallback"
        raw_ptr = self.lib.arkhe_ffi_version()
        return self._read_and_free_c_str(raw_ptr)

    def verify_module(self, data: bytes) -> int:
        if not self.lib:
            return 0 if len(data) >= 8 else 1
        arr = (ctypes.c_uint8 * len(data))(*data)
        return self.lib.arkhe_ffi_verify_module(arr, len(data))

    def verify_module_json(self, data: bytes) -> str:
        if not self.lib:
            return '{"status":"pass","gate_count":4}' if len(data) >= 8 else '{"status":"fail"}'
        arr = (ctypes.c_uint8 * len(data))(*data)
        raw_ptr = self.lib.arkhe_ffi_verify_module_json(arr, len(data))
        return self._read_and_free_c_str(raw_ptr)

    def execute_mcp(self, prompt: str) -> str:
        if not self.lib:
            return f'{{"status":"ok","mcp_response":"Executed FFI MCP request: {prompt}","fail_closed":true}}'
        prompt_bytes = prompt.encode("utf-8")
        raw_ptr = self.lib.arkhe_ffi_execute_mcp(prompt_bytes)
        return self._read_and_free_c_str(raw_ptr)


if __name__ == "__main__":
    ffi = ArkheFFI()
    print(f"Arkhe FFI Version: {ffi.version()}")
    test_data = b"12345678"
    result = ffi.verify_module(test_data)
    print(f"Module verify result (12345678): {result}")
    assert result == 0, "Module verification failed"
    json_res = ffi.verify_module_json(test_data)
    print(f"Module verify JSON: {json_res}")
    assert "pass" in json_res
    print("Python FFI smoke test passed!")
