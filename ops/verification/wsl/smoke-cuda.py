#!/usr/bin/env python3
"""
Probe do driver CUDA em ambiente WSL2.
Carrega a biblioteca do driver CUDA, compila o kernel PTX inline,
executa uma camada densa ReLU e compara com a referência CPU.
"""

import ctypes as c
import json
import math
import sys

PTX = b"""
.version 7.0
.target sm_50
.address_size 64

.visible .entry dense_relu(
    .param .u64 in_ptr,
    .param .u64 out_ptr
)
{
    .reg .b64 %in, %out, %in_addr, %out_addr;
    .reg .b32 %tid, %offset;
    .reg .f32 %sum, %val, %weight;
    .reg .pred %p;

    ld.param.u64 %in, [in_ptr];
    ld.param.u64 %out, [out_ptr];
    mov.u32 %tid, %tid.x;

    // weights: 3 outputs, 2 inputs + bias each
    // x = [1.5, -2.0]
    // w0 = [0.5, 1.0], b0 = 0.5 -> sum = 1.5*0.5 + (-2.0)*1.0 + 0.5 = -0.75 -> relu = 0.0
    // w1 = [2.0, 0.5], b1 = 1.0 -> sum = 1.5*2.0 + (-2.0)*0.5 + 1.0 = 3.0 -> relu = 3.0
    // w2 = [-1.0, 1.5], b2 = 2.0 -> sum = 1.5*(-1.0) + (-2.0)*1.5 + 2.0 = -2.5 -> relu = 0.0

    setp.eq.s32 %p, %tid, 0;
    @%p bra ROW0;
    setp.eq.s32 %p, %tid, 1;
    @%p bra ROW1;
    setp.eq.s32 %p, %tid, 2;
    @%p bra ROW2;
    bra DONE;

ROW0:
    ld.global.f32 %val, [%in];
    mul.f32 %sum, %val, 0f3f000000; // 0.5
    ld.global.f32 %val, [%in+4];
    fma.rn.f32 %sum, %val, 0f3f800000, %sum; // 1.0
    add.f32 %sum, %sum, 0f3f000000; // bias 0.5
    bra ACT;

ROW1:
    ld.global.f32 %val, [%in];
    mul.f32 %sum, %val, 0f40000000; // 2.0
    ld.global.f32 %val, [%in+4];
    fma.rn.f32 %sum, %val, 0f3f000000, %sum; // 0.5
    add.f32 %sum, %sum, 0f3f800000; // bias 1.0
    bra ACT;

ROW2:
    ld.global.f32 %val, [%in];
    mul.f32 %sum, %val, 0fbf800000; // -1.0
    ld.global.f32 %val, [%in+4];
    fma.rn.f32 %sum, %val, 0f3fc00000, %sum; // 1.5
    add.f32 %sum, %sum, 0f40000000; // bias 2.0
    bra ACT;

ACT:
    max.f32 %sum, %sum, 0f00000000;
    mul.wide.u32 %offset, %tid, 4;
    add.u64 %out_addr, %out, %offset;
    st.global.f32 [%out_addr], %sum;

DONE:
    ret;
}
\0"""


def main():
    libcuda_candidates = [
        "libcuda.so.1",
        "libcuda.so",
        "/usr/lib/wsl/lib/libcuda.so.1",
        "/usr/lib/wsl/lib/libcuda.so",
    ]
    cuda = None
    for name in libcuda_candidates:
        try:
            cuda = c.CDLL(name)
            break
        except OSError:
            continue

    if cuda is None:
        print(json.dumps({
            "status": "SKIP",
            "message": "libcuda.so not found on system. WSL2 CUDA driver required."
        }))
        sys.exit(0)

    def call(name, *args):
        fn = getattr(cuda, name)
        res = fn(*args)
        if res != 0:
            raise RuntimeError(f"CUDA call {name} failed with status code {res}")

    # Referência CPU
    x = [1.5, -2.0]
    rows = [
        {"weights": [0.5, 1.0], "bias": 0.5},
        {"weights": [2.0, 0.5], "bias": 1.0},
        {"weights": [-1.0, 1.5], "bias": 2.0},
    ]
    expected = [
        max(0.0, sum(a * b for a, b in zip(x, r["weights"])) + r["bias"])
        for r in rows
    ]

    device = c.c_int()
    version = c.c_int()
    dev_name = (c.c_char * 256)()

    inputs = (c.c_float * len(x))(*x)
    output = (c.c_float * len(rows))()

    context, module, kernel = c.c_void_p(), c.c_void_p(), c.c_void_p()
    src, dst = c.c_uint64(), c.c_uint64()

    call("cuInit", 0)
    call("cuDeviceGet", c.byref(device), 0)
    call("cuDriverGetVersion", c.byref(version))
    call("cuDeviceGetName", dev_name, len(dev_name), device)
    call("cuCtxCreate_v2", c.byref(context), 0, device)
    try:
        call("cuModuleLoadData", c.byref(module), c.c_char_p(PTX))
        call("cuModuleGetFunction", c.byref(kernel), module, b"dense_relu")
        call("cuMemAlloc_v2", c.byref(src), c.c_size_t(c.sizeof(inputs)))
        call("cuMemAlloc_v2", c.byref(dst), c.c_size_t(c.sizeof(output)))
        call("cuMemcpyHtoD_v2", src, inputs, c.c_size_t(c.sizeof(inputs)))
        params = (c.c_void_p * 2)(c.addressof(src), c.addressof(dst))
        call("cuLaunchKernel", kernel, 1, 1, 1, len(rows), 1, 1, 0, None, params, None)
        call("cuCtxSynchronize")
        call("cuMemcpyDtoH_v2", output, dst, c.c_size_t(c.sizeof(output)))
    finally:
        call("cuCtxDestroy_v2", context)

    actual = list(output)
    if not all(math.isclose(a, b, abs_tol=1e-6) for a, b in zip(actual, expected)):
        raise RuntimeError(f"CUDA result differs from the CPU reference: {actual} vs {expected}")
    print(json.dumps({
        "status": "PASS",
        "backend": "wsl2-cuda-driver",
        "gpu": dev_name.value.decode(),
        "cuda_driver_api": version.value,
        "kernel": "dense_relu",
        "input": x,
        "weights_and_bias": rows,
        "output": actual,
        "cpu_reference": expected,
    }))


if __name__ == "__main__":
    main()
