#![cfg_attr(feature = "libfuzzer", no_main)]

#[cfg(feature = "libfuzzer")]
libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    arkhe_chain_fuzz::fuzz_ffi_rt_frame_shm(data);
});

#[cfg(not(feature = "libfuzzer"))]
fn main() {
    let executed = arkhe_chain_fuzz::run_smoke_suite(
        "ffi_rt_frame_shm",
        arkhe_chain_fuzz::fuzz_ffi_rt_frame_shm,
        &arkhe_chain_fuzz::ffi_rt_frame_shm_corpus_seeds(),
    );
    println!("OK: ffi_rt_frame_shm smoke-run ({executed} entradas exercitadas)");
}
