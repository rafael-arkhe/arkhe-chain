#![cfg_attr(feature = "libfuzzer", no_main)]

#[cfg(feature = "libfuzzer")]
libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    arkhe_chain_fuzz::fuzz_p2p_binary_parsers(data);
});

#[cfg(not(feature = "libfuzzer"))]
fn main() {
    let executed = arkhe_chain_fuzz::run_smoke_suite(
        "p2p_binary_parsers",
        arkhe_chain_fuzz::fuzz_p2p_binary_parsers,
        &arkhe_chain_fuzz::p2p_corpus_seeds(),
    );
    println!("OK: p2p_binary_parsers smoke-run ({executed} entradas exercitadas)");
}
