//! Benchmark comparativo entre despacho autenticado síncrono (baseline) e worker assíncrono.
//!
//! Executar com:
//! `cargo bench --locked -p arkhe-kernel --features sqlite-broker --bench authenticated_dispatch_bench`

async fn benchmark_sync_baseline_vs_async_worker() {
    // Assinatura do runner definida no commit de contrato; implementação migrada no commit seguinte.
}

fn main() {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("falha ao inicializar runtime Tokio do benchmark");
    rt.block_on(benchmark_sync_baseline_vs_async_worker());
}
