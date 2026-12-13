use std::net::SocketAddr;
use std::sync::Arc;

use zkvm_prover::{
    groth16_selector, guest_image_id, pinned_guest_image_id, spawn_prover_server, BonsaiConfig,
    BonsaiProver, BoundedProverQueue, ProverBackend, ProverQueueConfig,
};

#[tokio::main]
async fn main() {
    tracing_subscriber::fmt()
        .with_env_filter(
            std::env::var("RUST_LOG").unwrap_or_else(|_| "info,zkvm_prover=info".into()),
        )
        .json()
        .init();

    let derived = guest_image_id();
    let pinned = pinned_guest_image_id();
    if derived != pinned {
        tracing::error!(
            derived = %hex::encode(derived),
            pinned = %hex::encode(pinned),
            "ELF arkhe-zkvm-guest diverge do image_id fixado"
        );
        std::process::exit(1);
    }

    let bind_addr: SocketAddr = std::env::var("ZKVM_PROVER_BIND_ADDR")
        .unwrap_or_else(|_| "127.0.0.1:9180".into())
        .parse()
        .expect("ZKVM_PROVER_BIND_ADDR deve ser um SocketAddr válido");

    let queue_capacity = std::env::var("ZKVM_PROVER_QUEUE_CAPACITY")
        .ok()
        .and_then(|v| v.parse::<usize>().ok())
        .unwrap_or(64);
    let max_concurrent_jobs = std::env::var("ZKVM_PROVER_MAX_CONCURRENCY")
        .ok()
        .and_then(|v| v.parse::<usize>().ok())
        .unwrap_or(2);

    let backend: Arc<dyn ProverBackend> = if std::env::var("BONSAI_API_URL").is_ok() {
        let cfg = BonsaiConfig::from_env().expect("configuração Bonsai inválida");
        tracing::info!(
            service = "zkvm-prover",
            backend = "bonsai",
            api_url = %cfg.api_url,
            "Inicializando provador remoto Bonsai (disable-dev-mode)"
        );
        Arc::new(BonsaiProver::new(cfg).expect("falha ao criar cliente Bonsai"))
    } else {
        #[cfg(feature = "local-prover")]
        {
            tracing::info!(
                service = "zkvm-prover",
                backend = "local-groth16",
                "Inicializando provador local RISC Zero Groth16 (disable-dev-mode)"
            );
            Arc::new(zkvm_prover::LocalGroth16Prover::default())
        }
        #[cfg(not(feature = "local-prover"))]
        {
            tracing::error!(
                service = "zkvm-prover",
                "BONSAI_API_URL ausente e feature local-prover desabilitada"
            );
            std::process::exit(1);
        }
    };

    let queue = BoundedProverQueue::spawn(
        backend,
        ProverQueueConfig {
            queue_capacity,
            max_concurrent_jobs,
        },
    );

    let (addr, handle) = spawn_prover_server(bind_addr, queue)
        .await
        .expect("falha ao iniciar servidor HTTP zkvm-prover");

    tracing::info!(
        service = "zkvm-prover",
        %addr,
        image_id = %hex::encode(derived),
        groth16_selector = %hex::encode(groth16_selector()),
        "Serviço zkvm-prover pronto"
    );

    let _ = handle.await;
}
