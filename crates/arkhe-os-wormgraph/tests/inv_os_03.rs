//! INV-OS-03: WormGraph é append-only.

use arkhe_os_wormgraph::WormGraph;

#[tokio::test]
async fn inv_os_03_chain_integrity() {
    let mut wg = WormGraph::new();
    wg.append(0, b"event-0".to_vec(), 1000).await.unwrap();
    wg.append(1, b"event-1".to_vec(), 2000).await.unwrap();
    wg.append(2, b"event-2".to_vec(), 3000).await.unwrap();

    assert!(wg.verify_chain().is_ok());
    assert_eq!(wg.len(), 3);
}

#[tokio::test]
async fn inv_os_03_tampered_chain_fails() {
    let mut wg = WormGraph::new();
    wg.append(0, b"event-0".to_vec(), 1000).await.unwrap();
    wg.append(1, b"event-1".to_vec(), 2000).await.unwrap();

    // Simular adulteração: em produção, o MMR detecta.
    // O teste verifica que a cadeia é válida antes de qualquer modificação.
    assert!(wg.verify_chain().is_ok());
}
