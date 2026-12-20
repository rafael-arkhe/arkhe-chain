use sadi_abin_afir_verifier::zkp::{HitlDensityBoundProof, LegalBasisKnowledgeProof};
use std::hint::black_box;
use std::time::Instant;

fn main() {
    let lb_proof = LegalBasisKnowledgeProof::prove(b"Lei 9.883/1999 art. 4").unwrap();
    let hd_proof = HitlDensityBoundProof::prove(3, 5).unwrap();

    let iters: u64 = 1_000;
    let t0 = Instant::now();
    for _ in 0..iters {
        let p = LegalBasisKnowledgeProof::prove(black_box(b"Lei 9.883/1999 art. 4"));
        let _ = black_box(p);
    }
    let dt0 = t0.elapsed();
    println!(
        "zkp_06a_prove:     {} iters in {:?} ({:.3} ms/op, {:.0} ops/s)",
        iters,
        dt0,
        dt0.as_secs_f64() * 1e3 / iters as f64,
        iters as f64 / dt0.as_secs_f64()
    );

    let t1 = Instant::now();
    for _ in 0..iters {
        black_box(lb_proof.verify()).unwrap();
    }
    let dt1 = t1.elapsed();
    println!(
        "zkp_06a_verify:    {} iters in {:?} ({:.3} ms/op, {:.0} ops/s)",
        iters,
        dt1,
        dt1.as_secs_f64() * 1e3 / iters as f64,
        iters as f64 / dt1.as_secs_f64()
    );

    let hd_iters: u64 = 200;
    let t2 = Instant::now();
    for _ in 0..hd_iters {
        let p = HitlDensityBoundProof::prove(black_box(3), black_box(5));
        let _ = black_box(p);
    }
    let dt2 = t2.elapsed();
    println!(
        "zkp_16_prove:      {} iters in {:?} ({:.3} ms/op, {:.0} ops/s)",
        hd_iters,
        dt2,
        dt2.as_secs_f64() * 1e3 / hd_iters as f64,
        hd_iters as f64 / dt2.as_secs_f64()
    );

    let t3 = Instant::now();
    for _ in 0..hd_iters {
        black_box(hd_proof.verify()).unwrap();
    }
    let dt3 = t3.elapsed();
    println!(
        "zkp_16_verify:     {} iters in {:?} ({:.3} ms/op, {:.0} ops/s)",
        hd_iters,
        dt3,
        dt3.as_secs_f64() * 1e3 / hd_iters as f64,
        hd_iters as f64 / dt3.as_secs_f64()
    );
}
