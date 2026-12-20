use sadi_abin_afir_verifier::ecvrf::{generate_spot_check_indices, verify_ecvrf, EcvrfKeypair};
use std::hint::black_box;
use std::time::Instant;

fn main() {
    let kp = EcvrfKeypair::from_seed(&[1u8; 32]);
    let alpha = b"STH_hash:2026-12-20T00:00:00Z";
    let (beta, proof) = kp.prove(alpha).expect("prove");

    let prove_iters: u64 = 1_000;
    let t0 = Instant::now();
    for _ in 0..prove_iters {
        let res = kp.prove(black_box(alpha));
        let _ = black_box(res);
    }
    let dt0 = t0.elapsed();
    println!(
        "ecvrf_prove:       {} iters in {:?} ({:.3} ms/op, {:.0} ops/s)",
        prove_iters,
        dt0,
        dt0.as_secs_f64() * 1e3 / prove_iters as f64,
        prove_iters as f64 / dt0.as_secs_f64()
    );

    let verify_iters: u64 = 2_000;
    let t1 = Instant::now();
    for _ in 0..verify_iters {
        let res = verify_ecvrf(black_box(&kp.public_key), black_box(alpha), black_box(&proof));
        let _ = black_box(res);
    }
    let dt1 = t1.elapsed();
    println!(
        "ecvrf_verify:      {} iters in {:?} ({:.3} ms/op, {:.0} ops/s)",
        verify_iters,
        dt1,
        dt1.as_secs_f64() * 1e3 / verify_iters as f64,
        verify_iters as f64 / dt1.as_secs_f64()
    );

    let idx_iters: u64 = 20_000;
    let t2 = Instant::now();
    for _ in 0..idx_iters {
        let res = generate_spot_check_indices(black_box(&beta), 10, 1000);
        let _ = black_box(res);
    }
    let dt2 = t2.elapsed();
    println!(
        "spot_check_10/1k:  {} iters in {:?} ({:.3} us/op, {:.0} ops/s)",
        idx_iters,
        dt2,
        dt2.as_secs_f64() * 1e6 / idx_iters as f64,
        idx_iters as f64 / dt2.as_secs_f64()
    );
}
