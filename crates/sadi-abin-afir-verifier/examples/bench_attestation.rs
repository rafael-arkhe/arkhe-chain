use chrono::Utc;
use sadi_abin_afir_verifier::attestation::{LocalAttestor, RuntimeAttestor, TeeType};
use std::hint::black_box;
use std::time::Instant;

fn main() {
    let attestor = LocalAttestor::new(TeeType::AwsNitro);
    let model_digest = [0x42u8; 32];
    let report = attestor.attest(&model_digest).unwrap();
    let now = Utc::now();

    let iters: u64 = 50_000;
    let t0 = Instant::now();
    for _ in 0..iters {
        let r = attestor.attest(black_box(&model_digest));
        let _ = black_box(r);
    }
    let dt0 = t0.elapsed();
    println!(
        "attest (local):      {} iters in {:?} ({:.3} us/op, {:.0} ops/s)",
        iters,
        dt0,
        dt0.as_secs_f64() * 1e6 / iters as f64,
        iters as f64 / dt0.as_secs_f64()
    );

    let t1 = Instant::now();
    for _ in 0..iters {
        let v = attestor.verify(black_box(&report), black_box(&model_digest), now);
        black_box(v).unwrap();
    }
    let dt1 = t1.elapsed();
    println!(
        "verify_attestation:  {} iters in {:?} ({:.3} us/op, {:.0} ops/s)",
        iters,
        dt1,
        dt1.as_secs_f64() * 1e6 / iters as f64,
        iters as f64 / dt1.as_secs_f64()
    );
}
