use sadi_abin_afir_verifier::keystore::{KeyStore, LocalKeyStore};
use std::hint::black_box;
use std::time::Instant;

fn main() {
    let ks = LocalKeyStore::new();
    let plaintext = vec![0x5Au8; 512];

    let gen_iters: u64 = 10_000;
    let t0 = Instant::now();
    let mut last_dek = ks.generate_dek("titular_001", "DEFESA_EXTERNA").unwrap();
    for _ in 1..gen_iters {
        last_dek = black_box(ks.generate_dek("titular_001", "DEFESA_EXTERNA").unwrap());
    }
    let dt0 = t0.elapsed();
    println!(
        "generate_dek:      {} iters in {:?} ({:.3} us/op, {:.0} ops/s)",
        gen_iters,
        dt0,
        dt0.as_secs_f64() * 1e6 / gen_iters as f64,
        gen_iters as f64 / dt0.as_secs_f64()
    );

    let enc_iters: u64 = 20_000;
    let t1 = Instant::now();
    for _ in 0..enc_iters {
        let ct = ks.encrypt(black_box(&last_dek), black_box(&plaintext)).unwrap();
        let pt = ks.decrypt(black_box(&last_dek), black_box(&ct)).unwrap();
        let _ = black_box(pt);
    }
    let dt1 = t1.elapsed();
    println!(
        "enc_dec_roundtrip: {} iters in {:?} ({:.3} us/op, {:.0} ops/s)",
        enc_iters,
        dt1,
        dt1.as_secs_f64() * 1e6 / enc_iters as f64,
        enc_iters as f64 / dt1.as_secs_f64()
    );

    let shred_iters: u64 = 10_000;
    let ks2 = LocalKeyStore::new();
    let t2 = Instant::now();
    for _ in 0..shred_iters {
        let d = ks2.generate_dek("titular_001", "DEFESA_EXTERNA").unwrap();
        let r = ks2.shred_dek(black_box(&d)).unwrap();
        let _ = black_box(r);
    }
    let dt2 = t2.elapsed();
    println!(
        "gen_plus_shred:    {} iters in {:?} ({:.3} us/op, {:.0} ops/s)",
        shred_iters,
        dt2,
        dt2.as_secs_f64() * 1e6 / shred_iters as f64,
        shred_iters as f64 / dt2.as_secs_f64()
    );
}
