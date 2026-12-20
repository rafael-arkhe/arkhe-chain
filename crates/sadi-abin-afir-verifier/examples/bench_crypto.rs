use ml_dsa::{Generate, Keypair, MlDsa65, Signer, SigningKey};
use sadi_abin_afir_verifier::crypto::verify_ml_dsa_65;
use std::hint::black_box;
use std::time::Instant;

fn main() {
    let sk = SigningKey::<MlDsa65>::generate();
    let vk = sk.verifying_key();
    let message = vec![0x42u8; 512]; // payload realista ~512 bytes

    let t_sign = Instant::now();
    let sign_iters: u64 = 200;
    let mut last_sig = sk.sign(&message);
    for _ in 1..sign_iters {
        last_sig = black_box(sk.sign(black_box(&message)));
    }
    let dt_sign = t_sign.elapsed();
    println!(
        "ml_dsa_65_sign:   {} iters in {:?} ({:.3} ms/op, {:.1} ops/s)",
        sign_iters,
        dt_sign,
        dt_sign.as_secs_f64() * 1e3 / sign_iters as f64,
        sign_iters as f64 / dt_sign.as_secs_f64()
    );

    let sig_hex = hex::encode(last_sig.encode());
    let pk_hex = hex::encode(vk.encode());

    let verify_iters: u64 = 500;
    let t_ver = Instant::now();
    for _ in 0..verify_iters {
        let res = verify_ml_dsa_65(black_box(&message), black_box(&sig_hex), black_box(&pk_hex));
        black_box(res).expect("valid signature");
    }
    let dt_ver = t_ver.elapsed();
    println!(
        "ml_dsa_65_verify: {} iters in {:?} ({:.3} ms/op, {:.1} ops/s)",
        verify_iters,
        dt_ver,
        dt_ver.as_secs_f64() * 1e3 / verify_iters as f64,
        verify_iters as f64 / dt_ver.as_secs_f64()
    );
}
