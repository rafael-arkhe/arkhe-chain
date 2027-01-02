#[test]
fn rejects_malformed_pix_receipt_json_fail_closed() {
    let pub_hex = "00".repeat(32);
    let out = arkhe_pix_wasm::verify_receipt_json("{}", &pub_hex);
    let parsed: serde_json::Value =
        serde_json::from_str(&out).expect("deve retornar JSON estruturado de veredito");
    assert_ne!(parsed.get("valid").and_then(|v| v.as_bool()), Some(true));
}
