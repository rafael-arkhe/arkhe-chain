use arkhe_os_verify::attestation::dsse::DsseEnvelope;

#[test]
fn test_parse_valid_dsse_envelope() {
    let json_str = r#"{
        "payload": "SGVsbG8gV29ybGQ=",
        "payloadType": "application/vnd.in-toto+json",
        "signatures": [
            {
                "keyid": "key-1",
                "sig": "MEQCID30...=="
            }
        ]
    }"#;

    let env = DsseEnvelope::parse_json(json_str).expect("Valid DSSE envelope should parse");
    assert_eq!(env.payload_type, "application/vnd.in-toto+json");
    let payload_bytes = env
        .decoded_payload()
        .expect("Payload decoding should succeed");
    assert_eq!(payload_bytes, b"Hello World");
}
