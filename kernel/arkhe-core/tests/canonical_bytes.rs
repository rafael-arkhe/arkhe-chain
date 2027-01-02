use arkhe_core::canonical::{
    encode_map_with_bytes, encode_value, from_strict_json_slice, StrictJsonError,
};
use serde::Deserialize;
use serde_json::{json, Map};

#[test]
fn typed_bytes_match_literal_cbor_and_maps_ignore_insertion_order() {
    // {"a": h'001718ff', "z": [0, 255]}: bytes and ordinary array coexist.
    let fields = json!({"z": [0, 255]});
    let encoded =
        encode_map_with_bytes(fields.as_object().unwrap(), &[("a", &[0, 23, 24, 255])]).unwrap();
    assert_eq!(
        encoded,
        [0xa2, 0x61, b'a', 0x44, 0, 23, 24, 255, 0x61, b'z', 0x82, 0, 0x18, 0xff]
    );
    let a = encode_map_with_bytes(&Map::new(), &[("z", b"last"), ("a", b"first")]).unwrap();
    let b = encode_map_with_bytes(&Map::new(), &[("a", b"first"), ("z", b"last")]).unwrap();
    assert_eq!(a, b);
    // The old generic encoder retains arrays, including identically named fields.
    assert_eq!(
        encode_value(&json!({"request_bytes": [0, 255]})),
        [
            vec![0xa1, 0x6d],
            b"request_bytes".to_vec(),
            vec![0x82, 0, 0x18, 0xff]
        ]
        .concat()
    );
}

#[test]
fn byte_string_length_headers_use_shortest_encoding() {
    for (size, header) in [
        (0, vec![0x40]),
        (23, vec![0x57]),
        (24, vec![0x58, 24]),
        (255, vec![0x58, 255]),
        (256, vec![0x59, 1, 0]),
        (65535, vec![0x59, 255, 255]),
        (65536, vec![0x5a, 0, 1, 0, 0]),
    ] {
        let payload = vec![0xff; size];
        let result = encode_map_with_bytes(&Map::new(), &[("b", &payload)]).unwrap();
        assert_eq!(&result[..3], &[0xa1, 0x61, b'b']);
        assert_eq!(&result[3..3 + header.len()], header.as_slice());
        assert_eq!(&result[3 + header.len()..], payload.as_slice());
    }
}

#[test]
fn duplicate_keys_cannot_create_ambiguous_cbor() {
    let fields = json!({"a": null});
    assert_eq!(
        encode_map_with_bytes(fields.as_object().unwrap(), &[("a", b"x")]),
        Err("duplicate canonical map key")
    );
    assert_eq!(
        encode_map_with_bytes(&Map::new(), &[("a", b"x"), ("a", b"y")]),
        Err("duplicate canonical map key")
    );
    assert_eq!(
        encode_map_with_bytes(fields.as_object().unwrap(), &[]).unwrap(),
        encode_value(&fields)
    );
}

#[derive(Debug, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct StrictPayload {
    id: String,
    count: u64,
}

#[test]
fn strict_json_accepts_valid_and_sibling_keys() {
    let input = br#"{"left":{"k":1},"right":{"k":2},"items":[{"id":1},{"id":2}]}"#;
    let parsed: serde_json::Value = from_strict_json_slice(input).expect("JSON válido");
    assert_eq!(parsed["left"]["k"], 1);
    assert_eq!(parsed["right"]["k"], 2);
    assert_eq!(parsed["items"][1]["id"], 2);

    let typed: StrictPayload =
        from_strict_json_slice(br#"{"id":"abc","count":42}"#).expect("payload tipado válido");
    assert_eq!(
        typed,
        StrictPayload {
            id: "abc".into(),
            count: 42
        }
    );
}

#[test]
fn strict_json_rejects_duplicate_keys_nfc_collisions_trailing_and_unknown_fields() {
    assert_eq!(
        from_strict_json_slice::<serde_json::Value>(br#"{"a":1,"a":2}"#),
        Err(StrictJsonError::DuplicateKey("a".to_string()))
    );

    assert_eq!(
        from_strict_json_slice::<serde_json::Value>(br#"{"outer":{"inner":1,"inner":2}}"#),
        Err(StrictJsonError::DuplicateKey("inner".to_string()))
    );

    assert_eq!(
        from_strict_json_slice::<serde_json::Value>(br#"{"items":[{"x":1},{"y":2,"y":3}]}"#),
        Err(StrictJsonError::DuplicateKey("y".to_string()))
    );

    assert_eq!(
        from_strict_json_slice::<serde_json::Value>(br#"{"a":1,"\u0061":2}"#),
        Err(StrictJsonError::DuplicateKey("a".to_string()))
    );

    let escaped_nfc_err =
        from_strict_json_slice::<serde_json::Value>(br#"{"caf\u00e9":1,"cafe\u0301":2}"#)
            .expect_err("colisão Unicode NFC/NFD escapada deve ser rejeitada");
    assert_eq!(
        escaped_nfc_err,
        StrictJsonError::NfcKeyCollision("caf\u{00e9}".to_string())
    );
    assert_eq!(
        escaped_nfc_err.to_string(),
        "colisão Unicode NFC rejeitada em modo estrito: caf\u{00e9}"
    );

    let utf8_nfc_collision = "{\"caf\u{00e9}\":1,\"cafe\u{0301}\":2}";
    assert_eq!(
        from_strict_json_slice::<serde_json::Value>(utf8_nfc_collision.as_bytes()),
        Err(StrictJsonError::NfcKeyCollision("caf\u{00e9}".to_string()))
    );

    let reversed_nfc_collision = "{\"cafe\u{0301}\":1,\"caf\u{00e9}\":2}";
    assert_eq!(
        from_strict_json_slice::<serde_json::Value>(reversed_nfc_collision.as_bytes()),
        Err(StrictJsonError::NfcKeyCollision("caf\u{00e9}".to_string()))
    );

    let nested_nfc_collision = "{\"outer\":{\"caf\u{00e9}\":1,\"cafe\u{0301}\":2}}";
    assert_eq!(
        from_strict_json_slice::<serde_json::Value>(nested_nfc_collision.as_bytes()),
        Err(StrictJsonError::NfcKeyCollision("caf\u{00e9}".to_string()))
    );

    // Chave idêntica repetida (mesmo fora de NFC) continua reportando DuplicateKey.
    let literal_nfd_dup = "{\"cafe\u{0301}\":1,\"cafe\u{0301}\":2}";
    assert_eq!(
        from_strict_json_slice::<serde_json::Value>(literal_nfd_dup.as_bytes()),
        Err(StrictJsonError::DuplicateKey("caf\u{00e9}".to_string()))
    );

    for non_finite in [
        br#"{"v":NaN}"#.as_slice(),
        br#"{"v":Infinity}"#.as_slice(),
        br#"{"v":-Infinity}"#.as_slice(),
        br#"{"v":+Infinity}"#.as_slice(),
    ] {
        assert!(
            matches!(
                from_strict_json_slice::<serde_json::Value>(non_finite),
                Err(StrictJsonError::InvalidJson(_))
            ),
            "valor não finito deve ser rejeitado por from_strict_json_slice: {:?}",
            std::str::from_utf8(non_finite)
        );
    }

    assert!(matches!(
        from_strict_json_slice::<serde_json::Value>(br#"{"a":1} {"b":2}"#),
        Err(StrictJsonError::InvalidJson(_))
    ));

    assert!(matches!(
        from_strict_json_slice::<serde_json::Value>(br#"{"a": "#),
        Err(StrictJsonError::InvalidJson(_))
    ));

    assert!(matches!(
        from_strict_json_slice::<StrictPayload>(br#"{"id":"abc","count":42,"extra":true}"#),
        Err(StrictJsonError::InvalidJson(_))
    ));
}
