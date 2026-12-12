use arkhe_os_verify::trust::pem::{parse_pem, PemType};

#[test]
fn test_parse_valid_pem_certificate() {
    let sample_pem = "-----BEGIN CERTIFICATE-----\n\
MIIBvTCCAWagAwIBAgIUYTExMjM0NTY3ODkwMTIzNDU2NzgwDQYJKoZIhvcNAQEL\n\
BQAwETEPMA0GA1UEAwwGQXJraGUwHhcNMjQwMTAxMDAwMDAwWhcNMzQwMTAxMDAw\n\
MDAwWjARMREwDwYDVQQDDAhBY2NlcHQwMQwwCgYDVQQKDANPcmcwITANBgkqhkiG\n\
9w0BAQEFAAOCAQ8AMIIBCgKCAQEAu\n\
-----END CERTIFICATE-----\n";

    let blocks = parse_pem(sample_pem).expect("PEM parsing failed for valid cert");
    assert_eq!(blocks.len(), 1);
    assert_eq!(blocks[0].block_type, PemType::Certificate);
    assert!(!blocks[0].contents.is_empty());
}
