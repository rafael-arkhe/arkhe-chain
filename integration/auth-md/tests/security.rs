use arkhe_auth_md::{claims::PendingClaim, service::Service, token::*, Error};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD as B64, Engine};
use ed25519_dalek::{Signer, SigningKey};

fn fixture() -> (Issuer, Trust, Claims) {
    let issuer = Issuer::new(
        "https://provider.example".into(),
        "k1".into(),
        SigningKey::from_bytes(&[7; 32]),
    );
    let trust = Trust {
        issuer: "https://provider.example".into(),
        kid: "k1".into(),
        key: issuer.public_key(),
        audience: "https://auth.example".into(),
        client_id: "agent".into(),
        max_lifetime: 600,
        max_auth_age: 3600,
    };
    let claims = Claims {
        iss: trust.issuer.clone(),
        sub: "user-1".into(),
        aud: trust.audience.clone(),
        client_id: "agent".into(),
        jti: "nonce-1".into(),
        iat: 100,
        exp: 600,
        auth_time: 90,
        email: "user@example.com".into(),
        email_verified: true,
        scope: "community:join community:post".into(),
        registration_id: "provider-registration".into(),
    };
    (issuer, trust, claims)
}

#[test]
fn strict_signature_identity_time_scope_and_replay() {
    let (issuer, mut trust, mut c) = fixture();
    let jwt = issuer.sign(&c, ID_JAG).unwrap();
    let mut state = TokenState::default();
    assert!(verify_registration(&jwt, &trust, 101, &mut state).is_ok());
    assert!(matches!(
        verify_registration(&jwt, &trust, 101, &mut state),
        Err(Error::Replay)
    ));
    assert!(matches!(
        verify(&jwt, ACCESS, &trust, 101, &[], &mut state),
        Err(Error::Untrusted)
    ));
    assert!(matches!(
        verify(&jwt, ID_JAG, &trust, 600, &[], &mut state),
        Err(Error::Expired)
    ));
    assert!(matches!(
        verify(&jwt, ID_JAG, &trust, 101, &["admin"], &mut state),
        Err(Error::Scope)
    ));
    trust.audience = "https://attacker.example".into();
    assert!(matches!(
        verify(&jwt, ID_JAG, &trust, 101, &[], &mut state),
        Err(Error::Untrusted)
    ));
    trust.audience = c.aud.clone();
    trust.key = SigningKey::from_bytes(&[8; 32]).verifying_key();
    assert!(matches!(
        verify(&jwt, ID_JAG, &trust, 101, &[], &mut state),
        Err(Error::InvalidToken)
    ));
    trust.key = issuer.public_key();
    c.email_verified = false;
    assert!(matches!(
        verify(
            &issuer.sign(&c, ID_JAG).unwrap(),
            ID_JAG,
            &trust,
            101,
            &[],
            &mut state
        ),
        Err(Error::InvalidToken)
    ));
    c.email_verified = true;
    c.iat = 102;
    assert!(matches!(
        verify(
            &issuer.sign(&c, ID_JAG).unwrap(),
            ID_JAG,
            &trust,
            101,
            &[],
            &mut state
        ),
        Err(Error::Expired)
    ));
}

#[test]
fn registration_exchange_and_both_revocation_layers() {
    let (provider, trust, c) = fixture();
    let mut service = Service::new(
        "https://auth.example".into(),
        "https://orkut.example".into(),
        "service-key".into(),
        SigningKey::from_bytes(&[9; 32]),
    );
    let registration = service
        .register_provider(
            &provider.sign(&c, ID_JAG).unwrap(),
            &trust,
            101,
            &["community:join".into()],
        )
        .unwrap();
    let response = service
        .exchange(
            &registration.identity_assertion,
            "https://orkut.example",
            102,
        )
        .unwrap();
    let access_trust = service.access_trust();
    assert!(verify(
        &response.access_token,
        ACCESS,
        &access_trust,
        103,
        &["community:join"],
        service.token_state()
    )
    .is_ok());
    service.revoke_token(&response.access_token);
    assert!(matches!(
        verify(
            &response.access_token,
            ACCESS,
            &access_trust,
            103,
            &[],
            service.token_state()
        ),
        Err(Error::Revoked)
    ));
    // Revoking one bearer does not revoke the registration assertion.
    let second = service
        .exchange(
            &registration.identity_assertion,
            "https://orkut.example",
            104,
        )
        .unwrap();
    service.revoke_provider_subject(&c.iss, &c.sub);
    assert!(matches!(
        service.exchange(
            &registration.identity_assertion,
            "https://orkut.example",
            105
        ),
        Err(Error::Revoked)
    ));
    assert!(matches!(
        verify(
            &second.access_token,
            ACCESS,
            &access_trust,
            105,
            &[],
            service.token_state()
        ),
        Err(Error::Revoked)
    ));
}

#[test]
fn claim_requires_confirmation_expires_and_locks_after_five_attempts() {
    let (mut claim, code) = PendingClaim::new(100).unwrap();
    assert!(claim.take_subject(101).is_err());
    claim.confirm(&code, "authenticated-user", 101).unwrap();
    assert_eq!(claim.take_subject(102).unwrap(), "authenticated-user");
    assert!(claim.take_subject(103).is_err());
    let (mut expired, code) = PendingClaim::new(100).unwrap();
    assert!(expired.confirm(&code, "user", 700).is_err());
    let (mut locked, code) = PendingClaim::new(100).unwrap();
    for _ in 0..5 {
        assert!(locked.confirm("invalid", "user", 101).is_err());
    }
    assert!(locked.confirm(&code, "user", 102).is_err());
}

#[test]
fn discovery_rejects_injected_urls() {
    let d = arkhe_auth_md::protocol::Discovery {
        resource: "https://orkut.example".into(),
        issuer: "https://auth.example".into(),
        scopes_supported: vec!["community:join".into()],
    };
    assert!(d.protected_resource().is_ok());
    let bad = arkhe_auth_md::protocol::Discovery {
        resource: "https://orkut.example\nInjected".into(),
        ..d
    };
    assert!(bad.auth_md().is_err());
}

fn sign_raw_jwt(key: &SigningKey, header_json: &[u8], claims_json: &[u8]) -> String {
    let h = B64.encode(header_json);
    let c = B64.encode(claims_json);
    let input = format!("{h}.{c}");
    let sig = B64.encode(key.sign(input.as_bytes()).to_bytes());
    format!("{input}.{sig}")
}

#[test]
fn verify_rejects_duplicate_keys_and_unknown_fields_in_header_and_claims() {
    let (_issuer, trust, claims) = fixture();
    let key = SigningKey::from_bytes(&[7; 32]);
    let valid_header = br#"{"alg":"EdDSA","typ":"oauth-id-jag+jwt","kid":"k1"}"#;
    let valid_claims = serde_json::to_vec(&claims).unwrap();

    // Baseline: raw-signed valid JSON passes verification.
    let valid_jwt = sign_raw_jwt(&key, valid_header, &valid_claims);
    let mut state = TokenState::default();
    assert!(verify(&valid_jwt, ID_JAG, &trust, 101, &[], &mut state).is_ok());

    // Duplicate key in Header (literal).
    let dup_header = br#"{"alg":"EdDSA","typ":"oauth-id-jag+jwt","kid":"other","kid":"k1"}"#;
    let jwt = sign_raw_jwt(&key, dup_header, &valid_claims);
    assert_eq!(
        verify(&jwt, ID_JAG, &trust, 101, &[], &mut state).err(),
        Some(Error::InvalidToken)
    );

    // Duplicate key in Header (Unicode escape).
    let escaped_dup_header =
        br#"{"alg":"EdDSA","typ":"oauth-id-jag+jwt","kid":"other","\u006bid":"k1"}"#;
    let jwt = sign_raw_jwt(&key, escaped_dup_header, &valid_claims);
    assert_eq!(
        verify(&jwt, ID_JAG, &trust, 101, &[], &mut state).err(),
        Some(Error::InvalidToken)
    );

    // Unknown/extra field in Header.
    let extra_header = br#"{"alg":"EdDSA","typ":"oauth-id-jag+jwt","kid":"k1","crit":["exp"]}"#;
    let jwt = sign_raw_jwt(&key, extra_header, &valid_claims);
    assert_eq!(
        verify(&jwt, ID_JAG, &trust, 101, &[], &mut state).err(),
        Some(Error::InvalidToken)
    );

    // Duplicate key in Claims (literal).
    let dup_claims = format!(
        r#"{{"iss":"{}","sub":"attacker","sub":"user-1","aud":"{}","client_id":"agent","jti":"nonce-2","iat":100,"exp":600,"auth_time":90,"email":"user@example.com","email_verified":true,"scope":"community:join","registration_id":"provider-registration"}}"#,
        trust.issuer, trust.audience
    );
    let jwt = sign_raw_jwt(&key, valid_header, dup_claims.as_bytes());
    assert_eq!(
        verify(&jwt, ID_JAG, &trust, 101, &[], &mut state).err(),
        Some(Error::InvalidToken)
    );

    // Duplicate key in Claims (Unicode escape).
    let escaped_dup_claims = format!(
        r#"{{"iss":"{}","sub":"attacker","\u0073ub":"user-1","aud":"{}","client_id":"agent","jti":"nonce-3","iat":100,"exp":600,"auth_time":90,"email":"user@example.com","email_verified":true,"scope":"community:join","registration_id":"provider-registration"}}"#,
        trust.issuer, trust.audience
    );
    let jwt = sign_raw_jwt(&key, valid_header, escaped_dup_claims.as_bytes());
    assert_eq!(
        verify(&jwt, ID_JAG, &trust, 101, &[], &mut state).err(),
        Some(Error::InvalidToken)
    );

    // Unknown/extra field in Claims (enforced by #[serde(deny_unknown_fields)]).
    let extra_claims = format!(
        r#"{{"iss":"{}","sub":"user-1","aud":"{}","client_id":"agent","jti":"nonce-4","iat":100,"exp":600,"auth_time":90,"email":"user@example.com","email_verified":true,"scope":"community:join","registration_id":"provider-registration","role":"admin"}}"#,
        trust.issuer, trust.audience
    );
    let jwt = sign_raw_jwt(&key, valid_header, extra_claims.as_bytes());
    assert_eq!(
        verify(&jwt, ID_JAG, &trust, 101, &[], &mut state).err(),
        Some(Error::InvalidToken)
    );
}

#[test]
fn rejects_signed_jwt_with_duplicate_header_keys() {
    let (_, trust, _) = fixture();
    let key = SigningKey::from_bytes(&[7; 32]);
    let mut state = TokenState::default();

    let valid_header = br#"{"alg":"EdDSA","typ":"oauth-id-jag+jwt","kid":"k1"}"#;
    let valid_payload = br#"{"iss":"https://provider.example","sub":"user-1","aud":"https://auth.example","client_id":"agent","jti":"nonce-1","iat":100,"exp":600,"auth_time":90,"email":"user@example.com","email_verified":true,"scope":"community:join","registration_id":"provider-registration"}"#;

    // Sanidade: o helper de assinatura produz um JWT válido quando não há chaves duplicadas.
    let valid_jwt = sign_raw_jwt(&key, valid_header, valid_payload);
    assert!(verify(&valid_jwt, ID_JAG, &trust, 101, &[], &mut state).is_ok());

    let dup_header = br#"{"alg":"EdDSA","alg":"EdDSA","typ":"oauth-id-jag+jwt","kid":"k1"}"#;
    let dup_jwt = sign_raw_jwt(&key, dup_header, valid_payload);
    assert!(matches!(
        verify(&dup_jwt, ID_JAG, &trust, 101, &[], &mut state),
        Err(Error::InvalidToken)
    ));

    let escaped_dup_header =
        br#"{"\u0061lg":"EdDSA","alg":"EdDSA","typ":"oauth-id-jag+jwt","kid":"k1"}"#;
    let escaped_dup_jwt = sign_raw_jwt(&key, escaped_dup_header, valid_payload);
    assert!(matches!(
        verify(&escaped_dup_jwt, ID_JAG, &trust, 101, &[], &mut state),
        Err(Error::InvalidToken)
    ));
}

#[test]
fn rejects_signed_jwt_with_duplicate_payload_keys() {
    let (_, trust, _) = fixture();
    let key = SigningKey::from_bytes(&[7; 32]);
    let mut state = TokenState::default();
    let valid_header = br#"{"alg":"EdDSA","typ":"oauth-id-jag+jwt","kid":"k1"}"#;

    let dup_sub_payload = br#"{"iss":"https://provider.example","sub":"a","sub":"b","aud":"https://auth.example","client_id":"agent","jti":"nonce-1","iat":100,"exp":600,"auth_time":90,"email":"user@example.com","email_verified":true,"scope":"community:join","registration_id":"provider-registration"}"#;
    let dup_sub_jwt = sign_raw_jwt(&key, valid_header, dup_sub_payload);
    assert!(matches!(
        verify(&dup_sub_jwt, ID_JAG, &trust, 101, &[], &mut state),
        Err(Error::InvalidToken)
    ));

    let dup_email_verified_payload = br#"{"iss":"https://provider.example","sub":"user-1","aud":"https://auth.example","client_id":"agent","jti":"nonce-1","iat":100,"exp":600,"auth_time":90,"email":"user@example.com","email_verified":false,"email_verified":true,"scope":"community:join","registration_id":"provider-registration"}"#;
    let dup_email_verified_jwt = sign_raw_jwt(&key, valid_header, dup_email_verified_payload);
    assert!(matches!(
        verify(
            &dup_email_verified_jwt,
            ID_JAG,
            &trust,
            101,
            &[],
            &mut state
        ),
        Err(Error::InvalidToken)
    ));
}

#[test]
fn rejects_signed_jwt_with_unknown_payload_field() {
    let (_, trust, _) = fixture();
    let key = SigningKey::from_bytes(&[7; 32]);
    let mut state = TokenState::default();
    let valid_header = br#"{"alg":"EdDSA","typ":"oauth-id-jag+jwt","kid":"k1"}"#;

    let unknown_field_payload = br#"{"iss":"https://provider.example","sub":"user-1","aud":"https://auth.example","client_id":"agent","jti":"nonce-1","iat":100,"exp":600,"auth_time":90,"email":"user@example.com","email_verified":true,"scope":"community:join","registration_id":"provider-registration","role":"admin"}"#;
    let unknown_field_jwt = sign_raw_jwt(&key, valid_header, unknown_field_payload);
    assert!(matches!(
        verify(&unknown_field_jwt, ID_JAG, &trust, 101, &[], &mut state),
        Err(Error::InvalidToken)
    ));
}
