use arkhe_anonymize::{InMemoryPiiMaskVault, PiiMaskVault, SessionVaultConfig, VaultError};

const CPF_A: &str = "529.982.247-25";
const EMAIL_A: &str = "maria.silva@exemplo.gov.br";
const PHONE_A: &str = "+55 11 98765-4321";
const KEY_A: &str = "sk-live-9f8e7d6c5b4a3210fedcba98";

/// Simula um proxy de inferência LLM que exige mascaramento antes de enviar
/// o prompt ao modelo externo e só permite desmascarar a resposta para a
/// sessão autenticada dentro do TTL.
#[test]
fn masks_before_llm_and_unmasks_only_for_authorized_session() {
    let config = SessionVaultConfig {
        ttl_secs: 120,
        max_tokens_per_session: 64,
        max_sessions: 16,
    };
    let mut vault = InMemoryPiiMaskVault::new(config);

    let t0 = 1_763_000_000_u64;
    let prompt = format!(
        "Titular CPF {CPF_A}, repetir CPF {CPF_A}, e-mail {EMAIL_A}, telefone {PHONE_A}, chave {KEY_A}."
    );

    // 1. Mascaramento pré-LLM determinístico por sessão.
    let masked = vault
        .mask("sess-alpha", "tok-alpha-secret", &prompt, t0)
        .expect("mascaramento pré-LLM deve suceder para sessão válida");

    assert_eq!(masked.session_id, "sess-alpha");
    assert_eq!(masked.expires_at_unix_secs, t0 + 120);
    assert_eq!(masked.token_count, 4);
    assert_eq!(masked.counts_by_kind.get("CPF"), Some(&1));
    assert_eq!(masked.counts_by_kind.get("EMAIL"), Some(&1));
    assert_eq!(masked.counts_by_kind.get("PHONE"), Some(&1));
    assert_eq!(masked.counts_by_kind.get("KEY"), Some(&1));

    // Nenhum identificador direto pode vazar para o LLM.
    assert!(!masked.masked_text.contains(CPF_A));
    assert!(!masked.masked_text.contains(EMAIL_A));
    assert!(!masked.masked_text.contains(PHONE_A));
    assert!(!masked.masked_text.contains(KEY_A));

    // Tokens determinísticos no formato [PII:<TIPO>:<IDX>]; repetição reutiliza [PII:CPF:1].
    assert_eq!(
        masked.masked_text,
        "Titular CPF [PII:CPF:1], repetir CPF [PII:CPF:1], e-mail [PII:EMAIL:1], telefone [PII:PHONE:1], chave [PII:KEY:1]."
    );

    // Nova chamada na mesma sessão preserva o mapeamento determinístico.
    let followup = vault
        .mask(
            "sess-alpha",
            "tok-alpha-secret",
            &format!("Confirmar {CPF_A} e {EMAIL_A}"),
            t0 + 10,
        )
        .expect("segunda chamada na mesma sessão deve reutilizar tokens");
    assert_eq!(
        followup.masked_text,
        "Confirmar [PII:CPF:1] e [PII:EMAIL:1]"
    );

    // 2. Resposta simulada do LLM contendo apenas tokens.
    let llm_response =
        "Cadastro validado para [PII:CPF:1] ([PII:EMAIL:1], [PII:PHONE:1]) usando [PII:KEY:1].";

    // Sessão autorizada dentro do TTL consegue desmascarar.
    let restored = vault
        .unmask("sess-alpha", "tok-alpha-secret", llm_response, t0 + 60)
        .expect("sessão autorizada dentro do TTL deve desmascarar");
    assert_eq!(
        restored,
        format!("Cadastro validado para {CPF_A} ({EMAIL_A}, {PHONE_A}) usando {KEY_A}.")
    );

    // 3. Sessão não autorizada (token incorreto) falha fechado.
    let wrong_token = vault.unmask("sess-alpha", "tok-errado", llm_response, t0 + 61);
    assert_eq!(wrong_token, Err(VaultError::Unauthorized));

    // 4. Outra sessão desconhecida falha fechado.
    let unknown_session = vault.unmask("sess-beta", "tok-beta", llm_response, t0 + 62);
    assert_eq!(unknown_session, Err(VaultError::SessionNotFound));

    // 5. Expiração de TTL falha fechado no limite exato (now == expires_at).
    let expired = vault.unmask("sess-alpha", "tok-alpha-secret", llm_response, t0 + 120);
    assert_eq!(expired, Err(VaultError::SessionExpired));

    // 6. Revogação explícita em nova sessão falha fechado imediatamente.
    let masked_gamma = vault
        .mask(
            "sess-gamma",
            "tok-gamma-secret",
            &format!("CPF {CPF_A}"),
            t0,
        )
        .expect("sess-gamma deve mascarar");
    vault
        .revoke_session("sess-gamma", t0 + 5)
        .expect("revogação deve suceder");
    let after_revoke = vault.unmask(
        "sess-gamma",
        "tok-gamma-secret",
        &masked_gamma.masked_text,
        t0 + 6,
    );
    assert_eq!(after_revoke, Err(VaultError::SessionRevoked));

    // 7. Auditoria registra eventos permitidos e negados sem vazar PII bruto.
    let audit = vault.audit_log();
    assert!(audit
        .iter()
        .any(|ev| ev.session_id == "sess-alpha" && ev.allowed && ev.tokens_restored == 4));
    assert!(audit.iter().any(|ev| ev.session_id == "sess-alpha"
        && !ev.allowed
        && ev.reason.contains("unauthorized")));
    assert!(audit.iter().any(|ev| ev.session_id == "sess-alpha"
        && !ev.allowed
        && ev.reason.contains("session_expired")));
    assert!(audit.iter().any(|ev| ev.session_id == "sess-gamma"
        && !ev.allowed
        && ev.reason.contains("session_revoked")));

    let audit_json = serde_json::to_string(audit).expect("auditoria serializável");
    assert!(!audit_json.contains(CPF_A));
    assert!(!audit_json.contains(EMAIL_A));
    assert!(!audit_json.contains(PHONE_A));
    assert!(!audit_json.contains(KEY_A));
    assert!(!audit_json.contains("tok-alpha-secret"));
}

#[test]
fn rejects_cross_session_tokens_and_invalid_configs_fail_closed() {
    let mut bad_ttl = InMemoryPiiMaskVault::new(SessionVaultConfig {
        ttl_secs: 0,
        ..SessionVaultConfig::default()
    });
    assert_eq!(
        bad_ttl.mask("sess-1", "tok-1", CPF_A, 1_763_000_000),
        Err(VaultError::InvalidConfig)
    );

    let mut vault = InMemoryPiiMaskVault::new(SessionVaultConfig::default());
    let t0 = 1_763_000_000_u64;
    vault
        .mask("sess-a", "tok-a", &format!("CPF {CPF_A}"), t0)
        .expect("sess-a mask");
    vault
        .mask("sess-b", "tok-b", &format!("Email {EMAIL_A}"), t0)
        .expect("sess-b mask");

    // sess-b não possui [PII:CPF:1] -> deve falhar fechado em vez de devolver token estranho.
    let forged = vault.unmask("sess-b", "tok-b", "Vazamento [PII:CPF:1]", t0 + 1);
    assert_eq!(
        forged,
        Err(VaultError::UnknownToken("[PII:CPF:1]".to_string()))
    );

    // Retrocesso de relógio (now < created_at) falha fechado.
    let rollback = vault.unmask("sess-a", "tok-a", "CPF [PII:CPF:1]", t0 - 1);
    assert_eq!(rollback, Err(VaultError::SessionExpired));

    // purge_expired remove sessões vencidas.
    let purged = vault.purge_expired(t0 + 600);
    assert_eq!(purged, 1);
}
