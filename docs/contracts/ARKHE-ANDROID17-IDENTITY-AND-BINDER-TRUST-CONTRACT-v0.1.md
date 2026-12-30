# ARKHE-ANDROID17-IDENTITY-AND-BINDER-TRUST-CONTRACT — Contrato de Identidade e Confiança Binder (v0.1)

- **contract_id:** `A17-BINDER-TRUST-001`
- **contract_version:** `v0.1`
- **objeto_canonico:** `BinderCallerContext`
- **schema_canonico:** `docs/contracts/A17-BINDER-TRUST-001.schema.json` (JSON Schema Draft 2020-12, `additionalProperties: false`)
- **fixtures_canonicas:** `docs/contracts/fixtures/a17-binder-trust-fixtures-v0.1.json` (`BND-P001..P003`, `BND-N001..N010`)
- **teste_consumidor:** `tests/test_android17_binder_trust_contract.py` (`Draft202012Validator`)
- **idioma:** `pt-BR`
- **referencias_arquiteturais:** `ADR-016` (`docs/adr/ADR-016-mobile-mmr-strongbox.md`), `ADR-033` (`docs/adr/ADR-033-admissao-excepcional-kotlin-mobile-android.md`)

---

## 1. Objetivo e Escopo Normativo

Este contrato define a fronteira *fail-closed* de identidade e confiança para chamadas IPC **Binder** (`IBinder` / AIDL) recebidas por serviços Arkhe executando em **Android 17 (API level >= 37)**.

Toda transação Binder direcionada a uma interface privilegiada ou mediadora do ecossistema Arkhe **deve** materializar um objeto `BinderCallerContext` validado contra `docs/contracts/A17-BINDER-TRUST-001.schema.json` **antes** de qualquer decisão de política, assinatura StrongBox/TEE ou escrita em trilha de evidência.

Princípios obrigatórios:

1. **Proibição de identidade autodeclarada:** nenhum serviço Arkhe pode confiar em `package_name`, `uid`, `pid` ou metadados de chamador fornecidos no payload `Parcel` ou em extras de `Intent`. A identidade deve ser derivada exclusivamente do kernel via `Binder.getCallingUid()` e `Binder.getCallingPid()`.
2. **Disciplina de captura antes de `clearCallingIdentity()`:** o `BinderCallerContext` deve ser capturado com `clear_calling_identity_active == false`. Qualquer captura realizada após `Binder.clearCallingIdentity()` (onde o UID efetivo passa a ser o do processo servidor) é rejeitada em modo *fail-closed*.
3. **Fechamento estrito de schema (`additionalProperties: false`):** tanto o objeto raiz `BinderCallerContext` quanto todos os subobjetos aninhados (`kernel_identity`, `package_provenance`, `binder_boundary`, `binder_flags`, `permission_gate` e `trust_policy`) proíbem propriedades extras não declaradas.
4. **Alinhamento criptográfico Android 17 (`ADR-016` / `ADR-033`):** quando `trust_policy.trust_tier` for `STRONGBOX_VERIFIED`, o campo `trust_policy.strongbox_attestation_digest` (SHA-256 canônico) torna-se obrigatório; ausência do digest falha fechado.

---

## 2. Estrutura Canônica de `BinderCallerContext`

O objeto `BinderCallerContext` (validado em `docs/contracts/A17-BINDER-TRUST-001.schema.json`) é composto por cinco blocos obrigatórios:

| Bloco / Campo | Finalidade Normativa | Regra *Fail-Closed* |
| --- | --- | --- |
| `schema_version`, `contract_id`, `android_api_level`, `transaction_id`, `captured_at_utc` | Envelope determinístico da transação Binder em Android 17. | `schema_version == "a17.binder-trust.caller-context.v0.1"`, `contract_id == "A17-BINDER-TRUST-001"`, `android_api_level >= 37`. |
| `kernel_identity` | Identidade derivada do kernel Linux/Binder (`calling_uid`, `calling_pid`, `user_id`, `app_id`, `is_isolated_process`). | `identity_source == "KERNEL_BINDER_UID_PID"`, `calling_pid >= 1`, `clear_calling_identity_active == false`. |
| `package_provenance` | Proveniência verificada do pacote chamador via `PackageManager`. | `uid_package_binding_verified == true`, `signing_scheme_version` em `[3, 4]`, `signing_cert_sha256` em formato `sha256:<64-hex>`, `debuggable == false`. |
| `binder_boundary` | Fronteira AIDL, SELinux, flags Binder e portão de permissão Android. | `binder_flags.is_oneway == false`, `binder_flags.cross_user_allowed == false`, `permission_gate.protection_level` em `{"signature", "signature|privileged"}`, `permission_gate.check_result == "PERMISSION_GRANTED"`. |
| `trust_policy` | Nível de confiança efetivo, proteção contra replay e vínculo de atestação. | `fail_closed_mode == "STRICT"`, `trust_tier` em `{"STRONGBOX_VERIFIED", "TEE_VERIFIED", "SIGNATURE_VERIFIED"}`, `ttl_seconds` em `[1, 300]`, e `strongbox_attestation_digest` obrigatório quando `trust_tier == "STRONGBOX_VERIFIED"`. |

---

## 3. Catálogo de Invariantes Normativos (`BND-I01`–`BND-I10`) e Ameaças STRIDE

| Invariante | Categoria STRIDE | Regra Normativa | Fixture Negativa |
| --- | --- | --- | --- |
| `BND-I01` | Spoofing | `kernel_identity.identity_source` deve ser estritamente `"KERNEL_BINDER_UID_PID"`; identidades vindas de `Parcel` ou `Intent` são rejeitadas. | `BND-N001` |
| `BND-I02` | Elevation of Privilege | `kernel_identity.clear_calling_identity_active` deve ser `false` no momento da captura do contexto. | `BND-N002` |
| `BND-I03` | Spoofing | `package_provenance.uid_package_binding_verified` deve ser `true`, comprovando que `PackageManager.getPackagesForUid(calling_uid)` contém `package_name`. | `BND-N003` |
| `BND-I04` | Tampering | `package_provenance.debuggable` deve ser `false` (`FLAG_DEBUGGABLE` proibido na fronteira de confiança). | `BND-N004` |
| `BND-I05` | Tampering | `package_provenance.signing_scheme_version` deve ser `>= 3` (APK Signature Scheme v3/v4 no Android 17). | `BND-N005` |
| `BND-I06` | Elevation of Privilege | `binder_boundary.permission_gate.protection_level` deve ser `"signature"` ou `"signature|privileged"` (nunca `"normal"` ou `"dangerous"`). | `BND-N006` |
| `BND-I07` | Repudiation / DoS | `binder_boundary.binder_flags.is_oneway` deve ser `false` e `cross_user_allowed` deve ser `false` para operações protegidas síncronas. | `BND-N007` |
| `BND-I08` | Downgrade / Spoofing | `android_api_level` deve ser `>= 37` (Android 17 mínimo exigido pelo contrato). | `BND-N008` |
| `BND-I09` | Repudiation / Tampering | Quando `trust_policy.trust_tier == "STRONGBOX_VERIFIED"`, `trust_policy.strongbox_attestation_digest` é obrigatório. | `BND-N009` |
| `BND-I10` | Tampering / Injection | Nenhum objeto do `BinderCallerContext` aceita campos não declarados (`additionalProperties: false`). | `BND-N010` |

---

## 4. Rastreabilidade de Fixtures e Validação Consumidora

As fixtures canônicas residem em `docs/contracts/fixtures/a17-binder-trust-fixtures-v0.1.json`:

- **Casos positivos (`BND-P001`–`BND-P003`):**
  - `BND-P001`: chamador verificado por StrongBox (`STRONGBOX_VERIFIED`) com `strongbox_attestation_digest` válido e permissão `signature`.
  - `BND-P002`: chamador verificado por TEE (`TEE_VERIFIED`) com permissão `signature|privileged`.
  - `BND-P003`: processo isolado (`is_isolated_process: true`) com `SIGNATURE_VERIFIED`.
- **Casos negativos (`BND-N001`–`BND-N010`):**
  - `BND-N001`: `identity_source == "PARCEL_SELF_DECLARED"`.
  - `BND-N002`: `clear_calling_identity_active == true`.
  - `BND-N003`: `uid_package_binding_verified == false`.
  - `BND-N004`: `debuggable == true`.
  - `BND-N005`: `signing_scheme_version == 2`.
  - `BND-N006`: `permission_gate.protection_level == "normal"`.
  - `BND-N007`: `binder_flags.is_oneway == true`.
  - `BND-N008`: `android_api_level == 36`.
  - `BND-N009`: `trust_tier == "STRONGBOX_VERIFIED"` sem `strongbox_attestation_digest`.
  - `BND-N010`: propriedade extra não declarada (`spoofed_admin_override`) na raiz do objeto.

### Guardrail Mecânico

- **Se o schema (`docs/contracts/A17-BINDER-TRUST-001.schema.json`) ou qualquer fixture negativa (`BND-N001..N010`) for removida ou enfraquecida, qual teste falha?**
  - `tests/test_android17_binder_trust_contract.py` falha imediatamente via `jsonschema.Draft202012Validator`.
