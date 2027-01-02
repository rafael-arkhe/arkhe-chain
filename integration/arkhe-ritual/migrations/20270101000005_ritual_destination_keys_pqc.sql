-- Migração aditiva PostgreSQL (Lote 1 PQC pós-2027 — Arkhe Ritual)
-- Evolui ritual_destination_keys para suporte crypto-ágil a chaves públicas PQC/híbridas:
--   ED25519                  -> 32 bytes
--   ML_DSA_65                -> 1952 bytes (FIPS 204)
--   HYBRID_ED25519_ML_DSA_65 -> 1984 bytes (32 + 1952)
--   ML_KEM_1024              -> 1568 bytes (FIPS 203)
-- Preserva compatibilidade retroativa (DEFAULT 'ED25519') e FORCE ROW LEVEL SECURITY.

SET LOCAL lock_timeout = '5s';

ALTER TABLE ritual_destination_keys
    ADD COLUMN IF NOT EXISTS key_algorithm TEXT DEFAULT 'ED25519' NOT NULL;

ALTER TABLE ritual_destination_keys
    ADD CONSTRAINT chk_ritual_destination_keys_algorithm
    CHECK (key_algorithm IN ('ED25519', 'ML_DSA_65', 'HYBRID_ED25519_ML_DSA_65', 'ML_KEM_1024'))
    NOT VALID;

ALTER TABLE ritual_destination_keys
    VALIDATE CONSTRAINT chk_ritual_destination_keys_algorithm;

ALTER TABLE ritual_destination_keys
    ADD CONSTRAINT chk_ritual_destination_keys_public_key_len
    CHECK (
        (key_algorithm = 'ED25519' AND octet_length(public_key) = 32) OR
        (key_algorithm = 'ML_DSA_65' AND octet_length(public_key) = 1952) OR
        (key_algorithm = 'HYBRID_ED25519_ML_DSA_65' AND octet_length(public_key) = 1984) OR
        (key_algorithm = 'ML_KEM_1024' AND octet_length(public_key) = 1568)
    )
    NOT VALID;

ALTER TABLE ritual_destination_keys
    VALIDATE CONSTRAINT chk_ritual_destination_keys_public_key_len;

ALTER TABLE ritual_destination_keys
    DROP CONSTRAINT IF EXISTS ritual_destination_keys_public_key_check;

-- Reforço explícito de invariantes RLS (idempotente, sem afrouxar políticas ou grants).
ALTER TABLE ritual_destination_keys ENABLE ROW LEVEL SECURITY;
ALTER TABLE ritual_destination_keys FORCE ROW LEVEL SECURITY;
