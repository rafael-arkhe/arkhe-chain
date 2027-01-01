-- Migração aditiva PostgreSQL (Lote 1 PQC pós-2027 — AACA Evidence API)
-- Expande o domínio fechado de signature_algorithm na tabela aaca_evidences
-- para aceitar ED25519, ML_DSA_65 e HYBRID_ED25519_ML_DSA_65 (fail-closed).
-- Preserva integralmente ENABLE/FORCE ROW LEVEL SECURITY, políticas RLS e trigger append-only.

SET LOCAL lock_timeout = '5s';

ALTER TABLE aaca_evidences
    ADD CONSTRAINT chk_aaca_evidences_signature_algorithm_pqc
    CHECK (signature_algorithm IN ('ED25519', 'ML_DSA_65', 'HYBRID_ED25519_ML_DSA_65'))
    NOT VALID;

ALTER TABLE aaca_evidences
    VALIDATE CONSTRAINT chk_aaca_evidences_signature_algorithm_pqc;

ALTER TABLE aaca_evidences
    DROP CONSTRAINT IF EXISTS aaca_evidences_signature_algorithm_check;

-- Reforço explícito de invariantes RLS (idempotente, sem afrouxar políticas ou grants).
ALTER TABLE aaca_evidences ENABLE ROW LEVEL SECURITY;
ALTER TABLE aaca_evidences FORCE ROW LEVEL SECURITY;
