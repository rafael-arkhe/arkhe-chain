-- Persistent single-use AP2 v0.2 kb+jwt challenge nonces with atomic
-- consumption across process restarts.
CREATE TABLE IF NOT EXISTS ap2_challenge_nonces (
    role_id TEXT NOT NULL,
    nonce TEXT NOT NULL,
    issued_at BIGINT NOT NULL,
    expires_at BIGINT NOT NULL,
    consumed_at BIGINT,
    PRIMARY KEY (role_id, nonce),
    CHECK (expires_at > issued_at)
);

CREATE INDEX IF NOT EXISTS idx_ap2_challenge_nonces_expires_at
    ON ap2_challenge_nonces (role_id, expires_at)
    WHERE consumed_at IS NULL;
