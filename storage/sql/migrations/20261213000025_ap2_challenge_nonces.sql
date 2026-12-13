-- Persistent, single-use AP2 v0.2 `kb+jwt` challenge nonce registry.
-- Survives `arkhe-ap2-role` process restarts and guarantees atomic single-use
-- consumption (`DELETE ... RETURNING`) with TTL-based expiration cleanup.

CREATE TABLE IF NOT EXISTS public.ap2_challenge_nonces (
    role_id TEXT NOT NULL,
    nonce TEXT NOT NULL,
    issued_at BIGINT NOT NULL,
    expires_at BIGINT NOT NULL,
    PRIMARY KEY (role_id, nonce),
    CHECK (length(trim(role_id)) > 0),
    CHECK (length(trim(nonce)) > 0),
    CHECK (expires_at > issued_at)
);

CREATE INDEX IF NOT EXISTS idx_ap2_challenge_nonces_expires_at
    ON public.ap2_challenge_nonces (role_id, expires_at);

DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'arkhe_append') THEN
        GRANT SELECT, INSERT, DELETE ON public.ap2_challenge_nonces TO arkhe_append;
    END IF;
END
$$;
