-- Persistent single-use AP2 v0.2 kb+jwt challenge nonces.
-- Survives arkhe-ap2-role process restarts and enforces atomic single-use consumption.

CREATE TABLE IF NOT EXISTS ap2_role_challenge_nonces (
  role_id text NOT NULL,
  nonce text NOT NULL,
  issued_at bigint NOT NULL,
  expires_at bigint NOT NULL,
  consumed_at bigint,
  created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
  PRIMARY KEY (role_id, nonce),
  CHECK (expires_at > issued_at)
);

CREATE INDEX IF NOT EXISTS idx_ap2_role_challenge_nonces_expiry
  ON ap2_role_challenge_nonces (role_id, expires_at);
