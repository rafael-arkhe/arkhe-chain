-- Scope revoked_tokens primary key by (tenant_id, token_id) so one tenant
-- cannot collide with or overwrite another tenant's revocation row.
ALTER TABLE revoked_tokens
  DROP CONSTRAINT IF EXISTS revoked_tokens_pkey;

ALTER TABLE revoked_tokens
  ADD PRIMARY KEY (tenant_id, token_id);
