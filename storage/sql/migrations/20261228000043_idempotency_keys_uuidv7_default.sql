-- Migração zero-downtime: define função SQL RFC 9562 UUIDv7 (`arkhe_uuidv7()`)
-- baseada em `clock_timestamp()` + `gen_random_bytes(10)` para PostgreSQL 16+
-- e altera o `DEFAULT` de `idempotency_keys.operation_id` para `arkhe_uuidv7()`.
-- A alteração de DEFAULT em PostgreSQL é apenas de metadados (sem rewrite de tabela)
-- e protegida por `lock_timeout = '5s'`.

SET lock_timeout = '5s';

CREATE OR REPLACE FUNCTION public.arkhe_uuidv7()
RETURNS uuid
LANGUAGE plpgsql
VOLATILE
PARALLEL SAFE
SECURITY INVOKER
SET search_path = pg_catalog, public
AS $$
DECLARE
  v_ts_ms    bigint;
  v_ts_bytes bytea;
  v_rand     bytea;
BEGIN
  -- 48 bits do timestamp Unix em milissegundos (RFC 9562 seção 5.7).
  v_ts_ms := floor(extract(epoch FROM clock_timestamp()) * 1000)::bigint;
  v_ts_bytes := substring(int8send(v_ts_ms) FROM 3 FOR 6);

  -- 10 bytes aleatórios via pgcrypto (6 + 10 = 16 bytes).
  v_rand := gen_random_bytes(10);

  -- Versão 7 (bits 48..51 = 0111 -> 0x70) no byte 6 (índice 0 de v_rand).
  v_rand := set_byte(v_rand, 0, (get_byte(v_rand, 0) & 15) | 112);

  -- Variante RFC 9562/4122 (bits 64..65 = 10 -> 0x80) no byte 8 (índice 2 de v_rand).
  v_rand := set_byte(v_rand, 2, (get_byte(v_rand, 2) & 63) | 128);

  RETURN encode(v_ts_bytes || v_rand, 'hex')::uuid;
END;
$$;

GRANT EXECUTE ON FUNCTION public.arkhe_uuidv7() TO arkhe_append, arkhe_read;

ALTER TABLE idempotency_keys ALTER COLUMN operation_id SET DEFAULT arkhe_uuidv7();
