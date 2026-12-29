use crate::error::ArkheSqlError;
use sqlx::{Postgres, Transaction};
use uuid::Uuid;

const CLAIM_INSERT_SQL: &str = r#"
        INSERT INTO idempotency_keys
            (tenant_id, operation_type, idempotency_key, request_digest, operation_id)
        VALUES ($1, $2, $3, $4, $5)
        ON CONFLICT (tenant_id, operation_type, idempotency_key) DO NOTHING
        RETURNING operation_id
        "#;

/// Gera um identificador ordenável por timestamp (UUIDv7, RFC 9562) para
/// `idempotency_keys.operation_id`.
pub fn new_operation_id() -> Uuid {
    Uuid::now_v7()
}

/// Claims an operation-scoped idempotency key.
///
/// Same key + same request_digest => replay, returns existing operation_id.
/// Same key + different request_digest => hard conflict.
pub async fn claim(
    tx: &mut Transaction<'_, Postgres>,
    tenant_id: &str,
    operation_type: &str,
    idempotency_key: &str,
    request_digest: &[u8],
) -> Result<Uuid, ArkheSqlError> {
    let candidate_id = new_operation_id();
    let inserted: Option<Uuid> = sqlx::query_scalar(CLAIM_INSERT_SQL)
        .bind(tenant_id)
        .bind(operation_type)
        .bind(idempotency_key)
        .bind(request_digest)
        .bind(candidate_id)
        .fetch_optional(&mut **tx)
        .await?;

    if let Some(id) = inserted {
        return Ok(id);
    }

    let (operation_id, existing_digest): (Uuid, Vec<u8>) = sqlx::query_as(
        r#"
        SELECT operation_id, request_digest
        FROM idempotency_keys
        WHERE tenant_id = $1
          AND operation_type = $2
          AND idempotency_key = $3
        "#,
    )
    .bind(tenant_id)
    .bind(operation_type)
    .bind(idempotency_key)
    .fetch_one(&mut **tx)
    .await?;

    if existing_digest != request_digest {
        return Err(ArkheSqlError::IdempotencyConflict);
    }

    Ok(operation_id)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::thread;
    use std::time::Duration;
    use uuid::Version;

    #[test]
    fn new_operation_id_usa_uuidv7_ordenavel() {
        let first = new_operation_id();
        thread::sleep(Duration::from_millis(5));
        let second = new_operation_id();

        assert_eq!(first.get_version(), Some(Version::SortRand));
        assert_eq!(second.get_version(), Some(Version::SortRand));
        assert!(
            first < second,
            "UUIDv7 deve preservar ordenação monotônica entre timestamps distintos: {first} >= {second}"
        );
    }

    #[test]
    fn claim_insert_recebe_operation_id_explicitamente() {
        let insert_header = CLAIM_INSERT_SQL
            .split("VALUES")
            .next()
            .expect("CLAIM_INSERT_SQL deve conter cláusula VALUES");

        assert!(
            insert_header.contains("operation_id"),
            "INSERT em idempotency_keys deve declarar operation_id explicitamente: {insert_header}"
        );
        assert!(
            CLAIM_INSERT_SQL.contains("$5"),
            "VALUES do INSERT em idempotency_keys deve receber o 5º parâmetro ($5) para operation_id"
        );
    }
}
