use arkhe_ask::events::PgProofJournal;
pub async fn fixture() -> (PgProofJournal, sqlx::PgPool, String) {
    let url = std::env::var("DATABASE_URL").expect("DATABASE_URL");
    let admin_url = std::env::var("ARKHE_ASK_ADMIN_DATABASE_URL").unwrap_or_else(|_| url.clone());
    let admin = sqlx::PgPool::connect(&admin_url).await.unwrap();
    sqlx::query("CREATE EXTENSION IF NOT EXISTS vector")
        .execute(&admin)
        .await
        .unwrap();
    let schema = format!("ask_event_test_{}", uuid::Uuid::new_v4().simple());
    sqlx::query(sqlx::AssertSqlSafe(format!("CREATE SCHEMA {schema}")))
        .execute(&admin)
        .await
        .unwrap();
    sqlx::query(sqlx::AssertSqlSafe(format!("CREATE TABLE {schema}.chunks(id TEXT PRIMARY KEY,text TEXT NOT NULL,embedding vector(1536) NOT NULL)")))
        .execute(&admin).await.unwrap();
    sqlx::query(sqlx::AssertSqlSafe(format!("CREATE TABLE {schema}._sqlx_migrations(version BIGINT PRIMARY KEY,description TEXT NOT NULL,installed_on TIMESTAMPTZ NOT NULL DEFAULT now(),success BOOLEAN NOT NULL,checksum BYTEA NOT NULL,execution_time BIGINT NOT NULL)")))
        .execute(&admin).await.unwrap();
    let path = format!("SET search_path TO {schema}, public");
    let admin_path = path.clone();
    let admin_scoped = sqlx::postgres::PgPoolOptions::new()
        .max_connections(1)
        .after_connect(move |conn, _| {
            let admin_path = admin_path.clone();
            Box::pin(async move {
                sqlx::query(sqlx::AssertSqlSafe(admin_path))
                    .execute(conn)
                    .await?;
                Ok(())
            })
        })
        .connect(&admin_url)
        .await
        .unwrap();
    sqlx::migrate!("./migrations")
        .run(&admin_scoped)
        .await
        .unwrap();
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "GRANT USAGE ON SCHEMA {schema} TO arkhe_ask_app, arkhe_ask_relay, arkhe_ask_custody_worker, arkhe_ask_quarantine_worker"
    )))
    .execute(&admin_scoped)
    .await
    .unwrap();
    admin_scoped.close().await;
    let pool = sqlx::postgres::PgPoolOptions::new()
        .max_connections(4)
        .after_connect(move |conn, _| {
            let path = path.clone();
            Box::pin(async move {
                sqlx::query(sqlx::AssertSqlSafe(path)).execute(conn).await?;
                Ok(())
            })
        })
        .connect(&url)
        .await
        .unwrap();
    (PgProofJournal::connect(pool).await.unwrap(), admin, schema)
}
pub async fn cleanup(journal: &PgProofJournal, admin: sqlx::PgPool, schema: String) {
    journal.pool().close().await;
    sqlx::query(sqlx::AssertSqlSafe(format!("DROP SCHEMA {schema} CASCADE")))
        .execute(&admin)
        .await
        .unwrap();
    admin.close().await;
}
