use arkhe_ritual::{crypto::*, protocol::Request, store::Acquired, stripe_test::*};
use async_trait::async_trait;
use ed25519_dalek::SigningKey;
use serde_json::Value;
use sqlx::PgPool;
use std::sync::{Arc, Mutex};
use uuid::Uuid;
#[derive(Default)]
struct Remote {
    posts: usize,
    gets: usize,
    executions: usize,
    key: Option<String>,
    body: Option<StripePaymentIntentSubset>,
    lose_first: bool,
    live: bool,
    pending: bool,
}
#[derive(Clone, Default)]
struct Fake(Arc<Mutex<Remote>>);
#[async_trait]
impl StripeTransport for Fake {
    async fn call(&self, call: StripeCall) -> StripeResult<StripeResponse> {
        let mut s = self.0.lock().unwrap();
        match call {
            StripeCall::Create {
                key,
                amount,
                currency,
                effect,
                payload,
            } => {
                s.posts += 1;
                if let Some(ref prior) = s.key {
                    assert_eq!(prior, &key);
                } else {
                    s.key = Some(key);
                    s.executions += 1;
                    s.body = Some(StripePaymentIntentSubset {
                        id: "pi_local_test_1".into(),
                        object: "payment_intent".into(),
                        livemode: Some(s.live),
                        amount: Some(u64::from(amount)),
                        amount_received: Some(if s.pending { 0 } else { u64::from(amount) }),
                        currency: Some(currency),
                        status: if s.pending {
                            "processing".into()
                        } else {
                            "succeeded".into()
                        },
                        metadata: StripePaymentIntentMetadata {
                            arkhe_effect_id: Some(effect),
                            arkhe_payload_digest: Some(payload),
                        },
                    });
                }
                if s.lose_first && s.posts == 1 {
                    return Err(StripeError::Transport);
                }
            }
            StripeCall::Retrieve { id } => {
                s.gets += 1;
                assert_eq!(id, "pi_local_test_1");
            }
        }
        Ok(StripeResponse {
            status: 200,
            request_id: Some("req_local_test".into()),
            body: s.body.clone().unwrap(),
        })
    }
}
async fn seed(pool: &PgPool) -> Acquired {
    let payload = serde_json::to_vec(&TestPayment {
        version: 1,
        amount_minor: 50,
        currency: "usd".into(),
    })
    .unwrap();
    let request = Request {
        tenant: Uuid::new_v4(),
        operation: [1; 32],
        intent: [2; 32],
        parameters: [3; 32],
        input: [4; 32],
        policy: [5; 32],
        effect_index: 0,
        destination: DESTINATION.into(),
        payload_digest: hash(b"AKG:RITUAL:PAYLOAD:v1\0", &payload),
    };
    let effect = request.effect_id().unwrap();
    let challenge = Uuid::new_v4();
    let auth = Uuid::new_v4();
    let attempt = Uuid::new_v4();
    let mut tx = pool.begin().await.unwrap();
    sqlx::query("INSERT INTO ritual_challenges(id,tenant,nonce,request,profile,expires) VALUES($1,$2,$3,$4,'test',9999999999)")
        .bind(challenge).bind(request.tenant).bind([9u8;32].as_slice()).bind(request.commitment().unwrap().as_slice()).execute(&mut *tx).await.unwrap();
    sqlx::query("INSERT INTO ritual_effects(id,tenant,request_json,request,payload,payload_digest,state,epoch,auth_id) VALUES($1,$2,$3,$4,$5,$6,'dispatched',1,$7)")
        .bind(effect.as_slice()).bind(request.tenant).bind(serde_json::to_value(&request).unwrap()).bind(request.commitment().unwrap().as_slice()).bind(&payload).bind(request.payload_digest.as_slice()).bind(auth).execute(&mut *tx).await.unwrap();
    sqlx::query("INSERT INTO ritual_authorizations(id,effect,challenge,analysis,commitment,envelope,analysis_envelope,platform_envelope,issued,expires) VALUES($1,$2,$3,$4,$4,'{}','{}','{}',1,9999999999)")
        .bind(auth).bind(effect.as_slice()).bind(challenge).bind([8u8;32].as_slice()).execute(&mut *tx).await.unwrap();
    sqlx::query("INSERT INTO ritual_attempts(id,effect,auth_id,worker,epoch,acquired_at,lease_until,state) VALUES($1,$2,$3,'stripe-adapter-test',1,1,9999999999,'in_flight')")
        .bind(attempt).bind(effect.as_slice()).bind(auth).execute(&mut *tx).await.unwrap();
    tx.commit().await.unwrap();
    Acquired {
        effect,
        attempt,
        epoch: 1,
        payload,
        request,
    }
}
fn adapter(pool: PgPool, fake: Fake) -> StripeTestDestination<Fake> {
    StripeTestDestination::new(pool, fake, SigningKey::from_bytes(&[11; 32]))
}
async fn expire(pool: &PgPool) {
    sqlx::query("UPDATE ritual_stripe_requests SET first_post=1,post_until=2")
        .execute(pool)
        .await
        .unwrap();
}
#[test]
fn live_keys_and_unsafe_payloads_rejected() {
    assert!(matches!(
        StripeHttps::new("sk_live_do_not_use_this_key"),
        Err(StripeError::TestKeyRequired)
    ));
    assert!(StripeHttps::new("").is_err());
    for p in [
        TestPayment {
            version: 1,
            amount_minor: 5000,
            currency: "usd".into(),
        },
        TestPayment {
            version: 1,
            amount_minor: 50,
            currency: "brl".into(),
        },
    ] {
        assert!(p.validate().is_err());
    }
}
#[sqlx::test(migrations = "./migrations")]
async fn two_posts_same_idempotency_key_then_get(pool: PgPool) {
    let a = seed(&pool).await;
    let fake = Fake::default();
    let d = adapter(pool.clone(), fake.clone());
    let x = d.deliver(&a).await.unwrap();
    let y = d.deliver(&a).await.unwrap();
    assert_eq!(x.payment_intent, y.payment_intent);
    assert!(x.evidence.is_some());
    let z = d.lookup(&a).await.unwrap().unwrap();
    assert_eq!(z.payment_intent, x.payment_intent);
    let s = fake.0.lock().unwrap();
    assert_eq!((s.posts, s.gets, s.executions), (2, 1, 1));
}
#[sqlx::test(migrations = "./migrations")]
async fn lost_response_replays_with_same_key_and_one_remote_effect(pool: PgPool) {
    let a = seed(&pool).await;
    let fake = Fake::default();
    fake.0.lock().unwrap().lose_first = true;
    let d = adapter(pool.clone(), fake.clone());
    assert!(matches!(d.deliver(&a).await, Err(StripeError::Transport)));
    assert!(d.deliver(&a).await.unwrap().evidence.is_some());
    let s = fake.0.lock().unwrap();
    assert_eq!((s.posts, s.executions), (2, 1));
}
#[sqlx::test(migrations = "./migrations")]
async fn expired_window_unknown_id_never_posts_again(pool: PgPool) {
    let a = seed(&pool).await;
    let fake = Fake::default();
    fake.0.lock().unwrap().lose_first = true;
    let d = adapter(pool.clone(), fake.clone());
    assert!(d.deliver(&a).await.is_err());
    expire(&pool).await;
    assert!(matches!(
        d.deliver(&a).await,
        Err(StripeError::WindowExpired)
    ));
    assert_eq!(fake.0.lock().unwrap().posts, 1);
}
#[sqlx::test(migrations = "./migrations")]
async fn expired_window_known_id_only_retrieves(pool: PgPool) {
    let a = seed(&pool).await;
    let fake = Fake::default();
    let d = adapter(pool.clone(), fake.clone());
    d.deliver(&a).await.unwrap();
    expire(&pool).await;
    d.deliver(&a).await.unwrap();
    let s = fake.0.lock().unwrap();
    assert_eq!((s.posts, s.gets), (1, 1));
}
#[sqlx::test(migrations = "./migrations")]
async fn live_mode_response_never_creates_evidence(pool: PgPool) {
    let a = seed(&pool).await;
    let fake = Fake::default();
    fake.0.lock().unwrap().live = true;
    let d = adapter(pool.clone(), fake);
    assert!(matches!(d.deliver(&a).await, Err(StripeError::Protocol(_))));
    let evidence: Option<Value> = sqlx::query_scalar("SELECT evidence FROM ritual_stripe_requests")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert!(evidence.is_none());
}
#[sqlx::test(migrations = "./migrations")]
async fn stale_epoch_and_changed_payload_never_reach_provider(pool: PgPool) {
    let mut a = seed(&pool).await;
    let fake = Fake::default();
    let d = adapter(pool.clone(), fake.clone());
    a.epoch = 99;
    assert!(d.deliver(&a).await.is_err());
    a.epoch = 1;
    a.payload = b"other".to_vec();
    assert!(d.deliver(&a).await.is_err());
    assert_eq!(fake.0.lock().unwrap().posts, 0);
}

#[sqlx::test(migrations = "./migrations")]
async fn pending_result_is_persisted_but_never_signed_as_success(pool: PgPool) {
    let a = seed(&pool).await;
    let fake = Fake::default();
    fake.0.lock().unwrap().pending = true;
    let d = adapter(pool.clone(), fake.clone());
    assert!(d.deliver(&a).await.unwrap().evidence.is_none());
    let observation = d.lookup(&a).await.unwrap().unwrap();
    assert!(observation.evidence.is_none());
    assert_eq!(observation.status, "processing");
}
#[sqlx::test(migrations = "./migrations")]
async fn mismatched_provider_metadata_is_rejected(pool: PgPool) {
    let a = seed(&pool).await;
    let fake = Fake::default();
    let d = adapter(pool.clone(), fake.clone());
    d.deliver(&a).await.unwrap();
    fake.0
        .lock()
        .unwrap()
        .body
        .as_mut()
        .unwrap()
        .metadata
        .arkhe_effect_id = Some("wrong".into());
    assert!(matches!(d.lookup(&a).await, Err(StripeError::Protocol(_))));
}

#[tokio::test]
async fn stripe_https_ignores_env_proxy_and_strips_client_secret() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    struct ProxyEnvGuard {
        saved: Vec<(&'static str, Option<String>)>,
    }
    impl ProxyEnvGuard {
        fn set(proxy_url: &str) -> Self {
            let keys = [
                "HTTP_PROXY",
                "HTTPS_PROXY",
                "ALL_PROXY",
                "http_proxy",
                "https_proxy",
                "all_proxy",
            ];
            let saved = keys
                .iter()
                .map(|&k| (k, std::env::var(k).ok()))
                .collect::<Vec<_>>();
            for &k in &keys {
                std::env::set_var(k, proxy_url);
            }
            Self { saved }
        }
    }
    impl Drop for ProxyEnvGuard {
        fn drop(&mut self) {
            for (k, v) in &self.saved {
                match v {
                    Some(val) => std::env::set_var(k, val),
                    None => std::env::remove_var(k),
                }
            }
        }
    }

    // Rejeita destinos fora de loopback ou metadata de nuvem em with_base_url.
    for bad_url in [
        "https://api.stripe.com",
        "http://169.254.169.254/latest/meta-data",
        "http://metadata.google.internal",
    ] {
        assert!(
            matches!(
                StripeHttps::with_base_url("sk_test_1234567890abcdef", bad_url),
                Err(StripeError::Protocol(_))
            ),
            "with_base_url deve rejeitar destino fora de loopback: {bad_url}"
        );
    }

    let proxy_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_addr = proxy_listener.local_addr().unwrap();
    let proxy_hits = Arc::new(AtomicUsize::new(0));
    let proxy_hits_bg = Arc::clone(&proxy_hits);
    let proxy_task = tokio::spawn(async move {
        while let Ok((mut socket, _)) = proxy_listener.accept().await {
            proxy_hits_bg.fetch_add(1, Ordering::SeqCst);
            let mut buf = [0u8; 1024];
            let _ = socket.read(&mut buf).await;
            let _ = socket
                .write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}",
                )
                .await;
        }
    });
    let _proxy_env = ProxyEnvGuard::set(&format!("http://{proxy_addr}"));

    let secret_marker = "pi_test_strip_secret_secret_must_never_be_retained";
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let responses = [
            format!(
                r#"{{"id":"pi_test_strip_secret","object":"payment_intent","livemode":false,"amount":50,"amount_received":50,"currency":"usd","status":"succeeded","client_secret":"{secret_marker}","created":1700000000,"metadata":{{"arkhe_effect_id":"aa","arkhe_payload_digest":"bb","extra_ignored":"x"}}}}"#
            ),
            r#"{"id":"pi_test_dup_key","object":"payment_intent","livemode":false,"amount":50,"currency":"usd","status":"succeeded","status":"canceled"}"#.to_string(),
        ];
        for body in responses {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 4096];
            let _ = stream.read(&mut buf).await;
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nrequest-id: req_egress_test\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            let _ = stream.write_all(resp.as_bytes()).await;
            let _ = stream.shutdown().await;
        }
    });

    let client = StripeHttps::with_base_url("sk_test_1234567890abcdef", format!("http://{addr}"))
        .expect("construir StripeHttps endurecido em loopback");

    // 1. Requisição ignora HTTP_PROXY/HTTPS_PROXY/ALL_PROXY e descarta client_secret.
    let resp = client
        .call(StripeCall::Retrieve {
            id: "pi_test_strip_secret".into(),
        })
        .await
        .expect("chamada Retrieve direta deve suceder sem passar pelo proxy");
    assert_eq!(resp.status, 200);
    assert_eq!(resp.request_id.as_deref(), Some("req_egress_test"));
    assert_eq!(resp.body.id, "pi_test_strip_secret");
    assert_eq!(resp.body.object, "payment_intent");
    assert_eq!(resp.body.livemode, Some(false));
    assert_eq!(resp.body.amount, Some(50));
    assert_eq!(resp.body.amount_received, Some(50));
    assert_eq!(resp.body.currency.as_deref(), Some("usd"));
    assert_eq!(resp.body.status, "succeeded");
    assert_eq!(resp.body.metadata.arkhe_effect_id.as_deref(), Some("aa"));
    assert_eq!(
        resp.body.metadata.arkhe_payload_digest.as_deref(),
        Some("bb")
    );

    let serialized = serde_json::to_string(&resp.body).unwrap();
    let debugged = format!("{resp:?}");
    assert!(
        !serialized.contains("client_secret") && !serialized.contains(secret_marker),
        "StripePaymentIntentSubset não pode reter nem serializar client_secret: {serialized}"
    );
    assert!(
        !debugged.contains("client_secret") && !debugged.contains(secret_marker),
        "StripeResponse Debug não pode reter client_secret: {debugged}"
    );
    assert_eq!(
        proxy_hits.load(Ordering::SeqCst),
        0,
        "StripeHttps deve aplicar .no_proxy() e ignorar HTTP_PROXY/HTTPS_PROXY/ALL_PROXY"
    );

    // 2. F0.1: resposta JSON com chave duplicada deve ser rejeitada de forma fail-closed.
    let dup_err = client
        .call(StripeCall::Retrieve {
            id: "pi_test_dup_key".into(),
        })
        .await
        .expect_err("resposta JSON com chave duplicada deve falhar fechado (F0.1)");
    assert!(
        matches!(dup_err, StripeError::Protocol(_)),
        "esperado StripeError::Protocol para chave JSON duplicada, obtido: {dup_err:?}"
    );
    assert_eq!(
        proxy_hits.load(Ordering::SeqCst),
        0,
        "nenhuma chamada de StripeHttps pode ser desviada para o proxy de ambiente"
    );

    server.await.unwrap();
    proxy_task.abort();
}
