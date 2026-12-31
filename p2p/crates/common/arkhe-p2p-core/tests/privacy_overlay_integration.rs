//! Testes de integração e negativos (fail-closed) do Plano P3 (Privacidade & Overlay Gateways)
//! e da separação normativa de domínios (`I-06` / `P2P-AC13`, `P2P-AC14`, `P2P-AC15`, `P2P-AC28`).

use arkhe_p2p_core::{
    hash_blake3, Digest32, FallbackPolicy, GatewayHealthStatus, GatewaySessionBinding,
    OverlayDaemonKind, OverlayGatewayHealthProbe, OverlayGatewayTarget, PrivacyAuditEventKind,
    PrivacyMode, PrivacyOverlayAuditEvent, PrivacyOverlayAuditSink, PrivacyOverlayEnforcer,
    PrivacyOverlayError, PrivacySessionRequest, RuntimeDomain, TorGatewayConfig,
    WireGuardGatewayConfig, STANDARD_IP_EXPOSURE_NOTICE,
};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex};

/// Endereço Tor `.onion` v3 sintaticamente válido (56 chars base32 minúsculos + byte versão `0x03`).
/// Os dois últimos chars `'a'` (00000) e `'d'` (00011) codificam exatamente o byte final `0x03`.
const VALID_TOR_V3_ONION: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaad.onion";

const NOW_UNIX: u64 = 1_760_000_100;

struct MockGatewayProbe {
    tor_response: Result<GatewayHealthStatus, PrivacyOverlayError>,
    wg_response: Result<GatewayHealthStatus, PrivacyOverlayError>,
}

impl OverlayGatewayHealthProbe for MockGatewayProbe {
    fn probe_tor(
        &self,
        _config: &TorGatewayConfig,
    ) -> Result<GatewayHealthStatus, PrivacyOverlayError> {
        self.tor_response.clone()
    }

    fn probe_wireguard(
        &self,
        _config: &WireGuardGatewayConfig,
    ) -> Result<GatewayHealthStatus, PrivacyOverlayError> {
        self.wg_response.clone()
    }
}

struct RecordingP6AuditSink {
    events: Arc<Mutex<Vec<PrivacyOverlayAuditEvent>>>,
}

impl PrivacyOverlayAuditSink for RecordingP6AuditSink {
    fn record_event(&self, event: PrivacyOverlayAuditEvent) {
        self.events.lock().expect("lock p6 sink").push(event);
    }
}

fn valid_tor_config() -> TorGatewayConfig {
    TorGatewayConfig {
        gateway_id: "tor-gw-sp-01".to_string(),
        onion_address: VALID_TOR_V3_ONION.to_string(),
        port: 9050,
        max_circuit_age_secs: 120,
    }
}

fn valid_wg_config() -> WireGuardGatewayConfig {
    WireGuardGatewayConfig {
        gateway_id: "wg-gw-sp-01".to_string(),
        peer_public_key: [0x42; 32],
        gateway_endpoint: SocketAddr::new(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 10)), 51820),
        allowed_ips: vec!["10.42.0.0/24".to_string(), "fd42:1234::/48".to_string()],
        max_handshake_age_secs: 180,
    }
}

fn healthy_tor_status(attestation: Option<Digest32>) -> GatewayHealthStatus {
    GatewayHealthStatus {
        gateway_id: "tor-gw-sp-01".to_string(),
        gateway_domain: RuntimeDomain::PersistentService,
        daemon_kind: OverlayDaemonKind::TorGateway,
        available: true,
        circuit_verified: true,
        last_handshake_at_secs: Some(NOW_UNIX - 30),
        session_attestation_digest: attestation,
    }
}

fn healthy_wg_status(attestation: Option<Digest32>) -> GatewayHealthStatus {
    GatewayHealthStatus {
        gateway_id: "wg-gw-sp-01".to_string(),
        gateway_domain: RuntimeDomain::PersistentService,
        daemon_kind: OverlayDaemonKind::WireGuardGateway,
        available: true,
        circuit_verified: true,
        last_handshake_at_secs: Some(NOW_UNIX - 45),
        session_attestation_digest: attestation,
    }
}

#[test]
fn neg_p3_clearnet_fallback_when_tor_or_wireguard_unavailable_must_fail_closed() {
    let sink_events = Arc::new(Mutex::new(Vec::new()));
    let sink = RecordingP6AuditSink {
        events: Arc::clone(&sink_events),
    };

    // 1. Tor indisponível e WireGuard com handshake expirado -> ambos devem falhar fechado.
    let probe = MockGatewayProbe {
        tor_response: Ok(GatewayHealthStatus {
            available: false,
            ..healthy_tor_status(None)
        }),
        wg_response: Ok(GatewayHealthStatus {
            last_handshake_at_secs: Some(NOW_UNIX - 360), // > max_handshake_age_secs (180)
            ..healthy_wg_status(None)
        }),
    };

    let mut enforcer = PrivacyOverlayEnforcer::with_audit_sink(probe, Box::new(sink));

    // Tentativa explícita de fallback clearnet em TorOnion falha fechado imediatamente.
    let tor_fallback_req = PrivacySessionRequest {
        caller_domain: RuntimeDomain::PersistentService,
        requested_mode: PrivacyMode::TorOnion,
        fallback_policy: FallbackPolicy::AttemptClearnetFallback,
        gateway_target: OverlayGatewayTarget::Tor(valid_tor_config()),
        session_binding: Some(GatewaySessionBinding::NativeLocalDaemon),
    };
    let err = enforcer
        .enforce_privacy_session(&tor_fallback_req, NOW_UNIX)
        .expect_err("fallback para clearnet em TorOnion deve falhar fechado");
    assert!(matches!(
        err,
        PrivacyOverlayError::ClearnetFallbackForbidden {
            requested_mode: PrivacyMode::TorOnion,
            ..
        }
    ));

    // Tentativa explícita de fallback clearnet em WireGuard falha fechado imediatamente.
    let wg_fallback_req = PrivacySessionRequest {
        caller_domain: RuntimeDomain::PersistentService,
        requested_mode: PrivacyMode::WireGuard,
        fallback_policy: FallbackPolicy::AttemptClearnetFallback,
        gateway_target: OverlayGatewayTarget::WireGuard(valid_wg_config()),
        session_binding: Some(GatewaySessionBinding::NativeLocalDaemon),
    };
    let err = enforcer
        .enforce_privacy_session(&wg_fallback_req, NOW_UNIX)
        .expect_err("fallback para clearnet em WireGuard deve falhar fechado");
    assert!(matches!(
        err,
        PrivacyOverlayError::ClearnetFallbackForbidden {
            requested_mode: PrivacyMode::WireGuard,
            ..
        }
    ));

    // Mesmo com FallbackPolicy::FailClosed, Tor indisponível falha fechado (jamais degrada para Standard).
    let tor_down_req = PrivacySessionRequest {
        caller_domain: RuntimeDomain::PersistentService,
        requested_mode: PrivacyMode::TorOnion,
        fallback_policy: FallbackPolicy::FailClosed,
        gateway_target: OverlayGatewayTarget::Tor(valid_tor_config()),
        session_binding: Some(GatewaySessionBinding::NativeLocalDaemon),
    };
    let err = enforcer
        .enforce_privacy_session(&tor_down_req, NOW_UNIX)
        .expect_err("Tor indisponível deve falhar fechado");
    assert!(matches!(
        err,
        PrivacyOverlayError::GatewayUnavailable {
            mode: PrivacyMode::TorOnion,
            ..
        }
    ));

    // WireGuard com handshake vencido falha fechado com StaleHandshake.
    let wg_stale_req = PrivacySessionRequest {
        caller_domain: RuntimeDomain::PersistentService,
        requested_mode: PrivacyMode::WireGuard,
        fallback_policy: FallbackPolicy::FailClosed,
        gateway_target: OverlayGatewayTarget::WireGuard(valid_wg_config()),
        session_binding: Some(GatewaySessionBinding::NativeLocalDaemon),
    };
    let err = enforcer
        .enforce_privacy_session(&wg_stale_req, NOW_UNIX)
        .expect_err("WireGuard com handshake vencido deve falhar fechado");
    assert!(matches!(
        err,
        PrivacyOverlayError::StaleHandshake {
            mode: PrivacyMode::WireGuard,
            ..
        }
    ));

    // Todos os 4 bloqueios devem ter sido emitidos para o Plano P6 com fail_closed = true.
    let recorded = sink_events.lock().expect("lock p6 events");
    assert_eq!(recorded.len(), 4);
    assert_eq!(enforcer.audit_events().len(), 4);
    assert!(recorded
        .iter()
        .all(|ev| ev.source_plane == "P3" && ev.target_plane == "P6" && ev.fail_closed));
    assert_eq!(
        recorded[0].event_kind,
        PrivacyAuditEventKind::ClearnetFallbackBlocked
    );
    assert_eq!(
        recorded[1].event_kind,
        PrivacyAuditEventKind::ClearnetFallbackBlocked
    );
    assert_eq!(
        recorded[2].event_kind,
        PrivacyAuditEventKind::GatewayUnavailableRejected
    );
    assert_eq!(
        recorded[3].event_kind,
        PrivacyAuditEventKind::StaleHandshakeRejected
    );
}

#[test]
fn neg_p3_browser_or_serverless_cannot_host_overlay_daemon() {
    let probe = MockGatewayProbe {
        tor_response: Ok(healthy_tor_status(None)),
        wg_response: Ok(healthy_wg_status(None)),
    };
    let mut enforcer = PrivacyOverlayEnforcer::new(probe);

    let forbidden_domains = [
        RuntimeDomain::BrowserNode,
        RuntimeDomain::ServerlessStateless,
    ];
    let all_daemons = [
        OverlayDaemonKind::TorGateway,
        OverlayDaemonKind::WireGuardGateway,
        OverlayDaemonKind::FullNodeDht,
        OverlayDaemonKind::CircuitRelayV2,
        OverlayDaemonKind::StunTurn,
        OverlayDaemonKind::Warden,
    ];

    for domain in forbidden_domains {
        assert!(!domain.can_host_overlay_daemon());
        for daemon in all_daemons {
            let err = enforcer
                .enforce_daemon_hosting(domain, daemon, NOW_UNIX)
                .expect_err("domínio não persistente jamais pode hospedar daemon de overlay");
            assert_eq!(
                err,
                PrivacyOverlayError::OverlayDaemonForbiddenInDomain { domain, daemon }
            );
        }
    }

    assert_eq!(enforcer.audit_events().len(), 12);
    assert!(enforcer.audit_events().iter().all(|ev| {
        ev.event_kind == PrivacyAuditEventKind::DaemonHostingDenied
            && ev.fail_closed
            && ev.target_plane == "P6"
    }));
}

#[test]
fn neg_p3_browser_cannot_claim_native_tor_or_wireguard_without_verified_gateway() {
    let valid_token = hash_blake3(b"verified-browser-gateway-session-01");
    let wrong_token = hash_blake3(b"forged-browser-session-token");

    let probe = MockGatewayProbe {
        tor_response: Ok(healthy_tor_status(Some(valid_token))),
        wg_response: Ok(healthy_wg_status(Some(valid_token))),
    };
    let mut enforcer = PrivacyOverlayEnforcer::new(probe);

    // 1. BrowserNode tentando Tor nativo (NativeLocalDaemon) -> bloqueado.
    let native_tor = PrivacySessionRequest {
        caller_domain: RuntimeDomain::BrowserNode,
        requested_mode: PrivacyMode::TorOnion,
        fallback_policy: FallbackPolicy::FailClosed,
        gateway_target: OverlayGatewayTarget::Tor(valid_tor_config()),
        session_binding: Some(GatewaySessionBinding::NativeLocalDaemon),
    };
    let err = enforcer
        .enforce_privacy_session(&native_tor, NOW_UNIX)
        .expect_err("BrowserNode não pode afirmar Tor nativo");
    assert_eq!(
        err,
        PrivacyOverlayError::NativeOverlayForbiddenInDomain {
            domain: RuntimeDomain::BrowserNode,
            requested_mode: PrivacyMode::TorOnion,
        }
    );

    // 2. BrowserNode tentando WireGuard sem binding (None) -> bloqueado.
    let unbound_wg = PrivacySessionRequest {
        caller_domain: RuntimeDomain::BrowserNode,
        requested_mode: PrivacyMode::WireGuard,
        fallback_policy: FallbackPolicy::FailClosed,
        gateway_target: OverlayGatewayTarget::WireGuard(valid_wg_config()),
        session_binding: None,
    };
    let err = enforcer
        .enforce_privacy_session(&unbound_wg, NOW_UNIX)
        .expect_err("BrowserNode não pode afirmar WireGuard sem gateway verificado");
    assert_eq!(
        err,
        PrivacyOverlayError::NativeOverlayForbiddenInDomain {
            domain: RuntimeDomain::BrowserNode,
            requested_mode: PrivacyMode::WireGuard,
        }
    );

    // 3. BrowserNode com gateway delegado apontando para BrowserNode (não PersistentService) -> bloqueado.
    let spoofed_domain = PrivacySessionRequest {
        caller_domain: RuntimeDomain::BrowserNode,
        requested_mode: PrivacyMode::TorOnion,
        fallback_policy: FallbackPolicy::FailClosed,
        gateway_target: OverlayGatewayTarget::Tor(valid_tor_config()),
        session_binding: Some(GatewaySessionBinding::DelegatedPersistentGateway {
            gateway_domain: RuntimeDomain::BrowserNode,
            session_token_digest: valid_token,
        }),
    };
    let err = enforcer
        .enforce_privacy_session(&spoofed_domain, NOW_UNIX)
        .expect_err("gateway delegado fora de PersistentService deve falhar fechado");
    assert!(matches!(
        err,
        PrivacyOverlayError::UnverifiedGatewaySession {
            domain: RuntimeDomain::BrowserNode,
            requested_mode: PrivacyMode::TorOnion,
            ..
        }
    ));

    // 4. BrowserNode com digest zero -> bloqueado.
    let zero_digest = PrivacySessionRequest {
        caller_domain: RuntimeDomain::BrowserNode,
        requested_mode: PrivacyMode::WireGuard,
        fallback_policy: FallbackPolicy::FailClosed,
        gateway_target: OverlayGatewayTarget::WireGuard(valid_wg_config()),
        session_binding: Some(GatewaySessionBinding::DelegatedPersistentGateway {
            gateway_domain: RuntimeDomain::PersistentService,
            session_token_digest: Digest32::ZERO,
        }),
    };
    let err = enforcer
        .enforce_privacy_session(&zero_digest, NOW_UNIX)
        .expect_err("session_token_digest zero deve falhar fechado");
    assert!(matches!(
        err,
        PrivacyOverlayError::UnverifiedGatewaySession { .. }
    ));

    // 5. BrowserNode com token divergente da atestação do gateway P3 -> bloqueado.
    let mismatched_attestation = PrivacySessionRequest {
        caller_domain: RuntimeDomain::BrowserNode,
        requested_mode: PrivacyMode::TorOnion,
        fallback_policy: FallbackPolicy::FailClosed,
        gateway_target: OverlayGatewayTarget::Tor(valid_tor_config()),
        session_binding: Some(GatewaySessionBinding::DelegatedPersistentGateway {
            gateway_domain: RuntimeDomain::PersistentService,
            session_token_digest: wrong_token,
        }),
    };
    let err = enforcer
        .enforce_privacy_session(&mismatched_attestation, NOW_UNIX)
        .expect_err("atestação divergente do gateway deve falhar fechado");
    assert!(matches!(
        err,
        PrivacyOverlayError::UnverifiedGatewaySession { .. }
    ));

    assert_eq!(enforcer.audit_events().len(), 5);
    assert!(enforcer.audit_events().iter().all(|ev| {
        ev.event_kind == PrivacyAuditEventKind::UnverifiedBrowserSessionRejected && ev.fail_closed
    }));
}

#[test]
fn neg_p3_invalid_tor_v3_and_wireguard_clearnet_routes_must_fail_closed() {
    // Tor v2 (16 chars), clearnet, maiúsculas, porta 0 e versão != 0x03.
    let invalid_tor_cases = [
        TorGatewayConfig {
            onion_address: "abcdefghijklmnop.onion".to_string(), // v2 (16 chars)
            ..valid_tor_config()
        },
        TorGatewayConfig {
            onion_address: "example.com".to_string(),
            ..valid_tor_config()
        },
        TorGatewayConfig {
            onion_address: VALID_TOR_V3_ONION.to_uppercase(),
            ..valid_tor_config()
        },
        TorGatewayConfig {
            // byte de versão 0x02 ('c' = 2) em vez de 0x03 ('d' = 3)
            onion_address: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaac.onion"
                .to_string(),
            ..valid_tor_config()
        },
        TorGatewayConfig {
            port: 0,
            ..valid_tor_config()
        },
    ];
    for cfg in invalid_tor_cases {
        assert!(
            matches!(
                cfg.validate(),
                Err(PrivacyOverlayError::InvalidTorConfig { .. })
            ),
            "config Tor inválida deveria falhar: {cfg:?}"
        );
    }

    // WireGuard: chave pública toda-zero e endpoint 0.0.0.0.
    let zero_key = WireGuardGatewayConfig {
        peer_public_key: [0u8; 32],
        ..valid_wg_config()
    };
    assert!(matches!(
        zero_key.validate(),
        Err(PrivacyOverlayError::InvalidWireGuardConfig { .. })
    ));

    let unspecified_ep = WireGuardGatewayConfig {
        gateway_endpoint: SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 51820),
        ..valid_wg_config()
    };
    assert!(matches!(
        unspecified_ep.validate(),
        Err(PrivacyOverlayError::InvalidWireGuardConfig { .. })
    ));

    // WireGuard: rotas clearnet não autorizadas (0.0.0.0/0, ::/0, IP público, supernet 10.0.0.0/4).
    for forbidden_cidr in [
        "0.0.0.0/0",
        "::/0",
        "8.8.8.8/32",
        "10.0.0.0/4",
        "2001:db8::/32",
    ] {
        let bad_route = WireGuardGatewayConfig {
            allowed_ips: vec![forbidden_cidr.to_string()],
            ..valid_wg_config()
        };
        assert_eq!(
            bad_route.validate(),
            Err(PrivacyOverlayError::UnauthorizedClearnetRoute {
                cidr: forbidden_cidr.to_string(),
            })
        );
    }
}

#[test]
fn pos_p3_tor_onion_persistent_service_and_verified_browser_gateway() {
    let browser_token = hash_blake3(b"tor-browser-verified-session");
    let probe = MockGatewayProbe {
        tor_response: Ok(healthy_tor_status(Some(browser_token))),
        wg_response: Ok(healthy_wg_status(None)),
    };
    let mut enforcer = PrivacyOverlayEnforcer::new(probe);

    // PersistentService com daemon local Tor.
    let local_req = PrivacySessionRequest {
        caller_domain: RuntimeDomain::PersistentService,
        requested_mode: PrivacyMode::TorOnion,
        fallback_policy: FallbackPolicy::FailClosed,
        gateway_target: OverlayGatewayTarget::Tor(valid_tor_config()),
        session_binding: Some(GatewaySessionBinding::NativeLocalDaemon),
    };
    let local_session = enforcer
        .enforce_privacy_session(&local_req, NOW_UNIX)
        .expect("TorOnion em PersistentService saudável deve ser aceito");
    assert_eq!(local_session.effective_mode, PrivacyMode::TorOnion);
    assert!(!local_session.ip_visible_to_peer_or_relay);
    assert_eq!(
        local_session.hosted_by_domain,
        Some(RuntimeDomain::PersistentService)
    );
    assert!(!local_session.is_delegated_gateway);

    // BrowserNode com sessão delegada verificada em gateway P3 (PersistentService).
    let browser_req = PrivacySessionRequest {
        caller_domain: RuntimeDomain::BrowserNode,
        requested_mode: PrivacyMode::TorOnion,
        fallback_policy: FallbackPolicy::FailClosed,
        gateway_target: OverlayGatewayTarget::Tor(valid_tor_config()),
        session_binding: Some(GatewaySessionBinding::DelegatedPersistentGateway {
            gateway_domain: RuntimeDomain::PersistentService,
            session_token_digest: browser_token,
        }),
    };
    let browser_session = enforcer
        .enforce_privacy_session(&browser_req, NOW_UNIX)
        .expect("BrowserNode com sessão delegada verificada via Tor deve ser aceito");
    assert_eq!(browser_session.effective_mode, PrivacyMode::TorOnion);
    assert!(!browser_session.ip_visible_to_peer_or_relay);
    assert!(browser_session.is_delegated_gateway);
    assert_eq!(
        browser_session.hosted_by_domain,
        Some(RuntimeDomain::PersistentService)
    );
}

#[test]
fn pos_p3_wireguard_persistent_service_and_verified_browser_gateway() {
    let browser_token = hash_blake3(b"wg-browser-verified-session");
    let probe = MockGatewayProbe {
        tor_response: Ok(healthy_tor_status(None)),
        wg_response: Ok(healthy_wg_status(Some(browser_token))),
    };
    let mut enforcer = PrivacyOverlayEnforcer::new(probe);

    let local_req = PrivacySessionRequest {
        caller_domain: RuntimeDomain::PersistentService,
        requested_mode: PrivacyMode::WireGuard,
        fallback_policy: FallbackPolicy::FailClosed,
        gateway_target: OverlayGatewayTarget::WireGuard(valid_wg_config()),
        session_binding: Some(GatewaySessionBinding::NativeLocalDaemon),
    };
    let local_session = enforcer
        .enforce_privacy_session(&local_req, NOW_UNIX)
        .expect("WireGuard em PersistentService saudável deve ser aceito");
    assert_eq!(local_session.effective_mode, PrivacyMode::WireGuard);
    assert!(!local_session.ip_visible_to_peer_or_relay);
    assert_eq!(local_session.gateway_id.as_deref(), Some("wg-gw-sp-01"));

    let browser_req = PrivacySessionRequest {
        caller_domain: RuntimeDomain::BrowserNode,
        requested_mode: PrivacyMode::WireGuard,
        fallback_policy: FallbackPolicy::FailClosed,
        gateway_target: OverlayGatewayTarget::WireGuard(valid_wg_config()),
        session_binding: Some(GatewaySessionBinding::DelegatedPersistentGateway {
            gateway_domain: RuntimeDomain::PersistentService,
            session_token_digest: browser_token,
        }),
    };
    let browser_session = enforcer
        .enforce_privacy_session(&browser_req, NOW_UNIX)
        .expect("BrowserNode com sessão delegada verificada via WireGuard deve ser aceito");
    assert_eq!(browser_session.effective_mode, PrivacyMode::WireGuard);
    assert!(browser_session.is_delegated_gateway);
    assert!(!browser_session.ip_visible_to_peer_or_relay);
}

#[test]
fn pos_p3_standard_mode_is_honest_about_ip_visibility_and_persistent_service_hosts_daemons() {
    let probe = MockGatewayProbe {
        tor_response: Ok(healthy_tor_status(None)),
        wg_response: Ok(healthy_wg_status(None)),
    };
    let mut enforcer = PrivacyOverlayEnforcer::new(probe);

    // PersistentService pode hospedar todos os 6 OverlayDaemonKind.
    for daemon in [
        OverlayDaemonKind::TorGateway,
        OverlayDaemonKind::WireGuardGateway,
        OverlayDaemonKind::FullNodeDht,
        OverlayDaemonKind::CircuitRelayV2,
        OverlayDaemonKind::StunTurn,
        OverlayDaemonKind::Warden,
    ] {
        enforcer
            .enforce_daemon_hosting(RuntimeDomain::PersistentService, daemon, NOW_UNIX)
            .expect("PersistentService deve poder hospedar qualquer daemon de overlay");
    }

    // Modo Standard em BrowserNode é honesto sobre IP visível ao peer e STUN/TURN.
    let standard_req = PrivacySessionRequest {
        caller_domain: RuntimeDomain::BrowserNode,
        requested_mode: PrivacyMode::Standard,
        fallback_policy: FallbackPolicy::FailClosed,
        gateway_target: OverlayGatewayTarget::None,
        session_binding: None,
    };
    let session = enforcer
        .enforce_privacy_session(&standard_req, NOW_UNIX)
        .expect("modo Standard honesto deve ser aceito");
    assert_eq!(session.effective_mode, PrivacyMode::Standard);
    assert!(session.ip_visible_to_peer_or_relay);
    assert_eq!(session.ip_exposure_disclosure, STANDARD_IP_EXPOSURE_NOTICE);
    assert!(session.gateway_id.is_none());
    assert!(!session.is_delegated_gateway);
}

#[test]
fn pos_and_neg_p3_tor_over_wireguard_requires_both_gateways_healthy() {
    use std::str::FromStr;

    // 1. Contrato de parsing e predicados do modo composto TorOverWireGuard.
    for raw in [
        "tor_over_wireguard",
        "tor-over-wireguard",
        "tor_over_wg",
        "TOR_OVER_WIREGUARD",
    ] {
        let parsed = PrivacyMode::from_str(raw).expect("tor_over_wireguard deve ser aceito");
        assert_eq!(parsed, PrivacyMode::TorOverWireGuard);
        assert_eq!(parsed.as_str(), "tor_over_wireguard");
        assert!(parsed.requires_tor());
        assert!(parsed.requires_wireguard());
        assert!(parsed.requires_overlay_gateway());
        assert!(!parsed.allows_direct_clearnet());
        assert!(!parsed.is_ip_visible_to_peer_or_relay());
    }

    // 2. Com ambos os gateways (Tor + WireGuard) saudáveis, a sessão composta é estabelecida.
    let healthy_probe = MockGatewayProbe {
        tor_response: Ok(healthy_tor_status(None)),
        wg_response: Ok(healthy_wg_status(None)),
    };
    let mut enforcer = PrivacyOverlayEnforcer::new(healthy_probe);
    let composite_req = PrivacySessionRequest {
        caller_domain: RuntimeDomain::PersistentService,
        requested_mode: PrivacyMode::TorOverWireGuard,
        fallback_policy: FallbackPolicy::FailClosed,
        gateway_target: OverlayGatewayTarget::TorOverWireGuard {
            tor: valid_tor_config(),
            wireguard: valid_wg_config(),
        },
        session_binding: Some(GatewaySessionBinding::NativeLocalDaemon),
    };
    let session = enforcer
        .enforce_privacy_session(&composite_req, NOW_UNIX)
        .expect("TorOverWireGuard com Tor e WireGuard saudáveis deve ser aceito");
    assert_eq!(session.effective_mode, PrivacyMode::TorOverWireGuard);
    assert!(!session.ip_visible_to_peer_or_relay);
    assert_eq!(
        session.gateway_id.as_deref(),
        Some("tor-gw-sp-01+wg-gw-sp-01")
    );

    // 3. Alvo parcial (apenas Tor ou apenas WireGuard) falha fechado com ModeTargetMismatch.
    let tor_only_target = PrivacySessionRequest {
        gateway_target: OverlayGatewayTarget::Tor(valid_tor_config()),
        ..composite_req.clone()
    };
    assert_eq!(
        enforcer
            .enforce_privacy_session(&tor_only_target, NOW_UNIX)
            .expect_err("alvo apenas Tor deve falhar fechado em TorOverWireGuard"),
        PrivacyOverlayError::ModeTargetMismatch {
            requested_mode: PrivacyMode::TorOverWireGuard,
        }
    );

    // 4. Tentativa de fallback clearnet falha fechado imediatamente.
    let clearnet_fallback = PrivacySessionRequest {
        fallback_policy: FallbackPolicy::AttemptClearnetFallback,
        ..composite_req.clone()
    };
    assert!(matches!(
        enforcer
            .enforce_privacy_session(&clearnet_fallback, NOW_UNIX)
            .expect_err("fallback clearnet deve falhar fechado em TorOverWireGuard"),
        PrivacyOverlayError::ClearnetFallbackForbidden {
            requested_mode: PrivacyMode::TorOverWireGuard,
            ..
        }
    ));

    // 5. Se Tor cair enquanto WireGuard está saudável -> falha fechado.
    let tor_down_probe = MockGatewayProbe {
        tor_response: Ok(GatewayHealthStatus {
            available: false,
            ..healthy_tor_status(None)
        }),
        wg_response: Ok(healthy_wg_status(None)),
    };
    let mut tor_down_enforcer = PrivacyOverlayEnforcer::new(tor_down_probe);
    assert!(matches!(
        tor_down_enforcer
            .enforce_privacy_session(&composite_req, NOW_UNIX)
            .expect_err("Tor indisponível deve bloquear TorOverWireGuard"),
        PrivacyOverlayError::GatewayUnavailable {
            mode: PrivacyMode::TorOverWireGuard,
            ..
        }
    ));

    // 6. Se WireGuard tiver handshake expirado enquanto Tor está saudável -> falha fechado.
    let wg_stale_probe = MockGatewayProbe {
        tor_response: Ok(healthy_tor_status(None)),
        wg_response: Ok(GatewayHealthStatus {
            last_handshake_at_secs: Some(NOW_UNIX - 360),
            ..healthy_wg_status(None)
        }),
    };
    let mut wg_stale_enforcer = PrivacyOverlayEnforcer::new(wg_stale_probe);
    assert!(matches!(
        wg_stale_enforcer
            .enforce_privacy_session(&composite_req, NOW_UNIX)
            .expect_err("WireGuard expirado deve bloquear TorOverWireGuard"),
        PrivacyOverlayError::StaleHandshake {
            mode: PrivacyMode::TorOverWireGuard,
            ..
        }
    ));
}
