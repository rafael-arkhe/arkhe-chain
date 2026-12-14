//! Gateway federado de E-stop (`arkhe-safety-gateway`).
//!
//! Unifica o bloqueio de segurança entre `arkhe-safety-daemon`, `arkhe-jules`
//! (traduzindo o framing de 4 bytes para `SafetyPlaneSidecar`), `SafetyPlane.sol`
//! via relayer de `xclock-heartbeat-supervisor` e o runtime Python `arkhe`.

pub mod admin_socket;
pub mod daemon_client;
pub mod jules_bridge;
pub mod jules_wire;
pub mod relayer;
