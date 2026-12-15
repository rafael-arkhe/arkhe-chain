//! Minimal direct-subcrate facade for libp2p transport, noise, yamux, swarm,
//! and request-response without pulling the `libp2p` umbrella crate's unused
//! optional `libp2p-dns`/`libp2p-mdns` (`hickory-proto 0.25`) dependencies.

pub use libp2p_connection_limits as connection_limits;
pub use libp2p_core::{multiaddr, upgrade, Multiaddr, Transport};
pub use libp2p_identity as identity;
pub use libp2p_identity::PeerId;
pub use libp2p_noise as noise;
pub use libp2p_request_response as request_response;
pub use libp2p_swarm::{self as swarm, NetworkBehaviour, StreamProtocol, Swarm};
pub use libp2p_tcp as tcp;
pub use libp2p_yamux as yamux;

use std::convert::Infallible;

pub struct SwarmBuilder {
    keypair: identity::Keypair,
}

pub struct TokioSwarmBuilder {
    keypair: identity::Keypair,
}

pub struct TransportSwarmBuilder {
    keypair: identity::Keypair,
    transport: libp2p_core::transport::Boxed<(PeerId, libp2p_core::muxing::StreamMuxerBox)>,
}

pub struct BehaviourSwarmBuilder<B: NetworkBehaviour> {
    peer_id: PeerId,
    transport: libp2p_core::transport::Boxed<(PeerId, libp2p_core::muxing::StreamMuxerBox)>,
    behaviour: B,
    config: swarm::Config,
}

impl SwarmBuilder {
    pub fn with_existing_identity(keypair: identity::Keypair) -> Self {
        Self { keypair }
    }

    pub fn with_tokio(self) -> TokioSwarmBuilder {
        TokioSwarmBuilder {
            keypair: self.keypair,
        }
    }
}

impl TokioSwarmBuilder {
    pub fn with_tcp<FNoise, FYamux>(
        self,
        tcp_config: tcp::Config,
        noise_fn: FNoise,
        yamux_fn: FYamux,
    ) -> Result<TransportSwarmBuilder, noise::Error>
    where
        FNoise: FnOnce(&identity::Keypair) -> Result<noise::Config, noise::Error>,
        FYamux: FnOnce() -> yamux::Config,
    {
        let noise_cfg = noise_fn(&self.keypair)?;
        let yamux_cfg = yamux_fn();
        let transport = tcp::tokio::Transport::new(tcp_config)
            .upgrade(upgrade::Version::V1Lazy)
            .authenticate(noise_cfg)
            .multiplex(yamux_cfg)
            .boxed();
        Ok(TransportSwarmBuilder {
            keypair: self.keypair,
            transport,
        })
    }
}

impl TransportSwarmBuilder {
    pub fn with_behaviour<B, F>(
        self,
        behaviour_fn: F,
    ) -> Result<BehaviourSwarmBuilder<B>, Infallible>
    where
        B: NetworkBehaviour,
        F: FnOnce(&identity::Keypair) -> B,
    {
        let peer_id = self.keypair.public().to_peer_id();
        let behaviour = behaviour_fn(&self.keypair);
        Ok(BehaviourSwarmBuilder {
            peer_id,
            transport: self.transport,
            behaviour,
            config: swarm::Config::with_tokio_executor(),
        })
    }
}

impl<B: NetworkBehaviour> BehaviourSwarmBuilder<B> {
    pub fn with_swarm_config<F>(mut self, f: F) -> Self
    where
        F: FnOnce(swarm::Config) -> swarm::Config,
    {
        self.config = f(self.config);
        self
    }

    pub fn build(self) -> Swarm<B> {
        Swarm::new(self.transport, self.behaviour, self.peer_id, self.config)
    }
}
