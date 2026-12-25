pub mod http;
pub mod journal_actor;
pub mod keystore;
pub mod replay_store;
pub mod service;

pub use arkhe_governance_journal::{
    verify_slh_dsa_contingency_envelope, SlhDsaContingencyCanonicalPayload, SlhDsaContingencyEntry,
    SlhDsaContingencyTrustPolicy, SlhDsaEmergencyRotationParams, VerifiedSlhDsaContingencyEnvelope,
    SLH_DSA_CONTINGENCY_PAYLOAD_DOMAIN,
};
pub use http::{
    build_router, require_bearer_auth_middleware, ErrorResponse, HealthResponse, HttpGatewayState,
    RSI_INGEST_BODY_LIMIT_BYTES, SLH_DSA_CONTINGENCY_BODY_LIMIT_BYTES,
};
pub use journal_actor::{
    JournalActorError, RecordGatewayEventRequest, RecordSlhDsaEmergencyRotationRequest,
    ReplayJournalActor, ReplayJournalCommand, ReplayJournalHandle,
    DEFAULT_JOURNAL_BACKPRESSURE_TIMEOUT, DEFAULT_JOURNAL_CHANNEL_CAPACITY,
};
pub use keystore::{
    read_custodied_key_file, GatewayKeyProvider, IsolatedGatewayKeystore, KeyCustodyError,
};
pub use replay_store::{PersistentReplayStore, ReplayError};
pub use service::{
    GatewayError, IngestRsiRequest, IngestRsiResponse, L4GatewayService, SlhDsaContingencyRequest,
    SlhDsaContingencyResponse, WeightArtifactManifest, MAX_SLH_DSA_PAYLOAD_HEX_LEN,
    WEIGHT_MANIFEST_DOMAIN,
};
