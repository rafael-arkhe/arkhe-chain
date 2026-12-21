pub mod http;
pub mod journal_actor;
pub mod keystore;
pub mod replay_store;
pub mod service;

pub use arkhe_governance_journal::{
    SlhDsaContingencyCanonicalPayload, SlhDsaContingencyEntry, SlhDsaContingencyTrustPolicy,
    SlhDsaEmergencyRotationParams, SLH_DSA_CONTINGENCY_PAYLOAD_DOMAIN,
};
pub use http::{build_router, ErrorResponse, HealthResponse, HttpGatewayState};
pub use journal_actor::{
    JournalActorError, RecordGatewayEventRequest, RecordSlhDsaEmergencyRotationRequest,
    ReplayJournalActor, ReplayJournalCommand, ReplayJournalHandle,
    VerifyAndRecordSlhDsaContingencyRequest, DEFAULT_JOURNAL_BACKPRESSURE_TIMEOUT,
    DEFAULT_JOURNAL_CHANNEL_CAPACITY,
};
pub use keystore::{
    read_custodied_key_file, GatewayKeyProvider, IsolatedGatewayKeystore, KeyCustodyError,
};
pub use replay_store::{PersistentReplayStore, ReplayError};
pub use service::{
    GatewayError, IngestRsiRequest, IngestRsiResponse, L4GatewayService, SlhDsaContingencyRequest,
    SlhDsaContingencyResponse, WeightArtifactManifest, WEIGHT_MANIFEST_DOMAIN,
};
