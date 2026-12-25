//! Barreira host pura do Provenance Broker v3.1.
//!
//! Isola a verificação de material de chunks (`verify_chunk_material`), a
//! validação estrutural de `CandidateInput` (`validate_candidate_shape`) e o
//! ponto de entrada fail-closed de avaliação e liberação (`evaluate_and_release`).
