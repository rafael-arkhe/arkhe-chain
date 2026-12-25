// Package evidenceapi define os contratos, interfaces e substrato operacional
// do Módulo 12 (AACA Evidence API) em Go.
//
// Escopo estrito:
//   - Atua exclusivamente como substrato operacional de persistência, auditoria
//     e observabilidade para SignedEvidenceEnvelope.
//   - NÃO executa loops cognitivos nem aprova gates científicos do AACA.
package evidenceapi

import (
	"context"
	"crypto/ed25519"
	_ "embed"
	"encoding/json"
	"errors"
	"net/http"
	"time"
)

// Constantes normativas do contrato da AACA Evidence API (Módulo 12).
const (
	EnvelopeVersionV1         = "aaca.evidence.v1"
	SignatureAlgorithmEd25519 = "ED25519"

	HeaderTenantID       = "X-Arkhe-Tenant-ID"
	HeaderIdempotencyKey = "Idempotency-Key"
	HeaderTraceparent    = "traceparent"

	MaxPayloadBytes = 1048576 // 1 MiB
	MaxJSONDepth    = 32

	CodeInvalidJSON               = "ERR_INVALID_JSON"
	CodeInvalidEnvelope           = "ERR_INVALID_ENVELOPE"
	CodePayloadHashMismatch       = "ERR_PAYLOAD_HASH_MISMATCH"
	CodeSignatureInvalid          = "ERR_SIGNATURE_INVALID"
	CodeIdempotencyConflict       = "ERR_IDEMPOTENCY_CONFLICT"
	CodeRLSTenantViolation        = "ERR_RLS_TENANT_VIOLATION"
	CodeRLSPolicyInvalid          = "ERR_RLS_POLICY_INVALID"
	CodeServiceNotReady           = "ERR_SERVICE_NOT_READY"
	CodeEvidenceNotFound          = "ERR_EVIDENCE_NOT_FOUND"
	CodeNotImplemented            = "ERR_NOT_IMPLEMENTED"
	CodeOperationalScopeViolation = "ERR_OPERATIONAL_SCOPE_VIOLATION"
)

// Erros sentinela do contrato operacional fail-closed.
var (
	ErrNotImplemented      = errors.New("aaca evidence api: não implementado")
	ErrInvalidJSON         = errors.New("aaca evidence api: JSON inválido")
	ErrInvalidEnvelope     = errors.New("aaca evidence api: envelope inválido")
	ErrPayloadHashMismatch = errors.New("aaca evidence api: divergência de SHA-256 do payload JCS")
	ErrSignatureInvalid    = errors.New("aaca evidence api: assinatura desacoplada inválida")
	ErrIdempotencyConflict = errors.New("aaca evidence api: conflito de idempotency_key com payload divergente")
	ErrRLSTenantViolation  = errors.New("aaca evidence api: violação de isolamento multi-tenant/RLS")
	ErrRLSPolicyInvalid    = errors.New("aaca evidence api: política PostgreSQL FORCE ROW LEVEL SECURITY ausente ou inválida")
	ErrEvidenceNotFound    = errors.New("aaca evidence api: evidência não encontrada")
	ErrDependencyNotReady  = errors.New("aaca evidence api: dependência não pronta")
)

// PostgresRLSMigrationSQL contém a migração PostgreSQL canônica com
// ENABLE ROW LEVEL SECURITY e FORCE ROW LEVEL SECURITY (nunca Oracle VPD).
//
//go:embed migrations/001_aaca_evidences_rls.sql
var PostgresRLSMigrationSQL string

// DetachedSignature representa a assinatura criptográfica desacoplada
// calculada sobre os bytes canônicos JCS (RFC 8785) do payload.
type DetachedSignature struct {
	Algorithm string `json:"algorithm"`
	KeyID     string `json:"key_id"`
	Value     string `json:"value"`
}

// SignedEvidenceEnvelope representa o envelope assinado recebido em POST /v1/evidences.
type SignedEvidenceEnvelope struct {
	EnvelopeVersion string            `json:"envelope_version"`
	TenantID        string            `json:"tenant_id"`
	IdempotencyKey  string            `json:"idempotency_key"`
	EvidenceType    string            `json:"evidence_type"`
	Payload         json.RawMessage   `json:"payload"`
	PayloadSHA256   string            `json:"payload_sha256"`
	Signature       DetachedSignature `json:"signature"`
}

// EvidenceRecord representa o registro imutável persistido pela AACA Evidence API.
type EvidenceRecord struct {
	ID                  string            `json:"id"`
	TenantID            string            `json:"tenant_id"`
	IdempotencyKey      string            `json:"idempotency_key"`
	EnvelopeVersion     string            `json:"envelope_version"`
	EvidenceType        string            `json:"evidence_type"`
	CanonicalPayloadJCS string            `json:"canonical_payload_jcs"`
	PayloadSHA256       string            `json:"payload_sha256"`
	Signature           DetachedSignature `json:"signature"`
	Traceparent         string            `json:"traceparent"`
	CreatedAt           time.Time         `json:"created_at"`
	IdempotentReplay    bool              `json:"idempotent_replay"`
	RequestDigest       string            `json:"-"`
}

// StorePutResult descreve o resultado de uma persistência idempotente.
type StorePutResult struct {
	Record   EvidenceRecord
	Replayed bool
}

// ReadinessResponse representa o contrato de resposta de GET /readyz.
type ReadinessResponse struct {
	Status      string            `json:"status"`
	Checks      map[string]string `json:"checks"`
	Traceparent string            `json:"traceparent"`
}

// ErrorResponse representa o contrato padronizado de erro JSON da API.
type ErrorResponse struct {
	Code        string `json:"code"`
	Message     string `json:"message"`
	Traceparent string `json:"traceparent"`
}

// EvidenceStore define o contrato de persistência append-only com isolamento
// multi-tenant/RLS e idempotência por (tenant_id, idempotency_key).
type EvidenceStore interface {
	PutIdempotent(ctx context.Context, tenantID string, rec EvidenceRecord) (StorePutResult, error)
	GetByID(ctx context.Context, tenantID, id string) (EvidenceRecord, error)
	CheckReady(ctx context.Context) error
}

// SignatureVerifier define o contrato de verificação fail-closed de assinatura desacoplada.
type SignatureVerifier interface {
	VerifyDetached(ctx context.Context, sig DetachedSignature, canonicalPayload []byte) error
	CheckReady(ctx context.Context) error
}

// RLSPolicyAuditor valida em modo fail-closed que a política PostgreSQL aplica
// ENABLE ROW LEVEL SECURITY e FORCE ROW LEVEL SECURITY (sem Oracle VPD).
type RLSPolicyAuditor interface {
	AuditRLSPolicy(ctx context.Context) error
}

// MetricsRecorder define o contrato de observabilidade Prometheus e correlação W3C traceparent.
type MetricsRecorder interface {
	RecordRequest(method, route string, status int, duration time.Duration)
	RecordRejection(reason string)
	RecordIdempotentReplay()
	RecordTraceparent(valid bool, traceID string)
	SetReady(ready bool)
	Handler() http.Handler
}

// Config concentra as dependências operacionais da AACA Evidence API.
type Config struct {
	Store      EvidenceStore
	Verifier   SignatureVerifier
	RLSAuditor RLSPolicyAuditor
	Metrics    MetricsRecorder
	Now        func() time.Time
}

// StaticEd25519Verifier é o verificador de assinaturas desacopladas Ed25519.
type StaticEd25519Verifier struct{}

// NewStaticEd25519Verifier cria um verificador Ed25519 (stub no Commit 1).
func NewStaticEd25519Verifier(_ map[string]ed25519.PublicKey) *StaticEd25519Verifier {
	return &StaticEd25519Verifier{}
}

// VerifyDetached verifica a assinatura desacoplada (stub no Commit 1).
func (*StaticEd25519Verifier) VerifyDetached(_ context.Context, _ DetachedSignature, _ []byte) error {
	return ErrNotImplemented
}

// CheckReady verifica prontidão do verificador (stub no Commit 1).
func (*StaticEd25519Verifier) CheckReady(_ context.Context) error {
	return ErrNotImplemented
}

// InMemoryEvidenceStore implementa EvidenceStore em memória com isolamento RLS.
type InMemoryEvidenceStore struct{}

// NewInMemoryEvidenceStore cria o armazenamento em memória (stub no Commit 1).
func NewInMemoryEvidenceStore() *InMemoryEvidenceStore {
	return &InMemoryEvidenceStore{}
}

// PutIdempotent persiste de forma idempotente (stub no Commit 1).
func (*InMemoryEvidenceStore) PutIdempotent(_ context.Context, _ string, _ EvidenceRecord) (StorePutResult, error) {
	return StorePutResult{}, ErrNotImplemented
}

// GetByID recupera evidência sob isolamento de tenant (stub no Commit 1).
func (*InMemoryEvidenceStore) GetByID(_ context.Context, _, _ string) (EvidenceRecord, error) {
	return EvidenceRecord{}, ErrNotImplemented
}

// CheckReady verifica prontidão do armazenamento (stub no Commit 1).
func (*InMemoryEvidenceStore) CheckReady(_ context.Context) error {
	return ErrNotImplemented
}

// SetReady permite injetar falha de dependência em testes de /readyz.
func (*InMemoryEvidenceStore) SetReady(_ bool) {}

// SQLRLSPolicyAuditor audita a migração PostgreSQL quanto a ENABLE/FORCE RLS.
type SQLRLSPolicyAuditor struct {
	migrationSQL string
}

// NewSQLRLSPolicyAuditor cria um auditor de política PostgreSQL RLS.
func NewSQLRLSPolicyAuditor(migrationSQL string) *SQLRLSPolicyAuditor {
	return &SQLRLSPolicyAuditor{migrationSQL: migrationSQL}
}

// AuditRLSPolicy valida a política RLS (stub no Commit 1).
func (a *SQLRLSPolicyAuditor) AuditRLSPolicy(_ context.Context) error {
	return ValidatePostgresRLSMigration(a.migrationSQL)
}

// PrometheusMetrics exporta métricas Prometheus e correlação de traceparent.
type PrometheusMetrics struct{}

// NewPrometheusMetrics cria o coletor Prometheus (stub no Commit 1).
func NewPrometheusMetrics() *PrometheusMetrics {
	return &PrometheusMetrics{}
}

// RecordRequest registra uma requisição HTTP (stub no Commit 1).
func (*PrometheusMetrics) RecordRequest(_, _ string, _ int, _ time.Duration) {}

// RecordRejection registra uma rejeição fail-closed (stub no Commit 1).
func (*PrometheusMetrics) RecordRejection(_ string) {}

// RecordIdempotentReplay registra um replay idempotente (stub no Commit 1).
func (*PrometheusMetrics) RecordIdempotentReplay() {}

// RecordTraceparent registra correlação W3C traceparent (stub no Commit 1).
func (*PrometheusMetrics) RecordTraceparent(_ bool, _ string) {}

// SetReady atualiza o gauge de prontidão (stub no Commit 1).
func (*PrometheusMetrics) SetReady(_ bool) {}

// Handler expõe /metrics (stub no Commit 1).
func (*PrometheusMetrics) Handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, CodeNotImplemented, http.StatusNotImplemented)
	})
}

// CanonicalizeJCS canonicaliza JSON conforme RFC 8785 (stub no Commit 1).
func CanonicalizeJCS(_ []byte) ([]byte, error) {
	return nil, ErrNotImplemented
}

// ValidatePostgresRLSMigration valida ENABLE + FORCE ROW LEVEL SECURITY sem Oracle VPD (stub no Commit 1).
func ValidatePostgresRLSMigration(_ string) error {
	return ErrNotImplemented
}

// NewHandler cria o http.Handler da AACA Evidence API (stub no Commit 1).
func NewHandler(_ Config) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusNotImplemented)
		_ = json.NewEncoder(w).Encode(ErrorResponse{
			Code:    CodeNotImplemented,
			Message: "AACA Evidence API pendente de implementação (Commit 2)",
		})
	})
}
