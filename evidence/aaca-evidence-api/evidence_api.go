// Package evidenceapi define os contratos, interfaces e substrato operacional
// do Módulo 12 (AACA Evidence API) em Go.
//
// Escopo estrito:
//   - Atua exclusivamente como substrato operacional de persistência, auditoria
//     e observabilidade para SignedEvidenceEnvelope.
//   - NÃO executa loops cognitivos nem aprova gates científicos do AACA.
package evidenceapi

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	_ "embed"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf16"
	"unicode/utf8"
)

// Constantes normativas do contrato da AACA Evidence API (Módulo 12).
const (
	EnvelopeVersionV1                      = "aaca.evidence.v1"
	SignatureAlgorithmEd25519              = "ED25519"
	SignatureAlgorithmMLDSA65              = "ML_DSA_65"
	SignatureAlgorithmHybridEd25519MLDSA65 = "HYBRID_ED25519_ML_DSA_65"

	DefaultEvidenceFIPS204Context = "arkhe-aaca-evidence-v1"
	MLDSA65PublicKeySize          = 1952
	MLDSA65SignatureSize          = 3309
	MaxFIPS204ContextLen          = 255

	HeaderTenantID       = "X-Arkhe-Tenant-ID"
	HeaderIdempotencyKey = "Idempotency-Key"
	HeaderTraceparent    = "traceparent"
	HeaderIfNoneMatch    = "If-None-Match"
	HeaderETag           = "ETag"
	HeaderCacheControl   = "Cache-Control"
	HeaderVary           = "Vary"

	CacheControlEvidencePrivate = "private, max-age=60, must-revalidate"
	CacheControlNoStore         = "no-store"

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

	// DefaultDurationBuckets define os limites superiores padrão (em segundos)
	// para o histograma Prometheus aaca_evidence_request_duration_seconds.
	DefaultDurationBuckets = []float64{0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5}
)

// PostgresRLSMigrationSQL contém a migração PostgreSQL canônica com
// ENABLE ROW LEVEL SECURITY e FORCE ROW LEVEL SECURITY (nunca Oracle VPD).
//
//go:embed migrations/20261225000001_aaca_evidences_rls.sql
var PostgresRLSMigrationSQL string

// DetachedSignature representa a assinatura criptográfica desacoplada
// calculada sobre os bytes canônicos JCS (RFC 8785) do payload.
type DetachedSignature struct {
	Algorithm      string `json:"algorithm"`
	KeyID          string `json:"key_id"`
	Value          string `json:"value"`
	MLDSA65Value   string `json:"ml_dsa_65_value,omitempty"`
	FIPS204Context string `json:"fips204_context,omitempty"`
}

// SignaturePolicy controla a política de aceitação de algoritmos PQC/híbridos.
type SignaturePolicy string

const (
	// SignaturePolicyPQCStrict rejeita downgrade para ED25519 isolado (padrão pós-2027).
	SignaturePolicyPQCStrict SignaturePolicy = "pqc_strict"
	// SignaturePolicyLegacyAllowEd25519 permite ED25519 isolado sob modo legado pré-2028.
	SignaturePolicyLegacyAllowEd25519 SignaturePolicy = "legacy_allow_ed25519"
)

// MLDSA65VerifyFunc define o contrato de verificação criptográfica NIST FIPS 204 ML-DSA-65
// com contexto não vazio obrigatório.
type MLDSA65VerifyFunc func(pubKey, message, signature, fips204Context []byte) error

// HybridPublicKey armazena as chaves públicas confiáveis associadas a um key_id.
type HybridPublicKey struct {
	Ed25519 ed25519.PublicKey
	MLDSA65 []byte
}

// IsSupportedSignatureAlgorithm verifica se o algoritmo pertence ao conjunto fechado do Lote 1.
func IsSupportedSignatureAlgorithm(alg string) bool {
	switch alg {
	case SignatureAlgorithmEd25519, SignatureAlgorithmMLDSA65, SignatureAlgorithmHybridEd25519MLDSA65:
		return true
	default:
		return false
	}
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

// ProblemDetails representa o envelope canônico de erro HTTP conforme RFC 9457
// (application/problem+json) emitido pela AACA Evidence API.
type ProblemDetails struct {
	Type        string            `json:"type"`
	Title       string            `json:"title"`
	Status      int               `json:"status"`
	Detail      string            `json:"detail"`
	Code        string            `json:"code"`
	Traceparent string            `json:"traceparent"`
	Checks      map[string]string `json:"checks,omitempty"`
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
	Logger     *slog.Logger
	Now        func() time.Time
}

// StaticEd25519Verifier verifica assinaturas desacopladas Ed25519 em modo fail-closed.
type StaticEd25519Verifier struct {
	mu    sync.RWMutex
	keys  map[string]ed25519.PublicKey
	ready bool
}

// NewStaticEd25519Verifier cria um verificador Ed25519 imutável quanto ao mapa recebido.
func NewStaticEd25519Verifier(keys map[string]ed25519.PublicKey) *StaticEd25519Verifier {
	copied := make(map[string]ed25519.PublicKey, len(keys))
	for k, v := range keys {
		if strings.TrimSpace(k) == "" || len(v) != ed25519.PublicKeySize {
			continue
		}
		pub := make(ed25519.PublicKey, len(v))
		copy(pub, v)
		copied[k] = pub
	}
	return &StaticEd25519Verifier{
		keys:  copied,
		ready: len(copied) > 0,
	}
}

// SetReady permite controlar prontidão do verificador em testes de /readyz.
func (v *StaticEd25519Verifier) SetReady(ready bool) {
	v.mu.Lock()
	defer v.mu.Unlock()
	v.ready = ready
}

// VerifyDetached valida algoritmo, chave e assinatura Ed25519 sobre os bytes JCS.
func (v *StaticEd25519Verifier) VerifyDetached(_ context.Context, sig DetachedSignature, canonicalPayload []byte) error {
	if v == nil {
		return ErrSignatureInvalid
	}
	if sig.Algorithm != SignatureAlgorithmEd25519 {
		return fmt.Errorf("%w: algoritmo não suportado %q", ErrSignatureInvalid, sig.Algorithm)
	}
	if strings.TrimSpace(sig.KeyID) == "" || strings.TrimSpace(sig.Value) == "" {
		return fmt.Errorf("%w: key_id e value são obrigatórios", ErrSignatureInvalid)
	}

	v.mu.RLock()
	pub, ok := v.keys[sig.KeyID]
	v.mu.RUnlock()
	if !ok {
		return fmt.Errorf("%w: chave pública %q desconhecida", ErrSignatureInvalid, sig.KeyID)
	}

	sigBytes, err := base64.StdEncoding.DecodeString(sig.Value)
	if err != nil || len(sigBytes) != ed25519.SignatureSize {
		return fmt.Errorf("%w: codificação base64 ou tamanho inválido", ErrSignatureInvalid)
	}
	if !ed25519.Verify(pub, canonicalPayload, sigBytes) {
		return fmt.Errorf("%w: verificação Ed25519 falhou", ErrSignatureInvalid)
	}
	return nil
}

// CheckReady verifica prontidão fail-closed do verificador.
func (v *StaticEd25519Verifier) CheckReady(_ context.Context) error {
	if v == nil {
		return ErrDependencyNotReady
	}
	v.mu.RLock()
	defer v.mu.RUnlock()
	if !v.ready || len(v.keys) == 0 {
		return fmt.Errorf("%w: verificador Ed25519 indisponível", ErrDependencyNotReady)
	}
	return nil
}

// StaticHybridVerifier verifica assinaturas desacopladas ML_DSA_65,
// HYBRID_ED25519_ML_DSA_65 e (opcionalmente em modo legado) ED25519 em modo fail-closed.
type StaticHybridVerifier struct {
	mu            sync.RWMutex
	keys          map[string]HybridPublicKey
	policy        SignaturePolicy
	mlDSA65Verify MLDSA65VerifyFunc
	ready         bool
}

// NewStaticHybridVerifier cria um verificador híbrido/PQC fail-closed.
// Se policy for vazio, aplica SignaturePolicyPQCStrict por padrão.
func NewStaticHybridVerifier(
	keys map[string]HybridPublicKey,
	policy SignaturePolicy,
	mlDSA65Verify MLDSA65VerifyFunc,
) *StaticHybridVerifier {
	if policy == "" {
		policy = SignaturePolicyPQCStrict
	}
	copied := make(map[string]HybridPublicKey, len(keys))
	for k, v := range keys {
		if strings.TrimSpace(k) == "" {
			continue
		}
		var entry HybridPublicKey
		if len(v.Ed25519) == ed25519.PublicKeySize {
			entry.Ed25519 = make(ed25519.PublicKey, len(v.Ed25519))
			copy(entry.Ed25519, v.Ed25519)
		}
		if len(v.MLDSA65) == MLDSA65PublicKeySize {
			entry.MLDSA65 = make([]byte, len(v.MLDSA65))
			copy(entry.MLDSA65, v.MLDSA65)
		}
		if len(entry.Ed25519) == 0 && len(entry.MLDSA65) == 0 {
			continue
		}
		copied[k] = entry
	}
	return &StaticHybridVerifier{
		keys:          copied,
		policy:        policy,
		mlDSA65Verify: mlDSA65Verify,
		ready:         len(copied) > 0,
	}
}

// Policy retorna a política PQC configurada no verificador.
func (v *StaticHybridVerifier) Policy() SignaturePolicy {
	if v == nil {
		return SignaturePolicyPQCStrict
	}
	return v.policy
}

// SetReady permite controlar prontidão do verificador em testes de /readyz.
func (v *StaticHybridVerifier) SetReady(ready bool) {
	v.mu.Lock()
	defer v.mu.Unlock()
	v.ready = ready
}

func resolveEvidenceFIPS204Context(raw string) ([]byte, error) {
	if strings.TrimSpace(raw) == "" {
		return nil, fmt.Errorf("%w: fips204_context obrigatório e não vazio para assinatura PQC", ErrSignatureInvalid)
	}
	if len(raw) > MaxFIPS204ContextLen {
		return nil, fmt.Errorf("%w: fips204_context excede limite máximo de %d bytes", ErrSignatureInvalid, MaxFIPS204ContextLen)
	}
	return []byte(raw), nil
}

// VerifyDetached valida algoritmo, política PQC, chaves e assinaturas sobre os bytes JCS.
func (v *StaticHybridVerifier) VerifyDetached(_ context.Context, sig DetachedSignature, canonicalPayload []byte) error {
	if v == nil {
		return ErrSignatureInvalid
	}
	if !IsSupportedSignatureAlgorithm(sig.Algorithm) {
		return fmt.Errorf("%w: algoritmo não autorizado %q", ErrSignatureInvalid, sig.Algorithm)
	}
	if strings.TrimSpace(sig.KeyID) == "" {
		return fmt.Errorf("%w: key_id é obrigatório", ErrSignatureInvalid)
	}

	v.mu.RLock()
	pub, ok := v.keys[sig.KeyID]
	policy := v.policy
	mlVerify := v.mlDSA65Verify
	v.mu.RUnlock()
	if !ok {
		return fmt.Errorf("%w: chave pública %q desconhecida", ErrSignatureInvalid, sig.KeyID)
	}

	switch sig.Algorithm {
	case SignatureAlgorithmEd25519:
		if policy == SignaturePolicyPQCStrict {
			return fmt.Errorf("%w: downgrade clássico ED25519 rejeitado sob política pqc_strict", ErrSignatureInvalid)
		}
		if len(pub.Ed25519) != ed25519.PublicKeySize {
			return fmt.Errorf("%w: chave pública Ed25519 ausente para %q", ErrSignatureInvalid, sig.KeyID)
		}
		if strings.TrimSpace(sig.Value) == "" {
			return fmt.Errorf("%w: assinatura Ed25519 ausente", ErrSignatureInvalid)
		}
		sigBytes, err := base64.StdEncoding.DecodeString(sig.Value)
		if err != nil || len(sigBytes) != ed25519.SignatureSize {
			return fmt.Errorf("%w: assinatura Ed25519 com base64 ou tamanho inválido", ErrSignatureInvalid)
		}
		if !ed25519.Verify(pub.Ed25519, canonicalPayload, sigBytes) {
			return fmt.Errorf("%w: verificação Ed25519 falhou", ErrSignatureInvalid)
		}
		return nil

	case SignatureAlgorithmMLDSA65:
		if mlVerify == nil {
			return fmt.Errorf("%w: backend verificador ML-DSA-65 não configurado (fail-closed)", ErrSignatureInvalid)
		}
		if len(pub.MLDSA65) != MLDSA65PublicKeySize {
			return fmt.Errorf("%w: chave pública ML-DSA-65 ausente ou inválida para %q", ErrSignatureInvalid, sig.KeyID)
		}
		ctxBytes, err := resolveEvidenceFIPS204Context(sig.FIPS204Context)
		if err != nil {
			return err
		}
		rawB64 := strings.TrimSpace(sig.MLDSA65Value)
		if rawB64 == "" {
			rawB64 = strings.TrimSpace(sig.Value)
		}
		if rawB64 == "" {
			return fmt.Errorf("%w: assinatura ML-DSA-65 ausente", ErrSignatureInvalid)
		}
		mlSigBytes, err := base64.StdEncoding.DecodeString(rawB64)
		if err != nil || len(mlSigBytes) != MLDSA65SignatureSize {
			return fmt.Errorf("%w: assinatura ML-DSA-65 com base64 ou tamanho inválido", ErrSignatureInvalid)
		}
		if err := mlVerify(pub.MLDSA65, canonicalPayload, mlSigBytes, ctxBytes); err != nil {
			return fmt.Errorf("%w: verificação ML-DSA-65 falhou: %v", ErrSignatureInvalid, err)
		}
		return nil

	case SignatureAlgorithmHybridEd25519MLDSA65:
		if mlVerify == nil {
			return fmt.Errorf("%w: backend verificador ML-DSA-65 não configurado (fail-closed)", ErrSignatureInvalid)
		}
		if len(pub.Ed25519) != ed25519.PublicKeySize || len(pub.MLDSA65) != MLDSA65PublicKeySize {
			return fmt.Errorf("%w: chave híbrida incompleta para %q", ErrSignatureInvalid, sig.KeyID)
		}
		ctxBytes, err := resolveEvidenceFIPS204Context(sig.FIPS204Context)
		if err != nil {
			return err
		}
		if strings.TrimSpace(sig.Value) == "" || strings.TrimSpace(sig.MLDSA65Value) == "" {
			return fmt.Errorf("%w: assinatura híbrida parcial rejeitada (exige Ed25519 + ML-DSA-65)", ErrSignatureInvalid)
		}
		edSigBytes, err := base64.StdEncoding.DecodeString(sig.Value)
		if err != nil || len(edSigBytes) != ed25519.SignatureSize {
			return fmt.Errorf("%w: componente Ed25519 da assinatura híbrida inválido", ErrSignatureInvalid)
		}
		if !ed25519.Verify(pub.Ed25519, canonicalPayload, edSigBytes) {
			return fmt.Errorf("%w: verificação Ed25519 da assinatura híbrida falhou", ErrSignatureInvalid)
		}
		mlSigBytes, err := base64.StdEncoding.DecodeString(sig.MLDSA65Value)
		if err != nil || len(mlSigBytes) != MLDSA65SignatureSize {
			return fmt.Errorf("%w: componente ML-DSA-65 da assinatura híbrida com base64 ou tamanho inválido", ErrSignatureInvalid)
		}
		if err := mlVerify(pub.MLDSA65, canonicalPayload, mlSigBytes, ctxBytes); err != nil {
			return fmt.Errorf("%w: verificação ML-DSA-65 da assinatura híbrida falhou: %v", ErrSignatureInvalid, err)
		}
		return nil

	default:
		return fmt.Errorf("%w: algoritmo não autorizado %q", ErrSignatureInvalid, sig.Algorithm)
	}
}

// CheckReady verifica prontidão fail-closed do verificador híbrido/PQC.
func (v *StaticHybridVerifier) CheckReady(_ context.Context) error {
	if v == nil {
		return ErrDependencyNotReady
	}
	v.mu.RLock()
	defer v.mu.RUnlock()
	if !v.ready || len(v.keys) == 0 {
		return fmt.Errorf("%w: verificador híbrido/PQC indisponível", ErrDependencyNotReady)
	}
	return nil
}

type tenantIdempotencyKey struct {
	tenantID       string
	idempotencyKey string
}

// InMemoryEvidenceStore implementa EvidenceStore em memória com isolamento
// estrito por tenant/RLS e idempotência transacional.
type InMemoryEvidenceStore struct {
	mu       sync.RWMutex
	ready    bool
	byID     map[string]EvidenceRecord
	byIdemp  map[tenantIdempotencyKey]string
	sequence uint64
}

// NewInMemoryEvidenceStore cria o armazenamento em memória pronto para uso.
func NewInMemoryEvidenceStore() *InMemoryEvidenceStore {
	return &InMemoryEvidenceStore{
		ready:   true,
		byID:    make(map[string]EvidenceRecord),
		byIdemp: make(map[tenantIdempotencyKey]string),
	}
}

// SetReady permite injetar falha de dependência em testes de /readyz.
func (s *InMemoryEvidenceStore) SetReady(ready bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.ready = ready
}

// CheckReady verifica prontidão fail-closed do armazenamento.
func (s *InMemoryEvidenceStore) CheckReady(_ context.Context) error {
	if s == nil {
		return ErrDependencyNotReady
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	if !s.ready {
		return fmt.Errorf("%w: armazenamento indisponível", ErrDependencyNotReady)
	}
	return nil
}

// PutIdempotent executa verificação de idempotência antes de qualquer mutação
// sob isolamento estrito de tenant_id.
func (s *InMemoryEvidenceStore) PutIdempotent(_ context.Context, tenantID string, rec EvidenceRecord) (StorePutResult, error) {
	if s == nil {
		return StorePutResult{}, ErrDependencyNotReady
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	if !s.ready {
		return StorePutResult{}, ErrDependencyNotReady
	}
	if strings.TrimSpace(tenantID) == "" || rec.TenantID != tenantID {
		return StorePutResult{}, ErrRLSTenantViolation
	}

	k := tenantIdempotencyKey{tenantID: tenantID, idempotencyKey: rec.IdempotencyKey}
	if existingID, exists := s.byIdemp[k]; exists {
		existing := s.byID[existingID]
		if subtle.ConstantTimeCompare([]byte(existing.RequestDigest), []byte(rec.RequestDigest)) == 1 {
			existing.IdempotentReplay = true
			return StorePutResult{Record: existing, Replayed: true}, nil
		}
		return StorePutResult{}, ErrIdempotencyConflict
	}

	s.sequence++
	if rec.ID == "" {
		rec.ID = fmt.Sprintf("evd-%016x", s.sequence)
	}
	rec.IdempotentReplay = false
	s.byID[rec.ID] = rec
	s.byIdemp[k] = rec.ID
	return StorePutResult{Record: rec, Replayed: false}, nil
}

// GetByID recupera evidência respeitando o isolamento multi-tenant/RLS.
func (s *InMemoryEvidenceStore) GetByID(_ context.Context, tenantID, id string) (EvidenceRecord, error) {
	if s == nil {
		return EvidenceRecord{}, ErrDependencyNotReady
	}
	s.mu.RLock()
	defer s.mu.RUnlock()

	if !s.ready {
		return EvidenceRecord{}, ErrDependencyNotReady
	}
	if strings.TrimSpace(tenantID) == "" {
		return EvidenceRecord{}, ErrRLSTenantViolation
	}
	rec, ok := s.byID[id]
	if !ok {
		return EvidenceRecord{}, ErrEvidenceNotFound
	}
	if rec.TenantID != tenantID {
		return EvidenceRecord{}, ErrRLSTenantViolation
	}
	return rec, nil
}

// SQLRLSPolicyAuditor audita a migração PostgreSQL quanto a ENABLE/FORCE RLS.
//
// Contrato imutável: migrationSQL é imutável após a construção da instância e
// sua validação por ValidatePostgresRLSMigration é puramente determinística e
// fail-closed. Portanto, o resultado da auditoria pode ser avaliado uma única
// vez por instância e reutilizado em O(1) nas verificações subsequentes.
type SQLRLSPolicyAuditor struct {
	migrationSQL string
	once         sync.Once
	auditErr     error
}

// NewSQLRLSPolicyAuditor cria um auditor de política PostgreSQL RLS com
// contrato imutável e avaliação determinística fail-closed sobre migrationSQL.
func NewSQLRLSPolicyAuditor(migrationSQL string) *SQLRLSPolicyAuditor {
	a := &SQLRLSPolicyAuditor{migrationSQL: migrationSQL}
	a.once.Do(func() {
		a.auditErr = ValidatePostgresRLSMigration(a.migrationSQL)
	})
	return a
}

// AuditRLSPolicy retorna o resultado determinístico fail-closed da política RLS
// sobre o migrationSQL imutável da instância.
func (a *SQLRLSPolicyAuditor) AuditRLSPolicy(_ context.Context) error {
	if a == nil {
		return ErrRLSPolicyInvalid
	}
	a.once.Do(func() {
		a.auditErr = ValidatePostgresRLSMigration(a.migrationSQL)
	})
	return a.auditErr
}

// ValidatePostgresRLSMigration verifica que o schema PostgreSQL impõe
// ENABLE ROW LEVEL SECURITY, FORCE ROW LEVEL SECURITY e política por tenant_id,
// proibindo categoricamente Oracle VPD (DBMS_RLS).
func ValidatePostgresRLSMigration(migrationSQL string) error {
	if strings.TrimSpace(migrationSQL) == "" {
		return fmt.Errorf("%w: migração SQL vazia", ErrRLSPolicyInvalid)
	}

	upperRaw := strings.ToUpper(migrationSQL)
	if strings.Contains(upperRaw, "DBMS_RLS") || strings.Contains(upperRaw, "ADD_POLICY") {
		return fmt.Errorf("%w: Oracle VPD (DBMS_RLS) é proibido; utilize PostgreSQL FORCE ROW LEVEL SECURITY", ErrRLSPolicyInvalid)
	}

	executableSQL := stripSQLComments(migrationSQL)
	normalized := collapseWhitespace(strings.ToUpper(executableSQL))

	if strings.Contains(normalized, "VPD") {
		return fmt.Errorf("%w: referência a Oracle VPD proibida em DDL", ErrRLSPolicyInvalid)
	}
	if strings.Contains(normalized, "NO FORCE ROW LEVEL SECURITY") || strings.Contains(normalized, "DISABLE ROW LEVEL SECURITY") {
		return fmt.Errorf("%w: desativação de RLS detectada na migração", ErrRLSPolicyInvalid)
	}
	if !strings.Contains(normalized, "ALTER TABLE AACA_EVIDENCES ENABLE ROW LEVEL SECURITY") {
		return fmt.Errorf("%w: cláusula ENABLE ROW LEVEL SECURITY ausente para aaca_evidences", ErrRLSPolicyInvalid)
	}
	if !strings.Contains(normalized, "ALTER TABLE AACA_EVIDENCES FORCE ROW LEVEL SECURITY") {
		return fmt.Errorf("%w: cláusula FORCE ROW LEVEL SECURITY ausente para aaca_evidences", ErrRLSPolicyInvalid)
	}
	if !strings.Contains(normalized, "CREATE POLICY") || !strings.Contains(normalized, "ON AACA_EVIDENCES") || !strings.Contains(normalized, "TENANT_ID") {
		return fmt.Errorf("%w: política CREATE POLICY por tenant_id ausente em aaca_evidences", ErrRLSPolicyInvalid)
	}
	return nil
}

func stripSQLComments(sqlText string) string {
	var b strings.Builder
	lines := strings.Split(sqlText, "\n")
	for _, line := range lines {
		if idx := strings.Index(line, "--"); idx >= 0 {
			line = line[:idx]
		}
		b.WriteString(line)
		b.WriteByte('\n')
	}
	out := b.String()
	for {
		start := strings.Index(out, "/*")
		if start < 0 {
			break
		}
		end := strings.Index(out[start+2:], "*/")
		if end < 0 {
			out = out[:start]
			break
		}
		out = out[:start] + " " + out[start+2+end+2:]
	}
	return out
}

func collapseWhitespace(s string) string {
	return strings.Join(strings.Fields(s), " ")
}

type reqMetricKey struct {
	method string
	route  string
	status int
}

type durationHistogram struct {
	buckets []uint64
	count   uint64
	sum     float64
}

// metricsSnapshot representa uma cópia pontual e isolada do estado interno de
// PrometheusMetrics, coletada sob mutex para permitir ordenação, formatação e
// escrita HTTP sem reter o lock durante operações de I/O.
type metricsSnapshot struct {
	requests         map[reqMetricKey]uint64
	rejections       map[string]uint64
	replays          uint64
	buckets          []float64
	durations        map[string]durationHistogram
	traceparentValid uint64
	traceparentInval uint64
	ready            bool
}

// PrometheusMetrics exporta métricas no formato Prometheus 0.0.4 com
// cardinalidade limitada e histograma de latência por rota.
type PrometheusMetrics struct {
	mu               sync.Mutex
	requests         map[reqMetricKey]uint64
	rejections       map[string]uint64
	replays          uint64
	buckets          []float64
	durations        map[string]*durationHistogram
	traceparentValid uint64
	traceparentInval uint64
	ready            bool
}

// NewPrometheusMetrics cria o coletor Prometheus da AACA Evidence API.
func NewPrometheusMetrics() *PrometheusMetrics {
	buckets := make([]float64, len(DefaultDurationBuckets))
	copy(buckets, DefaultDurationBuckets)
	sort.Float64s(buckets)
	return &PrometheusMetrics{
		requests:   make(map[reqMetricKey]uint64),
		rejections: make(map[string]uint64),
		buckets:    buckets,
		durations:  make(map[string]*durationHistogram),
	}
}

// RecordRequest registra contagem e histograma de latência de uma requisição HTTP.
func (m *PrometheusMetrics) RecordRequest(method, route string, status int, duration time.Duration) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.requests[reqMetricKey{method: method, route: route, status: status}]++
	sec := duration.Seconds()
	if sec < 0 {
		sec = 0
	}
	h, ok := m.durations[route]
	if !ok {
		h = &durationHistogram{buckets: make([]uint64, len(m.buckets))}
		m.durations[route] = h
	}
	h.count++
	h.sum += sec
	for i, bound := range m.buckets {
		if sec <= bound {
			h.buckets[i]++
		}
	}
}

// RecordRejection registra uma rejeição fail-closed por motivo.
func (m *PrometheusMetrics) RecordRejection(reason string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.rejections[reason]++
}

// RecordIdempotentReplay registra um replay idempotente atendido.
func (m *PrometheusMetrics) RecordIdempotentReplay() {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.replays++
}

// RecordTraceparent registra contadores agregados de validação de traceparent W3C
// sem expor trace_id como label Prometheus.
func (m *PrometheusMetrics) RecordTraceparent(valid bool, _ string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if valid {
		m.traceparentValid++
	} else {
		m.traceparentInval++
	}
}

// SetReady atualiza o gauge de prontidão fail-closed.
func (m *PrometheusMetrics) SetReady(ready bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.ready = ready
}

func (m *PrometheusMetrics) snapshot() metricsSnapshot {
	m.mu.Lock()
	defer m.mu.Unlock()

	requests := make(map[reqMetricKey]uint64, len(m.requests))
	for k, v := range m.requests {
		requests[k] = v
	}

	rejections := make(map[string]uint64, len(m.rejections))
	for k, v := range m.rejections {
		rejections[k] = v
	}

	buckets := make([]float64, len(m.buckets))
	copy(buckets, m.buckets)

	durations := make(map[string]durationHistogram, len(m.durations))
	for route, h := range m.durations {
		if h == nil {
			continue
		}
		copiedBuckets := make([]uint64, len(h.buckets))
		copy(copiedBuckets, h.buckets)
		durations[route] = durationHistogram{
			buckets: copiedBuckets,
			count:   h.count,
			sum:     h.sum,
		}
	}

	return metricsSnapshot{
		requests:         requests,
		rejections:       rejections,
		replays:          m.replays,
		buckets:          buckets,
		durations:        durations,
		traceparentValid: m.traceparentValid,
		traceparentInval: m.traceparentInval,
		ready:            m.ready,
	}
}

// Handler expõe /metrics em formato textual Prometheus 0.0.4.
func (m *PrometheusMetrics) Handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		snap := m.snapshot()

		var b strings.Builder
		b.WriteString("# HELP aaca_evidence_requests_total Total de requisições HTTP processadas pela AACA Evidence API.\n")
		b.WriteString("# TYPE aaca_evidence_requests_total counter\n")
		reqKeys := make([]reqMetricKey, 0, len(snap.requests))
		for k := range snap.requests {
			reqKeys = append(reqKeys, k)
		}
		sort.Slice(reqKeys, func(i, j int) bool {
			if reqKeys[i].route != reqKeys[j].route {
				return reqKeys[i].route < reqKeys[j].route
			}
			if reqKeys[i].method != reqKeys[j].method {
				return reqKeys[i].method < reqKeys[j].method
			}
			return reqKeys[i].status < reqKeys[j].status
		})
		for _, k := range reqKeys {
			fmt.Fprintf(&b, "aaca_evidence_requests_total{method=%q,route=%q,status=%q} %d\n", k.method, k.route, strconv.Itoa(k.status), snap.requests[k])
		}

		b.WriteString("# HELP aaca_evidence_rejections_total Total de rejeições fail-closed por motivo.\n")
		b.WriteString("# TYPE aaca_evidence_rejections_total counter\n")
		reasons := make([]string, 0, len(snap.rejections))
		for r := range snap.rejections {
			reasons = append(reasons, r)
		}
		sort.Strings(reasons)
		for _, r := range reasons {
			fmt.Fprintf(&b, "aaca_evidence_rejections_total{reason=%q} %d\n", r, snap.rejections[r])
		}

		b.WriteString("# HELP aaca_evidence_idempotent_replays_total Total de replays idempotentes atendidos.\n")
		b.WriteString("# TYPE aaca_evidence_idempotent_replays_total counter\n")
		fmt.Fprintf(&b, "aaca_evidence_idempotent_replays_total %d\n", snap.replays)

		b.WriteString("# HELP aaca_evidence_request_duration_seconds Distribuição de duração das requisições HTTP em segundos por rota.\n")
		b.WriteString("# TYPE aaca_evidence_request_duration_seconds histogram\n")
		routes := make([]string, 0, len(snap.durations))
		for r := range snap.durations {
			routes = append(routes, r)
		}
		sort.Strings(routes)
		for _, r := range routes {
			h := snap.durations[r]
			for i, bound := range snap.buckets {
				le := strconv.FormatFloat(bound, 'g', -1, 64)
				fmt.Fprintf(&b, "aaca_evidence_request_duration_seconds_bucket{route=%q,le=%q} %d\n", r, le, h.buckets[i])
			}
			fmt.Fprintf(&b, "aaca_evidence_request_duration_seconds_bucket{route=%q,le=\"+Inf\"} %d\n", r, h.count)
			fmt.Fprintf(&b, "aaca_evidence_request_duration_seconds_sum{route=%q} %.9f\n", r, h.sum)
			fmt.Fprintf(&b, "aaca_evidence_request_duration_seconds_count{route=%q} %d\n", r, h.count)
		}

		b.WriteString("# HELP aaca_evidence_traceparent_propagated_total Total de cabeçalhos W3C traceparent correlacionados.\n")
		b.WriteString("# TYPE aaca_evidence_traceparent_propagated_total counter\n")
		fmt.Fprintf(&b, "aaca_evidence_traceparent_propagated_total{valid=\"true\"} %d\n", snap.traceparentValid)
		fmt.Fprintf(&b, "aaca_evidence_traceparent_propagated_total{valid=\"false\"} %d\n", snap.traceparentInval)

		b.WriteString("# HELP aaca_evidence_readyz_status Estado atual de prontidão fail-closed (1=pronto, 0=não pronto).\n")
		b.WriteString("# TYPE aaca_evidence_readyz_status gauge\n")
		readyVal := 0
		if snap.ready {
			readyVal = 1
		}
		fmt.Fprintf(&b, "aaca_evidence_readyz_status %d\n", readyVal)

		w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
		w.Header().Set(HeaderCacheControl, CacheControlNoStore)
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, b.String())
	})
}

// CanonicalizeJCS aplica canonicalização estrita JSON conforme RFC 8785 (JCS):
// UTF-8 válido, rejeição de chaves duplicadas e bytes remanescentes, limite de
// profundidade/tamanho, ordenação de chaves por unidades UTF-16 e serialização
// numérica ES6 sem espaços insignificantes.
func CanonicalizeJCS(raw []byte) ([]byte, error) {
	if len(raw) == 0 || len(raw) > MaxPayloadBytes {
		return nil, fmt.Errorf("%w: tamanho do payload fora dos limites", ErrInvalidJSON)
	}
	if !utf8.Valid(raw) {
		return nil, fmt.Errorf("%w: UTF-8 inválido", ErrInvalidJSON)
	}

	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()

	val, err := decodeStrictJSONValue(dec, 1)
	if err != nil {
		return nil, err
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, fmt.Errorf("%w: bytes remanescentes após valor JSON raiz", ErrInvalidJSON)
	}

	var buf bytes.Buffer
	if err := writeJCSValue(&buf, val); err != nil {
		return nil, err
	}
	if buf.Len() > MaxPayloadBytes {
		return nil, fmt.Errorf("%w: saída JCS excede limite máximo", ErrInvalidJSON)
	}
	return buf.Bytes(), nil
}

type jcsObjectEntry struct {
	key   string
	utf16 []uint16
	val   any
}

func decodeStrictJSONValue(dec *json.Decoder, depth int) (any, error) {
	if depth > MaxJSONDepth {
		return nil, fmt.Errorf("%w: profundidade JSON excede %d", ErrInvalidJSON, MaxJSONDepth)
	}
	tok, err := dec.Token()
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidJSON, err)
	}
	switch t := tok.(type) {
	case json.Delim:
		switch t {
		case '{':
			seen := make(map[string]struct{})
			entries := make([]jcsObjectEntry, 0)
			for dec.More() {
				keyTok, err := dec.Token()
				if err != nil {
					return nil, fmt.Errorf("%w: chave de objeto inválida: %v", ErrInvalidJSON, err)
				}
				key, ok := keyTok.(string)
				if !ok {
					return nil, fmt.Errorf("%w: chave de objeto não é string", ErrInvalidJSON)
				}
				if _, dup := seen[key]; dup {
					return nil, fmt.Errorf("%w: chave duplicada %q", ErrInvalidJSON, key)
				}
				seen[key] = struct{}{}
				val, err := decodeStrictJSONValue(dec, depth+1)
				if err != nil {
					return nil, err
				}
				entries = append(entries, jcsObjectEntry{
					key:   key,
					utf16: utf16.Encode([]rune(key)),
					val:   val,
				})
			}
			endTok, err := dec.Token()
			if err != nil || endTok != json.Delim('}') {
				return nil, fmt.Errorf("%w: objeto JSON não encerrado", ErrInvalidJSON)
			}
			return entries, nil
		case '[':
			arr := make([]any, 0)
			for dec.More() {
				elem, err := decodeStrictJSONValue(dec, depth+1)
				if err != nil {
					return nil, err
				}
				arr = append(arr, elem)
			}
			endTok, err := dec.Token()
			if err != nil || endTok != json.Delim(']') {
				return nil, fmt.Errorf("%w: array JSON não encerrado", ErrInvalidJSON)
			}
			return arr, nil
		default:
			return nil, fmt.Errorf("%w: delimitador inesperado %v", ErrInvalidJSON, t)
		}
	case json.Number:
		return parseStrictJCSNumber(string(t))
	case string, bool, nil:
		return t, nil
	default:
		return nil, fmt.Errorf("%w: token inesperado %T", ErrInvalidJSON, tok)
	}
}

func parseStrictJCSNumber(raw string) (float64, error) {
	f, err := strconv.ParseFloat(raw, 64)
	if err != nil || math.IsNaN(f) || math.IsInf(f, 0) {
		return 0, fmt.Errorf("%w: número fora do domínio IEEE 754 finito: %q", ErrInvalidJSON, raw)
	}
	if f == 0 {
		if hasNonZeroMantissaDigit(raw) {
			return 0, fmt.Errorf("%w: underflow numérico para zero: %q", ErrInvalidJSON, raw)
		}
		return 0, nil // Colapsa -0.0 para 0 conforme RFC 8785 §3.2.2.3.
	}
	return f, nil
}

func hasNonZeroMantissaDigit(raw string) bool {
	for i := 0; i < len(raw); i++ {
		c := raw[i]
		if c == 'e' || c == 'E' {
			break
		}
		if c >= '1' && c <= '9' {
			return true
		}
	}
	return false
}

func writeJCSValue(buf *bytes.Buffer, v any) error {
	switch val := v.(type) {
	case nil:
		buf.WriteString("null")
	case bool:
		if val {
			buf.WriteString("true")
		} else {
			buf.WriteString("false")
		}
	case float64:
		buf.WriteString(formatJCSNumber(val))
	case string:
		writeJCSString(buf, val)
	case []any:
		buf.WriteByte('[')
		for i, elem := range val {
			if i > 0 {
				buf.WriteByte(',')
			}
			if err := writeJCSValue(buf, elem); err != nil {
				return err
			}
		}
		buf.WriteByte(']')
	case []jcsObjectEntry:
		sorted := make([]jcsObjectEntry, len(val))
		copy(sorted, val)
		sort.Slice(sorted, func(i, j int) bool {
			return compareUTF16(sorted[i].utf16, sorted[j].utf16) < 0
		})
		buf.WriteByte('{')
		for i, entry := range sorted {
			if i > 0 {
				buf.WriteByte(',')
			}
			writeJCSString(buf, entry.key)
			buf.WriteByte(':')
			if err := writeJCSValue(buf, entry.val); err != nil {
				return err
			}
		}
		buf.WriteByte('}')
	default:
		return fmt.Errorf("%w: tipo não suportado %T", ErrInvalidJSON, v)
	}
	return nil
}

func compareUTF16(a, b []uint16) int {
	n := len(a)
	if len(b) < n {
		n = len(b)
	}
	for i := 0; i < n; i++ {
		if a[i] < b[i] {
			return -1
		}
		if a[i] > b[i] {
			return 1
		}
	}
	if len(a) < len(b) {
		return -1
	}
	if len(a) > len(b) {
		return 1
	}
	return 0
}

func formatJCSNumber(f float64) string {
	if f == 0 {
		return "0"
	}
	sign := ""
	if f < 0 {
		sign = "-"
		f = -f
	}
	if f >= 1e-6 && f < 1e21 {
		return sign + strconv.FormatFloat(f, 'f', -1, 64)
	}
	s := strconv.FormatFloat(f, 'e', -1, 64)
	// Normaliza expoente ES6: remove zero à esquerda (ex.: e+07 -> e+7).
	if idx := strings.IndexByte(s, 'e'); idx >= 0 && idx+2 < len(s) {
		expSign := s[idx+1 : idx+2]
		expDigits := strings.TrimLeft(s[idx+2:], "0")
		if expDigits == "" {
			expDigits = "0"
		}
		s = s[:idx+1] + expSign + expDigits
	}
	return sign + s
}

func writeJCSString(buf *bytes.Buffer, s string) {
	buf.WriteByte('"')
	for _, r := range s {
		switch r {
		case '"':
			buf.WriteString(`\"`)
		case '\\':
			buf.WriteString(`\\`)
		case '\b':
			buf.WriteString(`\b`)
		case '\f':
			buf.WriteString(`\f`)
		case '\n':
			buf.WriteString(`\n`)
		case '\r':
			buf.WriteString(`\r`)
		case '\t':
			buf.WriteString(`\t`)
		default:
			if r < 0x20 {
				fmt.Fprintf(buf, `\u%04x`, r)
			} else {
				buf.WriteRune(r)
			}
		}
	}
	buf.WriteByte('"')
}

type traceContext struct {
	traceparent string
	traceID     string
	validInput  bool
}

func resolveTraceparent(incoming string) traceContext {
	trimmed := strings.TrimSpace(incoming)
	if trimmed != "" {
		if traceID, flags, ok := parseW3CTraceparent(trimmed); ok {
			spanID := randomNonZeroHex(8)
			return traceContext{
				traceparent: fmt.Sprintf("00-%s-%s-%s", traceID, spanID, flags),
				traceID:     traceID,
				validInput:  true,
			}
		}
		traceID := randomNonZeroHex(16)
		spanID := randomNonZeroHex(8)
		return traceContext{
			traceparent: fmt.Sprintf("00-%s-%s-01", traceID, spanID),
			traceID:     traceID,
			validInput:  false,
		}
	}
	traceID := randomNonZeroHex(16)
	spanID := randomNonZeroHex(8)
	return traceContext{
		traceparent: fmt.Sprintf("00-%s-%s-01", traceID, spanID),
		traceID:     traceID,
		validInput:  true,
	}
}

func parseW3CTraceparent(header string) (traceID, flags string, ok bool) {
	parts := strings.Split(header, "-")
	if len(parts) != 4 {
		return "", "", false
	}
	version, tid, pid, fl := parts[0], parts[1], parts[2], parts[3]
	if len(version) != 2 || len(tid) != 32 || len(pid) != 16 || len(fl) != 2 {
		return "", "", false
	}
	if !isLowerHex(version) || !isLowerHex(tid) || !isLowerHex(pid) || !isLowerHex(fl) {
		return "", "", false
	}
	if version == "ff" || isAllZeros(tid) || isAllZeros(pid) {
		return "", "", false
	}
	return tid, fl, true
}

func isLowerHex(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

func isAllZeros(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] != '0' {
			return false
		}
	}
	return true
}

func randomNonZeroHex(nBytes int) string {
	b := make([]byte, nBytes)
	_, _ = rand.Read(b)
	allZero := true
	for _, v := range b {
		if v != 0 {
			allZero = false
			break
		}
	}
	if allZero && len(b) > 0 {
		b[len(b)-1] = 1
	}
	return hex.EncodeToString(b)
}

type apiServer struct {
	store      EvidenceStore
	verifier   SignatureVerifier
	rlsAuditor RLSPolicyAuditor
	metrics    MetricsRecorder
	logger     *slog.Logger
	now        func() time.Time
}

// NewHandler cria o http.Handler operacional da AACA Evidence API (Módulo 12).
// Atua exclusivamente como substrato de persistência, auditoria e observabilidade.
func NewHandler(cfg Config) http.Handler {
	metrics := cfg.Metrics
	if metrics == nil {
		metrics = NewPrometheusMetrics()
	}
	logger := cfg.Logger
	if logger == nil {
		logger = slog.New(slog.NewJSONHandler(io.Discard, nil))
	}
	nowFn := cfg.Now
	if nowFn == nil {
		nowFn = func() time.Time { return time.Now().UTC() }
	}
	srv := &apiServer{
		store:      cfg.Store,
		verifier:   cfg.Verifier,
		rlsAuditor: cfg.RLSAuditor,
		metrics:    metrics,
		logger:     logger,
		now:        nowFn,
	}
	return srv
}

type statusCaptureWriter struct {
	http.ResponseWriter
	status int
}

func (w *statusCaptureWriter) WriteHeader(code int) {
	w.status = code
	w.ResponseWriter.WriteHeader(code)
}

func (s *apiServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	start := time.Now()
	tc := resolveTraceparent(r.Header.Get(HeaderTraceparent))
	w.Header().Set(HeaderTraceparent, tc.traceparent)
	if r.URL.Path != "/metrics" {
		s.metrics.RecordTraceparent(tc.validInput, tc.traceID)
	}

	cw := &statusCaptureWriter{ResponseWriter: w, status: http.StatusOK}
	route := s.dispatch(cw, r, tc)
	duration := time.Since(start)
	s.metrics.RecordRequest(r.Method, route, cw.status, duration)
	s.logger.InfoContext(r.Context(), "http_request",
		slog.String("trace_id", tc.traceID),
		slog.String("traceparent", tc.traceparent),
		slog.String("method", r.Method),
		slog.String("route", route),
		slog.Int("status", cw.status),
		slog.Float64("duration_ms", float64(duration.Nanoseconds())/1e6),
	)
}

func (s *apiServer) dispatch(w http.ResponseWriter, r *http.Request, tc traceContext) string {
	switch {
	case r.URL.Path == "/readyz" && r.Method == http.MethodGet:
		s.handleReadyz(w, r, tc)
		return "/readyz"
	case r.URL.Path == "/metrics" && r.Method == http.MethodGet:
		s.metrics.Handler().ServeHTTP(w, r)
		return "/metrics"
	case r.URL.Path == "/v1/evidences" && r.Method == http.MethodPost:
		s.handlePostEvidence(w, r, tc)
		return "/v1/evidences"
	case strings.HasPrefix(r.URL.Path, "/v1/evidences/") && r.Method == http.MethodGet:
		id := strings.TrimPrefix(r.URL.Path, "/v1/evidences/")
		if id == "" || strings.Contains(id, "/") {
			s.writeError(w, http.StatusNotFound, CodeEvidenceNotFound, "identificador de evidência inválido", tc.traceparent)
			return "/v1/evidences/{id}"
		}
		s.handleGetEvidence(w, r, id, tc)
		return "/v1/evidences/{id}"
	default:
		s.writeError(w, http.StatusNotFound, CodeEvidenceNotFound, "rota não encontrada", tc.traceparent)
		return "unknown"
	}
}

func (s *apiServer) checkReadiness(ctx context.Context) (bool, map[string]string) {
	checks := map[string]string{
		"store":      "ok",
		"verifier":   "ok",
		"rls_policy": "ok",
	}
	ready := true

	if s.store == nil {
		checks["store"] = "not_configured"
		ready = false
	} else if err := s.store.CheckReady(ctx); err != nil {
		checks["store"] = err.Error()
		ready = false
	}

	if s.verifier == nil {
		checks["verifier"] = "not_configured"
		ready = false
	} else if err := s.verifier.CheckReady(ctx); err != nil {
		checks["verifier"] = err.Error()
		ready = false
	}

	if s.rlsAuditor == nil {
		checks["rls_policy"] = "not_configured"
		ready = false
	} else if err := s.rlsAuditor.AuditRLSPolicy(ctx); err != nil {
		checks["rls_policy"] = err.Error()
		ready = false
	}

	s.metrics.SetReady(ready)
	return ready, checks
}

func (s *apiServer) handleReadyz(w http.ResponseWriter, r *http.Request, tc traceContext) {
	w.Header().Set(HeaderCacheControl, CacheControlNoStore)
	ready, checks := s.checkReadiness(r.Context())
	if !ready {
		s.metrics.RecordRejection("not_ready")
		s.writeProblem(w, ProblemDetails{
			Type:        problemTypeURI(CodeServiceNotReady),
			Title:       http.StatusText(http.StatusServiceUnavailable),
			Status:      http.StatusServiceUnavailable,
			Detail:      "serviço não pronto: dependência indisponível ou política FORCE RLS inválida",
			Code:        CodeServiceNotReady,
			Traceparent: tc.traceparent,
			Checks:      checks,
		})
		return
	}
	resp := ReadinessResponse{
		Status:      "ready",
		Checks:      checks,
		Traceparent: tc.traceparent,
	}
	s.writeJSON(w, http.StatusOK, resp)
}

func (s *apiServer) handlePostEvidence(w http.ResponseWriter, r *http.Request, tc traceContext) {
	if ready, _ := s.checkReadiness(r.Context()); !ready {
		s.metrics.RecordRejection("not_ready")
		s.writeError(w, http.StatusServiceUnavailable, CodeServiceNotReady, "serviço não pronto em modo fail-closed", tc.traceparent)
		return
	}

	headerTenant := strings.TrimSpace(r.Header.Get(HeaderTenantID))
	if headerTenant == "" {
		s.metrics.RecordRejection("rls_violation")
		s.writeError(w, http.StatusForbidden, CodeRLSTenantViolation, "cabeçalho X-Arkhe-Tenant-ID obrigatório", tc.traceparent)
		return
	}

	body, err := io.ReadAll(io.LimitReader(r.Body, MaxPayloadBytes+1))
	if err != nil || len(body) == 0 || len(body) > MaxPayloadBytes {
		s.metrics.RecordRejection("invalid_json")
		s.writeError(w, http.StatusBadRequest, CodeInvalidJSON, "corpo da requisição vazio ou excede limite máximo", tc.traceparent)
		return
	}

	var env SignedEvidenceEnvelope
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&env); err != nil {
		s.metrics.RecordRejection("invalid_envelope")
		s.writeError(w, http.StatusBadRequest, CodeInvalidEnvelope, fmt.Sprintf("envelope inválido ou campo não permitido: %v", err), tc.traceparent)
		return
	}
	if _, err := dec.Token(); err != io.EOF {
		s.metrics.RecordRejection("invalid_json")
		s.writeError(w, http.StatusBadRequest, CodeInvalidJSON, "bytes remanescentes após envelope JSON", tc.traceparent)
		return
	}

	if env.EnvelopeVersion != EnvelopeVersionV1 ||
		strings.TrimSpace(env.TenantID) == "" ||
		strings.TrimSpace(env.IdempotencyKey) == "" ||
		strings.TrimSpace(env.EvidenceType) == "" ||
		len(bytes.TrimSpace(env.Payload)) == 0 {
		s.metrics.RecordRejection("invalid_envelope")
		s.writeError(w, http.StatusBadRequest, CodeInvalidEnvelope, "campos obrigatórios ausentes ou versão de envelope inválida", tc.traceparent)
		return
	}

	if env.TenantID != headerTenant {
		s.metrics.RecordRejection("rls_violation")
		s.writeError(w, http.StatusForbidden, CodeRLSTenantViolation, "divergência entre X-Arkhe-Tenant-ID e tenant_id do envelope", tc.traceparent)
		return
	}

	if headerIdemp := strings.TrimSpace(r.Header.Get(HeaderIdempotencyKey)); headerIdemp != "" && headerIdemp != env.IdempotencyKey {
		s.metrics.RecordRejection("invalid_envelope")
		s.writeError(w, http.StatusBadRequest, CodeInvalidEnvelope, "divergência entre cabeçalho Idempotency-Key e idempotency_key do envelope", tc.traceparent)
		return
	}

	canonicalPayload, err := CanonicalizeJCS(env.Payload)
	if err != nil {
		s.metrics.RecordRejection("invalid_jcs")
		s.writeError(w, http.StatusUnprocessableEntity, CodeInvalidJSON, err.Error(), tc.traceparent)
		return
	}

	if len(env.PayloadSHA256) != 64 || !isLowerHex(env.PayloadSHA256) {
		s.metrics.RecordRejection("hash_mismatch")
		s.writeError(w, http.StatusUnprocessableEntity, CodePayloadHashMismatch, "payload_sha256 deve conter 64 caracteres hexadecimais minúsculos", tc.traceparent)
		return
	}
	actualSum := sha256.Sum256(canonicalPayload)
	actualHashHex := hex.EncodeToString(actualSum[:])
	if subtle.ConstantTimeCompare([]byte(actualHashHex), []byte(env.PayloadSHA256)) != 1 {
		s.metrics.RecordRejection("hash_mismatch")
		s.writeError(w, http.StatusUnprocessableEntity, CodePayloadHashMismatch, "SHA-256 do payload JCS diverge de payload_sha256", tc.traceparent)
		return
	}

	if err := s.verifier.VerifyDetached(r.Context(), env.Signature, canonicalPayload); err != nil {
		s.metrics.RecordRejection("signature_invalid")
		s.writeError(w, http.StatusUnprocessableEntity, CodeSignatureInvalid, err.Error(), tc.traceparent)
		return
	}

	requestDigest := computeRequestDigest(env, actualHashHex)
	record := EvidenceRecord{
		TenantID:            env.TenantID,
		IdempotencyKey:      env.IdempotencyKey,
		EnvelopeVersion:     env.EnvelopeVersion,
		EvidenceType:        env.EvidenceType,
		CanonicalPayloadJCS: string(canonicalPayload),
		PayloadSHA256:       actualHashHex,
		Signature:           env.Signature,
		Traceparent:         tc.traceparent,
		CreatedAt:           s.now(),
		RequestDigest:       requestDigest,
	}

	putRes, err := s.store.PutIdempotent(r.Context(), headerTenant, record)
	if err != nil {
		switch {
		case errors.Is(err, ErrIdempotencyConflict):
			s.metrics.RecordRejection("idempotency_conflict")
			s.writeError(w, http.StatusConflict, CodeIdempotencyConflict, err.Error(), tc.traceparent)
		case errors.Is(err, ErrRLSTenantViolation):
			s.metrics.RecordRejection("rls_violation")
			s.writeError(w, http.StatusForbidden, CodeRLSTenantViolation, err.Error(), tc.traceparent)
		default:
			s.metrics.RecordRejection("not_ready")
			s.writeError(w, http.StatusServiceUnavailable, CodeServiceNotReady, err.Error(), tc.traceparent)
		}
		return
	}

	if putRes.Replayed {
		s.metrics.RecordIdempotentReplay()
		s.writeJSON(w, http.StatusOK, putRes.Record)
		return
	}
	s.writeJSON(w, http.StatusCreated, putRes.Record)
}

func (s *apiServer) handleGetEvidence(w http.ResponseWriter, r *http.Request, id string, tc traceContext) {
	if ready, _ := s.checkReadiness(r.Context()); !ready {
		s.metrics.RecordRejection("not_ready")
		s.writeError(w, http.StatusServiceUnavailable, CodeServiceNotReady, "serviço não pronto em modo fail-closed", tc.traceparent)
		return
	}

	headerTenant := strings.TrimSpace(r.Header.Get(HeaderTenantID))
	if headerTenant == "" {
		s.metrics.RecordRejection("rls_violation")
		s.writeError(w, http.StatusForbidden, CodeRLSTenantViolation, "cabeçalho X-Arkhe-Tenant-ID obrigatório", tc.traceparent)
		return
	}

	rec, err := s.store.GetByID(r.Context(), headerTenant, id)
	if err != nil {
		switch {
		case errors.Is(err, ErrRLSTenantViolation):
			s.metrics.RecordRejection("rls_violation")
			s.writeError(w, http.StatusForbidden, CodeRLSTenantViolation, "acesso negado por isolamento multi-tenant/RLS", tc.traceparent)
		case errors.Is(err, ErrEvidenceNotFound):
			s.writeError(w, http.StatusNotFound, CodeEvidenceNotFound, "evidência não encontrada", tc.traceparent)
		default:
			s.metrics.RecordRejection("not_ready")
			s.writeError(w, http.StatusServiceUnavailable, CodeServiceNotReady, err.Error(), tc.traceparent)
		}
		return
	}
	etag := strongETagFromSHA256(rec.PayloadSHA256)
	w.Header().Set(HeaderETag, etag)
	w.Header().Set(HeaderCacheControl, CacheControlEvidencePrivate)
	w.Header().Set(HeaderVary, HeaderTenantID)
	if ifNoneMatchMatches(r.Header, etag) {
		w.WriteHeader(http.StatusNotModified)
		return
	}
	s.writeJSON(w, http.StatusOK, rec)
}

func strongETagFromSHA256(digestHex string) string {
	return `"` + digestHex + `"`
}

// ifNoneMatchMatches avalia o cabeçalho If-None-Match conforme a comparação
// fraca definida na RFC 9110 §13.1.2 (incluindo listas separadas por vírgula,
// prefixo fraco W/ e curinga *).
func ifNoneMatchMatches(headers http.Header, strongETag string) bool {
	target := strings.TrimSpace(strongETag)
	if target == "" {
		return false
	}
	for _, raw := range headers.Values(HeaderIfNoneMatch) {
		for _, candidate := range strings.Split(raw, ",") {
			trimmed := strings.TrimSpace(candidate)
			if trimmed == "*" {
				return true
			}
			normalized := strings.TrimSpace(strings.TrimPrefix(trimmed, "W/"))
			if normalized == target {
				return true
			}
		}
	}
	return false
}

func computeRequestDigest(env SignedEvidenceEnvelope, canonicalHashHex string) string {
	h := sha256.New()
	parts := []string{
		env.EnvelopeVersion,
		env.TenantID,
		env.EvidenceType,
		canonicalHashHex,
		env.Signature.Algorithm,
		env.Signature.KeyID,
		env.Signature.Value,
	}
	if env.Signature.MLDSA65Value != "" || env.Signature.FIPS204Context != "" {
		parts = append(parts, env.Signature.MLDSA65Value, env.Signature.FIPS204Context)
	}
	for _, p := range parts {
		_, _ = h.Write([]byte(p))
		_, _ = h.Write([]byte{0x00})
	}
	return hex.EncodeToString(h.Sum(nil))
}

func (s *apiServer) writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}

func problemTypeURI(code string) string {
	slug := strings.ToLower(strings.ReplaceAll(strings.TrimSpace(code), "_", "-"))
	if slug == "" {
		slug = "unknown"
	}
	return "urn:arkhe:aaca:problem:" + slug
}

func (s *apiServer) writeProblem(w http.ResponseWriter, problem ProblemDetails) {
	w.Header().Set("Content-Type", "application/problem+json; charset=utf-8")
	w.WriteHeader(problem.Status)
	_ = json.NewEncoder(w).Encode(problem)
}

func (s *apiServer) writeError(w http.ResponseWriter, status int, code, msg, traceparent string) {
	title := http.StatusText(status)
	if title == "" {
		title = "HTTP Error"
	}
	s.writeProblem(w, ProblemDetails{
		Type:        problemTypeURI(code),
		Title:       title,
		Status:      status,
		Detail:      msg,
		Code:        code,
		Traceparent: traceparent,
	})
}
