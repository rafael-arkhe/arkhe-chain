package evidenceapi

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// helperSignedEnvelope constrói um SignedEvidenceEnvelope válido usando a
// função canônica CanonicalizeJCS, SHA-256 e assinatura desacoplada Ed25519.
func helperSignedEnvelope(
	t *testing.T,
	priv ed25519.PrivateKey,
	tenantID, keyID, idempotencyKey string,
	rawPayload string,
) SignedEvidenceEnvelope {
	t.Helper()

	canonical, err := CanonicalizeJCS([]byte(rawPayload))
	if err != nil {
		t.Fatalf("falha ao canonicalizar payload JCS: %v", err)
	}
	digest := sha256.Sum256(canonical)
	sig := ed25519.Sign(priv, canonical)

	return SignedEvidenceEnvelope{
		EnvelopeVersion: EnvelopeVersionV1,
		TenantID:        tenantID,
		IdempotencyKey:  idempotencyKey,
		EvidenceType:    "aaca.algorithm_card.audit",
		Payload:         json.RawMessage(rawPayload),
		PayloadSHA256:   hex.EncodeToString(digest[:]),
		Signature: DetachedSignature{
			Algorithm: SignatureAlgorithmEd25519,
			KeyID:     keyID,
			Value:     base64.StdEncoding.EncodeToString(sig),
		},
	}
}

func helperNewTestAPI(t *testing.T, migrationSQL string) (http.Handler, ed25519.PrivateKey, *InMemoryEvidenceStore) {
	t.Helper()

	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("falha ao gerar chave Ed25519 de teste: %v", err)
	}
	store := NewInMemoryEvidenceStore()
	verifier := NewStaticEd25519Verifier(map[string]ed25519.PublicKey{
		"key-aaca-1": pub,
	})
	auditor := NewSQLRLSPolicyAuditor(migrationSQL)
	metrics := NewPrometheusMetrics()

	handler := NewHandler(Config{
		Store:      store,
		Verifier:   verifier,
		RLSAuditor: auditor,
		Metrics:    metrics,
	})
	return handler, priv, store
}

// TestConsumerFailClosedPayloadAndSignatureTampering é o teste de consumidor/integração
// (Guardrail #1) que falha imediatamente caso a validação fail-closed de JCS, SHA-256
// ou assinatura desacoplada seja removida ou enfraquecida.
func TestConsumerFailClosedPayloadAndSignatureTampering(t *testing.T) {
	handler, priv, _ := helperNewTestAPI(t, PostgresRLSMigrationSQL)

	env := helperSignedEnvelope(t, priv, "tenant-alpha", "key-aaca-1", "idem-fail-closed-1", `{"b":2,"a":1}`)

	// 1. Submissão íntegra deve ser aceita com 201 Created.
	bodyBytes, _ := json.Marshal(env)
	req := httptest.NewRequest(http.MethodPost, "/v1/evidences", bytes.NewReader(bodyBytes))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set(HeaderTenantID, "tenant-alpha")
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusCreated {
		t.Fatalf("esperado 201 para envelope íntegro, obtido %d: %s", rec.Code, rec.Body.String())
	}

	// 2. Adulteração do payload mantendo hash/assinatura originais DEVE falhar (422).
	tamperedPayload := env
	tamperedPayload.IdempotencyKey = "idem-fail-closed-tampered-payload"
	tamperedPayload.Payload = json.RawMessage(`{"b":999,"a":1}`)
	bodyBytes, _ = json.Marshal(tamperedPayload)
	req = httptest.NewRequest(http.MethodPost, "/v1/evidences", bytes.NewReader(bodyBytes))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set(HeaderTenantID, "tenant-alpha")
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnprocessableEntity {
		t.Fatalf("esperado 422 para payload adulterado, obtido %d: %s", rec.Code, rec.Body.String())
	}

	// 3. Adulteração da assinatura desacoplada DEVE falhar (422).
	tamperedSig := env
	tamperedSig.IdempotencyKey = "idem-fail-closed-tampered-sig"
	rawSig, _ := base64.StdEncoding.DecodeString(env.Signature.Value)
	rawSig[0] ^= 0xff
	tamperedSig.Signature.Value = base64.StdEncoding.EncodeToString(rawSig)
	bodyBytes, _ = json.Marshal(tamperedSig)
	req = httptest.NewRequest(http.MethodPost, "/v1/evidences", bytes.NewReader(bodyBytes))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set(HeaderTenantID, "tenant-alpha")
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnprocessableEntity {
		t.Fatalf("esperado 422 para assinatura adulterada, obtido %d: %s", rec.Code, rec.Body.String())
	}
}

// TestConsumerIdempotencyReplayAndConflict é o teste de consumidor/integração
// (Guardrail #1) que falha imediatamente caso a guarda de idempotência
// (idempotency_key) seja removida ou permita replay com payload divergente.
func TestConsumerIdempotencyReplayAndConflict(t *testing.T) {
	handler, priv, _ := helperNewTestAPI(t, PostgresRLSMigrationSQL)

	env1 := helperSignedEnvelope(t, priv, "tenant-alpha", "key-aaca-1", "idem-key-001", `{"metric":0.95,"algo":"A3"}`)
	body1, _ := json.Marshal(env1)

	// Primeira submissão -> 201 Created.
	req := httptest.NewRequest(http.MethodPost, "/v1/evidences", bytes.NewReader(body1))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set(HeaderTenantID, "tenant-alpha")
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusCreated {
		t.Fatalf("esperado 201 na primeira submissão, obtido %d: %s", rec.Code, rec.Body.String())
	}
	var created EvidenceRecord
	if err := json.Unmarshal(rec.Body.Bytes(), &created); err != nil {
		t.Fatalf("falha ao decodificar registro criado: %v", err)
	}

	// Replay idempotente com mesma chave e mesmo payload -> 200 OK com mesmo ID.
	req = httptest.NewRequest(http.MethodPost, "/v1/evidences", bytes.NewReader(body1))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set(HeaderTenantID, "tenant-alpha")
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("esperado 200 em replay idempotente, obtido %d: %s", rec.Code, rec.Body.String())
	}
	var replayed EvidenceRecord
	if err := json.Unmarshal(rec.Body.Bytes(), &replayed); err != nil {
		t.Fatalf("falha ao decodificar replay: %v", err)
	}
	if replayed.ID != created.ID || !replayed.IdempotentReplay {
		t.Fatalf("esperado replay do mesmo ID=%s com idempotent_replay=true, obtido ID=%s replay=%v", created.ID, replayed.ID, replayed.IdempotentReplay)
	}

	// Mesma idempotency_key com payload diferente -> 409 Conflict fail-closed.
	envConflict := helperSignedEnvelope(t, priv, "tenant-alpha", "key-aaca-1", "idem-key-001", `{"metric":0.10,"algo":"A3"}`)
	bodyConflict, _ := json.Marshal(envConflict)
	req = httptest.NewRequest(http.MethodPost, "/v1/evidences", bytes.NewReader(bodyConflict))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set(HeaderTenantID, "tenant-alpha")
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusConflict {
		t.Fatalf("esperado 409 Conflict para mesma idempotency_key com payload diferente, obtido %d: %s", rec.Code, rec.Body.String())
	}
}

// TestConsumerPostgresForceRLSPolicyRequired é o teste de consumidor/integração
// (Guardrail #1) que falha imediatamente se ENABLE ROW LEVEL SECURITY ou
// FORCE ROW LEVEL SECURITY forem removidos da migração PostgreSQL, ou se Oracle VPD
// for introduzido.
func TestConsumerPostgresForceRLSPolicyRequired(t *testing.T) {
	// A migração canônica embutida DEVE passar.
	if err := ValidatePostgresRLSMigration(PostgresRLSMigrationSQL); err != nil {
		t.Fatalf("migração PostgreSQL canônica deveria ser válida: %v", err)
	}

	// Remover FORCE ROW LEVEL SECURITY DEVE falhar fail-closed na validação e em /readyz.
	withoutForce := strings.ReplaceAll(PostgresRLSMigrationSQL, "FORCE ROW LEVEL SECURITY", "-- removido")
	if err := ValidatePostgresRLSMigration(withoutForce); err == nil {
		t.Fatal("esperado erro fail-closed quando FORCE ROW LEVEL SECURITY é removido")
	}

	handler, _, _ := helperNewTestAPI(t, withoutForce)
	req := httptest.NewRequest(http.MethodGet, "/readyz", nil)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("esperado 503 em /readyz quando FORCE ROW LEVEL SECURITY é removido, obtido %d: %s", rec.Code, rec.Body.String())
	}

	// Oracle VPD (DBMS_RLS) DEVE ser rejeitado categoricamente.
	oracleVPD := PostgresRLSMigrationSQL + "\n-- EXEC DBMS_RLS.ADD_POLICY('aaca_evidences');\n"
	if err := ValidatePostgresRLSMigration(oracleVPD); err == nil {
		t.Fatal("esperado erro fail-closed quando Oracle VPD (DBMS_RLS) aparece na migração")
	}

	// Auditor via interface também deve rejeitar contexto sem FORCE RLS.
	auditor := NewSQLRLSPolicyAuditor(withoutForce)
	if err := auditor.AuditRLSPolicy(context.Background()); err == nil {
		t.Fatal("esperado erro em AuditRLSPolicy quando FORCE ROW LEVEL SECURITY está ausente")
	}
}

// TestConsumerOpenAPIContractAlignment valida que o contrato OpenAPI 3.1
// declara os 4 endpoints obrigatórios e proíbe loops cognitivos e aprovação de gates.
func TestConsumerOpenAPIContractAlignment(t *testing.T) {
	specPath := filepath.Join("..", "..", "schemas", "aaca", "aaca-evidence-api.openapi.v1.json")
	raw, err := os.ReadFile(specPath)
	if err != nil {
		t.Fatalf("falha ao ler contrato OpenAPI %s: %v", specPath, err)
	}

	var doc struct {
		OpenAPI string                     `json:"openapi"`
		Scope   map[string]any             `json:"x-aaca-operational-scope"`
		Paths   map[string]json.RawMessage `json:"paths"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("OpenAPI JSON inválido: %v", err)
	}
	if !strings.HasPrefix(doc.OpenAPI, "3.1") {
		t.Fatalf("esperado OpenAPI 3.1.x, obtido %q", doc.OpenAPI)
	}
	for _, requiredPath := range []string{"/v1/evidences", "/v1/evidences/{id}", "/readyz", "/metrics"} {
		if _, ok := doc.Paths[requiredPath]; !ok {
			t.Fatalf("caminho obrigatório %q ausente no contrato OpenAPI", requiredPath)
		}
	}
	if allowed, _ := doc.Scope["cognitive_loops_allowed"].(bool); allowed {
		t.Fatal("escopo operacional violado: cognitive_loops_allowed deve ser false")
	}
	if allowed, _ := doc.Scope["scientific_gate_approval_allowed"].(bool); allowed {
		t.Fatal("escopo operacional violado: scientific_gate_approval_allowed deve ser false")
	}
}
