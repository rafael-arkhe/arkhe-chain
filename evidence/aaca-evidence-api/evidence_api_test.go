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
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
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

// assertRFC9457Problem valida que a resposta HTTP segue RFC 9457
// (Content-Type: application/problem+json e campos obrigatórios type, title,
// status, detail, code, traceparent).
func assertRFC9457Problem(t *testing.T, rec *httptest.ResponseRecorder, expectedStatus int, expectedCode string) {
	t.Helper()
	if rec.Code != expectedStatus {
		t.Fatalf("esperado status HTTP %d, obtido %d: %s", expectedStatus, rec.Code, rec.Body.String())
	}
	ct := rec.Header().Get("Content-Type")
	if !strings.HasPrefix(ct, "application/problem+json") {
		t.Fatalf("esperado Content-Type application/problem+json para HTTP %d, obtido %q (body=%s)", expectedStatus, ct, rec.Body.String())
	}
	var payload map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &payload); err != nil {
		t.Fatalf("falha ao decodificar ProblemDetails JSON (HTTP %d): %v (body=%s)", expectedStatus, err, rec.Body.String())
	}
	for _, field := range []string{"type", "title", "detail", "code", "traceparent"} {
		v, ok := payload[field].(string)
		if !ok || strings.TrimSpace(v) == "" {
			t.Fatalf("campo RFC 9457 obrigatório %q ausente ou vazio em HTTP %d: %v", field, expectedStatus, payload)
		}
	}
	statusNum, ok := payload["status"].(float64)
	if !ok || int(statusNum) != expectedStatus {
		t.Fatalf("campo RFC 9457 status divergente em HTTP %d: esperado %d, obtido %v", expectedStatus, expectedStatus, payload["status"])
	}
	if expectedCode != "" && payload["code"] != expectedCode {
		t.Fatalf("campo RFC 9457 code divergente em HTTP %d: esperado %q, obtido %v", expectedStatus, expectedCode, payload["code"])
	}
}

// TestConsumerOpenAPIContractAlignment valida que o contrato OpenAPI 3.1
// declara os 4 endpoints obrigatórios, proíbe loops cognitivos e aprovação de gates,
// e alinha todas as respostas de erro 400/403/404/409/422/503 com RFC 9457 ProblemDetails.
func TestConsumerOpenAPIContractAlignment(t *testing.T) {
	specPath := filepath.Join("..", "..", "schemas", "aaca", "aaca-evidence-api.openapi.v1.json")
	raw, err := os.ReadFile(specPath)
	if err != nil {
		t.Fatalf("falha ao ler contrato OpenAPI %s: %v", specPath, err)
	}

	var doc struct {
		OpenAPI    string                     `json:"openapi"`
		Scope      map[string]any             `json:"x-aaca-operational-scope"`
		Paths      map[string]json.RawMessage `json:"paths"`
		Components struct {
			Schemas map[string]json.RawMessage `json:"schemas"`
		} `json:"components"`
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
	if _, hasLegacy := doc.Components.Schemas["ErrorResponse"]; hasLegacy {
		t.Fatal("contrato OpenAPI não deve manter schema legado ErrorResponse")
	}
	if _, hasProblem := doc.Components.Schemas["ProblemDetails"]; !hasProblem {
		t.Fatal("contrato OpenAPI deve declarar components.schemas.ProblemDetails (RFC 9457)")
	}

	// Valida contrato OpenAPI 3.1 de caching HTTP condicional (AACA-I2).
	var getByIDPath struct {
		Get struct {
			Parameters []struct {
				Name     string `json:"name"`
				In       string `json:"in"`
				Required bool   `json:"required"`
			} `json:"parameters"`
			Responses map[string]struct {
				Headers map[string]json.RawMessage `json:"headers"`
			} `json:"responses"`
		} `json:"get"`
	}
	if err := json.Unmarshal(doc.Paths["/v1/evidences/{id}"], &getByIDPath); err != nil {
		t.Fatalf("falha ao decodificar path /v1/evidences/{id}: %v", err)
	}
	hasIfNoneMatch := false
	for _, p := range getByIDPath.Get.Parameters {
		if p.Name == "If-None-Match" && p.In == "header" && !p.Required {
			hasIfNoneMatch = true
			break
		}
	}
	if !hasIfNoneMatch {
		t.Fatal("contrato OpenAPI de GET /v1/evidences/{id} deve declarar parâmetro opcional de header If-None-Match")
	}
	for _, statusCode := range []string{"200", "304"} {
		respSpec, ok := getByIDPath.Get.Responses[statusCode]
		if !ok {
			t.Fatalf("contrato OpenAPI de GET /v1/evidences/{id} deve declarar resposta %s", statusCode)
		}
		for _, hdr := range []string{"ETag", "Cache-Control", "Vary"} {
			if _, ok := respSpec.Headers[hdr]; !ok {
				t.Fatalf("contrato OpenAPI de GET /v1/evidences/{id} (%s) deve declarar header %s", statusCode, hdr)
			}
		}
	}
	for _, noStorePath := range []struct {
		path     string
		statuses []string
	}{
		{path: "/readyz", statuses: []string{"200", "503"}},
		{path: "/metrics", statuses: []string{"200"}},
	} {
		var opPath struct {
			Get struct {
				Responses map[string]struct {
					Headers map[string]json.RawMessage `json:"headers"`
				} `json:"responses"`
			} `json:"get"`
		}
		if err := json.Unmarshal(doc.Paths[noStorePath.path], &opPath); err != nil {
			t.Fatalf("falha ao decodificar path %s: %v", noStorePath.path, err)
		}
		for _, sc := range noStorePath.statuses {
			if _, ok := opPath.Get.Responses[sc].Headers["Cache-Control"]; !ok {
				t.Fatalf("contrato OpenAPI de GET %s (%s) deve declarar header Cache-Control", noStorePath.path, sc)
			}
		}
	}

	// Valida alinhamento em runtime para 400, 403, 404, 409, 422 e 503.
	handler, priv, store := helperNewTestAPI(t, PostgresRLSMigrationSQL)

	// 400 Bad Request (JSON malformado).
	req400 := httptest.NewRequest(http.MethodPost, "/v1/evidences", strings.NewReader("{invalid"))
	req400.Header.Set(HeaderTenantID, "tenant-alpha")
	rec400 := httptest.NewRecorder()
	handler.ServeHTTP(rec400, req400)
	assertRFC9457Problem(t, rec400, http.StatusBadRequest, CodeInvalidEnvelope)

	// 403 Forbidden (sem cabeçalho X-Arkhe-Tenant-ID).
	req403 := httptest.NewRequest(http.MethodPost, "/v1/evidences", strings.NewReader("{}"))
	rec403 := httptest.NewRecorder()
	handler.ServeHTTP(rec403, req403)
	assertRFC9457Problem(t, rec403, http.StatusForbidden, CodeRLSTenantViolation)

	// 404 Not Found (evidência inexistente).
	req404 := httptest.NewRequest(http.MethodGet, "/v1/evidences/evd-inexistente", nil)
	req404.Header.Set(HeaderTenantID, "tenant-alpha")
	rec404 := httptest.NewRecorder()
	handler.ServeHTTP(rec404, req404)
	assertRFC9457Problem(t, rec404, http.StatusNotFound, CodeEvidenceNotFound)

	// 409 Conflict (mesma idempotency_key com payload divergente).
	envBase := helperSignedEnvelope(t, priv, "tenant-alpha", "key-aaca-1", "idem-rfc9457-409", `{"v":1}`)
	bodyBase, _ := json.Marshal(envBase)
	reqSeed := httptest.NewRequest(http.MethodPost, "/v1/evidences", bytes.NewReader(bodyBase))
	reqSeed.Header.Set(HeaderTenantID, "tenant-alpha")
	recSeed := httptest.NewRecorder()
	handler.ServeHTTP(recSeed, reqSeed)
	if recSeed.Code != http.StatusCreated {
		t.Fatalf("esperado 201 no seed de 409, obtido %d: %s", recSeed.Code, recSeed.Body.String())
	}
	var seededRecord EvidenceRecord
	if err := json.Unmarshal(recSeed.Body.Bytes(), &seededRecord); err != nil {
		t.Fatalf("falha ao decodificar registro seed: %v", err)
	}
	expectedETag := fmt.Sprintf(`"%s"`, seededRecord.PayloadSHA256)

	// Caching HTTP condicional em GET /v1/evidences/{id}:
	// 1) 200 OK emite ETag, Cache-Control e Vary: X-Arkhe-Tenant-ID.
	reqGet200 := httptest.NewRequest(http.MethodGet, "/v1/evidences/"+seededRecord.ID, nil)
	reqGet200.Header.Set(HeaderTenantID, "tenant-alpha")
	recGet200 := httptest.NewRecorder()
	handler.ServeHTTP(recGet200, reqGet200)
	if recGet200.Code != http.StatusOK {
		t.Fatalf("esperado 200 em GET /v1/evidences/%s, obtido %d: %s", seededRecord.ID, recGet200.Code, recGet200.Body.String())
	}
	if got := recGet200.Header().Get("ETag"); got != expectedETag {
		t.Fatalf("ETag inesperado em 200: esperado %q, obtido %q", expectedETag, got)
	}
	if got := recGet200.Header().Get("Cache-Control"); got != "private, max-age=60, must-revalidate" {
		t.Fatalf("Cache-Control inesperado em 200: obtido %q", got)
	}
	if got := recGet200.Header().Get("Vary"); got != HeaderTenantID {
		t.Fatalf("Vary inesperado em 200: esperado %q, obtido %q", HeaderTenantID, got)
	}

	// 2) If-None-Match correspondente (exato, lista separada por vírgula, forma fraca W/ e *) -> 304 Not Modified sem corpo.
	for _, inm := range []string{
		expectedETag,
		fmt.Sprintf(`"%s", %s`, strings.Repeat("0", 64), expectedETag),
		fmt.Sprintf(`"%s", W/%s`, strings.Repeat("0", 64), expectedETag),
		"*",
	} {
		req304 := httptest.NewRequest(http.MethodGet, "/v1/evidences/"+seededRecord.ID, nil)
		req304.Header.Set(HeaderTenantID, "tenant-alpha")
		req304.Header.Set("If-None-Match", inm)
		rec304 := httptest.NewRecorder()
		handler.ServeHTTP(rec304, req304)
		if rec304.Code != http.StatusNotModified {
			t.Fatalf("esperado 304 Not Modified para If-None-Match=%q, obtido %d: %s", inm, rec304.Code, rec304.Body.String())
		}
		if rec304.Body.Len() != 0 {
			t.Fatalf("304 Not Modified não deve conter corpo para If-None-Match=%q, obtido %q", inm, rec304.Body.String())
		}
		if got := rec304.Header().Get("ETag"); got != expectedETag {
			t.Fatalf("304 deve preservar ETag %q, obtido %q", expectedETag, got)
		}
		if got := rec304.Header().Get("Cache-Control"); got != "private, max-age=60, must-revalidate" {
			t.Fatalf("304 deve preservar Cache-Control, obtido %q", got)
		}
		if got := rec304.Header().Get("Vary"); got != HeaderTenantID {
			t.Fatalf("304 deve preservar Vary %q, obtido %q", HeaderTenantID, got)
		}
	}

	// 3) If-None-Match divergente -> 200 OK com corpo completo.
	reqMiss := httptest.NewRequest(http.MethodGet, "/v1/evidences/"+seededRecord.ID, nil)
	reqMiss.Header.Set(HeaderTenantID, "tenant-alpha")
	reqMiss.Header.Set("If-None-Match", fmt.Sprintf(`"%s"`, strings.Repeat("f", 64)))
	recMiss := httptest.NewRecorder()
	handler.ServeHTTP(recMiss, reqMiss)
	if recMiss.Code != http.StatusOK || recMiss.Body.Len() == 0 {
		t.Fatalf("esperado 200 com corpo para If-None-Match divergente, obtido %d (len=%d)", recMiss.Code, recMiss.Body.Len())
	}

	// 4) Isolamento multi-tenant/RLS fail-closed: tenant cruzado com If-None-Match válido ou * DEVE retornar 403 sem vazar ETag.
	for _, inm := range []string{expectedETag, "*"} {
		reqCrossINM := httptest.NewRequest(http.MethodGet, "/v1/evidences/"+seededRecord.ID, nil)
		reqCrossINM.Header.Set(HeaderTenantID, "tenant-beta")
		reqCrossINM.Header.Set("If-None-Match", inm)
		recCrossINM := httptest.NewRecorder()
		handler.ServeHTTP(recCrossINM, reqCrossINM)
		assertRFC9457Problem(t, recCrossINM, http.StatusForbidden, CodeRLSTenantViolation)
		if gotETag := recCrossINM.Header().Get("ETag"); gotETag != "" {
			t.Fatalf("403 cross-tenant não pode vazar ETag, obtido %q", gotETag)
		}
	}

	// 5) /readyz (200) e /metrics (200) devem emitir Cache-Control: no-store.
	reqReadyOK := httptest.NewRequest(http.MethodGet, "/readyz", nil)
	recReadyOK := httptest.NewRecorder()
	handler.ServeHTTP(recReadyOK, reqReadyOK)
	if recReadyOK.Code != http.StatusOK || recReadyOK.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("esperado 200 e Cache-Control=no-store em /readyz, obtido %d / %q", recReadyOK.Code, recReadyOK.Header().Get("Cache-Control"))
	}
	reqMetricsOK := httptest.NewRequest(http.MethodGet, "/metrics", nil)
	recMetricsOK := httptest.NewRecorder()
	handler.ServeHTTP(recMetricsOK, reqMetricsOK)
	if recMetricsOK.Code != http.StatusOK || recMetricsOK.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("esperado 200 e Cache-Control=no-store em /metrics, obtido %d / %q", recMetricsOK.Code, recMetricsOK.Header().Get("Cache-Control"))
	}

	envConflict := helperSignedEnvelope(t, priv, "tenant-alpha", "key-aaca-1", "idem-rfc9457-409", `{"v":2}`)
	bodyConflict, _ := json.Marshal(envConflict)
	req409 := httptest.NewRequest(http.MethodPost, "/v1/evidences", bytes.NewReader(bodyConflict))
	req409.Header.Set(HeaderTenantID, "tenant-alpha")
	rec409 := httptest.NewRecorder()
	handler.ServeHTTP(rec409, req409)
	assertRFC9457Problem(t, rec409, http.StatusConflict, CodeIdempotencyConflict)

	// 422 Unprocessable Entity (payload_sha256 adulterado).
	env422 := helperSignedEnvelope(t, priv, "tenant-alpha", "key-aaca-1", "idem-rfc9457-422", `{"v":3}`)
	env422.PayloadSHA256 = strings.Repeat("0", 64)
	body422, _ := json.Marshal(env422)
	req422 := httptest.NewRequest(http.MethodPost, "/v1/evidences", bytes.NewReader(body422))
	req422.Header.Set(HeaderTenantID, "tenant-alpha")
	rec422 := httptest.NewRecorder()
	handler.ServeHTTP(rec422, req422)
	assertRFC9457Problem(t, rec422, http.StatusUnprocessableEntity, CodePayloadHashMismatch)

	// 503 Service Unavailable (POST /v1/evidences e GET /readyz com store indisponível).
	store.SetReady(false)
	req503Post := httptest.NewRequest(http.MethodPost, "/v1/evidences", bytes.NewReader(bodyBase))
	req503Post.Header.Set(HeaderTenantID, "tenant-alpha")
	rec503Post := httptest.NewRecorder()
	handler.ServeHTTP(rec503Post, req503Post)
	assertRFC9457Problem(t, rec503Post, http.StatusServiceUnavailable, CodeServiceNotReady)

	req503Readyz := httptest.NewRequest(http.MethodGet, "/readyz", nil)
	rec503Readyz := httptest.NewRecorder()
	handler.ServeHTTP(rec503Readyz, req503Readyz)
	assertRFC9457Problem(t, rec503Readyz, http.StatusServiceUnavailable, CodeServiceNotReady)
	if gotCC := rec503Readyz.Header().Get("Cache-Control"); gotCC != "no-store" {
		t.Fatalf("esperado Cache-Control=no-store em /readyz 503, obtido %q", gotCC)
	}

	// GET /v1/evidences/{id} com If-None-Match válido e store indisponível DEVE falhar fechado com 503 (nunca 304).
	req503Get := httptest.NewRequest(http.MethodGet, "/v1/evidences/"+seededRecord.ID, nil)
	req503Get.Header.Set(HeaderTenantID, "tenant-alpha")
	req503Get.Header.Set("If-None-Match", expectedETag)
	rec503Get := httptest.NewRecorder()
	handler.ServeHTTP(rec503Get, req503Get)
	assertRFC9457Problem(t, rec503Get, http.StatusServiceUnavailable, CodeServiceNotReady)
}

// TestConsumerMetricsBoundedCardinalityAndHistogramBuckets é o teste consumidor
// (Guardrail #1) que falha imediatamente se /metrics voltar a expor label trace_id
// de cardinalidade ilimitada, se o histograma Prometheus 0.0.4 completo
// (aaca_evidence_request_duration_seconds) perder buckets cumulativos ou se o
// log estruturado JSON via log/slog deixar de correlacionar trace_id, route,
// method, status e duration_ms.
func TestConsumerMetricsBoundedCardinalityAndHistogramBuckets(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("falha ao gerar chave Ed25519 de teste: %v", err)
	}
	var logBuf bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&logBuf, nil))
	handler := NewHandler(Config{
		Store:      NewInMemoryEvidenceStore(),
		Verifier:   NewStaticEd25519Verifier(map[string]ed25519.PublicKey{"key-aaca-1": pub}),
		RLSAuditor: NewSQLRLSPolicyAuditor(PostgresRLSMigrationSQL),
		Metrics:    NewPrometheusMetrics(),
		Logger:     logger,
	})

	traceIDs := []string{
		"11111111111111111111111111111111",
		"22222222222222222222222222222222",
		"33333333333333333333333333333333",
	}

	// Executa múltiplas requisições concorrentes com traceparent distintos para
	// validar ausência de data races e cardinalidade limitada em /metrics.
	var wg sync.WaitGroup
	errCh := make(chan string, len(traceIDs))
	for i, tid := range traceIDs {
		wg.Add(1)
		go func(idx int, traceID string) {
			defer wg.Done()
			idemKey := fmt.Sprintf("idem-obs-%d", idx)
			env := helperSignedEnvelope(t, priv, "tenant-alpha", "key-aaca-1", idemKey, fmt.Sprintf(`{"seq":%d}`, idx))
			bodyBytes, _ := json.Marshal(env)

			req := httptest.NewRequest(http.MethodPost, "/v1/evidences", bytes.NewReader(bodyBytes))
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set(HeaderTenantID, "tenant-alpha")
			req.Header.Set(HeaderTraceparent, fmt.Sprintf("00-%s-00f067aa0ba902b%d-01", traceID, idx))
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, req)
			if rec.Code != http.StatusCreated {
				errCh <- fmt.Sprintf("req %d: esperado 201, obtido %d: %s", idx, rec.Code, rec.Body.String())
			}
		}(i, tid)
	}
	wg.Wait()
	close(errCh)
	for msg := range errCh {
		t.Fatal(msg)
	}

	// Consulta /metrics e verifica cardinalidade limitada e formato de histograma 0.0.4.
	reqMetrics := httptest.NewRequest(http.MethodGet, "/metrics", nil)
	recMetrics := httptest.NewRecorder()
	handler.ServeHTTP(recMetrics, reqMetrics)
	if recMetrics.Code != http.StatusOK {
		t.Fatalf("esperado 200 em /metrics, obtido %d", recMetrics.Code)
	}
	metricsBody := recMetrics.Body.String()

	if strings.Contains(metricsBody, "trace_id=") {
		t.Fatalf("métrica com label trace_id= de cardinalidade ilimitada detectada em /metrics:\n%s", metricsBody)
	}
	if strings.Contains(metricsBody, "aaca_evidence_last_trace_id_info") {
		t.Fatalf("métrica legada aaca_evidence_last_trace_id_info não deveria estar presente em /metrics:\n%s", metricsBody)
	}
	if !strings.Contains(metricsBody, "# TYPE aaca_evidence_request_duration_seconds histogram") {
		t.Fatalf("cabeçalho Prometheus '# TYPE aaca_evidence_request_duration_seconds histogram' ausente em /metrics:\n%s", metricsBody)
	}
	if strings.Contains(metricsBody, "# TYPE aaca_evidence_request_duration_seconds_count counter") ||
		strings.Contains(metricsBody, "# TYPE aaca_evidence_request_duration_seconds_sum counter") {
		t.Fatalf("declarações counter isoladas para _count/_sum não devem coexistir com histograma:\n%s", metricsBody)
	}

	var prevBucket uint64
	for _, bound := range DefaultDurationBuckets {
		le := strconv.FormatFloat(bound, 'g', -1, 64)
		prefix := fmt.Sprintf(`aaca_evidence_request_duration_seconds_bucket{route="/v1/evidences",le=%q} `, le)
		idx := strings.Index(metricsBody, prefix)
		if idx < 0 {
			t.Fatalf("bucket cumulativo ausente para le=%q em /metrics:\n%s", le, metricsBody)
		}
		lineRest := metricsBody[idx+len(prefix):]
		if nl := strings.IndexByte(lineRest, '\n'); nl >= 0 {
			lineRest = lineRest[:nl]
		}
		val, parseErr := strconv.ParseUint(strings.TrimSpace(lineRest), 10, 64)
		if parseErr != nil {
			t.Fatalf("valor de bucket inválido para le=%q (%q): %v", le, lineRest, parseErr)
		}
		if val < prevBucket {
			t.Fatalf("buckets não monotônicos em le=%q: %d < %d", le, val, prevBucket)
		}
		prevBucket = val
	}

	expectedInf := fmt.Sprintf(`aaca_evidence_request_duration_seconds_bucket{route="/v1/evidences",le="+Inf"} %d`, len(traceIDs))
	if !strings.Contains(metricsBody, expectedInf) {
		t.Fatalf("bucket +Inf esperado ausente: %q\nSaída:\n%s", expectedInf, metricsBody)
	}
	expectedCount := fmt.Sprintf(`aaca_evidence_request_duration_seconds_count{route="/v1/evidences"} %d`, len(traceIDs))
	if !strings.Contains(metricsBody, expectedCount) {
		t.Fatalf("contagem do histograma esperada ausente: %q\nSaída:\n%s", expectedCount, metricsBody)
	}
	if !strings.Contains(metricsBody, `aaca_evidence_request_duration_seconds_sum{route="/v1/evidences"} `) {
		t.Fatalf("soma do histograma esperada ausente em /metrics:\n%s", metricsBody)
	}

	// Verifica buffer JSON do slog.Logger: cada trace_id submetido deve aparecer com
	// trace_id, route, method, status e duration_ms.
	seenTraceIDs := make(map[string]bool, len(traceIDs))
	lines := strings.Split(strings.TrimSpace(logBuf.String()), "\n")
	if len(lines) == 0 || (len(lines) == 1 && lines[0] == "") {
		t.Fatal("buffer JSON do slog.Logger está vazio; esperado registro estruturado por requisição")
	}
	for _, line := range lines {
		var entry map[string]any
		if err := json.Unmarshal([]byte(line), &entry); err != nil {
			t.Fatalf("linha de log não é JSON válido: %v (linha=%q)", err, line)
		}
		tid, okTID := entry["trace_id"].(string)
		route, okRoute := entry["route"].(string)
		method, okMethod := entry["method"].(string)
		statusVal, okStatus := entry["status"].(float64)
		durationVal, okDur := entry["duration_ms"].(float64)
		if !okTID || strings.TrimSpace(tid) == "" ||
			!okRoute || strings.TrimSpace(route) == "" ||
			!okMethod || strings.TrimSpace(method) == "" ||
			!okStatus || int(statusVal) <= 0 ||
			!okDur || durationVal < 0 {
			t.Fatalf("entrada de log estruturado incompleta (esperado trace_id, route, method, status, duration_ms): %v", entry)
		}
		if route == "/v1/evidences" && method == http.MethodPost && int(statusVal) == http.StatusCreated {
			seenTraceIDs[tid] = true
		}
	}
	for _, tid := range traceIDs {
		if !seenTraceIDs[tid] {
			t.Fatalf("trace_id %q não foi correlacionado no log estruturado JSON para POST /v1/evidences (201)\nLogs:\n%s", tid, logBuf.String())
		}
	}
}

// --- Suíte Unitária e de Integração (Commit 2) ---

func TestPositiveSubmitGetReadyzMetricsAndTraceparent(t *testing.T) {
	handler, priv, _ := helperNewTestAPI(t, PostgresRLSMigrationSQL)

	incomingTraceID := "4bf92f3577b34da6a3ce929d0e0e4736"
	incomingTraceparent := "00-" + incomingTraceID + "-00f067aa0ba902b7-01"

	// 1. GET /readyz deve retornar 200 OK com status=ready e traceparent correlacionado.
	reqReady := httptest.NewRequest(http.MethodGet, "/readyz", nil)
	reqReady.Header.Set(HeaderTraceparent, incomingTraceparent)
	recReady := httptest.NewRecorder()
	handler.ServeHTTP(recReady, reqReady)
	if recReady.Code != http.StatusOK {
		t.Fatalf("esperado 200 em /readyz, obtido %d: %s", recReady.Code, recReady.Body.String())
	}
	if gotCC := recReady.Header().Get("Cache-Control"); gotCC != "no-store" {
		t.Fatalf("esperado Cache-Control=no-store em /readyz, obtido %q", gotCC)
	}
	if gotTP := recReady.Header().Get(HeaderTraceparent); !strings.Contains(gotTP, incomingTraceID) {
		t.Fatalf("esperado traceparent propagando trace_id=%s, obtido %q", incomingTraceID, gotTP)
	}

	// 2. POST /v1/evidences com payload não ordenado e espaços (JCS canonicaliza).
	rawPayload := `{ "z" : -0.0 , "a" : [ 1 , true , "x<y&z" ] }`
	env := helperSignedEnvelope(t, priv, "tenant-alpha", "key-aaca-1", "idem-pos-1", rawPayload)
	bodyBytes, _ := json.Marshal(env)

	reqPost := httptest.NewRequest(http.MethodPost, "/v1/evidences", bytes.NewReader(bodyBytes))
	reqPost.Header.Set("Content-Type", "application/json")
	reqPost.Header.Set(HeaderTenantID, "tenant-alpha")
	reqPost.Header.Set(HeaderIdempotencyKey, "idem-pos-1")
	reqPost.Header.Set(HeaderTraceparent, incomingTraceparent)
	recPost := httptest.NewRecorder()
	handler.ServeHTTP(recPost, reqPost)
	if recPost.Code != http.StatusCreated {
		t.Fatalf("esperado 201 em POST /v1/evidences, obtido %d: %s", recPost.Code, recPost.Body.String())
	}
	var created EvidenceRecord
	if err := json.Unmarshal(recPost.Body.Bytes(), &created); err != nil {
		t.Fatalf("falha ao decodificar EvidenceRecord: %v", err)
	}
	expectedJCS := `{"a":[1,true,"x<y&z"],"z":0}`
	if created.CanonicalPayloadJCS != expectedJCS {
		t.Fatalf("JCS inesperado: esperado %s, obtido %s", expectedJCS, created.CanonicalPayloadJCS)
	}
	if !strings.Contains(created.Traceparent, incomingTraceID) {
		t.Fatalf("traceparent não correlacionado no registro: %q", created.Traceparent)
	}

	// 3. GET /v1/evidences/{id} pelo mesmo tenant -> 200 OK com dados idênticos.
	reqGet := httptest.NewRequest(http.MethodGet, "/v1/evidences/"+created.ID, nil)
	reqGet.Header.Set(HeaderTenantID, "tenant-alpha")
	reqGet.Header.Set(HeaderTraceparent, incomingTraceparent)
	recGet := httptest.NewRecorder()
	handler.ServeHTTP(recGet, reqGet)
	if recGet.Code != http.StatusOK {
		t.Fatalf("esperado 200 em GET /v1/evidences/%s, obtido %d: %s", created.ID, recGet.Code, recGet.Body.String())
	}
	var fetched EvidenceRecord
	if err := json.Unmarshal(recGet.Body.Bytes(), &fetched); err != nil {
		t.Fatalf("falha ao decodificar GET: %v", err)
	}
	if fetched.ID != created.ID || fetched.PayloadSHA256 != created.PayloadSHA256 {
		t.Fatalf("registro recuperado diverge do criado: %+v vs %+v", fetched, created)
	}
	expectedETag := fmt.Sprintf(`"%s"`, created.PayloadSHA256)
	if gotETag := recGet.Header().Get("ETag"); gotETag != expectedETag {
		t.Fatalf("ETag inesperado em GET /v1/evidences/%s: esperado %q, obtido %q", created.ID, expectedETag, gotETag)
	}
	if gotCC := recGet.Header().Get("Cache-Control"); gotCC != "private, max-age=60, must-revalidate" {
		t.Fatalf("Cache-Control inesperado em GET /v1/evidences/%s: obtido %q", created.ID, gotCC)
	}
	if gotVary := recGet.Header().Get("Vary"); gotVary != HeaderTenantID {
		t.Fatalf("Vary inesperado em GET /v1/evidences/%s: esperado %q, obtido %q", created.ID, HeaderTenantID, gotVary)
	}

	// 3b. Revalidação condicional com If-None-Match -> 304 Not Modified sem corpo.
	reqGet304 := httptest.NewRequest(http.MethodGet, "/v1/evidences/"+created.ID, nil)
	reqGet304.Header.Set(HeaderTenantID, "tenant-alpha")
	reqGet304.Header.Set(HeaderTraceparent, incomingTraceparent)
	reqGet304.Header.Set("If-None-Match", expectedETag)
	recGet304 := httptest.NewRecorder()
	handler.ServeHTTP(recGet304, reqGet304)
	if recGet304.Code != http.StatusNotModified {
		t.Fatalf("esperado 304 Not Modified em revalidação condicional, obtido %d: %s", recGet304.Code, recGet304.Body.String())
	}
	if recGet304.Body.Len() != 0 {
		t.Fatalf("esperado corpo vazio em 304 Not Modified, obtido %q", recGet304.Body.String())
	}
	if gotETag := recGet304.Header().Get("ETag"); gotETag != expectedETag {
		t.Fatalf("ETag inesperado em 304: esperado %q, obtido %q", expectedETag, gotETag)
	}
	if gotVary := recGet304.Header().Get("Vary"); gotVary != HeaderTenantID {
		t.Fatalf("Vary inesperado em 304: esperado %q, obtido %q", HeaderTenantID, gotVary)
	}

	// 4. GET /metrics -> Prometheus exposition + correlação de traceparent W3C.
	reqMetrics := httptest.NewRequest(http.MethodGet, "/metrics", nil)
	recMetrics := httptest.NewRecorder()
	handler.ServeHTTP(recMetrics, reqMetrics)
	if recMetrics.Code != http.StatusOK {
		t.Fatalf("esperado 200 em /metrics, obtido %d", recMetrics.Code)
	}
	if gotCC := recMetrics.Header().Get("Cache-Control"); gotCC != "no-store" {
		t.Fatalf("esperado Cache-Control=no-store em /metrics, obtido %q", gotCC)
	}
	metricsBody := recMetrics.Body.String()
	for _, needle := range []string{
		`aaca_evidence_requests_total{method="POST",route="/v1/evidences",status="201"} 1`,
		`aaca_evidence_requests_total{method="GET",route="/v1/evidences/{id}",status="200"} 1`,
		`aaca_evidence_requests_total{method="GET",route="/v1/evidences/{id}",status="304"} 1`,
		`# TYPE aaca_evidence_request_duration_seconds histogram`,
		`aaca_evidence_request_duration_seconds_bucket{route="/v1/evidences",le="+Inf"} 1`,
		`aaca_evidence_traceparent_propagated_total{valid="true"}`,
		`aaca_evidence_readyz_status 1`,
	} {
		if !strings.Contains(metricsBody, needle) {
			t.Fatalf("métrica Prometheus esperada ausente: %q\nSaída:\n%s", needle, metricsBody)
		}
	}
	if strings.Contains(metricsBody, "trace_id=") {
		t.Fatalf("label trace_id= de cardinalidade ilimitada não deve aparecer em /metrics:\n%s", metricsBody)
	}
}

func TestNegativeTenantRLSViolationAndCrossTenantDenied(t *testing.T) {
	handler, priv, _ := helperNewTestAPI(t, PostgresRLSMigrationSQL)

	env := helperSignedEnvelope(t, priv, "tenant-alpha", "key-aaca-1", "idem-rls-1", `{"secret":"alpha-only"}`)
	bodyBytes, _ := json.Marshal(env)

	// Submissão por tenant-alpha -> 201 Created.
	req := httptest.NewRequest(http.MethodPost, "/v1/evidences", bytes.NewReader(bodyBytes))
	req.Header.Set(HeaderTenantID, "tenant-alpha")
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusCreated {
		t.Fatalf("esperado 201, obtido %d", rec.Code)
	}
	var created EvidenceRecord
	_ = json.Unmarshal(rec.Body.Bytes(), &created)

	// Leitura cruzada por tenant-beta DEVE ser negada com 403 Forbidden (RLS violation) sem vazamento.
	reqCross := httptest.NewRequest(http.MethodGet, "/v1/evidences/"+created.ID, nil)
	reqCross.Header.Set(HeaderTenantID, "tenant-beta")
	recCross := httptest.NewRecorder()
	handler.ServeHTTP(recCross, reqCross)
	if recCross.Code != http.StatusForbidden {
		t.Fatalf("esperado 403 para leitura cross-tenant, obtido %d: %s", recCross.Code, recCross.Body.String())
	}
	if strings.Contains(recCross.Body.String(), "alpha-only") {
		t.Fatal("vazamento de dados cross-tenant detectado na resposta de erro")
	}

	// Leitura sem X-Arkhe-Tenant-ID DEVE ser negada com 403 Forbidden.
	reqNoTenant := httptest.NewRequest(http.MethodGet, "/v1/evidences/"+created.ID, nil)
	recNoTenant := httptest.NewRecorder()
	handler.ServeHTTP(recNoTenant, reqNoTenant)
	if recNoTenant.Code != http.StatusForbidden {
		t.Fatalf("esperado 403 sem X-Arkhe-Tenant-ID, obtido %d", recNoTenant.Code)
	}

	// Submissão com divergência entre header X-Arkhe-Tenant-ID e envelope.tenant_id DEVE falhar com 403.
	reqMismatch := httptest.NewRequest(http.MethodPost, "/v1/evidences", bytes.NewReader(bodyBytes))
	reqMismatch.Header.Set(HeaderTenantID, "tenant-beta")
	recMismatch := httptest.NewRecorder()
	handler.ServeHTTP(recMismatch, reqMismatch)
	if recMismatch.Code != http.StatusForbidden {
		t.Fatalf("esperado 403 para divergência de tenant no POST, obtido %d", recMismatch.Code)
	}
}

func TestNegativeReadyzDependencyFailureFailClosed(t *testing.T) {
	handler, priv, store := helperNewTestAPI(t, PostgresRLSMigrationSQL)

	// Simula falha de dependência do banco de dados.
	store.SetReady(false)

	reqReady := httptest.NewRequest(http.MethodGet, "/readyz", nil)
	recReady := httptest.NewRecorder()
	handler.ServeHTTP(recReady, reqReady)
	if recReady.Code != http.StatusServiceUnavailable {
		t.Fatalf("esperado 503 em /readyz quando store falha, obtido %d: %s", recReady.Code, recReady.Body.String())
	}

	// POST /v1/evidences também DEVE falhar fechado (503) enquanto dependência estiver indisponível.
	env := helperSignedEnvelope(t, priv, "tenant-alpha", "key-aaca-1", "idem-down-1", `{"ok":true}`)
	bodyBytes, _ := json.Marshal(env)
	reqPost := httptest.NewRequest(http.MethodPost, "/v1/evidences", bytes.NewReader(bodyBytes))
	reqPost.Header.Set(HeaderTenantID, "tenant-alpha")
	recPost := httptest.NewRecorder()
	handler.ServeHTTP(recPost, reqPost)
	if recPost.Code != http.StatusServiceUnavailable {
		t.Fatalf("esperado 503 fail-closed no POST com dependência indisponível, obtido %d", recPost.Code)
	}
}

func TestNegativeJCSDuplicateKeysHashTamperingAndScopeIsolation(t *testing.T) {
	// Chaves duplicadas em JSON DEVEM ser rejeitadas em modo fail-closed.
	if _, err := CanonicalizeJCS([]byte(`{"a":1,"a":2}`)); err == nil {
		t.Fatal("esperado erro para chave duplicada em CanonicalizeJCS")
	}
	// Bytes remanescentes após valor JSON raiz DEVEM ser rejeitados.
	if _, err := CanonicalizeJCS([]byte(`{"a":1} trailing`)); err == nil {
		t.Fatal("esperado erro para bytes remanescentes em CanonicalizeJCS")
	}
	// UTF-8 inválido DEVE ser rejeitado.
	if _, err := CanonicalizeJCS([]byte{'"', 0xff, 0xfe, '"'}); err == nil {
		t.Fatal("esperado erro para UTF-8 inválido em CanonicalizeJCS")
	}

	handler, priv, _ := helperNewTestAPI(t, PostgresRLSMigrationSQL)

	// Hash adulterado (mesmo com assinatura válida sobre o payload) DEVE falhar com 422.
	env := helperSignedEnvelope(t, priv, "tenant-alpha", "key-aaca-1", "idem-bad-hash", `{"a":1}`)
	env.PayloadSHA256 = strings.Repeat("0", 64)
	bodyBytes, _ := json.Marshal(env)
	req := httptest.NewRequest(http.MethodPost, "/v1/evidences", bytes.NewReader(bodyBytes))
	req.Header.Set(HeaderTenantID, "tenant-alpha")
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnprocessableEntity {
		t.Fatalf("esperado 422 para hash adulterado, obtido %d: %s", rec.Code, rec.Body.String())
	}

	// Diretiva não permitida (ex.: tentar aprovar gate científico) DEVE ser rejeitada (400).
	forbiddenPayload := `{"envelope_version":"aaca.evidence.v1","tenant_id":"tenant-alpha","idempotency_key":"idem-scope","evidence_type":"audit","payload":{"a":1},"payload_sha256":"` + strings.Repeat("a", 64) + `","signature":{"algorithm":"ED25519","key_id":"key-aaca-1","value":"AAAA"},"approve_scientific_gate":"A-G2"}`
	reqScope := httptest.NewRequest(http.MethodPost, "/v1/evidences", strings.NewReader(forbiddenPayload))
	reqScope.Header.Set(HeaderTenantID, "tenant-alpha")
	recScope := httptest.NewRecorder()
	handler.ServeHTTP(recScope, reqScope)
	if recScope.Code != http.StatusBadRequest {
		t.Fatalf("esperado 400 para campo fora do escopo operacional (approve_scientific_gate), obtido %d", recScope.Code)
	}
}

type blockingResponseWriter struct {
	header       http.Header
	status       int
	writeOnce    sync.Once
	writeStarted chan struct{}
	releaseWrite chan struct{}
	body         bytes.Buffer
}

func newBlockingResponseWriter() *blockingResponseWriter {
	return &blockingResponseWriter{
		header:       make(http.Header),
		writeStarted: make(chan struct{}),
		releaseWrite: make(chan struct{}),
	}
}

func (b *blockingResponseWriter) Header() http.Header {
	return b.header
}

func (b *blockingResponseWriter) WriteHeader(statusCode int) {
	b.status = statusCode
}

func (b *blockingResponseWriter) Write(p []byte) (int, error) {
	b.writeOnce.Do(func() {
		close(b.writeStarted)
	})
	<-b.releaseWrite
	return b.body.Write(p)
}

// TestPrometheusMetricsRecordRequestDoesNotBlockDuringSlowWrite verifica que
// PrometheusMetrics.Handler libera m.mu antes da escrita HTTP, impedindo que
// um scrape lento bloqueie RecordRequest no hot-path das requisições.
func TestPrometheusMetricsRecordRequestDoesNotBlockDuringSlowWrite(t *testing.T) {
	metrics := NewPrometheusMetrics()
	metrics.RecordRequest(http.MethodGet, "/v1/evidences/{id}", http.StatusOK, 5*time.Millisecond)
	metrics.RecordRejection("not_ready")
	metrics.RecordIdempotentReplay()
	metrics.RecordTraceparent(true, "")
	metrics.SetReady(true)

	bw := newBlockingResponseWriter()
	req := httptest.NewRequest(http.MethodGet, "/metrics", nil)
	handlerDone := make(chan struct{})
	go func() {
		defer close(handlerDone)
		metrics.Handler().ServeHTTP(bw, req)
	}()

	select {
	case <-bw.writeStarted:
	case <-time.After(2 * time.Second):
		close(bw.releaseWrite)
		t.Fatal("timeout aguardando PrometheusMetrics.Handler iniciar Write()")
	}

	recordDone := make(chan struct{})
	go func() {
		defer close(recordDone)
		metrics.RecordRequest(http.MethodGet, "/v1/evidences/{id}", http.StatusNotModified, 2*time.Millisecond)
	}()

	select {
	case <-recordDone:
	case <-time.After(500 * time.Millisecond):
		close(bw.releaseWrite)
		<-handlerDone
		t.Fatal("RecordRequest bloqueou enquanto PrometheusMetrics.Handler escrevia na resposta HTTP (lock retido durante I/O)")
	}

	close(bw.releaseWrite)
	select {
	case <-handlerDone:
	case <-time.After(2 * time.Second):
		t.Fatal("timeout aguardando finalização de PrometheusMetrics.Handler")
	}

	if bw.status != http.StatusOK {
		t.Fatalf("esperado status 200 em /metrics, obtido %d", bw.status)
	}
	if !strings.Contains(bw.body.String(), `aaca_evidence_requests_total{method="GET",route="/v1/evidences/{id}",status="200"} 1`) {
		t.Fatalf("saída Prometheus do snapshot divergente: %s", bw.body.String())
	}
}

// TestSQLRLSPolicyAuditorFailClosedAndZeroReparsing verifica que
// SQLRLSPolicyAuditor permanece fail-closed para SQL inválida, receptor nil e
// zero-value, e retorna o resultado em cache sem re-parsing ou alocações.
func TestSQLRLSPolicyAuditorFailClosedAndZeroReparsing(t *testing.T) {
	ctx := context.Background()

	var nilAuditor *SQLRLSPolicyAuditor
	if err := nilAuditor.AuditRLSPolicy(ctx); !errors.Is(err, ErrRLSPolicyInvalid) {
		t.Fatalf("esperado ErrRLSPolicyInvalid para receptor nil, obtido %v", err)
	}

	var zeroAuditor SQLRLSPolicyAuditor
	if err := zeroAuditor.AuditRLSPolicy(ctx); !errors.Is(err, ErrRLSPolicyInvalid) {
		t.Fatalf("esperado ErrRLSPolicyInvalid para zero-value, obtido %v", err)
	}

	invalidSQL := strings.ReplaceAll(PostgresRLSMigrationSQL, "FORCE ROW LEVEL SECURITY", "-- removido")
	invalidAuditor := NewSQLRLSPolicyAuditor(invalidSQL)
	firstErr := invalidAuditor.AuditRLSPolicy(ctx)
	if !errors.Is(firstErr, ErrRLSPolicyInvalid) {
		t.Fatalf("esperado ErrRLSPolicyInvalid para SQL sem FORCE RLS, obtido %v", firstErr)
	}

	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 20; j++ {
				if err := invalidAuditor.AuditRLSPolicy(ctx); err != firstErr {
					t.Errorf("erro retornado por AuditRLSPolicy divergiu do resultado em cache: %v != %v", err, firstErr)
				}
			}
		}()
	}
	wg.Wait()

	validAuditor := NewSQLRLSPolicyAuditor(PostgresRLSMigrationSQL)
	if err := validAuditor.AuditRLSPolicy(ctx); err != nil {
		t.Fatalf("migração válida deveria passar: %v", err)
	}

	validAllocs := testing.AllocsPerRun(100, func() {
		if err := validAuditor.AuditRLSPolicy(ctx); err != nil {
			t.Fatalf("erro inesperado em auditor válido: %v", err)
		}
	})
	if validAllocs != 0 {
		t.Fatalf("esperado 0 alocações (zero re-parsing) em AuditRLSPolicy válido, obtido %.2f", validAllocs)
	}

	invalidAllocs := testing.AllocsPerRun(100, func() {
		if err := invalidAuditor.AuditRLSPolicy(ctx); err == nil {
			t.Fatal("esperado erro fail-closed em auditor inválido")
		}
	})
	if invalidAllocs != 0 {
		t.Fatalf("esperado 0 alocações (zero re-parsing) em AuditRLSPolicy inválido, obtido %.2f", invalidAllocs)
	}
}

// TestSQLRLSPolicyAuditorCachesValidationConcurrently verifica que
// SQLRLSPolicyAuditor avalia ValidatePostgresRLSMigration uma única vez via
// sync.Once, mantém semântica fail-closed para receptor nil ou DDL inválida
// e permanece livre de corridas de dados sob chamadas concorrentes.
func TestSQLRLSPolicyAuditorCachesValidationConcurrently(t *testing.T) {
	ctx := context.Background()

	// Receptor nil DEVE falhar fechado com ErrRLSPolicyInvalid.
	var nilAuditor *SQLRLSPolicyAuditor
	if err := nilAuditor.AuditRLSPolicy(ctx); !errors.Is(err, ErrRLSPolicyInvalid) {
		t.Fatalf("esperado ErrRLSPolicyInvalid para auditor nil, obtido %v", err)
	}

	// Instância válida: primeira chamada valida e armazena resultado em cache;
	// mutação posterior em migrationSQL não reexecuta a validação.
	validAuditor := NewSQLRLSPolicyAuditor(PostgresRLSMigrationSQL)
	if err := validAuditor.AuditRLSPolicy(ctx); err != nil {
		t.Fatalf("primeira auditoria da migração canônica deveria passar: %v", err)
	}
	validAuditor.migrationSQL = ""

	const workers = 16
	var wg sync.WaitGroup
	errCh := make(chan error, workers)
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := validAuditor.AuditRLSPolicy(ctx); err != nil {
				errCh <- fmt.Errorf("resultado em cache deveria permanecer nil, obtido %w", err)
			}
		}()
	}
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatal(err)
	}

	// Instância inválida (sem FORCE RLS): erro fail-closed DEVE permanecer em cache
	// sob chamadas concorrentes, mesmo após mutação posterior em migrationSQL.
	withoutForce := strings.ReplaceAll(PostgresRLSMigrationSQL, "FORCE ROW LEVEL SECURITY", "-- removido")
	invalidAuditor := NewSQLRLSPolicyAuditor(withoutForce)
	firstErr := invalidAuditor.AuditRLSPolicy(ctx)
	if !errors.Is(firstErr, ErrRLSPolicyInvalid) {
		t.Fatalf("esperado ErrRLSPolicyInvalid para migração sem FORCE RLS, obtido %v", firstErr)
	}
	invalidAuditor.migrationSQL = PostgresRLSMigrationSQL

	invalidErrCh := make(chan error, workers)
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			err := invalidAuditor.AuditRLSPolicy(ctx)
			if !errors.Is(err, ErrRLSPolicyInvalid) || err != firstErr {
				invalidErrCh <- fmt.Errorf("esperado mesmo erro em cache %v, obtido %v", firstErr, err)
			}
		}()
	}
	wg.Wait()
	close(invalidErrCh)
	for err := range invalidErrCh {
		t.Fatal(err)
	}
}

func BenchmarkSQLRLSPolicyAuditorAuditRLSPolicy(b *testing.B) {
	ctx := context.Background()
	auditor := NewSQLRLSPolicyAuditor(PostgresRLSMigrationSQL)
	if err := auditor.AuditRLSPolicy(ctx); err != nil {
		b.Fatalf("auditoria inicial falhou: %v", err)
	}
	b.ReportAllocs()
	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			if err := auditor.AuditRLSPolicy(ctx); err != nil {
				b.Fatalf("auditoria em cache falhou: %v", err)
			}
		}
	})
}

// BenchmarkGetEvidence304 mede o hot-path de GET /v1/evidences/{id} com
// If-None-Match correspondente (304 Not Modified), exercitando checkReadiness
// e AuditRLSPolicy em O(1).
func BenchmarkGetEvidence304(b *testing.B) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		b.Fatalf("falha ao gerar chave Ed25519: %v", err)
	}
	store := NewInMemoryEvidenceStore()
	verifier := NewStaticEd25519Verifier(map[string]ed25519.PublicKey{
		"key-aaca-1": pub,
	})
	auditor := NewSQLRLSPolicyAuditor(PostgresRLSMigrationSQL)
	metrics := NewPrometheusMetrics()
	handler := NewHandler(Config{
		Store:      store,
		Verifier:   verifier,
		RLSAuditor: auditor,
		Metrics:    metrics,
	})

	canonical, err := CanonicalizeJCS([]byte(`{"benchmark":"get_evidence_304","metric":1}`))
	if err != nil {
		b.Fatalf("falha ao canonicalizar payload JCS: %v", err)
	}
	digest := sha256.Sum256(canonical)
	sig := ed25519.Sign(priv, canonical)
	env := SignedEvidenceEnvelope{
		EnvelopeVersion: EnvelopeVersionV1,
		TenantID:        "tenant-bench",
		IdempotencyKey:  "idem-bench-304",
		EvidenceType:    "aaca.algorithm_card.audit",
		Payload:         json.RawMessage(canonical),
		PayloadSHA256:   hex.EncodeToString(digest[:]),
		Signature: DetachedSignature{
			Algorithm: SignatureAlgorithmEd25519,
			KeyID:     "key-aaca-1",
			Value:     base64.StdEncoding.EncodeToString(sig),
		},
	}
	bodyBytes, err := json.Marshal(env)
	if err != nil {
		b.Fatalf("falha ao serializar envelope: %v", err)
	}

	postReq := httptest.NewRequest(http.MethodPost, "/v1/evidences", bytes.NewReader(bodyBytes))
	postReq.Header.Set("Content-Type", "application/json")
	postReq.Header.Set(HeaderTenantID, "tenant-bench")
	postRec := httptest.NewRecorder()
	handler.ServeHTTP(postRec, postReq)
	if postRec.Code != http.StatusCreated {
		b.Fatalf("esperado 201 no setup do benchmark, obtido %d: %s", postRec.Code, postRec.Body.String())
	}

	var created EvidenceRecord
	if err := json.Unmarshal(postRec.Body.Bytes(), &created); err != nil {
		b.Fatalf("falha ao decodificar registro criado: %v", err)
	}

	initialGet := httptest.NewRequest(http.MethodGet, "/v1/evidences/"+created.ID, nil)
	initialGet.Header.Set(HeaderTenantID, "tenant-bench")
	initialRec := httptest.NewRecorder()
	handler.ServeHTTP(initialRec, initialGet)
	if initialRec.Code != http.StatusOK {
		b.Fatalf("esperado 200 no GET inicial do benchmark, obtido %d", initialRec.Code)
	}
	etag := initialRec.Header().Get(HeaderETag)
	if etag == "" {
		b.Fatal("ETag ausente no GET inicial do benchmark")
	}

	targetPath := "/v1/evidences/" + created.ID
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		req := httptest.NewRequest(http.MethodGet, targetPath, nil)
		req.Header.Set(HeaderTenantID, "tenant-bench")
		req.Header.Set(HeaderIfNoneMatch, etag)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusNotModified {
			b.Fatalf("esperado 304 Not Modified, obtido %d", rec.Code)
		}
	}
}

// helperDeterministicMLDSA65Tag gera uma assinatura sintética determinística de
// exatamente MLDSA65SignatureSize (3309) bytes vinculada a (pubKey, message, fips204Context)
// para validar o contrato fail-closed do StaticHybridVerifier sem dependências externas.
func helperDeterministicMLDSA65Tag(pubKey, message, fips204Context []byte) []byte {
	sig := make([]byte, MLDSA65SignatureSize)
	h := sha256.New()
	_, _ = h.Write([]byte("ARKHE_TEST_ML_DSA_65_V1\x00"))
	_, _ = h.Write(pubKey)
	_, _ = h.Write([]byte{0x00})
	_, _ = h.Write(fips204Context)
	_, _ = h.Write([]byte{0x00})
	_, _ = h.Write(message)
	sum := h.Sum(nil)
	copy(sig[:len(sum)], sum)
	return sig
}

func helperDeterministicMLDSA65Verifier(pubKey, message, signature, fips204Context []byte) error {
	if len(pubKey) != MLDSA65PublicKeySize || len(signature) != MLDSA65SignatureSize || len(fips204Context) == 0 {
		return errors.New("parâmetros ML-DSA-65 inválidos")
	}
	expected := helperDeterministicMLDSA65Tag(pubKey, message, fips204Context)
	if !bytes.Equal(expected, signature) {
		return errors.New("assinatura ML-DSA-65 inválida")
	}
	return nil
}

func TestConsumerHybridPQCFailClosedDowngradePartialAndSuccess(t *testing.T) {
	edPub, edPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("falha ao gerar chave Ed25519: %v", err)
	}
	mlPub := bytes.Repeat([]byte{0x65}, MLDSA65PublicKeySize)

	store := NewInMemoryEvidenceStore()
	verifier := NewStaticHybridVerifier(
		map[string]HybridPublicKey{
			"key-pqc-1": {
				Ed25519: edPub,
				MLDSA65: mlPub,
			},
		},
		SignaturePolicyPQCStrict,
		helperDeterministicMLDSA65Verifier,
	)
	handler := NewHandler(Config{
		Store:      store,
		Verifier:   verifier,
		RLSAuditor: NewSQLRLSPolicyAuditor(PostgresRLSMigrationSQL),
		Metrics:    NewPrometheusMetrics(),
	})

	postEnvelope := func(env SignedEvidenceEnvelope) *httptest.ResponseRecorder {
		bodyBytes, err := json.Marshal(env)
		if err != nil {
			t.Fatalf("falha ao serializar envelope: %v", err)
		}
		req := httptest.NewRequest(http.MethodPost, "/v1/evidences", bytes.NewReader(bodyBytes))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set(HeaderTenantID, env.TenantID)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		return rec
	}

	rawPayload := `{"k":"v","n":1}`
	canonical, err := CanonicalizeJCS([]byte(rawPayload))
	if err != nil {
		t.Fatalf("falha JCS: %v", err)
	}
	digest := sha256.Sum256(canonical)
	digestHex := hex.EncodeToString(digest[:])
	edSig := ed25519.Sign(edPriv, canonical)
	mlSig := helperDeterministicMLDSA65Tag(mlPub, canonical, []byte(DefaultEvidenceFIPS204Context))

	// 1. Downgrade clássico ED25519 isolado DEVE falhar fail-closed (422) sob SignaturePolicyPQCStrict.
	downgradeEnv := SignedEvidenceEnvelope{
		EnvelopeVersion: EnvelopeVersionV1,
		TenantID:        "tenant-pqc",
		IdempotencyKey:  "idem-pqc-downgrade",
		EvidenceType:    "aaca.pqc.audit",
		Payload:         json.RawMessage(rawPayload),
		PayloadSHA256:   digestHex,
		Signature: DetachedSignature{
			Algorithm: SignatureAlgorithmEd25519,
			KeyID:     "key-pqc-1",
			Value:     base64.StdEncoding.EncodeToString(edSig),
		},
	}
	if rec := postEnvelope(downgradeEnv); rec.Code != http.StatusUnprocessableEntity {
		t.Fatalf("esperado 422 para downgrade ED25519 sob pqc_strict, obtido %d: %s", rec.Code, rec.Body.String())
	}

	// 2. Algoritmo desconhecido DEVE falhar fail-closed (422).
	unknownAlgEnv := downgradeEnv
	unknownAlgEnv.IdempotencyKey = "idem-pqc-unknown-alg"
	unknownAlgEnv.Signature.Algorithm = "RSA_PSS_2048"
	if rec := postEnvelope(unknownAlgEnv); rec.Code != http.StatusUnprocessableEntity {
		t.Fatalf("esperado 422 para algoritmo desconhecido, obtido %d: %s", rec.Code, rec.Body.String())
	}

	// 3. Assinatura híbrida parcial (sem MLDSA65Value) DEVE falhar fail-closed (422).
	partialEnv := downgradeEnv
	partialEnv.IdempotencyKey = "idem-pqc-partial-missing"
	partialEnv.Signature = DetachedSignature{
		Algorithm:      SignatureAlgorithmHybridEd25519MLDSA65,
		KeyID:          "key-pqc-1",
		Value:          base64.StdEncoding.EncodeToString(edSig),
		FIPS204Context: DefaultEvidenceFIPS204Context,
	}
	if rec := postEnvelope(partialEnv); rec.Code != http.StatusUnprocessableEntity {
		t.Fatalf("esperado 422 para assinatura híbrida parcial sem ML-DSA-65, obtido %d: %s", rec.Code, rec.Body.String())
	}

	// 4. Assinatura híbrida com ML-DSA-65 corrompido DEVE falhar fail-closed (422).
	badMLSig := append([]byte(nil), mlSig...)
	badMLSig[0] ^= 0xff
	corruptedMLEnv := partialEnv
	corruptedMLEnv.IdempotencyKey = "idem-pqc-corrupted-ml"
	corruptedMLEnv.Signature.MLDSA65Value = base64.StdEncoding.EncodeToString(badMLSig)
	if rec := postEnvelope(corruptedMLEnv); rec.Code != http.StatusUnprocessableEntity {
		t.Fatalf("esperado 422 para híbrida com ML-DSA-65 corrompido, obtido %d: %s", rec.Code, rec.Body.String())
	}

	// 5. Assinatura híbrida com Ed25519 corrompido DEVE falhar fail-closed (422).
	badEdSig := append([]byte(nil), edSig...)
	badEdSig[0] ^= 0xff
	corruptedEdEnv := partialEnv
	corruptedEdEnv.IdempotencyKey = "idem-pqc-corrupted-ed"
	corruptedEdEnv.Signature.Value = base64.StdEncoding.EncodeToString(badEdSig)
	corruptedEdEnv.Signature.MLDSA65Value = base64.StdEncoding.EncodeToString(mlSig)
	if rec := postEnvelope(corruptedEdEnv); rec.Code != http.StatusUnprocessableEntity {
		t.Fatalf("esperado 422 para híbrida com Ed25519 corrompido, obtido %d: %s", rec.Code, rec.Body.String())
	}

	// 6. Contexto FIPS 204 vazio DEVE falhar fail-closed (422).
	emptyCtxEnv := partialEnv
	emptyCtxEnv.IdempotencyKey = "idem-pqc-empty-ctx"
	emptyCtxEnv.Signature.MLDSA65Value = base64.StdEncoding.EncodeToString(mlSig)
	emptyCtxEnv.Signature.FIPS204Context = ""
	if rec := postEnvelope(emptyCtxEnv); rec.Code != http.StatusUnprocessableEntity {
		t.Fatalf("esperado 422 para contexto FIPS 204 vazio, obtido %d: %s", rec.Code, rec.Body.String())
	}

	// 7. Assinatura híbrida válida HYBRID_ED25519_ML_DSA_65 DEVE ser aceita (201 Created).
	validHybridEnv := partialEnv
	validHybridEnv.IdempotencyKey = "idem-pqc-hybrid-ok"
	validHybridEnv.Signature.MLDSA65Value = base64.StdEncoding.EncodeToString(mlSig)
	if rec := postEnvelope(validHybridEnv); rec.Code != http.StatusCreated {
		t.Fatalf("esperado 201 para HYBRID_ED25519_ML_DSA_65 válido, obtido %d: %s", rec.Code, rec.Body.String())
	}

	// 8. Assinatura pura válida ML_DSA_65 DEVE ser aceita (201 Created).
	validMLEnv := downgradeEnv
	validMLEnv.IdempotencyKey = "idem-pqc-mldsa65-ok"
	validMLEnv.Signature = DetachedSignature{
		Algorithm:      SignatureAlgorithmMLDSA65,
		KeyID:          "key-pqc-1",
		Value:          base64.StdEncoding.EncodeToString(mlSig),
		FIPS204Context: DefaultEvidenceFIPS204Context,
	}
	if rec := postEnvelope(validMLEnv); rec.Code != http.StatusCreated {
		t.Fatalf("esperado 201 para ML_DSA_65 válido, obtido %d: %s", rec.Code, rec.Body.String())
	}

	// 9. Modo legado pré-2028 explícito permite ED25519 válido (201 Created).
	legacyVerifier := NewStaticHybridVerifier(
		map[string]HybridPublicKey{"key-pqc-1": {Ed25519: edPub}},
		SignaturePolicyLegacyAllowEd25519,
		nil,
	)
	legacyHandler := NewHandler(Config{
		Store:      NewInMemoryEvidenceStore(),
		Verifier:   legacyVerifier,
		RLSAuditor: NewSQLRLSPolicyAuditor(PostgresRLSMigrationSQL),
		Metrics:    NewPrometheusMetrics(),
	})
	bodyBytes, _ := json.Marshal(downgradeEnv)
	req := httptest.NewRequest(http.MethodPost, "/v1/evidences", bytes.NewReader(bodyBytes))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set(HeaderTenantID, downgradeEnv.TenantID)
	rec := httptest.NewRecorder()
	legacyHandler.ServeHTTP(rec, req)
	if rec.Code != http.StatusCreated {
		t.Fatalf("esperado 201 para ED25519 sob política legada explícita, obtido %d: %s", rec.Code, rec.Body.String())
	}
}

// TestConsumerAacaEvidencesPQCMigrationContract valida que a migração aditiva PQC
// (20270101000002_aaca_evidences_pqc_algorithms.sql) expande signature_algorithm para o
// conjunto fechado ('ED25519', 'ML_DSA_65', 'HYBRID_ED25519_ML_DSA_65') sem enfraquecer
// ENABLE/FORCE ROW LEVEL SECURITY ou introduzir Oracle VPD.
func TestConsumerAacaEvidencesPQCMigrationContract(t *testing.T) {
	migPath := filepath.Join("migrations", "20270101000002_aaca_evidences_pqc_algorithms.sql")
	raw, err := os.ReadFile(migPath)
	if err != nil {
		t.Fatalf("falha ao ler migração PQC %s: %v", migPath, err)
	}
	pqcSQL := string(raw)

	for _, required := range []string{
		"SET LOCAL lock_timeout = '5s';",
		"chk_aaca_evidences_signature_algorithm_pqc",
		"('ED25519', 'ML_DSA_65', 'HYBRID_ED25519_ML_DSA_65')",
		"NOT VALID;",
		"VALIDATE CONSTRAINT chk_aaca_evidences_signature_algorithm_pqc;",
		"DROP CONSTRAINT IF EXISTS aaca_evidences_signature_algorithm_check;",
		"ALTER TABLE aaca_evidences ENABLE ROW LEVEL SECURITY;",
		"ALTER TABLE aaca_evidences FORCE ROW LEVEL SECURITY;",
	} {
		if !strings.Contains(pqcSQL, required) {
			t.Fatalf("migração PQC %s não contém cláusula obrigatória %q", migPath, required)
		}
	}

	// A composição da migração base + migração aditiva PQC DEVE continuar aprovada pelo auditor RLS.
	combined := PostgresRLSMigrationSQL + "\n" + pqcSQL
	if err := ValidatePostgresRLSMigration(combined); err != nil {
		t.Fatalf("composição RLS + migração PQC deveria ser válida: %v", err)
	}
}
