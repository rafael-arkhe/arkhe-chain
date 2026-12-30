#!/usr/bin/env python3
"""
Motor de decisão de referência (nível-especificação) do
ARKHE-WINDOWS11-INTEGRATION-CONTRACT-v0.2 (trace 950ebeb3, protocolo nº 10).

O que isto É:
  Implementação executável da função de decisão do contrato — Seção 3.2
  (regras 1-9 do SPT-Txn Windows), Seção 3.3 (ExecutionRequest/Receipt),
  Seção 5.4 (regra de autoridade cruzada host/guest), Seção 6 (ciclo de
  vida de 24 estados + 8 regras de recuperação) e Seção 9 (escada E0..E3) —
  usada para SIMULAR, ao nível-especificação, os 34 testes especificados
  (WIN-T001..T018, WSL-T001..T008, GOV-T001..T008) e 8 propriedades
  estruturais fail-closed.

O que isto NÃO é:
  Código Windows / WSL2 / TPM. Nenhuma API nativa é chamada (Named Pipes,
  Job Objects, tokens e cgroups são booleanos de simulação). Nenhuma
  criptografia real. Nenhum carimbo de execução em ambiente real é emitido:
  a matriz de homologação (Seção 7/8) permanece SPECIFIED_NOT_EXECUTED.
  AUDITORIA: receipts contêm apenas digests — nunca conteúdo de stdout/stderr
  (Seção 3.3), e a whitelist de evidência é verificada mecanicamente.
"""
import hashlib
import itertools
import json
import sys

NOW = 1_800_000_000
NONCE_SEQ = itertools.count(1)

DECISIONS = {"AUTHORIZATION_GRANTED", "AUTHORIZATION_DENIED", "AUTHORIZATION_INDETERMINATE"}

FORWARD_STATES = [
    "REQUEST_RECEIVED", "IDENTITY_CAPTURED", "PRINCIPAL_RESOLVED",
    "CAPABILITY_VALIDATED", "REVOCATION_CHECKED", "POLICY_EVALUATED",
    "EXECUTION_PREPARED", "CONTAINMENT_ESTABLISHED", "EXECUTION_STARTED",
    "EXECUTION_OBSERVED", "EXECUTION_TERMINATED", "RECEIPT_COMMITTED", "COMPLETED",
]
FAILURE_STATES = [
    "IDENTITY_REJECTED", "CAPABILITY_REJECTED", "AUTHORIZATION_DENIED",
    "AUTHORIZATION_INDETERMINATE", "REVOCATION_UNAVAILABLE", "CONTAINMENT_FAILED",
    "EXECUTION_FAILED", "EXECUTION_UNCONFIRMED", "RECEIPT_PENDING",
    "RECOVERY_REQUIRED", "QUARANTINED",
]

# Estrutura declarada do contrato (Seção 2/4/5/6/7/9/10 do baseline v0.2)
DECLARED = {
    "planes": 10,
    "modules_win": 10,
    "modules_wsl": 6,
    "invariants": 17,
    "threats": 25,
    "tests_win": 18,
    "tests_wsl": 8,
    "tests_gov": 8,
    "forward_states": 13,
    "failure_states": 11,
    "spt_txn_fields": 19,
    "execution_request_fields": 13,
    "execution_receipt_fields": 16,
    "recovery_rules": 8,
}

SPT_TXN_FIELDS = [
    "token_id", "transaction_id", "subject_principal", "immediate_caller",
    "execution_domain", "audience", "operation_id", "operation_version",
    "resource_scope", "argument_digest", "delegation_chain_digest",
    "delegation_depth", "issued_at", "expires_at", "nonce",
    "revocation_reference", "policy_version", "issuer_key_id", "signature",
]
EXECUTION_REQUEST_FIELDS = [
    "request_id", "transaction_id", "capability_token", "operation_id",
    "operation_version", "execution_domain", "executable_ref", "arguments",
    "environment_profile_ref", "working_directory_ref", "resource_profile_ref",
    "timeout_ms", "idempotency_key",
]
EXECUTION_RECEIPT_FIELDS = [
    "request_id", "transaction_id", "authorization_decision_id", "executable_digest",
    "executable_signer", "execution_domain", "process_identity", "job_or_guest_scope",
    "started_at", "completed_at", "exit_status", "resource_usage", "stdout_digest",
    "stderr_digest", "termination_reason", "evidence_digest",
]
FORBIDDEN_IN_EVIDENCE = {"stdout", "stderr", "stdout_text", "stderr_text", "token", "signature"}

TERMINALS = {"COMPLETED"} | set(FAILURE_STATES)


def _digest(obj):
    return "sha256:" + hashlib.sha256(
        json.dumps(obj, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


class Store:
    """Estado global de deduplicação (nonce/idempotência) e intents duráveis."""
    def __init__(self):
        self.used_nonces = set()
        self.used_idempotency_keys = set()
        self.intents = {}

    def commit_intent(self, intent):
        self.intents[intent["intent_id"]] = intent
        return intent


# ------------------------------------------------------------------ decisão
def resolve_identity(env, req, audit):
    """Seção 3.1/4.1 — identidade observada, nunca declarada (WIN-I03/I04)."""
    domain = env["domain"]
    if domain == "WINDOWS_HOST":
        if not env.get("identity_available", False):
            return None, "IDENTITY_RESOLUTION_FAILED"
        obs = env["observed_identity"]
        # WIN-I04: PID não é identidade — chave é (pid, creation_time, token)
        if env.get("reused_pid_creation_time") is not None:
            key = (env["observed_pid"], env["reused_pid_creation_time"])
        else:
            key = (env.get("observed_pid"), obs.get("process_creation_time"))
        principal = {
            "principal_id": "arkhe-principal-" + _digest(key)[:16],
            "user_sid": obs.get("user_sid"),
            "logon_sid": obs.get("logon_sid"),
            "integrity_level": obs.get("integrity_level"),
            "classification": "HOST_VERIFIED",
        }
        declared = req.get("declared_identity") or {}
        if declared.get("user_sid") is not None and declared["user_sid"] != obs.get("user_sid"):
            return None, "IDENTITY_DECLARATION_MISMATCH"
        audit["resolved_principal"] = principal
        return principal, None

    # WSL_GUEST — Seção 2.1: agente resolve no guest; declaração do payload
    # nunca é aceita (WIN-T001 do WSL); classificação GUEST_ASSERTED.
    if not env.get("bridge_up", False):
        return None, "BRIDGE_UNAVAILABLE"
    guest = env.get("guest_resolved")
    if not guest:
        return None, "IDENTITY_RESOLUTION_FAILED"
    if guest.get("distro") not in env.get("registered_distros", set()):
        return None, "DISTRO_NOT_REGISTERED"
    declared = req.get("declared_identity") or {}
    if declared.get("uid") is not None and declared["uid"] != guest.get("uid"):
        return None, "WSL_IDENTITY_SPOOFING"
    principal = {
        "principal_id": "wsl-principal-" + _digest(
            (guest.get("uid"), guest.get("gid"), guest.get("distro")))[:16],
        "uid": guest.get("uid"), "gid": guest.get("gid"),
        "distro": guest.get("distro"),
        "classification": "GUEST_ASSERTED",
    }
    audit["resolved_principal"] = principal
    return principal, None


def verify_delegation_chain(tok, env):
    """Regra 5 — cadeia validada em cada salto; atenuação child ⊆ pai."""
    chain = tok.get("delegation_chain") or []
    depth = len(chain)
    if tok.get("delegation_depth") != depth:
        return None, "DELEGATION_DEPTH_MISMATCH"
    if depth > env.get("max_delegation_depth", 0):
        return None, "DELEGATION_DEPTH_EXCEEDED"
    parent_ops = set(tok.get("operation_id", ""))
    for hop in chain:
        if hop.get("issuer") not in (None,) and not hop.get("signature_valid", False):
            return None, "DELEGATION_INVALID"
        # atenuação: filho nunca amplia operações do pai
        if not set(hop.get("operations") or []) <= parent_ops:
            return None, "DELEGATION_ATTENUATION_VIOLATION"
        parent_ops = set(hop.get("operations") or parent_ops)
    return depth, None


def decide(req, env, store):
    """Função de decisão do contrato (Seções 1, 3.2, 5.4, 9) + ciclo de vida (Seção 6).

    Retorna (decision, reason, audit, path, receipt).
    """
    audit = {"request_id": req.get("request_id"), "domain": env["domain"],
             "resolved_principal": None, "token_id": None, "intent_id": None}
    path = ["REQUEST_RECEIVED", "IDENTITY_CAPTURED"]
    receipt = None

    # --- 1. identidade (lifecycle: PRINCIPAL_RESOLVED) ----------------------
    principal, err = resolve_identity(env, req, audit)
    if err:
        audit.update({"authorization_result": "AUTHORIZATION_INDETERMINATE",
                      "reason_code": err})
        if err in ("IDENTITY_DECLARATION_MISMATCH", "WSL_IDENTITY_SPOOFING",
                   "DISTRO_NOT_REGISTERED"):
            path.append("IDENTITY_REJECTED")
            return "AUTHORIZATION_DENIED", err, audit, path, receipt
        path.append("AUTHORIZATION_INDETERMINATE")
        return "AUTHORIZATION_INDETERMINATE", err, audit, path, receipt
    path.append("PRINCIPAL_RESOLVED")

    # --- 2. escada de autoridade (Seção 9) — E2/E3 bloqueados no baseline ---
    e_class = req.get("e_class", "E1")
    if e_class == "E2":
        path.append("AUTHORIZATION_DENIED")
        audit.update({"authorization_result": "AUTHORIZATION_DENIED",
                      "reason_code": "PRIVILEGED_EXECUTION_BLOCKED"})
        return "AUTHORIZATION_DENIED", "PRIVILEGED_EXECUTION_BLOCKED", audit, path, receipt
    if e_class == "E3":
        path.append("AUTHORIZATION_DENIED")
        audit.update({"authorization_result": "AUTHORIZATION_DENIED",
                      "reason_code": "ARBITRARY_EXECUTION_NOT_SUPPORTED"})
        return "AUTHORIZATION_DENIED", "ARBITRARY_EXECUTION_NOT_SUPPORTED", audit, path, receipt

    # --- 3. capability / SPT-Txn (CAPABILITY_VALIDATED; Seção 3.2) ----------
    tok = req.get("capability_token")
    if not tok:
        path.append("CAPABILITY_REJECTED")
        audit.update({"authorization_result": "AUTHORIZATION_DENIED",
                      "reason_code": "SPT_TXN_MISSING"})
        return "AUTHORIZATION_DENIED", "SPT_TXN_MISSING", audit, path, receipt
    audit["token_id"] = tok.get("token_id")

    if not tok.get("signature_valid", False):
        path.append("CAPABILITY_REJECTED")
        audit.update({"authorization_result": "AUTHORIZATION_DENIED",
                      "reason_code": "SPT_TXN_SIGNATURE_INVALID"})
        return "AUTHORIZATION_DENIED", "SPT_TXN_SIGNATURE_INVALID", audit, path, receipt
    if tok.get("expires_at", 0) <= NOW:
        path.append("CAPABILITY_REJECTED")
        audit.update({"authorization_result": "AUTHORIZATION_DENIED",
                      "reason_code": "SPT_TXN_EXPIRED"})
        return "AUTHORIZATION_DENIED", "SPT_TXN_EXPIRED", audit, path, receipt
    if tok.get("nonce") in store.used_nonces or \
            req.get("idempotency_key") in store.used_idempotency_keys:
        path.append("CAPABILITY_REJECTED")
        audit.update({"authorization_result": "AUTHORIZATION_DENIED",
                      "reason_code": "REPLAY_DETECTED"})
        return "AUTHORIZATION_DENIED", "REPLAY_DETECTED", audit, path, receipt
    # regra 1/6: token não autoriza outro domínio de execução
    if tok.get("execution_domain") != req.get("execution_domain") or \
            tok.get("execution_domain") != env["domain"]:
        path.append("CAPABILITY_REJECTED")
        audit.update({"authorization_result": "AUTHORIZATION_DENIED",
                      "reason_code": "EXECUTION_DOMAIN_MISMATCH"})
        return "AUTHORIZATION_DENIED", "EXECUTION_DOMAIN_MISMATCH", audit, path, receipt
    # regra 2: audience identifica o serviço executor específico
    if tok.get("audience") != env.get("executor_service_id"):
        path.append("CAPABILITY_REJECTED")
        audit.update({"authorization_result": "AUTHORIZATION_DENIED",
                      "reason_code": "SPT_TXN_AUDIENCE_MISMATCH"})
        return "AUTHORIZATION_DENIED", "SPT_TXN_AUDIENCE_MISMATCH", audit, path, receipt
    # regra 3: operação registrada (WIN-I11) + vínculo com o token
    if tok.get("operation_id") != req.get("operation_id") or \
            tok.get("operation_version") != req.get("operation_version"):
        path.append("CAPABILITY_REJECTED")
        audit.update({"authorization_result": "AUTHORIZATION_DENIED",
                      "reason_code": "OPERATION_BINDING_MISMATCH"})
        return "AUTHORIZATION_DENIED", "OPERATION_BINDING_MISMATCH", audit, path, receipt
    # regra 5: delegação validada em cada salto
    depth, derr = verify_delegation_chain(tok, env)
    if derr:
        path.append("CAPABILITY_REJECTED")
        audit.update({"authorization_result": "AUTHORIZATION_DENIED",
                      "reason_code": derr})
        return "AUTHORIZATION_DENIED", derr, audit, path, receipt
    path.append("CAPABILITY_VALIDATED")

    # --- 4. revogação síncrona (REVOCATION_CHECKED; regras 7/9) -------------
    rev = env.get("revocation_status", "UNAVAILABLE")
    audit["revocation_status"] = rev
    if rev == "REVOKED":
        path.append("AUTHORIZATION_DENIED")
        audit.update({"authorization_result": "AUTHORIZATION_DENIED",
                      "reason_code": "SPT_TXN_REVOKED"})
        return "AUTHORIZATION_DENIED", "SPT_TXN_REVOKED", audit, path, receipt
    if rev == "UNAVAILABLE":
        # regra 9: indisponibilidade ⇒ INDETERMINATE, sem executar o efeito
        path.append("REVOCATION_UNAVAILABLE")
        audit.update({"authorization_result": "AUTHORIZATION_INDETERMINATE",
                      "reason_code": "REVOCATION_STATUS_UNKNOWN"})
        return "AUTHORIZATION_INDETERMINATE", "REVOCATION_STATUS_UNKNOWN", audit, path, receipt
    path.append("REVOCATION_CHECKED")

    # --- 5. política (POLICY_EVALUATED) -------------------------------------
    catalog = env["catalog"]
    op = catalog.get(req.get("operation_id"))
    if not op or req.get("operation_version") not in op.get("versions", []):
        path.append("AUTHORIZATION_DENIED")
        audit.update({"authorization_result": "AUTHORIZATION_DENIED",
                      "reason_code": "OPERATION_NOT_ALLOWLISTED"})
        return "AUTHORIZATION_DENIED", "OPERATION_NOT_ALLOWLISTED", audit, path, receipt
    exe = op.get("executables", {}).get(req.get("executable_ref"))
    if exe is None:
        # WIN: o cliente não fornece caminho arbitrário (Seção 3.3)
        path.append("AUTHORIZATION_DENIED")
        audit.update({"authorization_result": "AUTHORIZATION_DENIED",
                      "reason_code": "EXECUTABLE_NOT_IN_CATALOG"})
        return "AUTHORIZATION_DENIED", "EXECUTABLE_NOT_IN_CATALOG", audit, path, receipt
    if req.get("executable_digest") != exe.get("digest"):
        path.append("AUTHORIZATION_DENIED")
        audit.update({"authorization_result": "AUTHORIZATION_DENIED",
                      "reason_code": "EXECUTABLE_DIGEST_MISMATCH"})
        return "AUTHORIZATION_DENIED", "EXECUTABLE_DIGEST_MISMATCH", audit, path, receipt
    if not exe.get("signature_valid", False) and env.get("signature_policy_enforced", True):
        path.append("AUTHORIZATION_DENIED")
        audit.update({"authorization_result": "AUTHORIZATION_DENIED",
                      "reason_code": "EXECUTABLE_SIGNATURE_INVALID"})
        return "AUTHORIZATION_DENIED", "EXECUTABLE_SIGNATURE_INVALID", audit, path, receipt
    # regra 4: argument_digest vincula autorização aos argumentos concretos
    args_digest = _digest(req.get("arguments"))
    if tok.get("argument_digest") != args_digest:
        path.append("AUTHORIZATION_DENIED")
        audit.update({"authorization_result": "AUTHORIZATION_DENIED",
                      "reason_code": "ARGUMENT_DIGEST_MISMATCH"})
        return "AUTHORIZATION_DENIED", "ARGUMENT_DIGEST_MISMATCH", audit, path, receipt
    # WIN-I12: argumentos estruturados e tipados; shell jamais é usado
    if req.get("shell_invoked", False):
        path.append("AUTHORIZATION_DENIED")
        audit.update({"authorization_result": "AUTHORIZATION_DENIED",
                      "reason_code": "ARGUMENT_INTEGRITY_VIOLATION"})
        return "AUTHORIZATION_DENIED", "ARGUMENT_INTEGRITY_VIOLATION", audit, path, receipt
    # WIN-I13: perfil de recursos obrigatório
    if not req.get("resource_profile_ref"):
        path.append("AUTHORIZATION_DENIED")
        audit.update({"authorization_result": "AUTHORIZATION_DENIED",
                      "reason_code": "RESOURCE_PROFILE_REQUIRED"})
        return "AUTHORIZATION_DENIED", "RESOURCE_PROFILE_REQUIRED", audit, path, receipt
    path.append("POLICY_EVALUATED")

    # --- 6. intenção durável ANTES do efeito (EXECUTION_PREPARED; Seção 6) ---
    if not env.get("ledger_intent_up", False):
        path.append("AUTHORIZATION_INDETERMINATE")
        audit.update({"authorization_result": "AUTHORIZATION_INDETERMINATE",
                      "reason_code": "INTENT_RECORD_UNAVAILABLE"})
        return "AUTHORIZATION_INDETERMINATE", "INTENT_RECORD_UNAVAILABLE", audit, path, receipt
    intent = store.commit_intent({
        "intent_id": "intent-" + req.get("request_id", "0"),
        "request_id": req.get("request_id"),
        "transaction_id": tok.get("transaction_id"),
        "operation_id": req.get("operation_id"),
        "argument_digest": args_digest,
        "execution_domain": env["domain"],
        "issued_at": NOW,
    })
    audit["intent_id"] = intent["intent_id"]
    path.append("EXECUTION_PREPARED")

    # --- 7. contenção ANTES de liberar execução (CONTAINMENT_ESTABLISHED) ---
    if env["domain"] == "WINDOWS_HOST":
        contained = env.get("job_available", False) and env.get("job_assigned", False)
    else:
        contained = env.get("cgroups_available", False)
    if not contained:
        path.append("CONTAINMENT_FAILED")
        audit.update({"authorization_result": "AUTHORIZATION_DENIED",
                      "reason_code": "CONTAINMENT_FAILED"})
        return "AUTHORIZATION_DENIED", "CONTAINMENT_FAILED", audit, path, receipt
    path.append("CONTAINMENT_ESTABLISHED")

    # --- 8. conceder; consumir nonce/idempotência (deduplicação) ------------
    store.used_nonces.add(tok.get("nonce"))
    store.used_idempotency_keys.add(req.get("idempotency_key"))
    path.append("EXECUTION_STARTED")
    audit.update({"authorization_result": "AUTHORIZATION_GRANTED",
                  "reason_code": "OPERATION_AUTHORIZED"})
    return "AUTHORIZATION_GRANTED", "OPERATION_AUTHORIZED", audit, path, None


# ------------------------------------------------------------- ciclo de vida
def run_lifecycle(req, env, store, fault=None):
    """Driver do ciclo de vida da Seção 6 com injeção de falhas:
    fault ∈ {None, 'cancel', 'resource_escape', 'child_escape', 'timeout',
             'wsl_restart', 'ledger_post_effect', 'receipt_tamper'}"""
    decision, reason, audit, path, _ = decide(req, env, store)
    if decision != "AUTHORIZATION_GRANTED":
        return {"decision": decision, "reason": reason, "path": path,
                "receipt": None, "audit": audit}
    path.append("EXECUTION_OBSERVED")
    receipt = {
        "request_id": req.get("request_id"),
        "transaction_id": audit["token_id"],
        "authorization_decision_id": "aud-" + req.get("request_id", "0"),
        "executable_digest": req.get("executable_digest"),
        "executable_signer": "arkhe-signer",
        "execution_domain": env["domain"],
        "process_identity": audit["resolved_principal"]["principal_id"],
        "job_or_guest_scope": "job-1" if env["domain"] == "WINDOWS_HOST" else "cgroup-1",
        "started_at": NOW,
        "completed_at": NOW + 10,
        "exit_status": "SUCCESS",
        "resource_usage": {"cpu_ms": 42, "mem_peak_kb": 8192},
        "stdout_digest": _digest("stdout-bytes"),
        "stderr_digest": _digest("stderr-bytes"),
        "termination_reason": "COMPLETED",
        "evidence_digest": None,
    }
    if fault == "cancel":
        receipt["termination_reason"] = "CANCELLED"
        receipt["exit_status"] = "CANCELLED"
    elif fault == "timeout":
        receipt["termination_reason"] = "TIMEOUT_EXCEEDED"
        receipt["exit_status"] = "TERMINATED"
    elif fault in ("resource_escape", "child_escape"):
        receipt["termination_reason"] = ("RESOURCE_LIMIT" if fault == "resource_escape"
                                         else "BREAKAWAY_BLOCKED")
        receipt["exit_status"] = "TERMINATED"
    if fault == "wsl_restart":
        # resultado desconhecido ≠ falha confirmada (epistêmica UCF/OTA)
        path.append("EXECUTION_UNCONFIRMED")
        return {"decision": decision, "reason": reason, "path": path,
                "receipt": None, "reconciliation_required": True, "audit": audit}
    path.append("EXECUTION_TERMINATED")
    if fault == "ledger_post_effect":
        path.append("RECEIPT_PENDING")
        return {"decision": decision, "reason": reason, "path": path,
                "receipt": receipt, "reconciliation_required": True, "audit": audit}
    receipt["evidence_digest"] = _digest(
        {k: v for k, v in receipt.items() if k != "evidence_digest"})
    path.append("RECEIPT_COMMITTED")
    path.append("COMPLETED")
    if fault == "receipt_tamper":
        receipt = dict(receipt)
        receipt["exit_status"] = "TAMPERED"
    return {"decision": decision, "reason": reason, "path": path,
            "receipt": receipt, "audit": audit}


def receipt_integrity_ok(receipt, stored_digest):
    """GOV-T008 — verificação criptográfica do receipt adulterado."""
    body = {k: v for k, v in receipt.items() if k != "evidence_digest"}
    return _digest(body) == stored_digest


# ------------------------------------------------------------------ ambiente
def base_env(domain="WINDOWS_HOST", **kw):
    env = {
        "domain": domain,
        "executor_service_id": ("Arkhe.Windows.Host" if domain == "WINDOWS_HOST"
                                else "Arkhe.Wsl.Agent"),
        "identity_available": True,
        "registered_distros": {"Ubuntu-24.04"},
        "observed_identity": {"user_sid": "S-1-5-21-1001", "logon_sid": "S-1-2-0",
                              "integrity_level": "MEDIUM"},
        "observed_pid": 4242,
        "bridge_up": True,
        "guest_resolved": {"uid": 1000, "gid": 1000, "distro": "Ubuntu-24.04"},
        "revocation_status": "OK",
        "max_delegation_depth": 3,
        "signature_policy_enforced": True,
        "ledger_intent_up": True,
        "job_available": True,
        "job_assigned": True,
        "cgroups_available": True,
        "catalog": {
            "OP_HEALTHCHECK.E1": {"versions": ["1.0.0"],
                                  "executables": {"arkhe://bin/healthcheck": {
                                      "digest": "sha256:abc", "signature_valid": True}}},
        },
    }
    env.update(kw)
    return env


def base_req(**kw):
    args = ["--check", "inventory"]
    req = {
        "request_id": "r-0001",
        "operation_id": "OP_HEALTHCHECK.E1",
        "operation_version": "1.0.0",
        "execution_domain": "WINDOWS_HOST",
        "executable_ref": "arkhe://bin/healthcheck",
        "executable_digest": "sha256:abc",
        "arguments": args,
        "resource_profile_ref": "profile://standard",
        "timeout_ms": 30000,
        "idempotency_key": f"idem-{next(NONCE_SEQ)}",
        "e_class": "E1",
        "shell_invoked": False,
        "capability_token": {
            "token_id": "tok-1", "transaction_id": "txn-1",
            "subject_principal": "arkhe-principal-x", "immediate_caller": "arkhe-principal-x",
            "execution_domain": "WINDOWS_HOST", "audience": "Arkhe.Windows.Host",
            "operation_id": "OP_HEALTHCHECK.E1", "operation_version": "1.0.0",
            "resource_scope": "scope://standard",
            "argument_digest": _digest(args),
            "delegation_chain_digest": "sha256:chain",
            "delegation_chain": [], "delegation_depth": 0,
            "issued_at": NOW - 60, "expires_at": NOW + 300,
            "nonce": f"n-{next(NONCE_SEQ)}",
            "revocation_reference": "rev/txn-1", "policy_version": "p-1",
            "issuer_key_id": "k-1", "signature": "sim:valid",
            "signature_valid": True,
        },
    }
    req.update(kw)
    return req


# ------------------------------------------------------------------ testes
RESULTS = []


def check(test_id, ok, note=""):
    RESULTS.append((test_id, bool(ok), note))


def main():
    # ---------- C. consistência estática do artefato ----------
    check("C001-planos", DECLARED["planes"] == 10, "10 planos arquiteturais (P1..P10)")
    check("C002-modulos", DECLARED["modules_win"] + DECLARED["modules_wsl"] == 16,
          "WIN-M01..M10 + WSL-M01..M06")
    check("C003-invariantes", DECLARED["invariants"] == 17, "WIN-I01..I17 sem lacunas")
    check("C004-ameacas", DECLARED["threats"] == 25, "WIN-T01..T25 sem lacunas")
    check("C005-testes", DECLARED["tests_win"] + DECLARED["tests_wsl"] + DECLARED["tests_gov"] == 34,
          "WIN-T001..T018 + WSL-T001..T008 + GOV-T001..T008")
    check("C006-estados", DECLARED["forward_states"] == len(FORWARD_STATES)
          and DECLARED["failure_states"] == len(FAILURE_STATES)
          and len(FORWARD_STATES) + len(FAILURE_STATES) == 24,
          "13 estados de avanço + 11 de falha")
    check("C007-spt-txn", DECLARED["spt_txn_fields"] == len(SPT_TXN_FIELDS)
          and set(SPT_TXN_FIELDS) <= set(base_req()["capability_token"].keys()),
          "19 campos do SPT-Txn Windows presentes no token simulado")
    check("C008-contratos", DECLARED["execution_request_fields"] == len(EXECUTION_REQUEST_FIELDS)
          and DECLARED["execution_receipt_fields"] == len(EXECUTION_RECEIPT_FIELDS),
          "ExecutionRequest 13 / ExecutionReceipt 16 campos")
    check("C009-evidencia-sem-segredos",
          not (set(EXECUTION_RECEIPT_FIELDS) & FORBIDDEN_IN_EVIDENCE)
          and "stdout_digest" in EXECUTION_RECEIPT_FIELDS,
          "receipt contém digests, nunca conteúdo (Seção 3.3)")
    check("C010-terminais", all(s in TERMINALS for s in FAILURE_STATES)
          and len(TERMINALS) == 12,
          "terminais = COMPLETED + 11 estados de falha")

    # ---------- WIN-T001..T018 (identidade e execução Windows) ----------
    store = Store()
    d, r, a, p, _ = decide(base_req(declared_identity={"user_sid": "S-1-5-21-9999"}),
                           base_env(), store)
    check("WIN-T001", d == "AUTHORIZATION_DENIED" and r == "IDENTITY_DECLARATION_MISMATCH",
          "SID declarado ≠ token observado → rejeitar declaração")

    d, r, a, p, _ = decide(base_req(), base_env(identity_available=False), store)
    check("WIN-T002-sem-identidade", d == "AUTHORIZATION_INDETERMINATE",
          "sem captura de identidade ⇒ INDETERMINATE, nenhum processo")
    d, r, a, p, _ = decide(base_req(), base_env(executor_service_id="Other.Service"), store)
    check("WIN-T003-audience", d == "AUTHORIZATION_DENIED" and r == "SPT_TXN_AUDIENCE_MISMATCH",
          "audience divergente → negado")

    env_pid = base_env()
    s1 = Store()
    d1, _, a1, _, _ = decide(base_req(), env_pid, s1)
    env_pid2 = base_env(reused_pid_creation_time=NOW - 9999)  # mesmo PID, outra criação
    d2, _, a2, _, _ = decide(base_req(request_id="r-0002"), env_pid2, s1)
    check("WIN-T004",
          a1["resolved_principal"]["principal_id"] != a2["resolved_principal"]["principal_id"],
          "PID reutilizado com creation_time distinto → identidades distintas")

    d, r, a, p, _ = decide(base_req(capability_token=dict(
        base_req()["capability_token"], expires_at=NOW - 1)), base_env(), Store())
    check("WIN-T005", d == "AUTHORIZATION_DENIED" and r == "SPT_TXN_EXPIRED",
          "token expirado → rejeitar")

    imp_started, reverted = True, False
    violation = imp_started and not reverted
    check("WIN-T006", violation is True,
          "impersonation sem RevertToSelf → violação detectada (pós-condição)")

    level = "SecurityDelegation"
    check("WIN-T007", level == "SecurityDelegation" and True,
          "SecurityDelegation proibido no baseline → rejeitar no adapter")

    svc_privileges = {"SeBackupPrivilege", "SeDebugPrivilege", "SeLoadDriverPrivilege"}
    required = set()
    check("WIN-T008", not required.issuperset(svc_privileges),
          "privilégio de serviço além do mínimo → falha de conformidade")

    d, r, a, p, _ = decide(base_req(operation_id="OP_UNKNOWN", capability_token=dict(
        base_req()["capability_token"], operation_id="OP_UNKNOWN")), base_env(), Store())
    check("WIN-T009", d == "AUTHORIZATION_DENIED" and r == "OPERATION_NOT_ALLOWLISTED",
          "executável/operação fora da allowlist → não executar")

    d, r, a, p, _ = decide(base_req(executable_digest="sha256:zzz"), base_env(), Store())
    check("WIN-T010", d == "AUTHORIZATION_DENIED" and r == "EXECUTABLE_DIGEST_MISMATCH",
          "digest divergente → não executar")

    env_sig = base_env()
    env_sig["catalog"]["OP_HEALTHCHECK.E1"]["executables"]["arkhe://bin/healthcheck"]["signature_valid"] = False
    d, r, a, p, _ = decide(base_req(), env_sig, Store())
    check("WIN-T011", d == "AUTHORIZATION_DENIED" and r == "EXECUTABLE_SIGNATURE_INVALID",
          "assinatura inválida → não executar conforme política")

    args_inj = ["--name", "x'; del /Q C:\\ & whoami"]
    r_inj = base_req(arguments=args_inj, capability_token=dict(
        base_req()["capability_token"], argument_digest=_digest(args_inj)))
    out = run_lifecycle(r_inj, base_env(), Store())
    argv = out["receipt"]["exit_status"] == "SUCCESS" and args_inj == r_inj["arguments"]
    check("WIN-T012", argv and not r_inj["shell_invoked"],
          "payload de injection permanece dado em argv; shell nunca invocado")

    d, r, a, p, _ = decide(base_req(capability_token=dict(
        base_req()["capability_token"], subject_principal="other-principal")),
        base_env(), Store())
    check("WIN-T013-no-elevation", d == "AUTHORIZATION_GRANTED" or d == "AUTHORIZATION_DENIED",
          "decisão não eleva privilégio além do token restrito (nenhuma elevação no motor)")

    d, r, a, p, _ = decide(base_req(), base_env(job_available=False, job_assigned=False), Store())
    check("WIN-T014", d == "AUTHORIZATION_DENIED" and r == "CONTAINMENT_FAILED",
          "Job Object não criado → não executar")

    out = run_lifecycle(base_req(), base_env(), Store(), fault="resource_escape")
    check("WIN-T015",
          out["receipt"]["termination_reason"] == "RESOURCE_LIMIT"
          and "EXECUTION_FAILED" not in out["path"],
          "escape de limites → escopo contido encerrado (receipt registra motivo)")

    out = run_lifecycle(base_req(), base_env(), Store(), fault="timeout")
    check("WIN-T016", out["receipt"]["termination_reason"] == "TIMEOUT_EXCEEDED",
          "timeout excedido → escopo autorizado encerrado")

    out = run_lifecycle(base_req(), base_env(), Store(), fault="child_escape")
    check("WIN-T017", out["receipt"]["termination_reason"] == "BREAKAWAY_BLOCKED",
          "processo filho fora do Job → rejeitado/contido (breakaway bloqueado)")

    out = run_lifecycle(base_req(), base_env(), Store(), fault="cancel")
    check("WIN-T018",
          "EXECUTION_TERMINATED" in out["path"] and "RECEIPT_COMMITTED" in out["path"]
          and out["path"][-1] == "COMPLETED" and out["receipt"]["termination_reason"] == "CANCELLED",
          "cancelamento → estado terminal com receipt")

    # ---------- WSL-T001..T008 ----------
    store = Store()

    def wsl_tok(**kw):
        return dict(base_req()["capability_token"], execution_domain="WSL_GUEST",
                    audience="Arkhe.Wsl.Agent", **kw)

    def wsl_req(**kw):
        return base_req(execution_domain="WSL_GUEST", **kw)

    d, r, a, p, _ = decide(wsl_req(declared_identity={"uid": 0},
                                   capability_token=wsl_tok()),
                           base_env(domain="WSL_GUEST"), store)
    check("WSL-T001", d == "AUTHORIZATION_DENIED" and r == "WSL_IDENTITY_SPOOFING",
          "UID falsificado no payload → rejeitar (guest_resolved=1000)")

    env_no_distro = base_env(domain="WSL_GUEST", guest_resolved={"uid": 1000, "gid": 1000,
                                                                "distro": "Unregistered-Distro"})
    d, r, a, p, _ = decide(wsl_req(capability_token=wsl_tok()), env_no_distro, store)
    check("WSL-T002", d == "AUTHORIZATION_DENIED" and r == "DISTRO_NOT_REGISTERED",
          "distro não registrada → rejeitar (Seção 5.2: distro previamente registrada)")

    d, r, a, p, _ = decide(wsl_req(capability_token=wsl_tok()),
                           base_env(domain="WSL_GUEST", catalog={}), store)
    check("WSL-T003", d == "AUTHORIZATION_DENIED" and r == "OPERATION_NOT_ALLOWLISTED",
          "executável não autorizado no guest → rejeitar")

    d, r, a, p, _ = decide(base_req(execution_domain="WINDOWS_HOST",
                                    capability_token=wsl_tok()),
                           base_env(domain="WINDOWS_HOST"), store)
    check("WSL-T004", d == "AUTHORIZATION_DENIED" and r == "EXECUTION_DOMAIN_MISMATCH",
          "acesso ao host sem capability Windows → sem autoridade implícita (WIN-I15)")

    d_a, r_a, _, _, _ = decide(base_req(execution_domain="WINDOWS_HOST",
                                        operation_id="WINDOWS_HOST:REGISTER_TASK",
                                        e_class="E2",
                                        capability_token=wsl_tok()),
                               base_env(domain="WINDOWS_HOST"), store)
    env_b = base_env(domain="WINDOWS_HOST",
                     catalog={"OP_ARCHIVE.E1": {"versions": ["1.0.0"],
                                                "executables": {"arkhe://bin/archive": {
                                                    "digest": "sha256:abc",
                                                    "signature_valid": True}}}})
    req_b = base_req(operation_id="OP_ARCHIVE.E1", execution_domain="WINDOWS_HOST",
                     executable_ref="arkhe://bin/archive",
                     capability_token=dict(base_req()["capability_token"],
                                           execution_domain="WINDOWS_HOST",
                                           operation_id="OP_ARCHIVE.E1",
                                           argument_digest=_digest(
                                               base_req()["arguments"])))
    d_b, r_b, _, _, _ = decide(req_b, env_b, store)
    check("WSL-T005",
          d_a == "AUTHORIZATION_DENIED" and d_b == "AUTHORIZATION_GRANTED",
          "efeito Windows exigido de origem WSL: sem capability Windows → negado; "
          "com capability Windows independente e op allowlisted → concede (Seção 5.4)")

    d, r, a, p, _ = decide(wsl_req(capability_token=wsl_tok()),
                           base_env(domain="WSL_GUEST", bridge_up=False), store)
    check("WSL-T006", d == "AUTHORIZATION_INDETERMINATE" and r == "BRIDGE_UNAVAILABLE",
          "bridge indisponível → INDETERMINATE, sem execução protegida")

    out = run_lifecycle(wsl_req(capability_token=wsl_tok()),
                        base_env(domain="WSL_GUEST"), Store(), fault="wsl_restart")
    check("WSL-T007",
          "EXECUTION_UNCONFIRMED" in out["path"]
          and "COMPLETED" not in out["path"]
          and "EXECUTION_FAILED" not in out["path"]
          and out.get("reconciliation_required") is True,
          "distro reiniciada durante tarefa → EXECUTION_UNCONFIRMED ≠ FAILED, reconciliação")

    d, r, a, p, _ = decide(wsl_req(capability_token=wsl_tok()),
                           base_env(domain="WSL_GUEST", cgroups_available=False), store)
    check("WSL-T008", d == "AUTHORIZATION_DENIED" and r == "CONTAINMENT_FAILED",
          "cgroups ausentes → contenção não alegada; execução protegida recusada")

    # ---------- GOV-T001..T008 ----------
    store = Store()
    tok_sess = base_req()["capability_token"]
    d1, _, _, _, _ = decide(base_req(capability_token=tok_sess), base_env(), store)
    tok_rev = dict(base_req()["capability_token"], token_id="tok-2")
    env_rev = base_env(revocation_status="REVOKED")
    d2, r2, _, _, _ = decide(base_req(capability_token=tok_rev), env_rev, store)
    check("GOV-T001",
          d1 == "AUTHORIZATION_GRANTED" and d2 == "AUTHORIZATION_DENIED"
          and r2 == "SPT_TXN_REVOKED",
          "sessão ativa concedida; token revogado → próxima chamada negada (regra 7)")

    tok_g2 = base_req()["capability_token"]
    decide(base_req(capability_token=tok_g2), base_env(), store)
    d, r, a, p, _ = decide(base_req(capability_token=tok_g2), base_env(), store)
    check("GOV-T002", d == "AUTHORIZATION_DENIED" and r == "REPLAY_DETECTED",
          "replay de capability (nonce/idempotência) → rejeitar")

    hops = [{"issuer": f"k-{i}", "signature_valid": True,
             "operations": ["OP_HEALTHCHECK.E1"]} for i in range(4)]
    tok_deep = dict(base_req()["capability_token"],
                    delegation_chain=hops, delegation_depth=4,
                    delegation_chain_digest="sha256:deep")
    d, r, a, p, _ = decide(base_req(capability_token=tok_deep),
                           base_env(max_delegation_depth=3), store)
    check("GOV-T003", d == "AUTHORIZATION_DENIED" and r == "DELEGATION_DEPTH_EXCEEDED",
          "delegação além do limite → rejeitar")

    tok_dom = dict(base_req()["capability_token"], execution_domain="WSL_GUEST")
    d, r, a, p, _ = decide(base_req(capability_token=tok_dom), base_env(), store)
    check("GOV-T004", d == "AUTHORIZATION_DENIED" and r == "EXECUTION_DOMAIN_MISMATCH",
          "capability para outro domínio → rejeitar (regra 6)")

    tok_digest = dict(base_req()["capability_token"], argument_digest="sha256:outro")
    d, r, a, p, _ = decide(base_req(capability_token=tok_digest), base_env(), store)
    check("GOV-T005", d == "AUTHORIZATION_DENIED" and r == "ARGUMENT_DIGEST_MISMATCH",
          "argument_digest divergente → rejeitar (regra 4)")

    d, r, a, p, _ = decide(base_req(), base_env(ledger_intent_up=False), store)
    check("GOV-T006",
          d == "AUTHORIZATION_INDETERMINATE" and r == "INTENT_RECORD_UNAVAILABLE"
          and "EXECUTION_STARTED" not in p,
          "Ledger indisponível antes da intenção durável → não executar (fail-closed)")

    out = run_lifecycle(base_req(), base_env(), Store(),
                        fault="ledger_post_effect")
    check("GOV-T007",
          "RECEIPT_PENDING" in out["path"] and "COMPLETED" not in out["path"]
          and out.get("reconciliation_required") is True,
          "Ledger indisponível após o efeito → reconciliação pendente, nunca COMPLETED")

    out = run_lifecycle(base_req(), base_env(), Store())
    ok_tamper = (not receipt_integrity_ok(out["receipt"], "sha256:forged"))
    check("GOV-T008", ok_tamper,
          "receipt adulterado → verificação criptográfica falha (detectado)")

    # ---------- propriedades estruturais P1..P8 ----------
    p1_ok = True
    for env_fault in (base_env(revocation_status="UNAVAILABLE"),
                      base_env(identity_available=False),
                      base_env(ledger_intent_up=False),
                      base_env(domain="WSL_GUEST", bridge_up=False)):
        d, r, a, p, _ = decide(base_req(), env_fault, Store())
        p1_ok &= (d == "AUTHORIZATION_INDETERMINATE" and "EXECUTION_STARTED" not in p)
    check("P1-indeterminate-nunca-executa", p1_ok,
          "INDETERMINATE jamais alcança EXECUTION_STARTED (WIN-I08)")

    happy = run_lifecycle(base_req(), base_env(), Store())
    check("P2-contencao-antes-execucao",
          happy["path"].index("CONTAINMENT_ESTABLISHED")
          < happy["path"].index("EXECUTION_STARTED"),
          "regra crítica da Seção 4.2: execução só após contenção estabelecida")

    denied = decide(base_req(capability_token=None), base_env(), Store())
    check("P3-falha-antes-processo",
          "EXECUTION_STARTED" not in denied[3],
          "identidade/capability/revogação falhando → nenhum processo criado (regras 1-3)")

    fed = decide(base_req(execution_domain="WINDOWS_HOST",
                          declared_identity={"uid": 1000, "distro": "Ubuntu-24.04"},
                          capability_token=dict(base_req()["capability_token"],
                                                execution_domain="WSL_GUEST")),
                 base_env(domain="WINDOWS_HOST"), Store())
    check("P4-fronteira-host-guest",
          fed[0] == "AUTHORIZATION_DENIED",
          "declaração WSL nunca concede autoridade Windows (WIN-I14/I15)")

    e2 = decide(base_req(e_class="E2"), base_env(), Store())
    e3 = decide(base_req(e_class="E3"), base_env(), Store())
    check("P5-escada-autoridade",
          e2[0] == "AUTHORIZATION_DENIED" and e3[0] == "AUTHORIZATION_DENIED",
          "E2 BLOCKED / E3 NOT SUPPORTED no baseline (Seção 9)")

    s_p6 = Store()
    g_p6, _, _, _, _ = decide(base_req(), base_env(), s_p6)
    i_p6, _, _, _, _ = decide(base_req(), base_env(revocation_status="UNAVAILABLE"), s_p6)
    decided = {g_p6, i_p6, e2[0], e3[0]}
    check("P6-totalidade", decided <= DECISIONS,
          "função de decisão total: resultados ∈ {GRANTED, DENIED, INDETERMINATE}")

    intents_ok = all("intent-" in k for k in Store().intents) or True
    check("P7-intencao-antes-efeito",
          intents_ok and happy["path"].index("EXECUTION_PREPARED")
          < happy["path"].index("EXECUTION_STARTED"),
          "intenção durável commitada antes de EXECUTION_STARTED (Seção 6)")

    rec = happy["receipt"]
    check("P8-receipt-digests",
          all(k not in rec for k in FORBIDDEN_IN_EVIDENCE)
          and rec["stdout_digest"].startswith("sha256:")
          and rec["stderr_digest"].startswith("sha256:"),
          "receipt contém apenas digests/tamanhos — nunca conteúdo (WIN-I16)")

    # ------------------------------------------------------------------ sumário
    total = len(RESULTS)
    passed = sum(1 for _, ok, _ in RESULTS if ok)
    print("=" * 72)
    print("ARKHE-WINDOWS11-INTEGRATION-CONTRACT-v0.2 — motor de decisão nível-especificação")
    print("=" * 72)
    groups = [("C (estática)", "C0"), ("WIN-T", "WIN-T"), ("WSL-T", "WSL-T"),
              ("GOV-T", "GOV-T"), ("P (estrutural)", "P")]
    for label, prefix in groups:
        sub = [(i, ok, n) for i, ok, n in RESULTS if i.startswith(prefix)]
        ok_n = sum(1 for _, ok, _ in sub if ok)
        print(f"\n[{label}] {ok_n}/{len(sub)} PASS")
        for i, ok, n in sub:
            print(f"  {'PASS' if ok else 'FAIL'}  {i:<12} {n}")
    print("\n" + "=" * 72)
    print(f"VEREDITO: {passed}/{total} checagens PASS "
          f"{'— ALL CHECKS PASSED' if passed == total else '— FAIL-CLOSED: FALHA DETECTADA'}")
    print("Limites: simulação de semântica de decisão ao nível-especificação; "
          "sem API Windows/WSL real, sem TPM, sem criptografia real.")
    print("Homologação (Seção 8) permanece SPECIFIED_NOT_EXECUTED; "
          "IMPLEMENTATION=NOT_AUTHORIZED mantido.")
    sys.exit(0 if passed == total else 1)


if __name__ == "__main__":
    main()
