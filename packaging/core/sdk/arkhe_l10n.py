"""Stdlib-only localization catalog for Arkhe Python SDK and Gate 0 audit scripts.

Locale resolution precedence:
1. Explicit `lang` argument (if provided)
2. `ARKHE_LANG` environment variable
3. `LANG` environment variable
4. Default: `pt-BR`
"""

from __future__ import annotations

import os
from typing import Any

DEFAULT_LOCALE = "pt-BR"
SUPPORTED_LOCALES = ("pt-BR", "en-US")

_PT_BR: dict[str, str] = {
    # arkhe_sdk.py
    "sdk.mcp_stdout_closed": "Servidor MCP encerrou stdout inesperadamente.",
    "sdk.mcp_missing_content_length": "Quadro MCP sem cabeçalho Content-Length.",
    "sdk.mcp_tool_error": "Ferramenta MCP retornou erro.",
    "sdk.http_error": "Falha HTTP {status} ao chamar /v1/verify: {detail}",
    "sdk.http_error_code": "Falha HTTP {status} [{code}] ao chamar /v1/verify: {detail}",
    # package_buyer_kit.py
    "kit.secret_filename": "RECUSADO: nome de arquivo secreto detectado no buyer kit: {path}",
    "kit.secret_json": "RECUSADO: JSON de segredo privado detectado no buyer kit: {path}",
    "kit.secret_material": "RECUSADO: segredo privado detectado no buyer kit: {path}",
    "kit.binary_missing": "ERRO: binário compilado não encontrado em {path}. Execute cargo build primeiro.",
    "kit.license_missing": "Arquivo de licença obrigatório ausente: {path}",
    "kit.l10n_missing": "Módulo de localização obrigatório ausente: {path}",
    # verify_release.py
    "release.missing_sums": "FAIL: arquivo ausente {path}",
    "release.malformed_sums_line": "Linha SHA256SUMS malformada: {line}",
    "release.missing_or_escaped_file": "Arquivo ausente ou fora da raiz em SHA256SUMS: {rel}",
    "release.checksum_mismatch": "Divergência de checksum para {rel}: esperado {expected}, obtido {actual}",
    "release.empty_sums": "SHA256SUMS está vazio.",
    "release.secret_filename": "Nome de arquivo de segredo privado encontrado no kit: {path}",
    "release.secret_json": "JSON de segredo privado encontrado no kit: {path}",
    "release.secret_material": "Material de segredo privado encontrado no kit: {path}",
    "release.openssl_required": "openssl é obrigatório para verificar assinaturas Ed25519 de release.",
    "release.ed25519_label_signed_file": "arquivo assinado",
    "release.ed25519_label_signature": "assinatura",
    "release.ed25519_label_public_key": "chave pública",
    "release.ed25519_missing_file": "Ausente ({label}) para verificação Ed25519: {path}",
    "release.ed25519_failed": "Falha na verificação de assinatura Ed25519 para {path}: {detail}",
    "release.gh_required": "GitHub CLI (gh) é obrigatório para verificar atestações Sigstore.",
    "release.sigstore_missing_artifact": "Artefato ausente para verificação de atestação Sigstore: {path}",
    "release.sigstore_missing_bundle": "Pacote Sigstore ausente: {path}",
    "release.sigstore_repo_required": "--repo é obrigatório quando --sigstore-bundle é informado.",
    "release.sigstore_failed": "Falha na verificação de atestação Sigstore para {path}: {detail}",
    "release.binary_missing": "Binário verificador ausente: {path}",
    "release.gate0_exit_mismatch": "Caso {name}: código de saída esperado {expected}, obtido {actual}\nstdout={stdout}\nstderr={stderr}",
    "release.gate0_overall_mismatch": "Caso {name}: overall esperado={expected}, obtido {actual}",
    "release.gate0_component_mismatch": "Caso {name}: componente {component} esperado {expected}, obtido {actual}",
    "release.gate0_note_missing": "Caso {name}: esperado {substr!r} em notes, obtido {notes}",
    "release.ed25519_pair_required": "Tanto --ed25519-sig quanto --ed25519-pub devem ser informados juntos.",
    "release.sigstore_pair_required": "Tanto --sigstore-bundle quanto --artifact devem ser informados juntos.",
    "release.pass_summary": "PASS: {checked} arquivos verificados em {kit} (0 segredos privados; gate0_executed={gate0})",
    # verify_gate0_report.py
    "gate0.malformed_checksums_line": "Linha de checksums malformada em {path}: {line}",
    "gate0.invalid_sha256_digest": "Digest SHA-256 inválido em {path}: {digest}",
    "gate0.empty_checksums_file": "Arquivo de checksums está vazio: {path}",
    "gate0.results_md_missing": "Arquivo RESULTS.md da Fase B ausente: {path}",
    "gate0.results_md_no_zips": "Nenhuma entrada .zip de RELEASE-SHA256SUMS encontrada em {path}.",
    "gate0.sigstore_parse_failed": "Falha ao interpretar JSON de atestação Sigstore ({path}): {error}",
    "gate0.sigstore_not_object": "Pacote de atestação Sigstore deve ser um objeto JSON.",
    "gate0.sigstore_missing_media_type": "Pacote de atestação Sigstore sem mediaType Sigstore.",
    "gate0.sigstore_missing_verification_material": "Pacote de atestação Sigstore sem verificationMaterial.",
    "gate0.sigstore_dsse_decode_failed": "Falha ao decodificar payload DSSE no pacote de atestação: {error}",
    "gate0.sigstore_dsse_no_subjects": "Declaração DSSE Sigstore sem subjects.",
    "gate0.sigstore_subject_mismatch": "Os subjects da atestação Sigstore não contêm {archive} com sha256={sha256}.",
    "gate0.sigstore_missing_envelope": "Pacote de atestação Sigstore sem dsseEnvelope ou messageSignature.",
    "gate0.s1_auditor_missing": "Seção 1: Auditor / Organização ausente ou ainda com placeholder.",
    "gate0.s1_author_forbidden": "Seção 1: Autoexecução pelo autor ({auditor!r}) é proibida e nunca pode fechar o Gate 0.",
    "gate0.s1_timestamp_invalid": "Seção 1: Carimbo de data/hora UTC da execução deve ser ISO-8601 YYYY-MM-DDTHH:MM:SSZ válido (recebido {value!r}).",
    "gate0.s1_os_arch_missing": "Seção 1: Sistema operacional e arquitetura ausentes ou ainda com placeholder.",
    "gate0.s1_independence_unchecked": "Seção 1: Caixa de independência (fora da máquina/conta do autor) não está marcada.",
    "gate0.s1_clean_env_unchecked": "Seção 1: Caixa de ambiente limpo (sem DATABASE_URL / PostgreSQL) não está marcada.",
    "gate0.s1_zero_secrets_unchecked": "Seção 1: Caixa de ausência de segredos privados não está marcada.",
    "gate0.s2_release_line_missing": "Seção 2: Linha Release / Tag avaliada ausente.",
    "gate0.s2_tag_mismatch": "Seção 2: Tag de release esperada {expected!r} (recebida {actual!r}).",
    "gate0.s2_commit_missing": "Seção 2: Release / Tag avaliada não contém o commit esperado {expected!r}.",
    "gate0.s2_run_id_missing": "Seção 2: Release / Tag avaliada não contém o Run CI esperado {expected!r}.",
    "gate0.s2_archive_missing": "Seção 2: Nome do arquivo .zip baixado ausente ou ainda com placeholder.",
    "gate0.s2_sha256_invalid": "Seção 2: SHA-256 local deve ter 64 caracteres hexadecimais minúsculos (recebido {value!r}).",
    "gate0.s2_archive_not_listed": "Seção 2: Arquivo {archive!r} não está listado em RELEASE-SHA256SUMS.",
    "gate0.s2_sha256_mismatch": "Seção 2: Divergência de SHA-256 para {archive}: esperado {expected}, obtido {actual}.",
    "gate0.s2_sums_unchecked": "Seção 2: Conferência com RELEASE-SHA256SUMS deve estar marcada como Sim (e não Não).",
    "gate0.s2_sigstore_both_checked": "Seção 2: `gh attestation verify` do Sigstore tem tanto PASS quanto Não executado / FAIL marcados.",
    "gate0.s2_sigstore_unchecked": "Seção 2: `gh attestation verify` do Sigstore é obrigatório (`--require-sigstore`) e deve estar marcado como PASS (exit 0).",
    "gate0.s2_sigstore_warning": "Seção 2: Atestação Sigstore (`gh attestation verify`) não foi marcada como PASS.",
    "gate0.s2_verify_release_unchecked": "Seção 2: `verify_release.py --kit . --run-gate0` deve estar marcado como PASS.",
    "gate0.s3_row_missing": "Seção 3: Linha de veredito #{row} ausente.",
    "gate0.s3_row_token_missing": "Seção 3: Descrição do comando da linha #{row} não contém o token esperado {token!r}.",
    "gate0.s3_row_overall_mismatch": "Seção 3: Linha #{row} esperava overall={expected}, obtido {actual!r}.",
    "gate0.s3_row_exit_mismatch": "Seção 3: Linha #{row} esperava exit_code={expected}, obtido {actual!r}.",
    "gate0.s3_row_unchecked": "Seção 3: Caixa de confirmação da linha #{row} não está marcada.",
    "gate0.s4_pass_boundary_unchecked": "Seção 4: Caixa de fronteira criptográfica do PASS não está marcada.",
    "gate0.s4_fixtures_boundary_unchecked": "Seção 4: Caixa de fronteira de chaves de laboratório (fixtures/) não está marcada.",
    "gate0.pass_summary": "PASS: Relatório Gate 0 verificado (auditor={auditor!r}, archive={archive}, verdicts={passed}/{checked}, eligible_to_close_m1=true)",
    "gate0.fail_summary": "FAIL: Relatório Gate 0 rejeitado ({count} erro(s)):",
    # audit_receipt.py
    "audit.malformed_proof_step": "Passo de prova Merkle malformado: {step}",
    "audit.proof_side_mismatch": "Lado da prova Merkle {side} não corresponde ao índice {cursor}.",
    "audit.merkle_error": "merkle: {error}",
}

_EN_US: dict[str, str] = {
    # arkhe_sdk.py
    "sdk.mcp_stdout_closed": "MCP server closed stdout unexpectedly.",
    "sdk.mcp_missing_content_length": "MCP frame is missing Content-Length header.",
    "sdk.mcp_tool_error": "MCP tool returned an error.",
    "sdk.http_error": "HTTP {status} error calling /v1/verify: {detail}",
    "sdk.http_error_code": "HTTP {status} [{code}] error calling /v1/verify: {detail}",
    # package_buyer_kit.py
    "kit.secret_filename": "REFUSED: secret filename detected in buyer kit: {path}",
    "kit.secret_json": "REFUSED: private secret JSON detected in buyer kit: {path}",
    "kit.secret_material": "REFUSED: private secret detected in buyer kit: {path}",
    "kit.binary_missing": "ERROR: compiled binary not found at {path}. Run cargo build first.",
    "kit.license_missing": "Missing required license file: {path}",
    "kit.l10n_missing": "Missing required localization module: {path}",
    # verify_release.py
    "release.missing_sums": "FAIL: missing {path}",
    "release.malformed_sums_line": "Malformed SHA256SUMS line: {line}",
    "release.missing_or_escaped_file": "Missing or escaped file in SHA256SUMS: {rel}",
    "release.checksum_mismatch": "Checksum mismatch for {rel}: expected {expected}, got {actual}",
    "release.empty_sums": "SHA256SUMS is empty.",
    "release.secret_filename": "Private secret filename found in kit: {path}",
    "release.secret_json": "Private secret JSON found in kit: {path}",
    "release.secret_material": "Private secret material found in kit: {path}",
    "release.openssl_required": "openssl is required to verify Ed25519 release signatures.",
    "release.ed25519_label_signed_file": "signed file",
    "release.ed25519_label_signature": "signature",
    "release.ed25519_label_public_key": "public key",
    "release.ed25519_missing_file": "Missing {label} for Ed25519 verification: {path}",
    "release.ed25519_failed": "Ed25519 signature verification failed for {path}: {detail}",
    "release.gh_required": "GitHub CLI (gh) is required to verify Sigstore attestations.",
    "release.sigstore_missing_artifact": "Missing artifact for Sigstore attestation check: {path}",
    "release.sigstore_missing_bundle": "Missing Sigstore bundle: {path}",
    "release.sigstore_repo_required": "--repo is required when --sigstore-bundle is supplied.",
    "release.sigstore_failed": "Sigstore attestation verification failed for {path}: {detail}",
    "release.binary_missing": "Verifier binary missing: {path}",
    "release.gate0_exit_mismatch": "Case {name}: expected exit {expected}, got {actual}\nstdout={stdout}\nstderr={stderr}",
    "release.gate0_overall_mismatch": "Case {name}: expected overall={expected}, got {actual}",
    "release.gate0_component_mismatch": "Case {name}: component {component} expected {expected}, got {actual}",
    "release.gate0_note_missing": "Case {name}: expected {substr!r} in notes, got {notes}",
    "release.ed25519_pair_required": "Both --ed25519-sig and --ed25519-pub must be supplied together.",
    "release.sigstore_pair_required": "Both --sigstore-bundle and --artifact must be supplied together.",
    "release.pass_summary": "PASS: verified {checked} files in {kit} (0 private secrets; gate0_executed={gate0})",
    # verify_gate0_report.py
    "gate0.malformed_checksums_line": "Malformed checksums line in {path}: {line}",
    "gate0.invalid_sha256_digest": "Invalid SHA-256 digest in {path}: {digest}",
    "gate0.empty_checksums_file": "Checksums file is empty: {path}",
    "gate0.results_md_missing": "Missing Phase B RESULTS.md: {path}",
    "gate0.results_md_no_zips": "No .zip RELEASE-SHA256SUMS entries found in {path}.",
    "gate0.sigstore_parse_failed": "Failed to parse Sigstore attestation JSON ({path}): {error}",
    "gate0.sigstore_not_object": "Sigstore attestation bundle must be a JSON object.",
    "gate0.sigstore_missing_media_type": "Sigstore attestation bundle missing Sigstore mediaType.",
    "gate0.sigstore_missing_verification_material": "Sigstore attestation bundle missing verificationMaterial.",
    "gate0.sigstore_dsse_decode_failed": "Failed to decode DSSE payload in attestation bundle: {error}",
    "gate0.sigstore_dsse_no_subjects": "Sigstore DSSE statement has no subjects.",
    "gate0.sigstore_subject_mismatch": "Sigstore attestation subjects do not contain {archive} with sha256={sha256}.",
    "gate0.sigstore_missing_envelope": "Sigstore attestation bundle missing dsseEnvelope or messageSignature.",
    "gate0.s1_auditor_missing": "Section 1: Auditor / Organization is missing or still a placeholder.",
    "gate0.s1_author_forbidden": "Section 1: Author self-execution ({auditor!r}) is forbidden and can never close Gate 0.",
    "gate0.s1_timestamp_invalid": "Section 1: Execution UTC timestamp must be valid ISO-8601 YYYY-MM-DDTHH:MM:SSZ (got {value!r}).",
    "gate0.s1_os_arch_missing": "Section 1: Operating system and architecture is missing or still a placeholder.",
    "gate0.s1_independence_unchecked": "Section 1: Independence checkbox (outside author machine/account) is not checked.",
    "gate0.s1_clean_env_unchecked": "Section 1: Clean-environment checkbox (no DATABASE_URL / PostgreSQL) is not checked.",
    "gate0.s1_zero_secrets_unchecked": "Section 1: Zero-private-secrets checkbox is not checked.",
    "gate0.s2_release_line_missing": "Section 2: Release / Tag avaliada line is missing.",
    "gate0.s2_tag_mismatch": "Section 2: Expected release tag {expected!r} (got {actual!r}).",
    "gate0.s2_commit_missing": "Section 2: Release / Tag avaliada missing expected commit {expected!r}.",
    "gate0.s2_run_id_missing": "Section 2: Release / Tag avaliada missing expected CI run {expected!r}.",
    "gate0.s2_archive_missing": "Section 2: Downloaded .zip archive filename is missing or still a placeholder.",
    "gate0.s2_sha256_invalid": "Section 2: Local SHA-256 must be 64 lowercase hex chars (got {value!r}).",
    "gate0.s2_archive_not_listed": "Section 2: Archive {archive!r} is not listed in RELEASE-SHA256SUMS.",
    "gate0.s2_sha256_mismatch": "Section 2: SHA-256 mismatch for {archive}: expected {expected}, got {actual}.",
    "gate0.s2_sums_unchecked": "Section 2: RELEASE-SHA256SUMS match must be checked as Sim (and not Não).",
    "gate0.s2_sigstore_both_checked": "Section 2: Sigstore `gh attestation verify` has both PASS and Não executado / FAIL checked.",
    "gate0.s2_sigstore_unchecked": "Section 2: Sigstore `gh attestation verify` is required (`--require-sigstore`) and must be checked as PASS (exit 0).",
    "gate0.s2_sigstore_warning": "Section 2: Sigstore attestation (`gh attestation verify`) was not marked PASS.",
    "gate0.s2_verify_release_unchecked": "Section 2: `verify_release.py --kit . --run-gate0` must be checked as PASS.",
    "gate0.s3_row_missing": "Section 3: Missing verdict row #{row}.",
    "gate0.s3_row_token_missing": "Section 3: Row #{row} command description missing expected token {token!r}.",
    "gate0.s3_row_overall_mismatch": "Section 3: Row #{row} expected overall={expected}, got {actual!r}.",
    "gate0.s3_row_exit_mismatch": "Section 3: Row #{row} expected exit_code={expected}, got {actual!r}.",
    "gate0.s3_row_unchecked": "Section 3: Row #{row} confirmation checkbox is not checked.",
    "gate0.s4_pass_boundary_unchecked": "Section 4: Cryptographic-only PASS boundary checkbox is not checked.",
    "gate0.s4_fixtures_boundary_unchecked": "Section 4: Lab fixtures boundary checkbox is not checked.",
    "gate0.pass_summary": "PASS: Gate 0 report verified (auditor={auditor!r}, archive={archive}, verdicts={passed}/{checked}, eligible_to_close_m1=true)",
    "gate0.fail_summary": "FAIL: Gate 0 report rejected ({count} error(s)):",
    # audit_receipt.py
    "audit.malformed_proof_step": "Malformed Merkle proof step: {step}",
    "audit.proof_side_mismatch": "Merkle proof side {side} does not match index {cursor}.",
    "audit.merkle_error": "merkle: {error}",
}

CATALOG: dict[str, dict[str, str]] = {
    "pt-BR": _PT_BR,
    "en-US": _EN_US,
}


def _normalize_locale(raw: str | None) -> str | None:
    if not raw:
        return None
    cleaned = raw.strip().split(".", 1)[0].split("@", 1)[0].replace("_", "-").lower()
    if not cleaned or cleaned in ("c", "posix"):
        return None
    if cleaned == "en" or cleaned.startswith("en-"):
        return "en-US"
    if cleaned == "pt" or cleaned.startswith("pt-"):
        return "pt-BR"
    return None


def resolve_locale(explicit: str | None = None) -> str:
    """Resolve locale using precedence: explicit -> ARKHE_LANG -> LANG -> pt-BR."""
    for candidate in (explicit, os.environ.get("ARKHE_LANG"), os.environ.get("LANG")):
        normalized = _normalize_locale(candidate)
        if normalized is not None:
            return normalized
    return DEFAULT_LOCALE


def t(key: str, *, lang: str | None = None, **kwargs: Any) -> str:
    """Translate a catalog key into the active locale with optional format placeholders."""
    locale = resolve_locale(lang)
    template = CATALOG[locale].get(key) or CATALOG[DEFAULT_LOCALE][key]
    if kwargs:
        return template.format(**kwargs)
    return template
