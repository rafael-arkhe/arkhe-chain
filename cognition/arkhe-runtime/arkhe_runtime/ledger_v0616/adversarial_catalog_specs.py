"""Especificações estáticas de domínios e casos `T-001..T-115` do catálogo adversarial.

Este módulo concentra as tabelas estáticas imutáveis (`_DOMAIN_RANGES` e
`_EXPLICIT_CASE_SPECS`) consumidas por `adversarial_catalog.py`, preservando
acesso `O(1)` por `test_id` e zero `assert` em código de produção.
"""

from __future__ import annotations

_DOMAIN_RANGES: tuple[tuple[int, int, str, str], ...] = (
    (1, 15, "CRYPTO_IDENTITY_TRUST_STORE", "Ed25519 por principal e imutabilidade do trust store"),
    (16, 30, "STRICT_JSON_SCHEMA_DOS", "JSON estrito F0.1, limites anti-DoS e schema fechado"),
    (31, 45, "PATH_PROVENANCE_KERNEL_LOCKS", "Anti-symlink, allowed_root e travas de kernel"),
    (46, 60, "DOMAIN_SEMANTICS_M4_ADJUDICATION", "Semântica de domínio, adjudicação e recibos M4"),
    (61, 75, "ANCHOR_ANTI_ROLLBACK_WITNESS", "AnchorAuthorityService, anti-rollback e testemunha"),
    (76, 95, "QUARANTINE_RECOVERY_JOURNALS", "Quarentena, recuperação de cauda e journals"),
    (
        96,
        115,
        "NCA001_ATTESTATION_MANIFEST_GATES",
        "Adaptador NCA-001, atestação, manifesto e gates",
    ),
)

_EXPLICIT_CASE_SPECS: dict[str, tuple[str, str]] = {
    "T-001": (
        "Rejeição fail-closed de assinatura Ed25519 forjada ou principal não registrado (rogue)",
        "I-5: verificação Ed25519 somente por chaves públicas registradas",
    ),
    "T-002": (
        "Rejeição fail-closed de assinatura Ed25519 adulterada sobre payload modificado",
        "I-5: integridade criptográfica Ed25519 sobre payload canônico",
    ),
    "T-003": (
        "Rejeição fail-closed de assinatura Ed25519 malformada ou não hexadecimal",
        "I-5: formato hex128 estrito em verify_action_signature",
    ),
    "T-004": (
        "Rejeição fail-closed de papel desconhecido ou não autorizado para a operação",
        "I-5: matriz OPERATION_ROLES e VALID_ROLES por principal",
    ),
    "T-005": (
        "Replay histórico com revogação por época (revoked_at_anchor_seq)",
        "I-5: fronteira temporal de revogação no AuthorityTrustStore",
    ),
    "T-006": (
        "Rejeição fail-closed de operação desconhecida e anchor_seq negativo ou booleano",
        "I-5: validação estrita de operation e anchor_seq em verify_action_signature_at_epoch",
    ),
    "T-007": (
        "Rejeição fail-closed de chave pública Ed25519 com hex inválido ou bytes fora de curva",
        "I-5: decodificação antecipada de Ed25519PublicKey no registro",
    ),
    "T-008": (
        "Rejeição fail-closed de principal com roles vazias, papel inválido ou flag active não booleana",
        "I-5: validação estrita de metadados em register_principal",
    ),
    "T-009": (
        "Rejeição fail-closed de principal ativo com revoked_at_anchor_seq preenchido ou época inválida",
        "I-5: coerência entre active e revoked_at_anchor_seq",
    ),
    "T-010": (
        "Bloqueio de reativação/sobrescrita de principal revogado e mutação de trust store selado",
        "I-5 / G1: PRINCIPAL_REVOKED_REUSE_FORBIDDEN e TRUST_STORE_SEALED_IMMUTABLE",
    ),
    "T-011": (
        "Rejeição fail-closed de revogação dupla ou revogação de principal desconhecido",
        "I-5: PRINCIPAL_ALREADY_REVOKED e UNKNOWN_PRINCIPAL em revoke_principal",
    ),
    "T-012": (
        "Bloqueio de revogação sem época em trust store selado e permissão controlada com época",
        "I-5 / G1: imutabilidade pós-selagem em revoke_principal",
    ),
    "T-013": (
        "Separação criptográfica de domínios (domain_tag) em assinatura Ed25519",
        "I-5: isolamento entre domínios de assinatura em sign_obj/verify_action_signature",
    ),
    "T-014": (
        "Reconstrução determinística de snapshot e digest histórico do trust store por época",
        "I-5: to_dict_at_epoch e trust_store_digest_at_epoch fail-closed",
    ),
    "T-015": (
        "Validação de identificador de principal e round-trip de chave privada Ed25519",
        "I-5: PrincipalSigner.from_private_hex e validate_identifier",
    ),
    "T-016": (
        "Rejeição fail-closed de sintaxe JSON inválida em strict_json_loads",
        "F0.1: INVALID_JSON_SYNTAX sem coerção silenciosa",
    ),
    "T-017": (
        "Rejeição fail-closed de limites max_bytes e max_depth inválidos (zero, negativo, booleano)",
        "F0.1 / K1-K24: validação de parâmetros anti-DoS em strict_json_loads",
    ),
    "T-018": (
        "Rejeição fail-closed de UTF-8 inválido e tipo de entrada inválido em strict_json_loads",
        "F0.1: desserialização JSON estrita sem coerção silenciosa",
    ),
    "T-019": (
        "Rejeição fail-closed de string UTF-8 multibyte excedendo max_bytes em bytes codificados",
        "F0.1 / K1-K24: limite de bytes UTF-8 sobre str em strict_json_loads",
    ),
    "T-020": (
        "Fronteira exata de profundidade JSON (max_depth aceito vs max_depth+1 rejeitado em objetos)",
        "F0.1 / K1-K24: contagem exata de profundidade em _assert_json_max_depth",
    ),
    "T-021": (
        "Rejeição fail-closed de chaves JSON duplicadas em objetos aninhados e listas",
        "F0.1: DUPLICATE_JSON_KEY_REJECTED recursivo via object_pairs_hook",
    ),
    "T-022": (
        "Rejeição fail-closed de surrogates UTF-8 inválidos em str e NaN/Infinity em canonical_json",
        "F0.1: codificação UTF-8 estrita e allow_nan=False em canonical_json",
    ),
    "T-023": (
        "Rejeição fail-closed de chaves JSON duplicadas e constantes NaN/Infinity",
        "F0.1 / K1-K24: DUPLICATE_JSON_KEY_REJECTED e NON_JSON_CONSTANT_REJECTED",
    ),
    "T-024": (
        "Rejeição fail-closed de excesso de profundidade e tamanho máximo JSON anti-DoS",
        "F0.1 / K1-K24: JSON_DOS_LIMIT_EXCEEDED (DEFAULT_MAX_JSON_DEPTH/BYTES)",
    ),
    "T-025": (
        "Preservação de chaves/colchetes literais dentro de strings JSON sem falso positivo de profundidade",
        "F0.1: scanner léxico de profundidade ignora delimitadores escapados em strings",
    ),
    "T-026": (
        "Rejeição fail-closed de event_kind desconhecido e evento não-dicionário em apply_event_semantic",
        "Contrato B: KNOWN_EVENT_KINDS e EVENT_MUST_BE_DICT",
    ),
    "T-027": (
        "Rejeição fail-closed de chaves obrigatórias ausentes no schema fechado de evento",
        "Contrato B: MISSING_EVENT_KEYS contra EVENT_ALLOWED_KEYS_BY_KIND",
    ),
    "T-028": (
        "Rejeição fail-closed de linha em branco e ausência de nova linha final em replay_v0616",
        "F0.1 / Contrato B: EMPTY_LINE_FORBIDDEN e MISSING_TRAILING_NEWLINE",
    ),
    "T-029": (
        "Rejeição fail-closed de chave duplicada e NaN dentro de linha JSONL no replay_v0616",
        "F0.1: strict_json_loads aplicado em todas as linhas de replay_v0616",
    ),
    "T-030": (
        "Rejeição fail-closed de chave extra fora do schema fechado de eventos e policy_version",
        "Contrato B: EVENT_ALLOWED_KEYS_BY_KIND e POLICY_VERSION",
    ),
    "T-031": (
        "Rejeição fail-closed de symlink em destino ou ancestral e fuga de allowed_root",
        "H-160 / H-169: SYMLINK_COMPONENT_REJECTED e PATH_OUTSIDE_ALLOWED_ROOT",
    ),
    "T-032": (
        "Rejeição fail-closed de caminho relativo, vazio ou contendo byte NUL em assert_safe_path_no_symlinks",
        "H-160: PATH_MUST_BE_ABSOLUTE e INVALID_PATH_STRING",
    ),
    "T-033": (
        "Rejeição fail-closed de symlink em diretório intermediário ancestral",
        "H-160: varredura completa de prefixos ancestrais em assert_safe_path_no_symlinks",
    ),
    "T-034": (
        "Rejeição fail-closed de allowed_root relativo ou contendo symlink",
        "H-160: ALLOWED_ROOT_MUST_BE_ABSOLUTE e SYMLINK_IN_ALLOWED_ROOT",
    ),
    "T-035": (
        "Contenção real de KernelFileLock e bloqueio fail-closed de NFS/SMB/CIFS",
        "H-143 / G3: LOCK_BUSY e NETWORK_FILESYSTEM_UNSUPPORTED_FAIL_CLOSED",
    ),
    "T-036": (
        "Detecção fail-closed de colisão de caminhos em assert_distinct_paths",
        "H-169: PATH_COLLISION_DETECTED para caminhos canônicos equivalentes",
    ),
    "T-037": (
        "Publicação exclusiva atômica via write_atomic_exclusive_link sem sobrescrever alvo existente",
        "H-168: criação exclusiva crash-atomic com os.link e rejeição de symlink",
    ),
    "T-038": (
        "Bloqueio fail-closed de escape de allowed_root e byte NUL em write_append_fsync",
        "H-160: PATH_OUTSIDE_ALLOWED_ROOT e INVALID_PATH_STRING em anexação durável",
    ),
    "T-039": (
        "Injeção determinística de falha parcial e erro de fsync em write_append_fsync",
        "H-168: FaultInjectedError em inject_partial_write e inject_fsync_error",
    ),
    "T-040": (
        "Rejeição fail-closed de fs_type_detector não chamável em KernelFileLock",
        "H-143 / G3: FS_TYPE_DETECTOR_MUST_BE_CALLABLE",
    ),
    "T-041": (
        "Detecção fail-closed de substituição do arquivo de trava durante posse em KernelFileLock",
        "H-143: LOCK_REPLACED_WHILE_HELD por verificação de (st_dev, st_ino)",
    ),
    "T-042": (
        "Ordenação canônica e rollback automático em contenção parcial de MultiKernelFileLock",
        "H-143 / G5: prevenção de deadlock e liberação reversa em falha",
    ),
    "T-043": (
        "Rejeição fail-closed de symlink como lock_path em KernelFileLock",
        "H-143 / H-160: SYMLINK_COMPONENT_REJECTED antes da abertura da trava",
    ),
    "T-044": (
        "Rejeição fail-closed de prefixos de filesystem de rede adicionais (smb, smb2, smbfs, nfs4)",
        "G3: BLOCKED_NETWORK_FILESYSTEM_TYPES em assert_local_durable_filesystem",
    ),
    "T-045": (
        "Contrato fail-closed de disjunção de diretórios em assert_disjoint_directories",
        "V617-I13: WITNESS_DIRECTORY_NOT_DISJOINT para diretórios iguais, ancestrais ou NUL",
    ),
    "T-046": (
        "Rejeição fail-closed de event_id duplicado, previous_event_digest divergente e event_digest adulterado",
        "Contrato B: integridade de encadeamento e unicidade em apply_event_semantic",
    ),
    "T-047": (
        "Rejeição fail-closed de evidence_id duplicado e namespace de evidência não autorizado",
        "Contrato B / C: DUPLICATE_EVIDENCE_ID e UNAUTHORIZED_NAMESPACE",
    ),
    "T-048": (
        "Rejeição fail-closed de status inicial fora de UNQUALIFIED/PENDING e envelope inconsistente",
        "Contrato B: INITIAL_STATUS_MUST_BE_UNQUALIFIED_PENDING e EVIDENCE_ENVELOPE_MISMATCH",
    ),
    "T-049": (
        "Rejeição fail-closed de transição de adjudicação proibida e par (qual, adj) inconsistente",
        "Contrato C: FORBIDDEN_ADJ_TRANSITION e INCONSISTENT_QUAL_ADJ_PAIR",
    ),
    "T-050": (
        "Bloqueio fail-closed de M4 com CONTRADICT ativo, digest adulterado ou papel indevido",
        "Contrato C / M4: compute_m4_pass e AdjudicationError",
    ),
    "T-051": (
        "Regras fail-closed de SUPERSEDED exigindo substituto válido na mesma hipótese",
        "Contrato C: SUPERSEDED_REQUIRES_VALID_REPLACEMENT_EVIDENCE e hipótese correspondente",
    ),
    "T-052": (
        "Validação fail-closed de compute_m4_pass contra duplicatas, referência ausente e namespace sintético",
        "Contrato C / M4: DUPLICATE_EVIDENCE_IDS_IN_M4_LIST, MISSING_EVIDENCE_REFERENCE e SYNTHETIC_PIPELINE_CHECK",
    ),
    "T-053": (
        "Aprovação M4 após descarte qualificado de CONTRADICT e bloqueio com receipt adulterado",
        "Contrato C / M4: RECEIPT_ALL_PASS_SEMANTIC_MISMATCH e RECEIPT_SNAPSHOT_MISMATCH",
    ),
    "T-054": (
        "Bloqueio fail-closed de ciclo em dependências e fechamento indevido de investigação",
        "Contrato B: aciclicidade de DEPENDENCY_REGISTERED e integridade de investigações",
    ),
    "T-055": (
        "Bloqueio fail-closed de auto-dependência, dependência duplicada e fechamento inexistente",
        "Contrato B: DEPENDENCY_CYCLE_REJECTED, DUPLICATE_OPEN_DEPENDENCY e CLOSING_NONEXISTENT_DEPENDENCY",
    ),
    "T-056": (
        "Bloqueio fail-closed de ARCHIVE com investigação obrigatória aberta ou dependência pendente",
        "Contrato B: MANDATORY_INVESTIGATION_OPEN e PENDING_DEPENDENTS_BLOCK_ARCHIVE",
    ),
    "T-057": (
        "Bloqueio fail-closed de continuidade de versão e transição de hipótese inválida",
        "Contrato B: VERSION_CONTINUITY_VIOLATION e INVALID_TRANSITION",
    ),
    "T-058": (
        "Bloqueio fail-closed de RESOLVE sem recibo M4 válido ou com recibo obsoleto",
        "Contrato B / M4: INVALID_OR_STALE_RECEIPT e UNEXPECTED_RECEIPT_ON_NON_RESOLVE",
    ),
    "T-059": (
        "Bloqueio fail-closed de reason_code inválido e duplicação de investigação obrigatória",
        "Contrato B: INVALID_REASON_CODE e INVESTIGATION_ALREADY_OPEN",
    ),
    "T-060": (
        "Ciclo completo ARCHIVE->REACTIVATE e RESOLVE->REOPEN com sequência determinística de episódios",
        "Contrato B: EPISODE_ID_SEQUENCE_MISMATCH e continuidade de estado de hipótese",
    ),
    "T-061": (
        "Reserva e ativação fail-closed de ledger via reserve_new_ledger e activate_reserved_ledger",
        "H-166: ciclo RESERVED->REGISTERED_CLEAN e bloqueio de reserva duplicada",
    ),
    "T-062": (
        "Rejeição fail-closed de schema, policy_version ou chaves inválidas em anchor_registry.json",
        "H-166: schema fechado ANCHOR_ROOT_KEYS em load_verified_unlocked",
    ),
    "T-063": (
        "Detecção de rollback de âncora abaixo da testemunha e obrigatoriedade em NCA_001_CONTROLLED",
        "G2 / G10: ANCHOR_ROLLBACK_DETECTED e WITNESS_REQUIRED_FOR_NCA001_CONTROLLED",
    ),
    "T-064": (
        "Detecção fail-closed de divergência de trust_store_digest no anchor_registry.json",
        "H-166 / I-5: vinculação criptográfica entre âncora e AuthorityTrustStore",
    ),
    "T-065": (
        "Validação de schema fechado de entrada de âncora RESERVED e REGISTERED_CLEAN",
        "H-165 / H-166: campos proibidos em validate_anchor_entry_v0616",
    ),
    "T-066": (
        "Validação de schema fechado de entrada de âncora PENDING, CLEAN_VERIFIED e APPROVED",
        "H-165 / H-167: approval_digest obrigatório em APPROVED e proibido em PENDING/CLEAN_VERIFIED",
    ),
    "T-067": (
        "Rejeição fail-closed de testemunha monotônica que recua época (WITNESS_NON_MONOTONIC)",
        "G2: monotonicidade estrita da testemunha em disco",
    ),
    "T-068": (
        "Veredito contratual TESTED_FAIL/NOT_APPROVED em modo LOCAL_DEV_ONLY sem testemunha",
        "G2 / G10: NCA001AntiRollbackGateResult sem promoção indevida",
    ),
    "T-069": (
        "Bloqueio fail-closed de AnchorAuthorityService em NCA_001_CONTROLLED com testemunha inválida",
        "G2 / G10: validação de MonotonicEpochWitnessProtocol na inicialização",
    ),
    "T-070": (
        "Rotação real de segmento via rotate_segment() com SegmentCheckpoint assinado e replay contínuo",
        "V617: encadeamento causal de segmentos com verificação Ed25519",
    ),
    "T-071": (
        "Detecção fail-closed de adulteração de state_digest e assinatura em SegmentCheckpoint",
        "V617: V0617_SEGMENT_CHAIN_MISMATCH em checkpoint corrompido",
    ),
    "T-072": (
        "Detecção fail-closed de adulteração do anchor_registry.json e entries_digest",
        "H-166: integridade Ed25519 e entries_digest no AnchorAuthorityService",
    ),
    "T-073": (
        "Limite de eventos por segmento e rejeição de truncamento/substituição abaixo da âncora",
        "P0-01: SEGMENT_EVENT_LIMIT_EXCEEDED e SOURCE_FILE_REPLACED_OR_TRUNCATED_BELOW_ANCHOR",
    ),
    "T-074": (
        "Detecção fail-closed de lacuna (gap) na sequência de segmentos arquivados",
        "V617: V0617_SEGMENT_CHAIN_MISMATCH em ARCHIVED_SEGMENT_SEQUENCE_GAP",
    ),
    "T-075": (
        "Detecção fail-closed de rollback em segment_id/base_sequence/anchor_epoch de checkpoint",
        "V617: V0617_SEGMENT_ROLLBACK em metadados não positivos de SegmentCheckpoint",
    ),
    "T-076": (
        "Validação fail-closed de tx_intent com transição de contagem, digest e evento divergentes",
        "P1-02: validate_tx_intent_v0617 fail-closed para desvios de schema e digest",
    ),
    "T-077": (
        "Validação fail-closed de recovery_op com IDs, caminhos relativos, retenção e fase inválidos",
        "P1-03: validate_recovery_op_v0617 fail-closed",
    ),
    "T-078": (
        "Validação fail-closed de approval_op com digests fora de hex64 e fase inválida",
        "P1-07: validate_approval_op_v0617 fail-closed",
    ),
    "T-079": (
        "Classificação fechada de variantes QUARANTINED_SUPERSEDED (REGISTERED_CLEAN vs RECOVERED)",
        "P1-05: classify_quarantined_superseded_variant_v0617 e rejeição de violações",
    ),
    "T-080": (
        "Validação de schema fechado de journals e rejeição de variantes híbridas QUARANTINED_SUPERSEDED",
        "P1-02 / P1-03 / P1-05 / P1-07: schemas fechados de journals e quarentena",
    ),
    "T-081": (
        "Validação fail-closed de manifesto de recuperação (chaves, schema, hashes e divergência original/quarentena)",
        "H-169: validate_manifest_v0616",
    ),
    "T-082": (
        "Validação fail-closed de política de retenção e waiver no manifesto de recuperação",
        "H-169: WAIVER_FORBIDDEN_WHEN_RETENTION_REQUIRED e WAIVER_REQUIRED_WHEN_NOT_RETAINED",
    ),
    "T-083": (
        "Validação fail-closed de flags de cauda corrompida, stop_reason e colisão de caminhos no manifesto",
        "H-169: coerência de tail_integrity_failed, recovery_status e assert_distinct_paths",
    ),
    "T-084": (
        "Bloqueio fail-closed de quarentena sobre ledger em status RESERVED, PENDING ou QUARANTINED_SUPERSEDED",
        "P0-01: QUARANTINE_BLOCKED_SOURCE_STATUSES em quarantine_and_recover_segment",
    ),
    "T-085": (
        "Recuperação limpa CLEAN_VERIFIED sem cauda corrompida preserva continuidade gravável",
        "P0-01 / H-167: recovery_status=RECOVERY_VERIFIED e escrita pós-recuperação",
    ),
    "T-086": (
        "Recuperação idempotente após falha injetada em AFTER_QUARANTINE",
        "H-168 / I-4: retomada de crash na fase QUARANTINE_PUBLISHED",
    ),
    "T-087": (
        "Recuperação idempotente após falha injetada em AFTER_RECOVERED",
        "H-168 / I-4: retomada de crash na fase RECOVERED_PUBLISHED",
    ),
    "T-088": (
        "Recuperação idempotente após falha injetada em AFTER_MANIFEST",
        "H-168 / I-4: retomada de crash na fase MANIFEST_PUBLISHED",
    ),
    "T-089": (
        "Recuperação idempotente após falha injetada em AFTER_PENDING",
        "H-168 / I-4: retomada de crash na fase PENDING_PUBLISHED",
    ),
    "T-090": (
        "Recuperação idempotente após falha injetada em AFTER_ANCHOR_COMMIT",
        "H-168 / I-4: retomada de crash na fase ANCHOR_COMMITTED",
    ),
    "T-091": (
        "Rejeição explícita (approved=False) em resume_from_recovery mantém segmento bloqueado",
        "H-165 / I-2: reprovação mantém portão de escrita fechado",
    ),
    "T-092": (
        "Quarentena e recuperação de cauda corrompida com bloqueio de escrita enquanto PENDING",
        "H-168 / I-4: quarantine_and_recover_segment e portão PENDING fail-closed",
    ),
    "T-093": (
        "Retomada idempotente de resume_from_recovery após falhas em AFTER_APPROVAL_JOURNAL e AFTER_APPROVAL_FILE",
        "H-168 / I-4: máquina de fases de aprovação até APPROVED",
    ),
    "T-094": (
        "Reconciliação fail-closed de transação em voo (reconcile_in_flight_tx) após falhas em _run_tx",
        "H-168 / I-4: AFTER_TX_INTENT, AFTER_APPEND e AFTER_ANCHOR_COMMIT",
    ),
    "T-095": (
        "Rejeição de aprovação por principal revogado/rogue e divergência no ramo APPROVED",
        "P0-04 / H-165: APPROVED_RESUME_CURRENT_COMMITMENT_MISMATCH e assinatura Ed25519",
    ),
    "T-096": (
        "Rejeição fail-closed de perfil de implantação inválido e testemunha inválida em NCA001LedgerAdapter",
        "G7 / G10: ALLOWED_NCA001_DEPLOYMENT_PROFILES e MonotonicEpochWitnessProtocol",
    ),
    "T-097": (
        "Execução real ponta a ponta de NCA001LedgerAdapter.run_controlled_cycle em disco sem mocks",
        "G7: ciclo controlado NCA-001 completo com recibos M4 e auditorias RO/WR",
    ),
    "T-098": (
        "Veredito anti-rollback G2=PASS e G10=APPROVED no perfil NCA_001_CONTROLLED com testemunha ativa",
        "G2 / G10: evaluate_anti_rollback_gate_verdict no modo controlado",
    ),
    "T-099": (
        "Validação fail-closed de contrato SignedPlatformAttestation (schema, OS, commit_sha, passed sem executed)",
        "G3: invariantes estruturais de SignedPlatformAttestation",
    ),
    "T-100": (
        "Validação fail-closed de verify_platform_attestation (trust_store ausente, OS divergente, assinatura forjada)",
        "G3: verificação Ed25519 em domínio dedicado PLATFORM_ATTESTATION_SIGN_DOMAIN",
    ),
    "T-101": (
        "Promoção de G3=PASS com atestação Windows assinada válida e G3=FAIL com atestação reprovada",
        "G3: evaluate_platform_lock_matrix com atestação Ed25519 verificada",
    ),
    "T-102": (
        "Rejeição fail-closed de papel não autorizado na assinatura de SignedPlatformAttestation",
        "G3 / I-5: SIGN_PLATFORM_ATTESTATION restrito a m4_gate/anchor_authority",
    ),
    "T-103": (
        "Bloqueio fail-closed de G3=PASS em NCA001SignedGateReport sem matriz POSIX+Windows+NFS completa",
        "G3 / G8: G3_CANNOT_PASS_WITHOUT_BOTH_PLATFORMS_AND_NFS_NEGATIVE",
    ),
    "T-104": (
        "Bloqueio fail-closed de promoção ALL_P0_RESOLVED/FROZEN quando qualquer check H-173..H-184 falha",
        "G8: EPISTEMIC_PROMOTION_BLOCKED_INCOMPLETE_GATES_OR_CHECKS",
    ),
    "T-105": (
        "Matriz de travas G3=PARTIAL explícito sem Windows assinado e rejeição de atestação inválida",
        "G3: evaluate_platform_lock_matrix e verify_platform_attestation",
    ),
    "T-106": (
        "Emissão e verificação criptográfica de NCA001SignedGateReport via emit_signed_gate_report",
        "G8: verify_signed_nca001_report e MANIFEST.sha256 do relatório assinado",
    ),
    "T-107": (
        "Detecção fail-closed de adulteração de report_sha256, payload ou assinatura em verify_signed_nca001_report",
        "G8: NCA001_REPORT_SHA256_MISMATCH e ED25519_SIGNATURE_INVALID",
    ),
    "T-108": (
        "Verificação fail-closed de MANIFEST.sha256 ausente, vazio ou com linha malformada",
        "G8: V0617_MANIFEST_MISSING, V0617_MANIFEST_EMPTY e V0617_MANIFEST_MALFORMED_LINE",
    ),
    "T-109": (
        "Verificação fail-closed de MANIFEST.sha256 com hex inválido, caminho absoluto, duplicata ou arquivo ausente",
        "G8: validações de entrada em verify_v0617_sha256_manifest",
    ),
    "T-110": (
        "Detecção de arquivos extras não manifestados (unmanifested_files) e symlink em MANIFEST.sha256",
        "G8 / H-160: rastreio de unmanifested_files e SYMLINK_COMPONENT_REJECTED",
    ),
    "T-111": (
        "Bloqueio de auto-aprovação em G12 na matriz de homologação G0-G12",
        "G12: proibição de auto-aprovação (approver_id == author_id ou executor_id)",
    ),
    "T-112": (
        "Bloqueio epistêmico de evidência declared_only e de promoção FROZEN sem pré-requisitos G0-G11",
        "G0 / G12: separação IMPLEMENTED != TESTED_PASS != HOMOLOGATED != FROZEN",
    ),
    "T-113": (
        "Invariante epistêmico imutável AGI=NOT_DEMONSTRATED em HomologationMatrixReport",
        "G0: AGI_EPISTEMIC_BOUNDARY_VIOLATION em homologation.py",
    ),
    "T-114": (
        "Verificação fail-closed de MANIFEST.sha256 e bloqueio epistêmico de promoção prematura",
        "G8: verify_v0617_sha256_manifest e NCA001SignedGateReport",
    ),
    "T-115": (
        "Bloqueio de promoção de filesystem de rede (NFS/SMB/CIFS) na matriz G9 de homologação",
        "G9: NETWORK_FILESYSTEM_NOT_ESTABLISHED e 4 plataformas obrigatórias",
    ),
}

__all__ = [
    "_DOMAIN_RANGES",
    "_EXPLICIT_CASE_SPECS",
]
