# Pré-selamento do perfil 1536 MiB

Estado: SEAL_BLOCKED. sealed=false; runtime_verified=false.

Nenhum probe, container ou efeito foi iniciado. Snapshot não é atestação.
O adapter nativo existente continua restrito a 128 MiB.

- `BINDINGS_PROFILE_MISMATCH`: vínculos de 128 MiB ou não especificados não podem qualificar este perfil
- UNBOUND_ARTIFACT: image
- UNBOUND_ARTIFACT: worker_binary
- UNBOUND_ARTIFACT: executor_source
- UNBOUND_ARTIFACT: probe_binary
- UNBOUND_ARTIFACT: probe_source
- UNBOUND_ARTIFACT: runner
- UNBOUND_ARTIFACT: oracle
- UNBOUND_ARTIFACT: mount_manifest
- UNBOUND_ARTIFACT: seccomp_profile
- UNBOUND_ARTIFACT: abi_table
- UNBOUND_ARTIFACT: expanded_rule_manifest
- UNBOUND_ARTIFACT: effective_loaded_filter_evidence
- UNBOUND_ARTIFACT: source_snapshot
- `EXTERNAL_AUTHORITY_NOT_ADMITTED`: exige identidade externa concreta e cadeia autenticada de atestação de chave
- `PENDING_IMPLEMENTATION`:
  - vincular exatamente código-fonte/binários, manifesto de montagem e cadeia efetiva de seccomp;
  - implementar e qualificar executor nativo e oráculos de recursos para a tupla de 1536 MiB (o adaptador nativo atual aceita apenas 128 MiB);
  - validar margem de host dedicado e orçamentos de estresse;
  - executar todos os 22 vetores e subverificações obrigatórias sob a mesma tupla selada;
  - obter identidade de autoridade externa, atestação de chave e admissão de qualificação assinada.
