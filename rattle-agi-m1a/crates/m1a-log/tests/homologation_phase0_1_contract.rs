//! Teste de integração consumidor das Fases 0–1 da Homologação Rattle-AGI M1-A.
//!
//! "Se eu deletar isto, qual teste falha?"
//! Este teste verifica programaticamente:
//! 1. Existência, não vacuidade e cabeçalhos normativos (`v2.4.0-draft` / `v0.2-draft`)
//!    dos 11 documentos obrigatórios em `rattle-agi-m1a/docs/`;
//! 2. Presença obrigatória dos 7 vereditos epistêmicos honestos de portão;
//! 3. Cobertura contínua sem lacunas nem duplicatas de `T-001` até `T-164` em `TEST_MATRIX.md`;
//! 4. Grafo fechado e acíclico (DAG) dos 9 crates em `rattle-agi-m1a/Cargo.toml` e nos
//!    manifestos individuais (`ARC-01`..`ARC-10`), via ordenação topológica de Kahn;
//! 5. Isolamento do workspace em `workspace.exclude` do `Cargo.toml` raiz (`ARC-02`);
//! 6. Checagem mecânica de pureza zero-I/O e `#![no_std]` em `m1a-projection` (`ARC-03`);
//! 7. Fechamentos obrigatórios da auditoria `v1.3-draft` (`P0-10`..`P0-16`, `P1-19`..`P1-25`),
//!    disciplina de status (proibição de `VERIFIED` em itens `NOT_RUN`), matriz de 9 colunas,
//!    subsuíte `T-CRASH-01`..`T-CRASH-09` e sufixo `-draft` em todos os artefatos pré-freeze.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fs;
use std::path::{Path, PathBuf};

fn workspace_root() -> PathBuf {
    // CARGO_MANIFEST_DIR aponta para rattle-agi-m1a/crates/m1a-log
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    manifest_dir
        .parent()
        .and_then(Path::parent)
        .expect("rattle-agi-m1a/crates/m1a-log deve possuir dois diretórios ancestrais")
        .to_path_buf()
}

fn repo_root() -> PathBuf {
    workspace_root()
        .parent()
        .expect("rattle-agi-m1a deve estar na raiz de arkhe-chain")
        .to_path_buf()
}

fn read_text(path: &Path) -> String {
    fs::read_to_string(path).unwrap_or_else(|err| {
        panic!(
            "falha ao ler arquivo obrigatório {}: {}",
            path.display(),
            err
        )
    })
}

/// Extrai os nomes de dependências declaradas sob `[dependencies]` em um `Cargo.toml`.
fn parse_cargo_dependencies(cargo_toml: &str) -> BTreeSet<String> {
    let mut in_deps = false;
    let mut deps = BTreeSet::new();

    for raw_line in cargo_toml.lines() {
        let line = raw_line.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            in_deps = line == "[dependencies]";
            continue;
        }
        if in_deps {
            if let Some((key, _)) = line.split_once('=') {
                let name = key.trim().trim_matches('"').to_string();
                if !name.is_empty() {
                    deps.insert(name);
                }
            }
        }
    }
    deps
}

/// Extrai a lista de strings de um array TOML de chave simples (ex.: `members = [...]` ou `exclude = [...]`).
fn parse_toml_string_array(content: &str, key_name: &str) -> Vec<String> {
    let mut capturing = false;
    let mut values = Vec::new();

    for raw_line in content.lines() {
        let line = raw_line.split('#').next().unwrap_or("").trim();
        if !capturing {
            if let Some((lhs, rhs)) = line.split_once('=') {
                if lhs.trim() == key_name && rhs.trim().starts_with('[') {
                    capturing = true;
                    extract_quoted_strings(rhs, &mut values);
                    if rhs.contains(']') {
                        break;
                    }
                }
            }
        } else {
            extract_quoted_strings(line, &mut values);
            if line.contains(']') {
                break;
            }
        }
    }

    values
}

fn extract_quoted_strings(segment: &str, out: &mut Vec<String>) {
    let mut rest = segment;
    while let Some(start) = rest.find('"') {
        let after_start = &rest[start + 1..];
        if let Some(end) = after_start.find('"') {
            out.push(after_start[..end].to_string());
            rest = &after_start[end + 1..];
        } else {
            break;
        }
    }
}

#[test]
fn t001_to_t010_mandatory_normative_docs_exist_and_have_valid_headers() {
    let docs_dir = workspace_root().join("docs");
    let required_docs: &[(&str, &str)] = &[
        ("SPECIFICATION.md", "v2.4.0-draft"),
        ("ARCHITECTURE.md", "v0.2-draft"),
        ("TRUST_BOUNDARIES.md", "v0.2-draft"),
        ("THREAT_MODEL.md", "v2.4.0-draft"),
        ("INVARIANTS.md", "v2.4.0-draft"),
        ("COMMIT_PROTOCOL.md", "v2.4.0-draft"),
        ("RECOVERY_PROTOCOL.md", "v2.4.0-draft"),
        ("WAL_SPEC.md", "v2.4.0-draft"),
        ("ACJP_SPEC.md", "v2.4.0-draft"),
        ("HASH_PREIMAGES.md", "v2.4.0-draft"),
        ("TEST_MATRIX.md", "v2.4.0-draft"),
    ];

    assert_eq!(
        required_docs.len(),
        11,
        "devem existir exatamente 11 documentos obrigatórios"
    );

    for (filename, expected_version) in required_docs {
        let path = docs_dir.join(filename);
        assert!(
            path.is_file(),
            "documento obrigatório ausente: {}",
            path.display()
        );
        let content = read_text(&path);
        assert!(
            content.trim().len() >= 200,
            "documento obrigatório {} está vazio ou incompleto",
            filename
        );
        let first_line = content.lines().next().unwrap_or("");
        assert!(
            first_line.starts_with("# ") && first_line.contains(expected_version),
            "cabeçalho normativo de {} deve conter '{}', encontrado: '{}'",
            filename,
            expected_version,
            first_line
        );
    }

    // Verificação específica de resolução dos 7 P0s e 18 P1s em SPECIFICATION.md
    let spec = read_text(&docs_dir.join("SPECIFICATION.md"));
    for idx in 1..=7 {
        let id = format!("P0-{idx:02}");
        assert!(
            spec.contains(&id),
            "SPECIFICATION.md deve documentar resolução de {id}"
        );
    }
    for idx in 1..=18 {
        let id = format!("P1-{idx:02}");
        assert!(
            spec.contains(&id),
            "SPECIFICATION.md deve documentar resolução de {id}"
        );
    }

    // Verificação de termos obrigatórios nos protocolos e especificações
    assert!(read_text(&docs_dir.join("COMMIT_PROTOCOL.md")).contains("exclusive_write_lock"));
    assert!(read_text(&docs_dir.join("RECOVERY_PROTOCOL.md")).contains("TrustedAnchorCursor"));
    assert!(read_text(&docs_dir.join("RECOVERY_PROTOCOL.md")).contains("1..=N"));
    let wal_spec = read_text(&docs_dir.join("WAL_SPEC.md"));
    for token in [
        "wal_seq",
        "prev_frame_tag",
        "used_release_ids",
        "CannotReleaseCommittedTx",
    ] {
        assert!(
            wal_spec.contains(token),
            "WAL_SPEC.md deve especificar '{token}'"
        );
    }
    assert!(read_text(&docs_dir.join("HASH_PREIMAGES.md")).contains("POST_FREEZE_VECTOR_PENDING"));
}

#[test]
fn t012_honest_epistemic_gate_verdicts_present() {
    let required_verdicts = [
        "NOT_FROZEN",
        "NOT_IMPLEMENTED",
        "POST_FREEZE_VECTOR_PENDING",
        "RATTLE / AnTT NOT_RUN",
        "M1-B / M5: CLOSED",
        "EMPIRICAL AGI: NOT_DEMONSTRATED",
        "Portão 8.3: PENDING_INDEPENDENT_REPRODUCTION",
    ];

    for rel in [
        "README.md",
        "docs/SPECIFICATION.md",
        "docs/ARCHITECTURE.md",
        "docs/TEST_MATRIX.md",
    ] {
        let content = read_text(&workspace_root().join(rel));
        for verdict in required_verdicts {
            assert!(
                content.contains(verdict),
                "{rel} deve preservar explicitamente o veredito epistêmico honesto '{verdict}'"
            );
        }
    }
}

#[test]
fn t011_test_matrix_covers_t001_to_t164_continuously_without_gaps() {
    let matrix = read_text(&workspace_root().join("docs/TEST_MATRIX.md"));
    let valid_crates: BTreeSet<&str> = [
        "m1a-types",
        "m1a-crypto",
        "m0-root-policy",
        "m1a-projection",
        "m1a-validation",
        "m1a-store",
        "m1a-tx",
        "m1a-checkpoint",
        "m1a-log",
    ]
    .into_iter()
    .collect();

    let mut found_ids: BTreeSet<u32> = BTreeSet::new();

    for line in matrix.lines() {
        let trimmed = line.trim();
        if !trimmed.starts_with("| `T-") || trimmed.starts_with("| `T-CRASH-") {
            continue;
        }
        let cols: Vec<&str> = trimmed
            .trim_matches('|')
            .split('|')
            .map(str::trim)
            .collect();
        assert!(
            cols.len() >= 5,
            "linha malformada em TEST_MATRIX.md (esperadas >= 5 colunas): {trimmed}"
        );

        let raw_id = cols[0].trim_matches('`');
        let num_str = raw_id
            .strip_prefix("T-")
            .unwrap_or_else(|| panic!("ID inválido em TEST_MATRIX.md: {raw_id}"));
        assert_eq!(
            num_str.len(),
            3,
            "ID em TEST_MATRIX.md deve ter 3 dígitos (T-001..T-164): {raw_id}"
        );
        let num: u32 = num_str
            .parse()
            .unwrap_or_else(|_| panic!("ID numérico inválido em TEST_MATRIX.md: {raw_id}"));

        assert!(
            found_ids.insert(num),
            "ID duplicado em TEST_MATRIX.md: {raw_id}"
        );

        let invariant = cols[1].trim_matches('`');
        assert!(
            invariant.starts_with("ARC-")
                || invariant.starts_with("M1A-I")
                || invariant.starts_with("M0-I")
                || invariant.starts_with("WAL-I")
                || invariant.starts_with("TX-I"),
            "invariante inválido para {raw_id}: '{invariant}'"
        );

        let target_crate = cols[2].trim_matches('`');
        assert!(
            valid_crates.contains(target_crate),
            "crate alvo inválido para {raw_id}: '{target_crate}'"
        );

        let failure_criterion = cols[3];
        assert!(
            failure_criterion.len() >= 10,
            "critério de falha ausente ou curto demais para {raw_id}"
        );
    }

    let expected: BTreeSet<u32> = (1..=164).collect();
    let missing: Vec<String> = expected
        .difference(&found_ids)
        .map(|n| format!("T-{n:03}"))
        .collect();
    let unexpected: Vec<String> = found_ids
        .difference(&expected)
        .map(|n| format!("T-{n:03}"))
        .collect();

    assert!(
        missing.is_empty(),
        "lacunas detectadas em TEST_MATRIX.md (T-001..T-164): {missing:?}"
    );
    assert!(
        unexpected.is_empty(),
        "IDs fora do intervalo T-001..T-164 em TEST_MATRIX.md: {unexpected:?}"
    );
    assert_eq!(found_ids.len(), 164);
}

#[test]
fn t013_t014_t018_to_t024_closed_acyclic_nine_crate_dag() {
    let ws_root = workspace_root();
    let ws_toml = read_text(&ws_root.join("Cargo.toml"));
    let declared_members: BTreeSet<String> = parse_toml_string_array(&ws_toml, "members")
        .into_iter()
        .collect();

    let expected_dag: BTreeMap<&str, BTreeSet<&str>> = BTreeMap::from([
        ("m1a-types", BTreeSet::new()),
        ("m1a-crypto", BTreeSet::from(["m1a-types"])),
        (
            "m0-root-policy",
            BTreeSet::from(["m1a-types", "m1a-crypto"]),
        ),
        (
            "m1a-projection",
            BTreeSet::from(["m1a-types", "m1a-crypto"]),
        ),
        (
            "m1a-validation",
            BTreeSet::from([
                "m1a-types",
                "m1a-crypto",
                "m0-root-policy",
                "m1a-projection",
            ]),
        ),
        ("m1a-store", BTreeSet::from(["m1a-types", "m1a-crypto"])),
        (
            "m1a-tx",
            BTreeSet::from(["m1a-types", "m1a-crypto", "m1a-store"]),
        ),
        (
            "m1a-checkpoint",
            BTreeSet::from(["m1a-types", "m1a-crypto", "m1a-projection", "m1a-store"]),
        ),
        (
            "m1a-log",
            BTreeSet::from([
                "m1a-types",
                "m1a-crypto",
                "m0-root-policy",
                "m1a-projection",
                "m1a-validation",
                "m1a-store",
                "m1a-tx",
                "m1a-checkpoint",
            ]),
        ),
    ]);

    assert_eq!(
        expected_dag.len(),
        9,
        "o DAG fechado deve conter exatamente 9 crates"
    );

    let expected_members: BTreeSet<String> = expected_dag
        .keys()
        .map(|name| format!("crates/{name}"))
        .collect();

    assert_eq!(
        declared_members, expected_members,
        "rattle-agi-m1a/Cargo.toml deve declarar exatamente os 9 crates do DAG fechado"
    );

    // Lê as arestas reais dos 9 manifestos individuais e verifica fechamento/ausência de arestas reversas
    let mut actual_edges: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let all_crate_names: BTreeSet<String> = expected_dag.keys().map(|s| (*s).to_string()).collect();

    for (crate_name, allowed_deps) in &expected_dag {
        let crate_toml_path = ws_root.join("crates").join(crate_name).join("Cargo.toml");
        let crate_toml = read_text(&crate_toml_path);
        let deps = parse_cargo_dependencies(&crate_toml);

        // Verifica que todas as dependências internas pertencem estritamente às arestas permitidas
        let internal_deps: BTreeSet<String> = deps
            .iter()
            .filter(|dep| all_crate_names.contains(*dep))
            .cloned()
            .collect();
        let allowed_owned: BTreeSet<String> =
            allowed_deps.iter().map(|s| (*s).to_string()).collect();

        assert_eq!(
            internal_deps, allowed_owned,
            "violação de DAG (ARC-01..ARC-09) em {crate_name}/Cargo.toml: esperado {allowed_owned:?}, encontrado {internal_deps:?}"
        );

        actual_edges.insert((*crate_name).to_string(), internal_deps);
    }

    // Ordenação topológica de Kahn para provar mecanicamente que o grafo é acíclico (ARC-01)
    let mut in_degree: BTreeMap<String, usize> = BTreeMap::new();
    let mut dependents: BTreeMap<String, Vec<String>> = BTreeMap::new();

    for (node, deps) in &actual_edges {
        in_degree.insert(node.clone(), deps.len());
        for dep in deps {
            dependents
                .entry(dep.clone())
                .or_default()
                .push(node.clone());
        }
    }

    let mut queue: VecDeque<String> = in_degree
        .iter()
        .filter_map(|(node, &deg)| if deg == 0 { Some(node.clone()) } else { None })
        .collect();
    let mut visited = 0usize;

    while let Some(node) = queue.pop_front() {
        visited += 1;
        if let Some(children) = dependents.get(&node) {
            for child in children {
                let deg = in_degree.get_mut(child).expect("nó conhecido");
                *deg -= 1;
                if *deg == 0 {
                    queue.push_back(child.clone());
                }
            }
        }
    }

    assert_eq!(
        visited, 9,
        "ciclo detectado no DAG dos 9 crates (visitados {visited}/9)"
    );
}

#[test]
fn t015_root_workspace_excludes_rattle_agi_m1a() {
    let root_cargo = read_text(&repo_root().join("Cargo.toml"));
    let excludes = parse_toml_string_array(&root_cargo, "exclude");
    assert!(
        excludes.iter().any(|entry| entry == "rattle-agi-m1a"),
        "Cargo.toml raiz deve listar \"rattle-agi-m1a\" em workspace.exclude (ARC-02)"
    );
}

#[test]
fn t016_t017_projection_has_zero_io_dependencies_and_is_no_std() {
    let proj_dir = workspace_root().join("crates/m1a-projection");
    let proj_toml = read_text(&proj_dir.join("Cargo.toml"));
    let deps = parse_cargo_dependencies(&proj_toml);

    // Somente m1a-types e m1a-crypto são permitidos (zero crates de I/O)
    let allowed: BTreeSet<String> = ["m1a-types", "m1a-crypto"]
        .into_iter()
        .map(String::from)
        .collect();
    assert_eq!(
        deps, allowed,
        "m1a-projection/Cargo.toml deve possuir exclusivamente dependências puras {allowed:?} (ARC-03), encontrado {deps:?}"
    );

    let lib_rs = read_text(&proj_dir.join("src/lib.rs"));
    assert!(
        lib_rs.contains("#![no_std]"),
        "m1a-projection/src/lib.rs deve declarar #![no_std] para garantir pureza zero-I/O (ARC-03)"
    );

    let forbidden_io_tokens = [
        "std::fs",
        "std::net",
        "std::process",
        "std::io",
        "SystemTime",
        "Instant::now",
        "TcpStream",
        "UdpSocket",
        "File::open",
        "File::create",
    ];
    for token in forbidden_io_tokens {
        assert!(
            !lib_rs.contains(token),
            "m1a-projection/src/lib.rs viola ARC-03 ao referenciar '{token}'"
        );
    }
}

#[test]
fn phase0_1_crate_interfaces_declare_not_implemented_honestly() {
    assert_eq!(m1a_types::CONTRACT_VERSION, "v2.4.0-draft");
    assert_eq!(m1a_types::SCHEMA_VERSION, "m1a.v2.4");
    assert_eq!(m1a_types::PHASE_STATUS, "NOT_IMPLEMENTED");
    assert_eq!(m1a_crypto::PHASE_STATUS, "NOT_IMPLEMENTED");
    assert_eq!(m1a_crypto::VECTOR_STATUS, "POST_FREEZE_VECTOR_PENDING");
    assert_eq!(m0_root_policy::PHASE_STATUS, "NOT_IMPLEMENTED");
    assert_eq!(m1a_projection::PHASE_STATUS, "NOT_IMPLEMENTED");
    assert_eq!(m1a_validation::PHASE_STATUS, "NOT_IMPLEMENTED");
    assert_eq!(m1a_store::PHASE_STATUS, "NOT_IMPLEMENTED");
    assert_eq!(m1a_tx::PHASE_STATUS, "NOT_IMPLEMENTED");
    assert_eq!(m1a_checkpoint::PHASE_STATUS, "NOT_IMPLEMENTED");
    assert_eq!(m1a_log::PHASE_STATUS, "NOT_IMPLEMENTED");
}

#[test]
fn p0_10_to_p0_16_and_p1_19_to_p1_25_v1_3_draft_closures_present() {
    let docs_dir = workspace_root().join("docs");
    let spec = read_text(&docs_dir.join("SPECIFICATION.md"));
    let commit = read_text(&docs_dir.join("COMMIT_PROTOCOL.md"));
    let recovery = read_text(&docs_dir.join("RECOVERY_PROTOCOL.md"));
    let invariants = read_text(&docs_dir.join("INVARIANTS.md"));
    let trust = read_text(&docs_dir.join("TRUST_BOUNDARIES.md"));
    let threat = read_text(&docs_dir.join("THREAT_MODEL.md"));
    let preimages = read_text(&docs_dir.join("HASH_PREIMAGES.md"));
    let matrix = read_text(&docs_dir.join("TEST_MATRIX.md"));

    // P0-10..P0-16 e P1-19..P1-25 obrigatórios em SPECIFICATION.md
    for idx in 10..=16 {
        let id = format!("P0-{idx}");
        assert!(
            spec.contains(&id),
            "SPECIFICATION.md deve conter fechamento normativo {id} (v1.3-draft)"
        );
    }
    for idx in 19..=25 {
        let id = format!("P1-{idx}");
        assert!(
            spec.contains(&id),
            "SPECIFICATION.md deve conter requisito normativo {id} (v1.3-draft)"
        );
    }

    // P0-11: 6 dimensões de independência de quórum autenticadas via M0
    let six_dimensions = [
        "identidade",
        "organização",
        "operador administrativo",
        "infraestrutura",
        "autoridade de emissão de chave",
        "domínio de controle",
    ];
    for (doc_name, content) in [
        ("SPECIFICATION.md", &spec),
        ("INVARIANTS.md", &invariants),
        ("RECOVERY_PROTOCOL.md", &recovery),
        ("TRUST_BOUNDARIES.md", &trust),
    ] {
        for dim in six_dimensions {
            assert!(
                content.contains(dim),
                "{doc_name} deve especificar a dimensão M0 obrigatória '{dim}' (P0-11)"
            );
        }
    }

    // P0-12: revogação via anchor_authority_epoch em M0 histórico, nunca sig.timestamp
    for (doc_name, content) in [
        ("SPECIFICATION.md", &spec),
        ("TRUST_BOUNDARIES.md", &trust),
        ("THREAT_MODEL.md", &threat),
        ("INVARIANTS.md", &invariants),
        ("RECOVERY_PROTOCOL.md", &recovery),
        ("HASH_PREIMAGES.md", &preimages),
    ] {
        assert!(
            content.contains("anchor_authority_epoch"),
            "{doc_name} deve especificar 'anchor_authority_epoch' (P0-12)"
        );
        assert!(
            content.contains("sig.timestamp"),
            "{doc_name} deve proibir explicitamente 'sig.timestamp' autodeclarado (P0-12)"
        );
    }

    // P0-13: não-equivocação de witnesses e resolução determinística de fork no mesmo seq
    for (doc_name, content) in [
        ("SPECIFICATION.md", &spec),
        ("THREAT_MODEL.md", &threat),
        ("COMMIT_PROTOCOL.md", &commit),
        ("RECOVERY_PROTOCOL.md", &recovery),
    ] {
        for token in ["WitnessEquivocation", "ForkDetected"] {
            assert!(
                content.contains(token),
                "{doc_name} deve especificar '{token}' (P0-13)"
            );
        }
    }

    // P0-14: ponto de linearização único + anchor_history.log pós-linearização + ambos estados pré-fsync(dir)
    for (doc_name, content) in [
        ("SPECIFICATION.md", &spec),
        ("COMMIT_PROTOCOL.md", &commit),
        ("RECOVERY_PROTOCOL.md", &recovery),
    ] {
        assert!(
            content
                .contains("write temp -> fsync(temp) -> rename(temp, commit.anchor) -> fsync(dir)"),
            "{doc_name} deve definir o ponto de linearização único em commit.anchor (P0-14)"
        );
        assert!(
            content.contains("anchor_history.log"),
            "{doc_name} deve tratar anchor_history.log como materialização pós-linearização (P0-14)"
        );
        assert!(
            content.contains("Estado A") && content.contains("Estado B"),
            "{doc_name} deve cobrir ambos os estados pós-crash pré-fsync(dir) (Estado A e Estado B, P0-14)"
        );
    }

    // P0-15: proibição de promoção implícita de órfãos em events.log e distinção de cursores
    for (doc_name, content) in [
        ("SPECIFICATION.md", &spec),
        ("COMMIT_PROTOCOL.md", &commit),
        ("RECOVERY_PROTOCOL.md", &recovery),
    ] {
        for token in [
            "events.log",
            "EVENT_SYNCED",
            "last_committed_seq",
            "last_valid_frame_seq",
        ] {
            assert!(
                content.contains(token),
                "{doc_name} deve especificar '{token}' (P0-15)"
            );
        }
    }
    // Anti-regressão P0-14/P0-15 em TEST_MATRIX.md: nenhum resíduo de anchor.json/entries.log ou WAL Commit como ponto de linearização
    assert!(
        !matrix.contains("anchor.json") && !matrix.contains("entries.log"),
        "TEST_MATRIX.md deve referenciar exclusivamente commit.anchor e events.log (P0-14/P0-15)"
    );
}

#[test]
fn p0_10_status_discipline_forbids_verified_on_not_run_items() {
    let ws_root = workspace_root();
    let required_statuses = [
        "SPECIFICATION_REVIEWED",
        "VERIFIED",
        "INDEPENDENTLY_REPRODUCED",
    ];
    let tracked_not_run_items = ["P0-2", "P0-3", "Portão 7", "P0-CRYPTO-01"];

    for rel in [
        "README.md",
        "docs/SPECIFICATION.md",
        "docs/ARCHITECTURE.md",
        "docs/TEST_MATRIX.md",
    ] {
        let content = read_text(&ws_root.join(rel));
        assert!(
            content.contains("M1-A HOMOLOGATION MASTER MATRIX v1.3-draft"),
            "{rel} deve referenciar explicitamente 'M1-A HOMOLOGATION MASTER MATRIX v1.3-draft' (P0-10)"
        );
        for status in required_statuses {
            assert!(
                content.contains(status),
                "{rel} deve separar explicitamente o rótulo de status '{status}' (P0-10)"
            );
        }

        // Verifica que cada item crítico aparece como NOT_RUN + SPECIFICATION_REVIEWED e NUNCA VERIFIED
        for item in tracked_not_run_items {
            let matching_rows: Vec<&str> = content
                .lines()
                .filter(|line| {
                    let trimmed = line.trim();
                    if !trimmed.starts_with('|') {
                        return false;
                    }
                    let first_col = trimmed
                        .trim_matches('|')
                        .split('|')
                        .next()
                        .unwrap_or("")
                        .trim();
                    first_col == format!("`{item}`") || first_col.starts_with(&format!("`{item}` "))
                })
                .collect();
            assert!(
                !matching_rows.is_empty(),
                "{rel} deve listar explicitamente '{item}' na tabela de disciplina de status (P0-10)"
            );
            for row in matching_rows {
                let cols: Vec<&str> = row
                    .trim()
                    .trim_matches('|')
                    .split('|')
                    .map(|c| c.trim().trim_matches('`'))
                    .collect();
                assert!(
                    cols.contains(&"NOT_RUN"),
                    "{rel}: item '{item}' deve declarar Execution Status = NOT_RUN (linha: {row})"
                );
                assert!(
                    cols.contains(&"SPECIFICATION_REVIEWED"),
                    "{rel}: item '{item}' deve declarar status SPECIFICATION_REVIEWED (linha: {row})"
                );
                assert!(
                    !cols.contains(&"VERIFIED"),
                    "violação P0-10 em {rel}: item '{item}' com NOT_RUN jamais pode ser marcado VERIFIED (linha: {row})"
                );
            }
        }
    }

    // Varredura global em README.md e todos os docs/*.md: nenhuma linha de tabela com NOT_RUN pode ter célula de status == VERIFIED
    let mut all_md_files = vec![ws_root.join("README.md")];
    for entry in fs::read_dir(ws_root.join("docs")).expect("docs/ deve existir") {
        let path = entry.expect("entrada válida").path();
        if path.extension().and_then(|e| e.to_str()) == Some("md") {
            all_md_files.push(path);
        }
    }
    for path in all_md_files {
        let content = read_text(&path);
        for line in content.lines() {
            let trimmed = line.trim();
            if !trimmed.starts_with('|') || !trimmed.contains("NOT_RUN") {
                continue;
            }
            let cols: Vec<&str> = trimmed
                .trim_matches('|')
                .split('|')
                .map(|c| c.trim().trim_matches('`'))
                .collect();
            assert!(
                !cols.contains(&"VERIFIED"),
                "violação P0-10 em {}: linha NOT_RUN marcada como VERIFIED: {trimmed}",
                path.display()
            );
        }
    }
}

#[test]
fn p0_16_nine_column_matrix_and_t_crash_01_to_09_integrated() {
    let docs_dir = workspace_root().join("docs");
    let expected_header = "| Invariante | Evento | Pré-condição | Transição | Pós-condição | Teste+ | Teste- | Falha | Recovery |";

    for filename in ["INVARIANTS.md", "TEST_MATRIX.md"] {
        let content = read_text(&docs_dir.join(filename));
        assert!(
            content.contains(expected_header),
            "{filename} deve conter a matriz completa de 9 colunas '{expected_header}' (P0-16)"
        );

        let mut in_matrix = false;
        let mut row_count = 0usize;
        for line in content.lines() {
            let trimmed = line.trim();
            if trimmed == expected_header {
                in_matrix = true;
                continue;
            }
            if in_matrix {
                if !trimmed.starts_with('|') {
                    break;
                }
                if trimmed.starts_with("| ---") {
                    continue;
                }
                let cols: Vec<&str> = trimmed
                    .trim_matches('|')
                    .split('|')
                    .map(str::trim)
                    .collect();
                assert_eq!(
                    cols.len(),
                    9,
                    "linha da matriz P0-16 em {filename} deve ter exatamente 9 colunas: {trimmed}"
                );
                assert!(
                    cols.iter().all(|c| !c.is_empty()),
                    "linha da matriz P0-16 em {filename} possui coluna vazia: {trimmed}"
                );
                row_count += 1;
            }
        }
        assert!(
            row_count >= 8,
            "matriz de 9 colunas em {filename} deve conter cobertura substancial (>= 8 linhas, encontrado {row_count})"
        );
    }

    // Verificação contínua de T-CRASH-01 a T-CRASH-09 em TEST_MATRIX.md
    let matrix = read_text(&docs_dir.join("TEST_MATRIX.md"));
    let mut found_crash_ids: BTreeSet<u32> = BTreeSet::new();

    for line in matrix.lines() {
        let trimmed = line.trim();
        if !trimmed.starts_with("| `T-CRASH-") {
            continue;
        }
        let cols: Vec<&str> = trimmed
            .trim_matches('|')
            .split('|')
            .map(str::trim)
            .collect();
        assert!(
            cols.len() >= 6,
            "linha T-CRASH malformada em TEST_MATRIX.md: {trimmed}"
        );
        let raw_id = cols[0].trim_matches('`');
        let num_str = raw_id
            .strip_prefix("T-CRASH-")
            .unwrap_or_else(|| panic!("ID T-CRASH inválido: {raw_id}"));
        assert_eq!(
            num_str.len(),
            2,
            "ID T-CRASH deve ter 2 dígitos (T-CRASH-01..09): {raw_id}"
        );
        let num: u32 = num_str
            .parse()
            .unwrap_or_else(|_| panic!("ID numérico T-CRASH inválido: {raw_id}"));
        assert!(
            found_crash_ids.insert(num),
            "ID T-CRASH duplicado em TEST_MATRIX.md: {raw_id}"
        );
        assert!(
            cols[1].contains("`T-"),
            "{raw_id} deve vincular-se explicitamente ao inventário T-001..T-164"
        );
        assert!(
            cols[5].contains("NOT_RUN") && !cols[5].contains("VERIFIED"),
            "{raw_id} deve preservar disciplina P0-10 (NOT_RUN / SPECIFICATION_REVIEWED, nunca VERIFIED)"
        );
    }

    let expected_crash: BTreeSet<u32> = (1..=9).collect();
    assert_eq!(
        found_crash_ids, expected_crash,
        "TEST_MATRIX.md deve integrar exatamente T-CRASH-01 a T-CRASH-09 sem lacunas"
    );
}

#[test]
fn p1_19_all_pre_freeze_artifacts_preserve_draft_suffix_and_never_declare_frozen() {
    let ws_root = workspace_root();
    let mut files_to_check = vec![("README.md".to_string(), ws_root.join("README.md"))];
    for entry in fs::read_dir(ws_root.join("docs")).expect("docs/ deve existir") {
        let path = entry.expect("entrada válida").path();
        if path.extension().and_then(|e| e.to_str()) == Some("md") {
            let name = path
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("unknown")
                .to_string();
            files_to_check.push((format!("docs/{name}"), path));
        }
    }

    for (rel, path) in files_to_check {
        let content = read_text(&path);
        let first_line = content.lines().next().unwrap_or("");
        assert!(
            first_line.starts_with("# ") && first_line.contains("-draft"),
            "violação P1-19/P0-16: título de {rel} deve preservar sufixo '-draft', encontrado: '{first_line}'"
        );
        assert!(
            !content.contains("M1-A HOMOLOGATION MASTER MATRIX v1.0"),
            "violação P1-19: {rel} não pode referenciar versão pré-freeze sem '-draft' (usar v1.3-draft)"
        );
        assert!(
            !content.contains("**Status do Contrato:** `FROZEN`")
                && !content.contains("| `FROZEN` |"),
            "violação P1-19/P0-16: {rel} não pode declarar FROZEN em fase pré-freeze"
        );
    }
}

#[test]
fn consolidated_invariants_sections_0_to_5_and_agi_i1_to_i8_contract() {
    let invariants = read_text(&workspace_root().join("docs/INVARIANTS.md"));

    // 1. Presença e ordem crescente das Seções 0 a 5
    let required_sections = ["## 0. ", "## 1. ", "## 2. ", "## 3. ", "## 4. ", "## 5. "];
    let mut prev_pos: Option<usize> = None;
    for heading in required_sections {
        let pos = invariants
            .find(heading)
            .unwrap_or_else(|| panic!("INVARIANTS.md deve conter a seção obrigatória '{heading}'"));
        if let Some(prev) = prev_pos {
            assert!(
                pos > prev,
                "seção '{heading}' em INVARIANTS.md está fora de ordem"
            );
        }
        prev_pos = Some(pos);
    }

    // 2. Seção 0: Taxonomia de 5 estados e os 7 vereditos epistêmicos honestos
    let five_states = [
        "`OPEN`",
        "`SPECIFICATION_DRAFT`",
        "`SPECIFICATION_REVIEWED`",
        "`VERIFIED`",
        "`INDEPENDENTLY_REPRODUCED`",
    ];
    for state in five_states {
        assert!(
            invariants.contains(state),
            "INVARIANTS.md deve definir explicitamente o estado epistêmico {state}"
        );
    }
    let honest_verdicts = [
        "NOT_FROZEN",
        "NOT_IMPLEMENTED",
        "RATTLE / AnTT NOT_RUN",
        "POST_FREEZE_VECTOR_PENDING",
        "M1-B / M5: CLOSED",
        "EMPIRICAL AGI: NOT_DEMONSTRATED",
        "Portão 8.3: PENDING_INDEPENDENT_REPRODUCTION",
    ];
    for verdict in honest_verdicts {
        assert!(
            invariants.contains(verdict),
            "INVARIANTS.md deve preservar o veredito epistêmico honesto '{verdict}'"
        );
    }

    // 3. Presença integral de todos os invariantes AGI-I1..8, ARC-01..10, M1A-I1..8, M0-I1..9, WAL-I1..8, TX-I1..6
    for idx in 1..=8 {
        let id = format!("`AGI-I{idx}`");
        assert!(
            invariants.contains(&id),
            "INVARIANTS.md deve formalizar o invariante {id}"
        );
    }
    for idx in 1..=10 {
        let id = format!("`ARC-{idx:02}`");
        assert!(
            invariants.contains(&id),
            "INVARIANTS.md deve manter o invariante {id}"
        );
    }
    for idx in 1..=8 {
        let id = format!("`M1A-I{idx}`");
        assert!(
            invariants.contains(&id),
            "INVARIANTS.md deve manter o invariante {id}"
        );
    }
    for idx in 1..=9 {
        let id = format!("`M0-I{idx}`");
        assert!(
            invariants.contains(&id),
            "INVARIANTS.md deve manter o invariante {id}"
        );
    }
    for idx in 1..=8 {
        let id = format!("`WAL-I{idx}`");
        assert!(
            invariants.contains(&id),
            "INVARIANTS.md deve manter o invariante {id}"
        );
    }
    for idx in 1..=6 {
        let id = format!("`TX-I{idx}`");
        assert!(
            invariants.contains(&id),
            "INVARIANTS.md deve manter o invariante {id}"
        );
    }

    // 4. Requisitos normativos obrigatórios de AGI-I1..AGI-I8 (F0-F6 -> AGIValidationGate)
    let required_agi_identifiers = [
        "F0–F6",
        "AGIValidationGate",
        "candidate_generator",
        "independent_evaluator",
        "promotion_governor",
        "operational_executor",
        "operational_authority_granted == false",
        "ForecastRecord",
    ];
    for token in required_agi_identifiers {
        assert!(
            invariants.contains(token),
            "INVARIANTS.md deve especificar '{token}' nos invariantes AGI-I1..AGI-I8"
        );
    }
    let invariants_lower = invariants.to_lowercase();
    let required_agi_prose = [
        "autoaprovação",
        "baseline congelado",
        "rollback atômico",
        "invalidação transitiva",
        "oráculo diferencial",
    ];
    for token in required_agi_prose {
        assert!(
            invariants_lower.contains(token),
            "INVARIANTS.md deve especificar '{token}' nos invariantes AGI-I1..AGI-I8"
        );
    }

    // 5. Cobertura de AGI-I1..AGI-I8 na matriz de 9 colunas (P0-16)
    let expected_header = "| Invariante | Evento | Pré-condição | Transição | Pós-condição | Teste+ | Teste- | Falha | Recovery |";
    let mut in_matrix = false;
    let mut matrix_invariants: BTreeSet<String> = BTreeSet::new();
    for line in invariants.lines() {
        let trimmed = line.trim();
        if trimmed == expected_header {
            in_matrix = true;
            continue;
        }
        if in_matrix {
            if !trimmed.starts_with('|') {
                break;
            }
            if trimmed.starts_with("| ---") {
                continue;
            }
            let first_col = trimmed
                .trim_matches('|')
                .split('|')
                .next()
                .unwrap_or("")
                .trim()
                .trim_matches('`')
                .to_string();
            matrix_invariants.insert(first_col);
        }
    }
    for idx in 1..=8 {
        let id = format!("AGI-I{idx}");
        assert!(
            matrix_invariants.contains(&id),
            "matriz de 9 colunas (P0-16) em INVARIANTS.md deve cobrir '{id}'"
        );
    }

    // 6. Seção 5: Escopo formal (hipóteses criptográficas externas vs formal/lean e formal/antt) e critério de saída
    let formal_and_exit_tokens = [
        "SHA-256",
        "resistência a colisões",
        "infalsificabilidade",
        "formal/lean",
        "formal/antt",
        "Critério de Saída",
        "Portão 8.3: PENDING_INDEPENDENT_REPRODUCTION",
    ];
    for token in formal_and_exit_tokens {
        assert!(
            invariants.to_lowercase().contains(&token.to_lowercase()),
            "Seção 5 de INVARIANTS.md deve cobrir explicitamente '{token}'"
        );
    }
}
