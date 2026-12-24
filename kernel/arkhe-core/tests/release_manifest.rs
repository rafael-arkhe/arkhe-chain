use arkhe_core::{
    canonical::{decode_canonical, Cbor},
    release::{Artifact, ReleaseError, ReleaseManifest},
    release_index::{
        CrossRepoManifestRef, CrossRepoReleaseIndex, InterfaceFamily, ReleaseIndexError,
        ResolvedRepoManifest, CROSS_REPO_RELEASE_INDEX_VERSION, REQUIRED_INTERFACE_FAMILIES,
    },
    CanonicalEncode, Digest32,
};
use serde_json::Value;

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}
fn unhex(text: &str) -> Vec<u8> {
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
        .collect()
}
fn vectors() -> Vec<Value> {
    let document: Value =
        serde_json::from_str(include_str!("../../../tests/release_manifest_vectors.json")).unwrap();
    document["vectors"].as_array().unwrap().clone()
}
fn parse(input: &Value) -> Result<ReleaseManifest, String> {
    let manifest: ReleaseManifest =
        serde_json::from_value(input.clone()).map_err(|e| e.to_string())?;
    manifest.validate().map_err(|e| e.to_string())?;
    Ok(manifest)
}
fn e02() -> ReleaseManifest {
    parse(&vectors()[0]["input"]).unwrap()
}

#[test]
fn independent_python_vectors() {
    let rows = vectors();
    assert_eq!(rows.len(), 23);
    for row in rows {
        assert_eq!(row["domain_hex"], hex(ReleaseManifest::DOMAIN_OBJECT));
        let id = row["id"].as_str().unwrap();
        match (
            row["component"].as_str().unwrap(),
            row["expected"].as_str().unwrap(),
        ) {
            ("ReleaseManifest", "ACCEPT") => {
                let manifest = parse(&row["input"]).unwrap();
                let bytes = manifest.canonical_bytes();
                assert_eq!(
                    hex(&bytes),
                    row["expected_output"]["canonical_cbor_hex"],
                    "{id}"
                );
                let digest = manifest.object_digest();
                assert_eq!(
                    digest.to_hex(),
                    row["expected_output"]["object_digest_hex"],
                    "{id}"
                );
                assert_eq!(
                    ReleaseManifest::verify_bytes(&bytes, digest).unwrap(),
                    manifest
                );
            }
            ("ReleaseManifest", "REJECT") => {
                assert!(parse(&row["input"]).is_err(), "accepted {id}");
            }
            ("ReleaseManifestBytes", "REJECT") => {
                let bytes = unhex(row["input_cbor_hex"].as_str().unwrap());
                let result = match row.get("expected_digest_hex") {
                    Some(d) => ReleaseManifest::verify_bytes(
                        &bytes,
                        Digest32(unhex(d.as_str().unwrap()).try_into().unwrap()),
                    ),
                    None => ReleaseManifest::from_canonical_bytes(&bytes),
                };
                assert!(result.is_err(), "accepted {id}");
            }
            other => panic!("unknown vector kind {other:?}"),
        }
    }
}

#[test]
fn every_single_byte_alteration_is_rejected() {
    let manifest = e02();
    let bytes = manifest.canonical_bytes();
    let expected = manifest.object_digest();
    for position in 0..bytes.len() {
        for mask in [0x01u8, 0x80] {
            let mut altered = bytes.clone();
            altered[position] ^= mask;
            assert!(
                ReleaseManifest::verify_bytes(&altered, expected).is_err(),
                "accepted alteration at byte {position} mask {mask:#x}"
            );
        }
    }
}

#[test]
fn decoded_value_has_exactly_one_byte_form() {
    for row in vectors().iter().filter(|r| r["expected"] == "ACCEPT") {
        let bytes = parse(&row["input"]).unwrap().canonical_bytes();
        let value = decode_canonical(&bytes).unwrap();
        assert_eq!(value.encode(), bytes);
        let decoded = ReleaseManifest::from_canonical_bytes(&bytes).unwrap();
        assert_eq!(decoded.canonical_bytes(), bytes);
    }
}

#[test]
fn every_field_is_digest_bound() {
    let base = e02();
    let mut variants = vec![];
    let mut m = base.clone();
    m.release_id.push('x');
    variants.push(m);
    let mut m = base.clone();
    m.prev_release_digest = Some(Digest32([0; 32]));
    variants.push(m);
    let mut m = base.clone();
    m.git.tag = None;
    variants.push(m);
    let mut m = base.clone();
    m.hashtree.as_mut().unwrap().decrypt_key = None;
    variants.push(m);
    let mut m = base.clone();
    m.artifacts[1].size += 1;
    variants.push(m);
    let mut m = base.clone();
    m.artifacts[2].blake3.0[31] ^= 1;
    variants.push(m);
    let mut m = base.clone();
    m.policy_digest.0[0] ^= 1;
    variants.push(m);
    for variant in variants {
        assert_ne!(variant.object_digest(), base.object_digest());
    }
}

#[test]
fn strict_decoder_rejects_out_of_subset_items() {
    for bytes in [
        &[0x20][..],                                             // negative integer
        &[0xf9, 0x3c, 0x00],                                     // half float
        &[0xc0, 0x60],                                           // tag
        &[0x9f, 0xff],                                           // indefinite array
        &[0x62, 0xff, 0xfe],                                     // invalid UTF-8
        &[0xa1, 0x01, 0x01],                                     // non-text key
        &[0x5b, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff], // huge length
    ] {
        assert!(decode_canonical(bytes).is_err(), "{bytes:02x?}");
    }
    assert_eq!(decode_canonical(&[0xf6]).unwrap(), Cbor::Null);
    assert!(matches!(
        ReleaseManifest::from_canonical_bytes(&[0xa0]),
        Err(ReleaseError::Schema(_))
    ));
}

#[test]
fn unified_six_family_artifacts_are_sha256_bound() {
    let mut manifest = e02();
    let template = manifest.artifacts[0].clone();
    let family_paths = [
        "api-http-grpc/api-http-grpc-contract.json",
        "cli/arkhe-cli",
        "desktop-mobile/Arkhe-0.2.0-x86_64.AppImage",
        "desktop-mobile/arkhe_0.2.0_amd64.deb",
        "docker-compose/compose.yaml",
        "mcp-sdks/arkhe_sdk.py",
        "web-ui/arkhe-web-ui-0.2.0.tar.gz",
    ];
    manifest.artifacts = family_paths
        .iter()
        .enumerate()
        .map(|(idx, path)| {
            let mut item = template.clone();
            item.path = (*path).to_string();
            item.sha256.0[0] = (idx as u8).wrapping_add(1);
            item
        })
        .collect();
    manifest.validate().unwrap();
    let bytes = manifest.canonical_bytes();
    let digest = manifest.object_digest();
    assert_eq!(
        ReleaseManifest::verify_bytes(&bytes, digest).unwrap(),
        manifest
    );

    let mut tampered = manifest.clone();
    tampered.artifacts[3].sha256.0[31] ^= 0xff;
    assert_ne!(tampered.object_digest(), digest);
}

fn repo_manifest(release_id: &str, artifact_paths: &[&str], seed: u8) -> ReleaseManifest {
    let mut manifest = e02();
    manifest.release_id = release_id.to_owned();
    manifest.git.tag = Some(release_id.to_owned());
    manifest.artifacts = artifact_paths
        .iter()
        .enumerate()
        .map(|(idx, path)| Artifact {
            path: (*path).to_owned(),
            size: 1024 + idx as u64,
            blake3: Digest32::blake3(b"AKG:TEST:ART:B3\0", &[seed, idx as u8]),
            sha256: Digest32::blake3(b"AKG:TEST:ART:SHA\0", &[seed, idx as u8]),
        })
        .collect();
    manifest.validate().unwrap();
    manifest
}

struct CrossRepoFixture {
    index: CrossRepoReleaseIndex,
    arkhe_cbor: Vec<u8>,
    arkhe_sig: Digest32,
    chain_cbor: Vec<u8>,
    chain_sig: Digest32,
    quadratic_cbor: Vec<u8>,
    quadratic_sig: Digest32,
}

impl CrossRepoFixture {
    fn build() -> Self {
        let arkhe = repo_manifest(
            "arkhe@0.2.3",
            &[
                "dist/Arkhe_0.2.3_universal.apk",
                "dist/Arkhe_0.2.3_x64_en-US.msi",
            ],
            1,
        );
        let chain = repo_manifest(
            "arkhe-chain@0.2.3",
            &["windows/Arkhe.exe", "windows/arkhe-cli.exe"],
            2,
        );
        let quadratic = repo_manifest(
            "quadratic-agi@0.2.3",
            &["dist/agi_core-0.2.3-py3-none-any.whl"],
            3,
        );

        let arkhe_sig = Digest32::blake3(b"AKG:RELEASE:SIG:v1\0", arkhe.object_digest().as_bytes());
        let chain_sig = Digest32::blake3(b"AKG:RELEASE:SIG:v1\0", chain.object_digest().as_bytes());
        let quadratic_sig = Digest32::blake3(
            b"AKG:RELEASE:SIG:v1\0",
            quadratic.object_digest().as_bytes(),
        );

        let index = CrossRepoReleaseIndex {
            version: CROSS_REPO_RELEASE_INDEX_VERSION,
            release_id: "arkhe-train@0.2.3".to_owned(),
            prev_index_digest: None,
            required_interface_families: REQUIRED_INTERFACE_FAMILIES.to_vec(),
            manifests: vec![
                CrossRepoManifestRef {
                    repo: "arkhe".to_owned(),
                    release_id: arkhe.release_id.clone(),
                    manifest_digest: arkhe.object_digest(),
                    signature_digest: arkhe_sig,
                    interface_families: vec![InterfaceFamily::Desktop, InterfaceFamily::Mobile],
                },
                CrossRepoManifestRef {
                    repo: "arkhe-chain".to_owned(),
                    release_id: chain.release_id.clone(),
                    manifest_digest: chain.object_digest(),
                    signature_digest: chain_sig,
                    interface_families: vec![InterfaceFamily::Cli, InterfaceFamily::Desktop],
                },
                CrossRepoManifestRef {
                    repo: "quadratic-agi".to_owned(),
                    release_id: quadratic.release_id.clone(),
                    manifest_digest: quadratic.object_digest(),
                    signature_digest: quadratic_sig,
                    interface_families: vec![InterfaceFamily::Sdk],
                },
            ],
            policy_digest: Digest32::blake3(b"AKG:POLICY:v1\0", b"cross-repo-release-v1"),
        };

        Self {
            index,
            arkhe_cbor: arkhe.canonical_bytes(),
            arkhe_sig,
            chain_cbor: chain.canonical_bytes(),
            chain_sig,
            quadratic_cbor: quadratic.canonical_bytes(),
            quadratic_sig,
        }
    }

    fn resolved(&self) -> [ResolvedRepoManifest<'_>; 3] {
        [
            ResolvedRepoManifest {
                repo: "arkhe",
                manifest_cbor: &self.arkhe_cbor,
                signature_digest: self.arkhe_sig,
            },
            ResolvedRepoManifest {
                repo: "arkhe-chain",
                manifest_cbor: &self.chain_cbor,
                signature_digest: self.chain_sig,
            },
            ResolvedRepoManifest {
                repo: "quadratic-agi",
                manifest_cbor: &self.quadratic_cbor,
                signature_digest: self.quadratic_sig,
            },
        ]
    }
}

#[test]
fn release_manifest_rejects_missing_interface_family() {
    let fixture = CrossRepoFixture::build();
    let resolved = fixture.resolved();

    // 1) Remover a família `mobile` das entradas declaradas deve falhar na validação e decodificação.
    let mut missing_mobile = fixture.index.clone();
    missing_mobile.manifests[0].interface_families = vec![InterfaceFamily::Desktop];
    assert_eq!(
        missing_mobile.validate(),
        Err(ReleaseIndexError::MissingInterfaceFamily(
            InterfaceFamily::Mobile
        ))
    );
    let missing_mobile_cbor = missing_mobile.canonical_bytes();
    assert_eq!(
        CrossRepoReleaseIndex::from_canonical_bytes(&missing_mobile_cbor),
        Err(ReleaseIndexError::MissingInterfaceFamily(
            InterfaceFamily::Mobile
        ))
    );

    // 2) Encolher `required_interface_families` no índice não confiável ainda deve falhar
    //    contra a política obrigatória em `verify_cross_repo`.
    let mut weakened = missing_mobile;
    weakened.required_interface_families = vec![
        InterfaceFamily::Cli,
        InterfaceFamily::Desktop,
        InterfaceFamily::Sdk,
    ];
    weakened.validate().unwrap();
    let weakened_cbor = weakened.canonical_bytes();
    let weakened_digest = weakened.object_digest();
    assert_eq!(
        CrossRepoReleaseIndex::verify_cross_repo(
            &weakened_cbor,
            weakened_digest,
            &resolved,
            &REQUIRED_INTERFACE_FAMILIES,
        ),
        Err(ReleaseIndexError::MissingInterfaceFamily(
            InterfaceFamily::Mobile
        ))
    );

    // 3) Remover `cli` ou `sdk` também deve ser rejeitado com a família exata ausente.
    let mut missing_cli = fixture.index.clone();
    missing_cli.manifests[1].interface_families = vec![InterfaceFamily::Desktop];
    assert_eq!(
        missing_cli.validate(),
        Err(ReleaseIndexError::MissingInterfaceFamily(
            InterfaceFamily::Cli
        ))
    );

    let mut missing_sdk = fixture.index.clone();
    missing_sdk.manifests[2].interface_families = vec![InterfaceFamily::Web];
    assert_eq!(
        missing_sdk.validate(),
        Err(ReleaseIndexError::MissingInterfaceFamily(
            InterfaceFamily::Sdk
        ))
    );
}

#[test]
fn cross_repo_release_index_roundtrip_and_verification() {
    let fixture = CrossRepoFixture::build();
    let index_cbor = fixture.index.canonical_bytes();
    let index_digest = fixture.index.object_digest();

    assert_ne!(
        ReleaseManifest::DOMAIN_OBJECT,
        CrossRepoReleaseIndex::DOMAIN_OBJECT
    );
    assert!(CrossRepoReleaseIndex::from_canonical_bytes(&fixture.arkhe_cbor).is_err());

    let decoded = CrossRepoReleaseIndex::verify_bytes(&index_cbor, index_digest).unwrap();
    assert_eq!(decoded, fixture.index);
    assert_eq!(decoded.canonical_bytes(), index_cbor);

    let verified = CrossRepoReleaseIndex::verify_cross_repo(
        &index_cbor,
        index_digest,
        &fixture.resolved(),
        &REQUIRED_INTERFACE_FAMILIES,
    )
    .unwrap();
    assert_eq!(verified.index, fixture.index);
    assert_eq!(verified.index_digest, index_digest);
    assert_eq!(verified.manifests.len(), 3);
    assert_eq!(verified.manifests["arkhe"].release_id, "arkhe@0.2.3");
    assert_eq!(
        verified.manifests["arkhe-chain"].release_id,
        "arkhe-chain@0.2.3"
    );
    assert_eq!(
        verified.manifests["quadratic-agi"].release_id,
        "quadratic-agi@0.2.3"
    );

    for position in 0..index_cbor.len() {
        let mut altered = index_cbor.clone();
        altered[position] ^= 0x01;
        assert!(
            CrossRepoReleaseIndex::verify_bytes(&altered, index_digest).is_err(),
            "accepted index alteration at byte {position}"
        );
    }
}

#[test]
fn cross_repo_release_index_rejects_missing_repo_and_tampered_manifest() {
    let fixture = CrossRepoFixture::build();

    // Repositório canônico ausente no índice.
    let mut missing_repo = fixture.index.clone();
    missing_repo.manifests.pop();
    assert_eq!(
        missing_repo.validate(),
        Err(ReleaseIndexError::MissingRepository("quadratic-agi"))
    );

    // Manifesto não assinado (signature_digest zerado).
    let mut unsigned = fixture.index.clone();
    unsigned.manifests[0].signature_digest = Digest32::ZERO;
    assert_eq!(
        unsigned.validate(),
        Err(ReleaseIndexError::UnsignedManifest("arkhe".to_owned()))
    );

    // Adulteração de 1 byte no CBOR de um manifesto referenciado.
    let index_cbor = fixture.index.canonical_bytes();
    let index_digest = fixture.index.object_digest();
    let mut tampered_chain = fixture.chain_cbor.clone();
    tampered_chain[0] ^= 0x01;
    let resolved_tampered = [
        ResolvedRepoManifest {
            repo: "arkhe",
            manifest_cbor: &fixture.arkhe_cbor,
            signature_digest: fixture.arkhe_sig,
        },
        ResolvedRepoManifest {
            repo: "arkhe-chain",
            manifest_cbor: &tampered_chain,
            signature_digest: fixture.chain_sig,
        },
        ResolvedRepoManifest {
            repo: "quadratic-agi",
            manifest_cbor: &fixture.quadratic_cbor,
            signature_digest: fixture.quadratic_sig,
        },
    ];
    assert!(matches!(
        CrossRepoReleaseIndex::verify_cross_repo(
            &index_cbor,
            index_digest,
            &resolved_tampered,
            &REQUIRED_INTERFACE_FAMILIES,
        ),
        Err(ReleaseIndexError::Manifest { repo, .. }) if repo == "arkhe-chain"
    ));

    // Divergência de signature_digest na resolução.
    let mut bad_sig = fixture.resolved();
    bad_sig[2].signature_digest.0[0] ^= 0x01;
    assert_eq!(
        CrossRepoReleaseIndex::verify_cross_repo(
            &index_cbor,
            index_digest,
            &bad_sig,
            &REQUIRED_INTERFACE_FAMILIES,
        ),
        Err(ReleaseIndexError::SignatureDigestMismatch(
            "quadratic-agi".to_owned()
        ))
    );
}
