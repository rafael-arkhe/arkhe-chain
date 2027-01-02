use arkhe_containers::{
    evaluate_runtime_tuple, ContainerProfileError, RuntimeQualificationTuple, SandboxRuntimeKind,
};

#[test]
fn blocks_cross_runtime_inheritance_between_podman_and_gvisor_or_runwasi() {
    let podman_tuple = RuntimeQualificationTuple {
        runtime: SandboxRuntimeKind::PodmanRootlessCrun,
        seccomp_profile_sha256: "fa5338973b097190125cea4b489f88698df74365085f734d7c462e9381359a2f"
            .to_string(),
        rootfs_image_sha256: "a".repeat(64),
        vectors_passed: 22,
        independent_review_signed: false,
    };

    assert_eq!(
        evaluate_runtime_tuple(SandboxRuntimeKind::GVisorRunsc, &podman_tuple),
        Err(ContainerProfileError::CrossRuntimeInheritanceForbidden {
            target_runtime: SandboxRuntimeKind::GVisorRunsc,
            evidence_runtime: SandboxRuntimeKind::PodmanRootlessCrun,
        })
    );

    let ok = evaluate_runtime_tuple(SandboxRuntimeKind::PodmanRootlessCrun, &podman_tuple)
        .expect("tupla própria completa deve ser aceita para avaliação candidata");
    assert!(ok.admitted_for_candidate_eval);
    assert!(!ok.runtime_verified);
    assert!(!ok.authority);
}
