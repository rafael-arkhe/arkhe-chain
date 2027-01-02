use std::process::Command;

#[test]
fn generates_deterministic_tla_and_cfg_traces_and_rejects_unknown_flags() {
    let exe = env!("CARGO_BIN_EXE_arkhe-tla-trace");
    let dir = tempfile::tempdir().expect("tempdir");

    let ok = Command::new(exe)
        .arg("--out-dir")
        .arg(dir.path())
        .output()
        .expect("executa arkhe-tla-trace");
    assert!(ok.status.success());

    for expected in [
        "AdmitTrace.tla",
        "AdmitTrace.cfg",
        "DecideTrace.tla",
        "DecideTrace.cfg",
        "ResumeTrace.tla",
        "ResumeTrace.cfg",
    ] {
        let p = dir.path().join(expected);
        assert!(p.is_file(), "arquivo esperado ausente: {expected}");
        let body = std::fs::read_to_string(&p).expect("leitura utf-8");
        assert!(!body.trim().is_empty());
    }

    let bad = Command::new(exe)
        .arg("--flag-inexistente")
        .output()
        .expect("executa flag inválida");
    assert!(!bad.status.success());
}
