use std::io::Write;
use std::process::{Command, Stdio};

#[test]
fn rejects_malformed_witness_frame_on_stdin_fail_closed() {
    let exe = env!("CARGO_BIN_EXE_arkhe-spdx-zk-guest");
    let mut child = Command::new(exe)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("deve iniciar binário arkhe-spdx-zk-guest");

    if let Some(mut stdin) = child.stdin.take() {
        let _ = stdin.write_all(b"invalid-postcard-witness");
    }
    let output = child.wait_with_output().expect("deve aguardar saída");
    assert!(!output.status.success());
}
