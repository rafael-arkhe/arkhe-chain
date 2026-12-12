fn main() -> Result<(), Box<dyn std::error::Error>> {
    println!("cargo:rerun-if-changed=proto/arkhe/federation/v1/federation.proto");
    tonic_build::configure()
        .build_server(true)
        .build_client(true)
        .compile_protos(&["proto/arkhe/federation/v1/federation.proto"], &["proto"])?;
    Ok(())
}
