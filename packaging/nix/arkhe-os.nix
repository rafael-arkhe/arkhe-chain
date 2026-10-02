{ pkgs ? import <nixpkgs> {} }:

pkgs.rustPlatform.buildRustPackage {
  pname = "arkhe-os";
  version = "0.1.0";

  src = ../..;

  cargoLock = {
    lockFile = ../../Cargo.lock;
  };

  nativeBuildInputs = [ pkgs.pkg-config ];
  buildInputs = [ pkgs.openssl ];

  meta = with pkgs.lib; {
    description = "Deterministic Verified Operating System";
    homepage = "https://github.com/arkhe/os";
    license = with licenses; [ asl20 mit ];
    maintainers = [ ];
  };
}
