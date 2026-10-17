from pathlib import Path
root=Path(__file__).resolve().parents[1]
bad=[]

for crate in sorted((root/"cognition").glob("arkhe-*")):
    cargo=(crate/"Cargo.toml").read_text()
    src="\n".join(p.read_text() for p in (crate/"src").rglob("*.rs"))
    if "arkhe-wormgraph" in cargo:
        bad.append(f"{crate.name}: direct WormGraph dependency")
    for token in ["SigningKey", "Keypair::sign", "ed25519_dalek::Signer"]:
        if token in src:
            bad.append(f"{crate.name}: signing capability token {token}")

work_cargo=(root/"work/arkhe-work/Cargo.toml").read_text()
if "arkhe-wormgraph" in work_cargo:
    bad.append("arkhe-work: direct WormGraph dependency")

if bad:
    print("\n".join("FAIL "+x for x in bad))
    raise SystemExit(1)

print("PASS cognition/work have no direct WormGraph dependency")
print("PASS cognition source contains no signing capability markers")
