// Hook pós-geração fail-closed do `cargo-generate` para registrar o novo crate
// em `Cargo.toml` e `architecture-registry.toml` via `scripts/scaffold_register.py`.

let reg_ws = variable::get("register_in_workspace");
let reg_arch = variable::get("register_in_architecture_registry");

if reg_ws || reg_arch {
    let crate_name = variable::get("project-name");
    let description = variable::get("description");
    let layer = variable::get("layer");
    let registry_section = variable::get("registry_section");
    let add_dep = variable::get("add_workspace_dep");

    let ws_flag = if reg_ws { "true" } else { "false" };
    let arch_flag = if reg_arch { "true" } else { "false" };
    let dep_flag = if add_dep { "true" } else { "false" };

    let bootstrap = "import pathlib, subprocess, sys; "
        + "root = next((p for p in [pathlib.Path.cwd(), *pathlib.Path.cwd().parents] if (p / 'scripts' / 'scaffold_register.py').is_file()), None); "
        + "sys.exit('FAIL_CLOSED: scripts/scaffold_register.py nao encontrado na arvore ancestral') if root is None else None; "
        + "sys.exit(subprocess.call([sys.executable, str(root / 'scripts' / 'scaffold_register.py'), *sys.argv[1:]]))";

    let output = system::command("python3", [
        "-c",
        bootstrap,
        "rust",
        "--name",
        crate_name,
        "--description",
        description,
        "--layer",
        layer,
        "--registry-section",
        registry_section,
        "--register-workspace",
        ws_flag,
        "--add-workspace-dep",
        dep_flag,
        "--register-registry",
        arch_flag,
    ]);
    print(output);
}
