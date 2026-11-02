use arkhe_iso::builder::IsoBuilder;
use std::env;
use std::fs;
use std::path::Path;

fn main() {
    let args: Vec<String> = env::args().collect();
    let output_path = if args.len() > 2 && args[1] == "build" {
        &args[2]
    } else if args.len() > 1 && args[1] != "build" {
        &args[1]
    } else {
        "dist/arkhe-os.iso"
    };

    println!("Arkhe ISO Builder: iniciando compilação de imagem...");
    let iso_data = IsoBuilder::build().expect("Falha ao construir imagem ISO");

    if let Some(parent) = Path::new(output_path).parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent).expect("Falha ao criar diretório de saída");
        }
    }

    fs::write(output_path, &iso_data).expect("Falha ao gravar arquivo ISO");
    println!("Imagem ISO gerada com sucesso em: {}", output_path);
}
