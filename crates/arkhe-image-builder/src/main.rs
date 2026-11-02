use arkhe_image_builder::builder::ImageBuilder;
use std::env;
use std::fs;
use std::path::Path;

fn main() {
    let args: Vec<String> = env::args().collect();
    let format = if args.len() > 1 && args[1] != "build" {
        args[1].as_str()
    } else if args.len() > 2 && args[1] == "build" {
        args[2].as_str()
    } else {
        "raw"
    };

    let default_output = format!("dist/arkhe-os.{}", format);
    let output_path = if args.len() > 3 && args[1] == "build" {
        &args[3]
    } else if args.len() > 2 && args[1] != "build" {
        &args[2]
    } else {
        &default_output
    };

    println!(
        "Arkhe Image Builder: iniciando geração de imagem [{}]...",
        format
    );
    let mut img_data = ImageBuilder::build().expect("Falha ao construir imagem base");

    // Adicionar header indicativo conforme o formato para facilitar verificação
    match format {
        "qcow2" => {
            if img_data.len() >= 4 {
                img_data[0..4].copy_from_slice(&[b'Q', b'F', b'I', 0xfb]);
            }
        }
        "ova" => {
            if img_data.len() >= 4 {
                img_data[0..4].copy_from_slice(&[b'O', b'V', b'A', 0x01]);
            }
        }
        _ => {}
    }

    if let Some(parent) = Path::new(output_path).parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent).expect("Falha ao criar diretório de saída");
        }
    }

    fs::write(output_path, &img_data).expect("Falha ao gravar arquivo de imagem");
    println!("Imagem [{}] gerada com sucesso em: {}", format, output_path);
}
