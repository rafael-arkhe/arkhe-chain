//! Utilitário determinístico para exportar o modelo URDF de 33 DOF ou o mapa
//! canônico de atuadores em JSON a partir de `arkhe-ethercat-types`.

use arkhe_ethercat_types::{
    export_humanoid_33dof_actuator_map_json, export_humanoid_33dof_mjcf,
    export_humanoid_33dof_urdf, KinematicExportConfig,
};
use std::env;
use std::process;

fn main() {
    let mut format = "urdf".to_string();
    let mut args = env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--format" => {
                if let Some(val) = args.next() {
                    format = val;
                } else {
                    eprintln!("erro: --format requer valor 'urdf', 'mjcf' ou 'json'");
                    process::exit(2);
                }
            }
            "--help" | "-h" => {
                println!("Uso: export_humanoid_33dof [--format urdf|mjcf|json]");
                return;
            }
            other => {
                eprintln!("erro: argumento desconhecido: {other}");
                process::exit(2);
            }
        }
    }

    match format.as_str() {
        "urdf" => print!(
            "{}",
            export_humanoid_33dof_urdf(&KinematicExportConfig::default())
        ),
        "mjcf" => print!("{}", export_humanoid_33dof_mjcf()),
        "json" => print!("{}", export_humanoid_33dof_actuator_map_json()),
        other => {
            eprintln!("erro: formato inválido '{other}' (esperado 'urdf', 'mjcf' ou 'json')");
            process::exit(2);
        }
    }
}
