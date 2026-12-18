use std::fs;
use std::path::Path;

use cosmwasm_schema::write_api;

use receipt_anchor::msg::{ExecuteMsg, InstantiateMsg, QueryMsg};

fn main() {
    write_api! {
        instantiate: InstantiateMsg,
        execute: ExecuteMsg,
        query: QueryMsg,
    }

    let raw_dir = Path::new("schema").join("raw");
    if raw_dir.exists() {
        fs::remove_dir_all(&raw_dir)
            .expect("falha ao remover diretório temporário schema/raw após exportação canônica");
    }
}
