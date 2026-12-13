# Programa Anchor `arkhe_verify` (Fonte Canônica em `rafael-arkhe/arkhe-solana`)

O programa Anchor on-chain canônico **`arkhe_verify`** não é mantido neste diretório.
O stub no-op anterior (com `declare_id!("11111111111111111111111111111111")`) foi removido para eliminar divergência de Program IDs e definições duplicadas.

## Localização Canônica

- **Repositório:** [`rafael-arkhe/arkhe-solana`](https://github.com/rafael-arkhe/arkhe-solana)
- **Código-fonte do programa:** `programs/arkhe-verify/src/lib.rs`
- **Manifesto Anchor:** `Anchor.toml` (`[programs.localnet]` e `[programs.devnet]`)
- **Program ID canônico (Localnet / Devnet):** `HBxaicQQ4hEUXbv4ScagBe7a9prUPUP9FpWLm2pfru5X`
- **Instruções implementadas:** `anchor_record`, `verify_inclusion` (`AKG-MMR-v2` BLAKE3) e `settle_royalty` (System Program CPI)
