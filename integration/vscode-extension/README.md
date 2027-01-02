# Extensão IDE Arkhe Verify (`integration/vscode-extension`)

Ponte local para verificação inline de recibos e artefatos Arkhe em editores compatíveis com VS Code / Cursor (`Fase F1` de [`design.md`](../../design.md) §3 e §6), delegando toda validação criptográfica ao servidor MCP local canônico (`packaging/core/crates/arkhe-provenance-mcp` + `arkhe-verify-core`) sem autoridade de transição (`authority: false`).

## Estrutura

- `extension-manifest.json`: manifesto declarativo de comandos, ativação e binding stdio MCP.
- `src/extension.mjs`: adaptador de diagnóstico inline e formatação determinística em `pt-BR`.
- `tests/extension.test.mjs`: suíte de testes unitários (`node --test`).
