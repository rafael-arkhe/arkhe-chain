# arkhe-cli-tui

Terminal UI para o Arkhe OS.

## Telas

| ID | Nome | Conteúdo |
|:---|:---|:---|
| T1 | Dashboard | Veredicto global, âncora, budget, métricas |
| T2 | Gates | Pipeline de 4 gates com estado e hash |
| T3 | WormGraph | Ledger append-only com scroll e detalhe |
| T4 | Invariantes | Tabela de invariantes com falsificador |
| T5 | Inferir | Prompt, custo antes da execução, resultado |

## Invariantes

| ID | Enunciado | Falsificador |
|:---|:---|:---|
| `INV-TUI-01` | Estado ∈ {6 canônicos} | `status_is_closed_enum` |
| `INV-TUI-02` | Gate stub é Nonexistent | `gate_stub_is_nonexistent_never_verified` |
| `INV-TUI-03` | Custo mostrado antes de executar | `cost_shown_before_execution` |
| `INV-TUI-04` | Hash truncado em lista, completo em detalhe | `truncated_in_list_full_in_detail` |
| `INV-TUI-05` | Cor nunca sozinha | `colour_never_alone` |

## Uso

```bash
cargo run -p arkhe-cli-tui
```

Teclas:
- `Tab` / `BackTab` — navegar entre telas
- `1`-`5` — ir para tela específica
- `↑` `↓` / `j` `k` — scroll
- `Enter` — abrir detalhe
- `Esc` — fechar detalhe / sair
- `q` — sair

## Integração

O binário usa `MockDataSource::demo()` como fonte de dados. Para integração com o `arkhe-os-core` real, implementar a trait `DataSource` com os dados do sistema.

## Licença

MIT OR Apache-2.0.
