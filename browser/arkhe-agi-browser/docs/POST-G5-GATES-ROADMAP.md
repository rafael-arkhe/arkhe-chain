# Roteiro de Portões Pós-G5 do Arkhe AGI Browser (`Gates G6–G13`)

Em estrita conformidade com [`ADR-032`](../../../docs/adr/ADR-032-arkhe-browser-extension-only-scope-freeze-post-g5.md) e `scope_freeze.mjs`, o escopo ativo em `browser/arkhe-agi-browser/` permanece congelado no modo **somente extensão (`extension_only`, Gates `G0–G5`)** até o cumprimento verificado dos quatro pré-requisitos:

1. `wave_1_complete`
2. `wave_2_integrator_complete`
3. `ci_fail_closed_green`
4. `playwright_e2e_g0_g5_verified`

## Portões Diferidos (`DEFERRED_POST_G5`)

| Portão | Controle Associado | Escopo Diferido |
| :--- | :--- | :--- |
| `G6`, `G7` | `CTRL-EXT-LIMIT-01` | Isolamento de processo em nível de sistema operacional |
| `G8`, `G9` | `CTRL-EXT-LIMIT-02` | Custódia criptográfica apoiada por hardware / HSM |
| `G10` | `CTRL-EXT-LIMIT-03` | Bloqueio de saída de rede fora do navegador |
| `G11` | `CTRL-EXT-LIMIT-04` | Imposição de política gerenciada corporativa |
| `G12` | `CTRL-EXT-LIMIT-05` | Proteção de persistência em nível de SO / kernel |
| `G13` | `CTRL-EXT-LIMIT-06` | Prevenção de exfiltração por processos externos |

Enquanto o congelamento `ADR-032` estiver em vigor, estes seis controles permanecem obrigatoriamente classificados como `NOT_ENFORCEABLE_IN_SCOPE` (`EXTERNAL_DEPENDENCY`) no monitor de confiança.
