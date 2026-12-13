# Evidências de auditoria da Arkhe Chain

A branch de origem é `fix/audit-remediation`. Esta branch de evidências registra execuções sem alterar o commit de origem testado.

| Commit de origem | Ambiente | Aprovados | Falhas | Ignorados | Saída |
| --- | --- | --- | --- | --- | --- |
| `607551faf86ec1f416b035572f52c60851180220` | Linux local | 156 | 1 | 0 | 101 |
| `fa973a68e7f38b15f3b49db4e7561c3487d31397` | Linux local | 157 | 0 | 0 | 0 |
| `fa973a68e7f38b15f3b49db4e7561c3487d31397` | GitHub Ubuntu | 157 | 0 | 0 | 0 |
| `fa973a68e7f38b15f3b49db4e7561c3487d31397` | GitHub Windows | 157 | 0 | 0 | 0 |

A primeira execução falhou apenas porque o teste de replay-log ainda esperava `StateMismatch` em vez da rejeição anterior de admissão de política. O segundo commit de origem corrige essa expectativa de teste.

A execução de CI https://github.com/rafael-arkhe/arkhe-chain/actions/runs/42950230248 foi concluída com sucesso em ambos os jobs. Ambos os artefatos de CI foram baixados, seus manifestos corresponderam ao commit e à árvore de origem, seus digests SHA-256 de log foram verificados e os totais de resultados de teste foram contabilizados. Quebras de linha brutas do Windows são preservadas para que o digest do log permaneça reproduzível.

Cada manifesto registra o commit e a árvore de origem, comando exato, toolchain, carimbos de tempo, status de saída, verificação de checkout inalterado e SHA-256 do log bruto acompanhante. Verifique os bytes do log contra esse digest. Estes registros não certificam homologação em produção nem reexecução humana independente. Consulte `docs/audit-remediation.md` para as limitações remanescentes de convergência BFT e durabilidade de diretório sob perda de energia.
