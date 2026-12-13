# Adaptador control-evaluator 0.2

Vincula a saída de `forge test --json` a uma avaliação `arkhe.control-evaluator/0.1`
e emite um veredito fail-closed `ADMITTED` / `EXCLUDED`.

```bash
python negative_control.py --adapter foundry_evaluator_adapter.py \
    --assessment path/to/assessment.json [--baseline path/to/0.1.py]
```

Sai com código 0 somente se todas as expectativas forem satisfeitas.

## Por que a versão 0.2 existe

A 0.1 foi auditada por controle negativo: payloads sintéticos do `forge` passados pelo
gate para verificar se ele recusa pelo motivo certo. Ele recusou corretamente
em um teste falho, um teste ausente, ausência total de evidência e um
`coverage.undetermined` não vazio — o gating central era real. Quatro defeitos não eram.

| # | Defeito na 0.1 | Veredito 0.1 | Veredito 0.2 |
|:--|:--|:--|:--|
| 1 | `lookup()` resolvia testes vinculados com `name.startswith(fn)`, de modo que renomear um teste vinculado para qualquer nome mais longo mantinha o vínculo verde | `ADMITTED` | `EXCLUDED` `untested_invariant` |
| 2 | `expires_at` era gravado e nunca comparado; `produced_at` era o instante da avaliação, não o instante da execução | `ADMITTED` | `EXCLUDED` `evidence_expired` |
| 3 | `source_commit` e `boundary` apareciam **0×** no arquivo — a evidência nunca era ligada à árvore auditada | `ADMITTED` | `EXCLUDED` `commit_unbound` / `commit_mismatch` |
| 4 | saída `forge` malformada lançava `JSONDecodeError` | crash, saída 1 | `EXCLUDED` `no_execution_evidence` |

O defeito 1 é o mais agudo. Um teste renomeado para `test_fooDisabled` ainda
satisfazia um vínculo em `test_foo`, de modo que a evidência era creditada a um teste que não
existia mais, e o veredito mudava para `ADMITTED`.

O defeito 3 é o mais amplo: uma execução `forge` de *qualquer* árvore era aceita contra
*qualquer* avaliação, inclusive uma árvore onde o problema havia sido removido do
teste em vez do contrato.

Também fechado: `tests[].covers` era declarado em cada teste e nunca lido, de modo que as
duas direções de vínculo podiam divergir silenciosamente. A 0.2 faz verificação cruzada e
reporta `binding_inconsistent`.

## O que a 0.2 exige que a 0.1 não exigia

- `--evidence-commit <sha>` ao ingerir com `--forge-json`. Deve ser igual a
  `boundary.source_commit` ou `boundary.snapshot_commit`.
- `--run-forge REPO_DIR` lê o commit diretamente de `git HEAD` e recusa uma
  worktree suja, já que um commit não descreve uma árvore com alterações não commitadas
  por cima.
- Um instante de produção para a evidência: `--evidence-produced-at` ou, na ausência, o
  mtime do arquivo `forge`. Ele é comparado contra `--ttl-hours` (padrão 168).

## Reportado mas não bloqueante

Uma ameaça cujo `mitigated_by` não nomeia nenhum invariante nunca pode ser falseada por nenhum
teste, logo `bypass_confirmed` nunca dispara para ela. Na avaliação do `StakedHypeEscrow`
trata-se de `TH-OVERFLOW` (listando apenas IDs `ENF-*`) e
`TH-PAUSE-GRIEF` (vazio). Isso é reportado como um evento `ungated_threat`, mas
não bloqueia por padrão, porque um risco residual aceito é um estado legítimo.
`--strict-threats` faz bloquear a menos que a ameaça carregue
`"accepted_residual": true` — silêncio bloqueia, aceitação explícita passa e fica
então visível dentro do `construction_root` assinado.

### `eligible: false` não é `accepted_residual: true`

Somente `accepted_residual` dispensa uma ameaça sem gate. `eligible: false` nunca
dispensa, e os dois deliberadamente não são sinônimos:

- `eligible: false` é um fato sobre o **programa/escope (venue)**. Este concurso não paga
  por essa classe de problema.
- `accepted_residual: true` é uma afirmação sobre o **risco**. Nós analisamos e
  aceitamos o risco.

Um gestor que congela saques vencidos é uma exposição real para depositantes,
quer um concurso recompense ou não reportá-la. Permitir que o escopo comercial substitua
a aceitação de risco permitiria que a fronteira comercial de um concurso lavasse
risco técnico, que é exatamente a manobra que este avaliador existe para impedir.

Uma ameaça carregando `eligible: false` sem `accepted_residual` é portanto
reportada com `scope_not_acceptance: true`, e o texto do evento informa qual chave
efetivamente a fecharia. Dois cenários em `negative_control.py`
(`threat_ineligible_only`, `threat_accepted_residual`) mantêm as chaves separadas, para que
uma edição posterior não consiga fundi-las silenciosamente.

Para registrar ambos os fatos, defina ambas as chaves. Elas acabam lado a lado dentro do
`construction_root` assinado, e um leitor posterior consegue distinguir qual é qual.

Separadamente, o esquema referencia 13 IDs de aplicação `ENF-*` e não define nenhum
deles. Nada vincula um ID `ENF-*` a código ou a um teste.

## O que nenhuma versão disto consegue corrigir

O veredito repousa em `coverage.undetermined`, que o autor escreve à mão.
Esvaziá-lo produz `ADMITTED` sem nenhuma evidência nova — esse é o cenário
`sanity_admit` no controle negativo, e é como o gate *deve* funcionar.
Nenhum código aqui consegue detectar um item indeterminado que nunca foi declarado.
O gate vale exatamente o quanto vale a honestidade dessa lista.

`construction_root` torna o documento finalizado sensível a adulteração, não verdadeiro. É
um SHA-256 sobre a avaliação canônica com o campo root removido; alterar
qualquer byte o quebra. Nada diz sobre se as alegações estavam corretas.
