# `SpecSafety` — verificado por máquina, sem limite finito

`Spec => []Safety` para a invariante de inferência determinística verificável por
hash é agora um **TEOREMA**, descarregado pelo `tlapm`. Não é mais um LEMA
auditado manualmente, nem está mais limitado a uma instância finita.

## O que foi executado e o que retornou

Executado em 2026-11-18, Ubuntu/WSL2 x86_64, `tlapm` instalado sob `$HOME` (sem sudo).

| # | Verificação | Ferramenta | Resultado |
|:--|:--|:--|:--|
| 1 | `DetInferProof.tla` | `tlapm` 1.6.0-pre (rev `bf665f4`) | **Todas as 133 obrigações provadas**, exit 0 |
| 2 | `DetInferProof.tla` | `tlapm` 1.5.0 (estável) | **Todas as 133 obrigações provadas**, exit 0 |
| 3 | mutante fail-open | `tlapm` 1.6.0-pre | **1/133 falhou**, exit 3 — conforme exigido |
| 4 | instância finita `DetInferMC.tla` | TLC 2.19 | 209.410 estados distintos, **sem erro**, 37 s |

A verificação 1 passou na **primeira** execução. Nenhum dos dois pontos críticos
previstos exigiu ajuste de backend — ver "Os dois pontos críticos, em retrospecto"
abaixo.

`tlapm.out` neste diretório é o log literal da verificação 1.

### A verificação 3 é a que dá sentido às verificações 1 e 2

Uma prova que passa não diz nada isoladamente: um módulo vazio ou contraditório
prova qualquer coisa. Por isso a especificação foi mutada para ser **fail-open** —
em `Verify`, um recibo não resolúvel recebe `"ADMITTED"` em vez de `"EXCLUDED"` —
um diff de duas linhas (nome do módulo + um ramo), re-provado com `--cleanfp` em
um diretório limpo para que nenhum fingerprint pudesse ser herdado.

O `tlapm` recusou a mutação, falhando exatamente em uma obrigação: o passo `<4>1`
no caso `x = r` de `Verify`, a folha que força `"ADMITTED"` para o ramo em que
tudo é resolúvel e os hashes coincidem. O único passo que sustenta o argumento de
segurança é justamente o passo que quebra quando a segurança é violada. Essa é a
assinatura de uma prova estrutural, e não tautológica.

### A verificação 4 é corroboração, não evidência primária

O TLC na instância finita (`Value = {0,1}`, `Hash(v) = 10 + v`,
`Infer = sum mod 2`, no máximo 3 recibos coexistentes) reproduz exatamente a marca
de 209 mil estados reportada anteriormente. Ela é estritamente mais fraca que a
verificação 1 — uma instância contra todas as instâncias — e é mantida apenas
porque uma ferramenta independente concordando em uma afirmação sobreposta oferece
evidência barata contra uma má configuração do `tlapm`.

## Reprodução

```bash
bash run_tlapm.sh
```

No Windows, dentro do WSL:

```bash
wsl -d Ubuntu -- bash /mnt/d/arkhe/formal/proof/detinfer/run_tlapm.sh
```

`TLAPM_CHANNEL=stable` seleciona o instalador 1.5.0 em vez do tarball 1.6.0-pre;
`PREFIX=...` altera o diretório de instalação. O script instala em `$HOME` por
padrão, sem exigir root. Ele grava `tlapm.out` ao seu lado e encerra com código
diferente de zero se alguma obrigação falhar.

TLC, para a verificação 4:

```bash
java -cp /path/to/tla2tools.jar tlc2.TLC -workers 4 -config DetInferMC.cfg DetInferMC.tla
```

Remova qualquer **stub** `TLAPS.tla` antes de executar — o `tlapm` real traz o
módulo padrão genuíno, e um stub remanescente do parsing offline do SANY o
sombreia. O `run_tlapm.sh` faz isso automaticamente quando encontra um.

## O que sustentou a prova

Três correções estruturais, todas presentes em `DetInferProof.tla`:

1. **`Determinism` e `FailClosed` não são indutivas separadamente.** Elas são
   consequências de estado de `Inv == TypeOK /\ Soundness`, descarregadas por
   `DeterminismFromInv` / `FailClosedFromInv`. Tentar torná-las indutivas e
   descarregá-las com `BY DEF ... Next` é o erro ingênuo.
2. **`Resolve` é parametrizado pelo armazenamento** (`ResolveIn(S, h)`), tornando
   os lemas de unicidade e monotonicidade de nível constante. Assim eles podem ser
   instanciados tanto em `cas` quanto em `cas'`, exatamente o que o caso `Store`
   exige; um `Resolve` dependente de estado não permite isso, e o caso `Store`
   trava ali.
3. **A folha `Verify` / `x = r` expande o `IF` aninhado manualmente** em vez de
   pedir a um backend que o desdobre a partir de `DEF Verify`.

`HashInjective` é estrutural em exatamente um lugar: `ResolveInUnique`.

## Os dois pontos críticos, em retrospecto

Ambas as falhas antecipadas foram evitadas preventivamente em vez de encontradas:

- **`CHOOSE` em `ResolveInSpec`.** Já escrito no idioma de testemunha
  (`<1>1. \E v \in S : Hash(v) = h` e depois `BY <1>1 DEF ResolveIn`). O Zenon
  aceitou. Fallbacks `BY <1>1 DEF ResolveIn, Zenon` ou `, Isa` não foram
  necessários. `BY DEF CHOOSE` nunca é válido — `CHOOSE` é primitivo e não tem
  definição.
- **O `IF` aninhado em `Verify`.** Expandido explicitamente antes da primeira
  execução, pelo raciocínio de que era mais barato do que dois ciclos de `tlapm`.
  Não foi testado se a forma compacta `BY <3>3, <1>V DEF Verify` também
  funcionaria no 1.6.0-pre — a forma explícita foi mantida porque o controle
  negativo demonstra que essa é a folha determinante.

Um detalhe relacionado: as quatro instanciações de `ResolveMonotone` no caso
`Store` foram escritas como quatro passos separados (`<3>4`–`<3>7`) em vez de um
único passo `\A h \in {r.wh, r.ih, r.ph, r.eh}`, de modo que eventual falha
apontasse exatamente qual campo de hash travou.

## O que isto NÃO estabelece

Inalterado, e nenhuma ferramenta formal fecha nenhum dos dois pontos:

- **`HashInjective` é um `ASSUME`.** A solidez real depende da resistência a
  colisões do SHA-256, que é uma premissa criptográfica, não um teorema. A prova
  afirma: *se* o hash for injetivo sobre `Value`, a segurança vale. A instância
  finita (verificação 4) verifica mecanicamente a premissa para seu próprio `Hash`,
  demonstrando que a premissa é satisfatível — não que o SHA-256 a satisfaça.
- **A pureza de `Infer` em hardware real é uma `CONJECTURE`.** A especificação
  trata `Infer` como função; uma GPU com ordem de redução não determinística não
  é uma função.

Esses dois pontos formam a ponte modelo↔hardware. A prova agora é tão forte quanto
métodos formais permitem, o que significa que o risco remanescente migrou
integralmente para essas duas premissas. Isso é um ganho real no sentido de não
haver mais nada a provar no modelo, e nenhum ganho no sentido de que um atacante
mirará a ponte, não o modelo.
