"""Prova que o veredito nao depende da execucao.

    python -I check_determinism.py [n]
    python -I check_determinism.py [n] --policy spaced

Roda a fatia inteira n vezes em processos separados e compara o fingerprint,
que e o hash de (spec, mutante, tipo, legivel, orcamento, contraexemplo) de
cada exercicio -- incluindo a contagem de passos do contraexemplo. Se os n
hashes forem iguais, a classificacao E a contagem de passos sao estaveis.

Com `--policy spaced`, roda `attest_progress.py --policy spaced --no-write`
em n processos separados e comprova que `agent_identity` e `mmr_root` da
sessao de repeticao espacada + Feynman Gate sao 100% deterministicos.
"""

from __future__ import annotations

import argparse
import os
import re
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
FP = re.compile(r"^FINGERPRINT\s*:\s*([0-9a-f]{64})$", re.M)
AGENT_ID = re.compile(r"^agent_identity\s*:\s*([0-9a-f]{64})$", re.M)
MMR_ROOT = re.compile(r"^mmr_root\s*:\s*([0-9a-f]{64})$", re.M)
COUNTS = re.compile(
    r"erro de valor\s*:\s*(\d+).*?"
    r"estourou o orcamento\s*:\s*(\d+).*?"
    r"sobreviveram a spec\s*:\s*(\d+).*?"
    r"spec fraca \(exercicio\)\s*:\s*(\d+).*?"
    r"equivalente \(descartado\)\s*:\s*(\d+).*?"
    r"infraestrutura \(nao veredito\)\s*:\s*(\d+)",
    re.S,
)


def one_run(i):
    proc = subprocess.run(
        [sys.executable, "-I", os.path.join(HERE, "run_slice.py")],
        capture_output=True,
        text=True,
        cwd=HERE,
        timeout=1200,
    )
    if proc.returncode != 0:
        print(f"  run {i}: FALHOU\n{proc.stderr[-800:]}")
        return None, None
    m = FP.search(proc.stdout)
    c = COUNTS.search(proc.stdout)
    return (m.group(1) if m else None), (c.groups() if c else None)


def one_policy_run(i, policy, n_attempts=48):
    proc = subprocess.run(
        [
            sys.executable,
            "-I",
            os.path.join(HERE, "attest_progress.py"),
            str(n_attempts),
            "--policy",
            policy,
            "--no-write",
        ],
        capture_output=True,
        text=True,
        cwd=HERE,
        timeout=300,
    )
    if proc.returncode != 0:
        print(f"  run {i}: FALHOU\n{proc.stderr[-800:]}")
        return None, None
    aid = AGENT_ID.search(proc.stdout)
    mmr = MMR_ROOT.search(proc.stdout)
    return (aid.group(1) if aid else None), (mmr.group(1) if mmr else None)


def main():
    parser = argparse.ArgumentParser(description="Verifica determinismo da fatia ou sessao.")
    parser.add_argument("n", nargs="?", type=int, default=None, help="numero de execucoes")
    parser.add_argument(
        "--policy",
        choices=("spaced",),
        default=None,
        help="verifica determinismo da sessao com a politica informada",
    )
    args = parser.parse_args()

    if args.policy is not None:
        n = args.n if args.n is not None else 2
        print(f"rodando sessao (--policy {args.policy}) {n} vezes, em processos separados\n")
        ids, roots = [], []
        for i in range(1, n + 1):
            aid, mmr = one_policy_run(i, args.policy)
            if aid is None or mmr is None:
                sys.exit("nao consegui extrair fingerprint da sessao")
            ids.append(aid)
            roots.append(mmr)
            print(f"  run {i}: agent_identity={aid[:32]}...  mmr_root={mmr[:32]}...")
        print()
        same_id = len(set(ids)) == 1
        same_mmr = len(set(roots)) == 1
        print(f"fingerprints identicos : {same_id}")
        print(f"mmr_roots identicos    : {same_mmr}")
        if same_id and same_mmr:
            print(f"\nVEREDITO: politica '{args.policy}' deterministica em {n} execucoes.")
            return 0
        print(f"\nVEREDITO: politica '{args.policy}' divergiu entre processos.")
        return 1

    n = args.n if args.n is not None else 3
    print(f"rodando a fatia {n} vezes, em processos separados\n")

    fps, counts = [], []
    for i in range(1, n + 1):
        fp, c = one_run(i)
        if fp is None:
            sys.exit("nao consegui extrair o fingerprint")
        fps.append(fp)
        counts.append(c)
        print(
            f"  run {i}: {fp[:32]}...  "
            f"valor={c[0]} orcam={c[1]} surv={c[2]} fraca={c[3]} "
            f"equiv={c[4]} infra={c[5]}"
        )

    print()
    same_fp = len(set(fps)) == 1
    same_counts = len(set(counts)) == 1
    print(f"fingerprints identicos : {same_fp}")
    print(f"contagens identicas    : {same_counts}")
    if not same_fp:
        print("\nDIVERGIU. hashes distintos:")
        for h in sorted(set(fps)):
            print(f"  {h}  ({fps.count(h)}x)")
    print()
    if same_fp and same_counts:
        print("VEREDITO: deterministico em " + str(n) + " execucoes.")
        print("O conjunto de exercicios e o veredito de cada um sao")
        print("reproduziveis, entao dao pra entrar num OVB. Isto NAO prova")
        print("determinismo entre maquinas nem entre versoes de Python -- a")
        print("contagem de linhas depende do que o compilador de bytecode")
        print("emite, e isso pode mudar numa release. O orcamento e o")
        print("fingerprint tem de entrar no digest junto com a versao.")
        return 0
    print("VEREDITO: ainda nao e deterministico.")
    return 1


if __name__ == "__main__":
    sys.exit(main())
