"""Passagem 6: atesta a memoria num WormGraph e exporta o OVB.

Entradas: out/memory/atoms.jsonl, out/memory/atoms.restricted.jsonl
Saidas  : out/attest/wormgraph.jsonl  (um no por atomo, append-only)
          out/attest/ovb.json         (Offline Verification Bundle)
          out/attest/identity.json    (agent_identity, mmr_root, trust_root)
          out/attest/MANIFEST.sha256

Semantica copiada do scaffold arkhe-consciousness (`core.py`), pra que o
verificador dele (`wasm-host/verify.mjs`) valide este bundle sem alteracao:

    node_id         = blake3(state_id|intent_id|verdict|transition_id|
                             reject_reason|parent_ids|timestamp)
    agent_identity  = blake3(json(nodes, sort_keys, separators, ensure_ascii=False))
    mmr_root        = AKG-MMR-v2(leaf_hashes)
    trust_root_id   = "rekor:dryrun:" + blake3(mmr_root)

O ponto que faz isto valer a pena: **a identidade do agente e o hash da
memoria dele**. Mudar, remover ou reordenar um atomo muda `agent_identity`.
Nao da pra reescrever o passado do Corvo sem que o hash denuncie.

Camada restrita: os atomos sensiveis ENTRAM no grafo, senao a identidade nao
cobriria a memoria inteira. Mas o campo `content` deles carrega apenas
`restricted:<blake3(claim)>` -- compromisso criptografico sem divulgacao.
O ovb.json pode ser entregue a um terceiro sem vazar o tier sensivel, e ao
mesmo tempo prova que aqueles atomos existiam e nao foram trocados.
"""

from __future__ import annotations

import hashlib
import os
import sys
from collections.abc import Sequence

from arkhe_attestation.bundle import (
    BUNDLE_VERSION,
    compute_ovb_mmr_root,
    sign_ovb_bundle,
    verify_ovb_bundle,
)
from arkhe_attestation.bundle import build_wormgraph_node as build_node
from arkhe_attestation.bundle import canonical_agent_identity as canonical_identity
from arkhe_native import blake3_hex, generate_ed25519_keypair

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import contracts as C  # noqa: E402

CREATOR_KEY_ID = "arkhe:corvo:creator:local"


def validate_manifest_sha256_lines(lines: Sequence[str]) -> list[tuple[str, str]]:
    """Valida fail-closed as linhas de `MANIFEST.sha256` contra formato e placeholders SHA-256."""
    entries: list[tuple[str, str]] = []
    seen_paths: set[str] = set()
    for line_no, raw_line in enumerate(lines, start=1):
        if not isinstance(raw_line, str):
            raise C.SchemaValidationError(
                f"linha inválida em MANIFEST.sha256:{line_no}: esperado string"
            )
        line = raw_line.rstrip("\r\n")
        digest_hex, sep, rel_path = line.partition("  ")
        if not sep or not rel_path or rel_path.strip() != rel_path:
            raise C.SchemaValidationError(
                f"formato inválido em MANIFEST.sha256:{line_no}: esperado '<sha256>  <caminho>'"
            )
        validated_digest = C._require_sha256(digest_hex, f"MANIFEST.sha256:{line_no}")
        if rel_path in seen_paths:
            raise C.SchemaValidationError(
                f"caminho duplicado em MANIFEST.sha256:{line_no}: {rel_path!r}"
            )
        seen_paths.add(rel_path)
        entries.append((validated_digest, rel_path))
    if not entries:
        raise C.SchemaValidationError("MANIFEST.sha256 não pode ser vazio")
    return entries


def _load_validated_atoms(path: str) -> list[dict]:
    """Lê e valida fail-closed cada registro JSONL contra `AtomRecord`."""
    records: list[dict] = []
    with open(path, encoding="utf-8") as fh:
        for line_no, raw in enumerate(fh, start=1):
            try:
                parsed = C.loads_strict_json(raw)
            except C.SchemaValidationError as exc:
                raise C.SchemaValidationError(
                    f"JSON inválido em {os.path.basename(path)}:{line_no}: {exc}"
                ) from exc
            validated = C.AtomRecord.from_dict(parsed)
            records.append(validated.to_dict())
    return records


def h(s):
    b = s.encode("utf-8") if isinstance(s, str) else s
    return blake3_hex(b)


def verify(
    ovb,
    creator_key_id=CREATOR_KEY_ID,
    *,
    allow_unsigned_dryrun=True,
    trusted_keys=None,
):
    """Delega verificação fail-closed ao módulo unificado `arkhe_attestation.bundle`."""
    return verify_ovb_bundle(
        ovb,
        creator_key_id=creator_key_id,
        allow_unsigned_dryrun=allow_unsigned_dryrun,
        trusted_keys=trusted_keys,
    )


def run(out_dir, *, signing_secret_key=None, signing_public_key=None):
    adir = os.path.join(out_dir, "attest")
    os.makedirs(adir, exist_ok=True)
    mem = os.path.join(out_dir, "memory")

    pub = _load_validated_atoms(os.path.join(mem, "atoms.jsonl"))
    res = _load_validated_atoms(os.path.join(mem, "atoms.restricted.jsonl"))

    # Ordem canonica do grafo: timestamp ordinal (primeira linha de suporte),
    # depois atom_id. Deterministica e independente da ordem dos arquivos.
    everything = [(a, "public") for a in pub] + [(a, "restricted") for a in res]
    everything.sort(key=lambda t: (t[0]["support"][0], t[0]["atom_id"]))

    nodes = []
    prev = None
    for atom, tier in everything:
        verdict = atom["verdict"]
        content = atom["claim"] if tier == "public" else "restricted:" + h(atom["claim"])
        # DIVERGENCIA DELIBERADA do scaffold: state_id = blake3(content).
        #
        # No `WormNode.build` original, `content` nao entra no hash do
        # node_id -- so state_id, intent_id, verdict, transition_id,
        # reject_reason, parent_ids e timestamp entram. Como mmr_root e o
        # hash da concatenacao dos node_id, e trust_root_id deriva do
        # mmr_root, o conteudo acaba fora da cadeia de compromisso. Em
        # DryRun isso e explorável: trocar o texto de um no, recalcular
        # `agent_identity` (que qualquer um recalcula) e o bundle volta a
        # verificar, porque mmr_root e trust_root nao mudaram.
        #
        # Amarrando state_id ao content, o conteudo passa a estar dentro do
        # node_id -> dentro do mmr_root -> dentro do trust_root_id, e a
        # verificacao fica checavel sem dado externo: basta recomputar
        # blake3(content) e comparar. Ver tests/test_integrity.py,
        # violacao 6, e o honesty-note, item 9.
        state_id = h(content)
        intent_id = h(f"admit|{atom['kind']}|{atom['atom_id']}")
        transition_id = h(f"{intent_id}|{len(nodes)}") if verdict == "Allow" else None
        nd = build_node(
            state_id=state_id,
            intent_id=intent_id,
            verdict=verdict,
            transition_id=transition_id,
            reject_reason=atom["reject_reason"],
            parent_ids=([prev] if prev else []),
            timestamp=atom["support"][0],
            content=content,
        )
        nodes.append(nd)
        prev = nd["node_id"]

    agent_identity = canonical_identity(nodes)
    mmr_root = compute_ovb_mmr_root([nd["node_id"] for nd in nodes])
    trust_root_id = "rekor:dryrun:" + h(mmr_root)
    if signing_secret_key is None or signing_public_key is None:
        signing_public_key, signing_secret_key = generate_ed25519_keypair()

    with open(os.path.join(adir, "wormgraph.jsonl"), "w", encoding="utf-8") as fh:
        for nd in nodes:
            fh.write(C.dumps_strict_json(nd, sort_keys=True, separators=(",", ":")) + "\n")

    ovb = {
        "bundle_version": BUNDLE_VERSION,
        "mmr_root": mmr_root,
        "agent_identity": agent_identity,
        "wormgraph_nodes": nodes,
        "signatures": [],
        "trust_root_id": trust_root_id,
        "verifier_wasm": [],
        "calibration_summary": {
            "samples": 0,
            "mean_confidence": 0.0,
            "mean_observed_accuracy": 0.0,
            "mean_gap": 0.0,
            "max_gap": 0.0,
        },
    }
    ovb["signatures"] = [
        sign_ovb_bundle(
            ovb,
            algorithm="ed25519",
            secret_key=signing_secret_key,
            public_key=signing_public_key,
        )
    ]
    with open(os.path.join(adir, "ovb.json"), "w", encoding="utf-8") as fh:
        fh.write(C.dumps_strict_json(ovb, separators=(",", ":")))

    report = verify(ovb, allow_unsigned_dryrun=False, trusted_keys=[signing_public_key])
    identity = {
        "agent": "Corvo/Arkhe",
        "agent_identity": agent_identity,
        "mmr_root": mmr_root,
        "trust_root_id": trust_root_id,
        "creator_key_id": CREATOR_KEY_ID,
        "rekor_env": "dryrun",
        "nodes": len(nodes),
        "allows": report["allows"],
        "rejects": report["rejects"],
        "tier_public": len(pub),
        "tier_restricted": len(res),
        "verification": report,
        "nota_calibracao": (
            "calibration_summary.samples = 0 de proposito. Calibracao exige "
            "oraculo: alguma fonte independente que diga se o atomo e "
            "verdadeiro. Este pipeline nao tem nenhuma -- a unica evidencia "
            "e o proprio corpus. Preencher o campo com um numero derivado da "
            "salience seria inventar acuracia. Fica zerado e declarado."
        ),
        "nota_timestamp": (
            "timestamp e o numero da linha no corpus, nao epoch. O corpus foi "
            "exportado sem data; a ordem e cronologica ascendente, entao a "
            "linha serve como tempo ordinal e nada mais."
        ),
    }
    with open(os.path.join(adir, "identity.json"), "w", encoding="utf-8") as fh:
        fh.write(C.dumps_strict_json(identity, indent=2))

    # MANIFEST sobre tudo que o pipeline produziu
    manifest_path = os.path.join(adir, "MANIFEST.sha256")
    lines = []
    for root, _dirs, files in sorted(os.walk(out_dir)):
        for f in sorted(files):
            if f == "MANIFEST.sha256":
                continue
            p = os.path.join(root, f)
            digest = hashlib.sha256()
            with open(p, "rb") as fb:
                for chunk in iter(lambda: fb.read(1 << 20), b""):
                    digest.update(chunk)
            rel = os.path.relpath(p, out_dir).replace("\\", "/")
            digest_hex = C._require_sha256(digest.hexdigest(), f"MANIFEST.sha256:{rel}")
            lines.append(f"{digest_hex}  {rel}")
    validated_entries = validate_manifest_sha256_lines(lines)
    with open(manifest_path, "w", encoding="utf-8") as fh:
        fh.write("\n".join(lines) + "\n")
    with open(manifest_path, encoding="utf-8") as fh:
        persisted_lines = fh.read().splitlines()
    if validate_manifest_sha256_lines(persisted_lines) != validated_entries:
        raise C.SchemaValidationError("falha na validação roundtrip de MANIFEST.sha256")

    print(f"[attest] nos: {len(nodes)} (Allow {report['allows']} / Reject {report['rejects']})")
    print(f"[attest] agent_identity: {agent_identity}")
    print(f"[attest] mmr_root:       {mmr_root}")
    print(
        f"[attest] verify ok: {report['ok']}  {('erros: ' + str(report['errors'])) if report['errors'] else ''}"
    )
    print(f"[attest] manifest: {len(lines)} arquivos")
    return identity


if __name__ == "__main__":
    run(sys.argv[1])
