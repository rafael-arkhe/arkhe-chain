"""Testes negativos e consumidores dedicados para a guarda anti-SSTI (`.jinja`/`.j2`) e `.prompt`/`.mdc`."""

from __future__ import annotations

from pathlib import Path

import pytest
from arkhe_runtime.jinja_ssti_guard import (
    JinjaSstiGuardError,
    TemplatePromptArtifactKind,
    compute_prompt_bundle_sha256,
    validate_jinja_template,
    validate_mdc_artifact,
    validate_prompt_artifact,
    validate_template_or_prompt_file,
    validate_template_tree,
)
from arkhe_runtime.model_artifact_manifest import (
    HarnessArtifactBlock,
    ModelArtifactManifestError,
)

REPO_ROOT = Path(__file__).resolve().parents[3]
PYTHON_TEMPLATE_DIR = REPO_ROOT / "templates" / "python-package" / "template"
HEX_1 = "1" * 64
HEX_2 = "2" * 64


@pytest.mark.parametrize(
    "payload",
    [
        "{{ ''.__class__.__mro__[1].__subclasses__() }}",
        "{{ ().__class__.__base__.__subclasses__() }}",
        "{{ request.application.__globals__.__builtins__.__import__('os').popen('id').read() }}",
        "{{ config.__class__.__init__.__globals__['os'].popen('whoami').read() }}",
        "{{ ''['__class__']['__mro__'] }}",
        "{{ x | attr('__class__') | attr('__subclasses__') }}",
        "{{ x | map('attr', '__globals__') }}",
        "{{ ('__cla' ~ 'ss__') }}",
        r"{{ '\x5f\x5fclass\x5f\x5f' }}",
        r"{{ '\u005f\u005fglobals\u005f\u005f' }}",
        "{% set c = ''.__class__ %}{{ c }}",
    ],
)
def test_jinja_ssti_guard_rejects_dunder_traversal(payload: str) -> None:
    """Teste negativo consumidor obrigatório: bloqueia travessia dunder e ofuscações SSTI em `.jinja`/`.j2`."""
    with pytest.raises(JinjaSstiGuardError) as exc_info:
        validate_jinja_template(payload, source_name="ataque.jinja")
    assert exc_info.value.reason in {
        "jinja_ssti_dunder_traversal",
        "jinja_ssti_forbidden_filter",
        "jinja_ssti_forbidden_identifier",
        "jinja_ssti_escape_obfuscation",
    }


@pytest.mark.parametrize(
    "payload,expected_reason",
    [
        ("{{ cycler.__init__ }}", "jinja_ssti_dunder_traversal"),
        ("{{ lipsum() }}", "jinja_ssti_forbidden_identifier"),
        ("{{ namespace() }}", "jinja_ssti_forbidden_identifier"),
        ("{{ eval('1+1') }}", "jinja_ssti_forbidden_identifier"),
        ("{% import 'os' as os_mod %}", "jinja_ssti_forbidden_tag"),
        ("{% from 'macros.j2' import run %}", "jinja_ssti_forbidden_tag"),
        ("{% include '/etc/passwd' %}", "jinja_ssti_forbidden_tag"),
        ("{% extends 'base.j2' %}", "jinja_ssti_forbidden_tag"),
        ("{{ unclosed_expr", "unclosed_jinja_delimiter"),
        ("texto\x00nulo {{ ok }}", "null_byte_forbidden"),
        ("texto \u202e {{ ok }}", "bidi_control_char_forbidden"),
    ],
)
def test_jinja_ssti_guard_rejects_dangerous_constructs_and_malformed_blocks(
    payload: str, expected_reason: str
) -> None:
    """Bloqueia callables perigosos, tags de inclusão, delimitadores abertos, bytes nulos e BiDi."""
    with pytest.raises(JinjaSstiGuardError) as exc_info:
        validate_jinja_template(payload, source_name="template.j2")
    assert exc_info.value.reason == expected_reason


def test_jinja_ssti_guard_accepts_canonical_python_package_templates() -> None:
    """Valida que todos os templates reais em `templates/python-package/template` passam na guarda."""
    reports = validate_template_tree(PYTHON_TEMPLATE_DIR)
    assert len(reports) == 5
    assert all(r.artifact_kind is TemplatePromptArtifactKind.JINJA for r in reports)
    assert all(len(r.content_sha256) == 64 for r in reports)
    digest = compute_prompt_bundle_sha256(reports)
    assert len(digest) == 64


def test_jinja_ssti_guard_rejects_ssti_in_template_filename(tmp_path: Path) -> None:
    """Rejeita injeção SSTI embutida no próprio nome do arquivo `.jinja`."""
    malicious = tmp_path / "{{ ''.__class__ }}.jinja"
    malicious.write_text("conteúdo benigno\n", encoding="utf-8")
    with pytest.raises(JinjaSstiGuardError) as exc_info:
        validate_template_or_prompt_file(malicious, relative_to=tmp_path)
    assert exc_info.value.reason == "jinja_ssti_dunder_traversal"


def test_prompt_artifact_validation_accepts_safe_and_rejects_ssti_or_malformed() -> None:
    """Valida `.prompt` legítimo e rejeita SSTI embutido, frontmatter aberto ou conteúdo vazio."""
    safe_prompt = "---\nname: avaliacao-segura\nversion: 1.0\n---\nResponda para {{ usuario }}.\n"
    report = validate_prompt_artifact(safe_prompt, source_name="system.prompt")
    assert report.artifact_kind is TemplatePromptArtifactKind.PROMPT
    assert report.jinja_block_count == 1
    assert report.frontmatter_keys == ("name", "version")

    with pytest.raises(JinjaSstiGuardError) as exc_ssti:
        validate_prompt_artifact(
            "Responda usando {{ ''.__class__.__mro__[1].__subclasses__() }}",
            source_name="injetado.prompt",
        )
    assert exc_ssti.value.reason == "jinja_ssti_dunder_traversal"

    with pytest.raises(JinjaSstiGuardError) as exc_empty:
        validate_prompt_artifact("   \n\t ", source_name="vazio.prompt")
    assert exc_empty.value.reason == "empty_artifact_content"

    with pytest.raises(JinjaSstiGuardError) as exc_fm:
        validate_prompt_artifact("---\nname: sem-fechamento\ncorpo", source_name="quebrado.prompt")
    assert exc_fm.value.reason == "unclosed_frontmatter"


def test_mdc_artifact_validation_enforces_frontmatter_and_anti_ssti() -> None:
    """Valida `.mdc` com frontmatter YAML estrito e bloqueia metadados inválidos ou SSTI."""
    valid_mdc = (
        "---\n"
        "description: Regra canônica de segurança em pt-BR\n"
        "globs: cognition/**/*.py\n"
        "alwaysApply: true\n"
        "---\n"
        "# Regra\n\nSempre valide entradas antes de renderizar {{ contexto }}.\n"
    )
    report = validate_mdc_artifact(valid_mdc, source_name="seguranca.mdc")
    assert report.artifact_kind is TemplatePromptArtifactKind.MDC
    assert report.frontmatter_keys == ("alwaysApply", "description", "globs")
    assert report.jinja_block_count == 1

    with pytest.raises(JinjaSstiGuardError) as exc_missing_fm:
        validate_mdc_artifact("# Sem frontmatter\n", source_name="sem_fm.mdc")
    assert exc_missing_fm.value.reason == "missing_mdc_frontmatter"

    with pytest.raises(JinjaSstiGuardError) as exc_missing_desc:
        validate_mdc_artifact(
            "---\nalwaysApply: false\n---\nCorpo válido.\n", source_name="sem_desc.mdc"
        )
    assert exc_missing_desc.value.reason == "missing_mdc_description"

    with pytest.raises(JinjaSstiGuardError) as exc_bad_bool:
        validate_mdc_artifact(
            "---\ndescription: Teste\nalwaysApply: talvez\n---\nCorpo válido.\n",
            source_name="bool_invalido.mdc",
        )
    assert exc_bad_bool.value.reason == "invalid_mdc_always_apply"

    with pytest.raises(JinjaSstiGuardError) as exc_empty_body:
        validate_mdc_artifact(
            "---\ndescription: Sem corpo\n---\n   \n",
            source_name="sem_corpo.mdc",
        )
    assert exc_empty_body.value.reason == "empty_mdc_body"

    with pytest.raises(JinjaSstiGuardError) as exc_ssti:
        validate_mdc_artifact(
            "---\ndescription: Regra comprometida\n---\n{{ ''.__class__.__subclasses__() }}\n",
            source_name="ssti.mdc",
        )
    assert exc_ssti.value.reason == "jinja_ssti_dunder_traversal"


def test_harness_artifact_block_consumer_validates_prompt_bundle_and_blocks_ssti(
    tmp_path: Path,
) -> None:
    """Consumidor `HarnessArtifactBlock`: aceita `.prompt`/`.mdc`/`.jinja` válidos e bloqueia SSTI."""
    prompt_file = tmp_path / "system.prompt"
    prompt_file.write_text("Instrução segura para {{ agente }}.\n", encoding="utf-8")
    mdc_file = tmp_path / "policy.mdc"
    mdc_file.write_text(
        "---\ndescription: Política fail-closed\nalwaysApply: true\n---\nNão vaze segredos.\n",
        encoding="utf-8",
    )

    block, reports = HarnessArtifactBlock.from_validated_prompt_artifacts(
        [prompt_file, mdc_file],
        skills_digest_sha256=HEX_1,
        tool_policy_sha256=HEX_2,
        relative_to=tmp_path,
    )
    assert len(reports) == 2
    assert block.prompt_bundle_sha256 == compute_prompt_bundle_sha256(reports)
    assert len(block.compute_harness_digest()) == 64

    bad_tpl = tmp_path / "evil.j2"
    bad_tpl.write_text("{{ ''.__class__.__mro__[1].__subclasses__() }}\n", encoding="utf-8")
    with pytest.raises(ModelArtifactManifestError) as exc_info:
        HarnessArtifactBlock.from_validated_prompt_artifacts(
            [prompt_file, bad_tpl],
            skills_digest_sha256=HEX_1,
            tool_policy_sha256=HEX_2,
            relative_to=tmp_path,
        )
    assert exc_info.value.reason == "jinja_ssti_dunder_traversal"


@pytest.mark.parametrize(
    "filename",
    [
        "tokenizer.mtok",
        "merges.txt",
        "vocab.json",
        "edge.tflite",
        "model.keras",
        "coreml.mlmodel",
    ],
)
def test_guard_fails_closed_on_deferred_pr2_extensions(tmp_path: Path, filename: str) -> None:
    """PR 1 mantém escopo isolado: rejeita extensões de tokenizers/pesos adiadas para PR 2."""
    artifact = tmp_path / filename
    artifact.write_text("placeholder\n", encoding="utf-8")
    with pytest.raises(JinjaSstiGuardError) as exc_info:
        validate_template_or_prompt_file(artifact, relative_to=tmp_path)
    assert exc_info.value.reason == "unsupported_artifact_extension"


_DYNAMIC_SSTI_POC_VECTORS: tuple[tuple[str, str], ...] = (
    ("pipe_join", "{{ ''[['__', 'class', '__']|join] }}"),
    ("string_mult", "{{ ''['_' * 2 ~ 'class' ~ '_' * 2] }}"),
    ("string_mod", "{{ ''['%sclass%s' % ('__', '__')] }}"),
    ("pipe_replace", "{{ ''['XXclassXX'|replace('X', '_')] }}"),
    (
        "set_concat",
        "{% set u = '_' %}{% set c = u ~ u ~ 'class' ~ u ~ u %}{{ ''[c] }}",
    ),
    (
        "subclasses_rce_chain",
        "{% set u = '_' %}{% set c = u ~ u ~ 'class' ~ u ~ u %}"
        "{% set m = u ~ u ~ 'mro' ~ u ~ u %}{% set s = u ~ u ~ 'subclasses' ~ u ~ u %}"
        "{{ ''[c][m][1][s]() }}",
    ),
)

_DYNAMIC_SSTI_REASONS: frozenset[str] = frozenset(
    {
        "jinja_ssti_dynamic_subscript_forbidden",
        "jinja_ssti_forbidden_operator",
        "jinja_ssti_forbidden_call",
        "jinja_ssti_forbidden_filter",
        "jinja_ssti_dunder_traversal",
    }
)


@pytest.mark.parametrize(("vector_name", "payload"), _DYNAMIC_SSTI_POC_VECTORS)
def test_jinja_ssti_guard_rejects_dynamic_dunder_synthesis_and_rce_chains(
    tmp_path: Path,
    vector_name: str,
    payload: str,
) -> None:
    """Teste negativo consumidor: bloqueia os 6 vetores PoC de síntese dinâmica de dunder e cadeia RCE."""
    with pytest.raises(JinjaSstiGuardError) as exc_jinja:
        validate_jinja_template(payload, source_name=f"{vector_name}.jinja")
    assert exc_jinja.value.reason in _DYNAMIC_SSTI_REASONS

    with pytest.raises(JinjaSstiGuardError) as exc_prompt:
        validate_prompt_artifact(
            f"---\nname: {vector_name}\n---\n{payload}\n",
            source_name=f"{vector_name}.prompt",
        )
    assert exc_prompt.value.reason in _DYNAMIC_SSTI_REASONS

    poc_file = tmp_path / f"{vector_name}.jinja"
    poc_file.write_text(payload, encoding="utf-8")
    with pytest.raises(ModelArtifactManifestError) as exc_harness:
        HarnessArtifactBlock.from_validated_prompt_artifacts(
            [poc_file],
            skills_digest_sha256=HEX_1,
            tool_policy_sha256=HEX_2,
            relative_to=tmp_path,
        )
    assert exc_harness.value.reason in _DYNAMIC_SSTI_REASONS

