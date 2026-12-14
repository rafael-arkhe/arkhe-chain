# catedral_os_v280/tests/test_dashboard.py
"""Testes do dashboard (L5): figuras Plotly + fallback estatico."""

import numpy as np
import plotly.graph_objs as go
import pytest

from catedral_os.orchestration.v280.dashboard.dash_app import (
    CAMERA_PRESET_ORDER,
    CURRENT_STATE,
    DASH_AVAILABLE,
    EXPORT_PNG_ACTION,
    LEDGER_ALERT_MESSAGE,
    MODEBAR_STYLE,
    MOMENTARY_CAMERA_ACTIONS,
    STATEFUL_CAMERA_PRESETS,
    build_app,
    compute_camera_eye,
    compute_ledger_alert_state,
    compute_update_controls_state,
    create_tunnel_figure,
    export_static_html,
    format_tunnel_table_data,
    get_metrics,
    summarize_tunnel_grid,
    update_state,
)


def _walk_dash_tree(node):
    """Itera por todos os componentes de uma arvore de layout Dash."""
    if node is None:
        return
    if isinstance(node, (list, tuple)):
        for item in node:
            yield from _walk_dash_tree(item)
        return
    yield node
    children = getattr(node, "children", None)
    if children is not None:
        yield from _walk_dash_tree(children)


def test_metrics_defaults():
    CURRENT_STATE["phi_total"] = None
    m = get_metrics()
    assert m["phi_star"] == 0.85
    assert m["chain_ok"] is True or m["chain_ok"] is False


def test_update_state_mirror():
    update_state({"phi_total": 0.9, "tunnel_grid": np.ones((16, 16))})
    assert get_metrics()["phi_total"] == 0.9


def test_create_tunnel_figure():
    fig = create_tunnel_figure()
    assert isinstance(fig, go.Figure)
    assert len(fig.data) == 1


def test_create_tunnel_figure_modebar_contrast_and_no_svg_title():
    update_state({"phi_total": 0.769, "tunnel_grid": np.linspace(0.12, 0.94, 256).reshape(16, 16)})
    fig = create_tunnel_figure()
    # SC 1.4.11: modebar high-contrast colors
    assert fig.layout.modebar.bgcolor == MODEBAR_STYLE["bgcolor"] == "#ffffff"
    assert fig.layout.modebar.color == MODEBAR_STYLE["color"] == "#1a2433"
    assert fig.layout.modebar.activecolor == MODEBAR_STYLE["activecolor"] == "#0b57d0"
    # SC 1.4.10: no overflowing in-canvas SVG title
    assert fig.layout.title.text is None
    # uirevision preserves user camera across refreshes
    assert fig.layout.uirevision == "tunnel-camera"


def test_summarize_and_format_helpers_edge_cases():
    # Normal 16x16 grid
    grid = np.linspace(0.12, 0.94, 256).reshape(16, 16)
    summary = summarize_tunnel_grid(grid=grid, phi_total=0.769)
    assert summary["rows"] == 16
    assert summary["cols"] == 16
    assert summary["min"] == pytest.approx(0.12)
    assert summary["max"] == pytest.approx(0.94)
    assert "mínimo 0.120" in summary["text"]
    assert "máximo 0.940" in summary["text"]

    table = format_tunnel_table_data(grid=grid)
    assert len(table["col_headers"]) == 16
    assert table["col_headers"][0] == "X0"
    assert table["col_headers"][-1] == "X15"
    assert len(table["body_rows"]) == 16
    assert table["body_rows"][0][0] == "Y0"

    # phi_total is None and empty grid
    CURRENT_STATE["phi_total"] = None
    empty_summary = summarize_tunnel_grid(grid=np.empty((0, 0)), phi_total=None)
    assert empty_summary["rows"] == 0
    assert empty_summary["min"] is None
    assert "0.000" in empty_summary["text"]
    empty_table = format_tunnel_table_data(grid=np.empty((0, 0)))
    assert empty_table["body_rows"] == []

    # Non-16x16 grid (e.g. 3x4)
    small_grid = np.arange(12, dtype=float).reshape(3, 4) / 12.0
    small_table = format_tunnel_table_data(grid=small_grid)
    assert small_table["rows"] == 3
    assert small_table["cols"] == 4
    assert len(small_table["col_headers"]) == 4
    assert len(small_table["body_rows"]) == 3
    update_state({"tunnel_grid": small_grid})
    fig = create_tunnel_figure()
    assert isinstance(fig, go.Figure)


def test_compute_camera_eye_presets_and_rotation():
    eye_top, label_top = compute_camera_eye("Vista Superior")
    assert eye_top["z"] > 2.0
    assert label_top == "Vista Superior"

    eye_rot, label_rot = compute_camera_eye("Girar Esquerda", {"x": 1.0, "y": 0.0, "z": 1.0})
    assert eye_rot["y"] > 0.0
    assert label_rot == "Girar Esquerda"

    eye_reset, label_reset = compute_camera_eye("Redefinir", eye_rot)
    assert label_reset == "Vista Padrão"
    assert eye_reset["z"] == pytest.approx(0.95)

    # Zoom in / Zoom out scale scene.camera.eye distance and clamp safely
    base_eye = {"x": 1.45, "y": 1.45, "z": 0.95}
    base_dist = (base_eye["x"] ** 2 + base_eye["y"] ** 2 + base_eye["z"] ** 2) ** 0.5
    eye_in, label_in = compute_camera_eye("Ampliar", base_eye)
    in_dist = (eye_in["x"] ** 2 + eye_in["y"] ** 2 + eye_in["z"] ** 2) ** 0.5
    assert label_in == "Ampliar"
    assert in_dist < base_dist

    eye_out, label_out = compute_camera_eye("Reduzir", base_eye)
    out_dist = (eye_out["x"] ** 2 + eye_out["y"] ** 2 + eye_out["z"] ** 2) ** 0.5
    assert label_out == "Reduzir"
    assert out_dist > base_dist


def test_dash_available_constant():
    # dash é opcional; a constante espelha o ambiente real.
    assert isinstance(DASH_AVAILABLE, bool)


def test_export_static_html(tmp_path):
    update_state({"phi_total": 0.7, "tunnel_grid": np.zeros((16, 16))})
    path = str(tmp_path / "dash.html")
    result = export_static_html(path)
    assert result == path
    with open(path, encoding="utf-8") as f:
        html = f.read()
    assert "plotly" in html.lower()


def test_export_static_html_accessibility(tmp_path):
    grid = np.linspace(0.12, 0.94, 256).reshape(16, 16)
    update_state({"phi_total": 0.769, "tunnel_grid": grid})
    path = str(tmp_path / "dash_a11y.html")
    export_static_html(path)
    with open(path, encoding="utf-8") as f:
        html = f.read()
    assert '<html lang="pt-BR">' in html
    assert "<title>" in html and "</title>" in html
    assert "<main>" in html and "</main>" in html
    assert "<h1>" in html and "</h1>" in html
    # SC 1.1.1 & SC 4.1.2: non-hiding ARIA region wrapper, text summary, collapsible semantic table
    assert 'role="region"' in html
    assert 'role="img"' not in html
    assert "aria-label=" in html
    assert 'aria-describedby="tunnel-summary"' in html
    assert 'id="tunnel-summary"' in html
    assert "mínimo 0.120" in html and "máximo 0.940" in html
    assert "<details" in html and "<summary>" in html
    assert "<caption>" in html and "<thead>" in html
    assert '<th scope="col">' in html
    assert '<th scope="row">' in html
    assert "overflow-x: auto" in html
    # SC 2.1.1: keyboard camera preset toolbar and aria-live status
    assert 'role="toolbar"' in html
    for preset in CAMERA_PRESET_ORDER:
        assert f'data-preset="{preset}"' in html
    assert 'type="button"' in html
    assert ":focus-visible" in html
    assert 'aria-live="polite"' in html
    assert "Plotly.relayout" in html
    assert "Plotly.downloadImage" in html
    # SC 2.1.1 & SC 4.1.2: Plotly ModeBar enabled and patched for keyboard & AT access
    assert '"displayModeBar": true' in html
    assert '"displayModeBar": false' not in html
    assert ".modebar-btn:focus-visible" in html
    assert "MutationObserver" in html
    assert "btn.setAttribute('tabindex', '0')" in html
    assert "btn.setAttribute('role', 'button')" in html
    assert "btn.getAttribute('data-title')" in html
    assert "event.key === 'Enter'" in html
    # Native zoom & PNG export buttons and stateful vs momentary aria-pressed semantics
    assert 'data-preset="Ampliar"' in html
    assert 'data-preset="Reduzir"' in html
    assert f'data-action="export-png">{EXPORT_PNG_ACTION}</button>' in html
    for preset in STATEFUL_CAMERA_PRESETS:
        expected_pressed = "true" if preset == "Vista Padrão" else "false"
        assert f'data-preset="{preset}" aria-pressed="{expected_pressed}"' in html
    for action in MOMENTARY_CAMERA_ACTIONS:
        assert f'data-preset="{action}">{action}</button>' in html
        assert f'data-preset="{action}" aria-pressed=' not in html
    assert 'data-action="export-png" aria-pressed=' not in html
    # SC 1.4.11 & SC 1.4.10: high-contrast palette and heading with Phi_total
    assert "#1a2433" in html
    assert "#0b57d0" in html
    assert "Phi_total = 0.769" in html


@pytest.mark.skipif(not DASH_AVAILABLE, reason="dash nao instalado")
def test_build_app_accessibility_structure():
    from dash import dcc, html

    grid = np.linspace(0.12, 0.94, 256).reshape(16, 16)
    update_state({"phi_total": 0.769, "tunnel_grid": grid})
    app = build_app()

    # SC 1.3.1: root landmark is <main>, no skipped H3, sibling H2 headings
    assert isinstance(app.layout, html.Main)
    components = list(_walk_dash_tree(app.layout))
    assert any(isinstance(c, html.H1) for c in components)
    h2s = [c for c in components if isinstance(c, html.H2)]
    assert len(h2s) >= 2
    assert not any(isinstance(c, html.H3) for c in components)

    # SC 1.4.10: wrapping Flexbox layout instead of fixed 20%/78% inline-block
    flex_containers = [
        c
        for c in components
        if isinstance(getattr(c, "style", None), dict)
        and c.style.get("display") == "flex"
        and c.style.get("flexWrap") == "wrap"
    ]
    assert len(flex_containers) >= 1
    for c in components:
        style = getattr(c, "style", None)
        if isinstance(style, dict):
            assert style.get("width") not in ("20%", "78%")

    # SC 1.1.1 & SC 4.1.2: role="region" wrapper (non-hiding), summary, collapsible details table
    wrappers = [c for c in components if getattr(c, "id", None) == "tunnel-3d-wrapper"]
    assert len(wrappers) == 1
    assert getattr(wrappers[0], "role", None) == "region"
    assert any(isinstance(c, html.Details) for c in components)
    assert any(isinstance(c, html.Table) for c in components)
    assert any(isinstance(c, html.Caption) for c in components)

    # SC 2.1.1 & SC 4.1.2: native toolbar buttons, displayModeBar=True + client a11y hook, stateful vs momentary ARIA
    graphs = [c for c in components if isinstance(c, dcc.Graph) and c.id == "tunnel-3d"]
    assert len(graphs) == 1
    assert graphs[0].config["displayModeBar"] is True
    assert ".modebar-btn:focus-visible" in app.index_string
    assert "MutationObserver" in app.index_string
    assert "btn.setAttribute('tabindex', '0')" in app.index_string
    assert "btn.setAttribute('role', 'button')" in app.index_string

    buttons = [c for c in components if isinstance(c, html.Button)]
    buttons_by_label = {b.children: b for b in buttons}
    for preset in CAMERA_PRESET_ORDER:
        assert preset in buttons_by_label
        assert buttons_by_label[preset].type == "button"
    assert EXPORT_PNG_ACTION in buttons_by_label
    assert buttons_by_label[EXPORT_PNG_ACTION].type == "button"
    for preset in STATEFUL_CAMERA_PRESETS:
        expected_pressed = "true" if preset == "Vista Padrão" else "false"
        assert getattr(buttons_by_label[preset], "aria-pressed", None) == expected_pressed
    for action in (*MOMENTARY_CAMERA_ACTIONS, EXPORT_PNG_ACTION):
        assert getattr(buttons_by_label[action], "aria-pressed", None) is None
    assert any(isinstance(c, dcc.Store) and c.id == "camera-state" for c in components)

    # SC 2.2.2 & SC 4.1.3: pause toggle, interval dropdown, polite status, assertive alert
    assert any(isinstance(c, html.Button) and c.id == "updates-toggle-btn" for c in components)
    assert any(isinstance(c, html.Button) and c.id == "refresh-now-btn" for c in components)
    assert any(isinstance(c, dcc.Dropdown) and c.id == "interval-select" for c in components)
    assert any(
        getattr(c, "id", None) == "updates-status" and getattr(c, "role", None) == "status"
        for c in components
    )
    assert any(
        getattr(c, "id", None) == "ledger-alert" and getattr(c, "role", None) == "alert"
        for c in components
    )


def test_compute_update_controls_state():
    # Toggle pauses interval
    paused = compute_update_controls_state(
        "updates-toggle-btn", 1000, {"paused": False, "interval_ms": 1000}
    )
    assert paused["paused"] is True
    assert paused["interval_disabled"] is True
    assert paused["aria_pressed"] == "true"
    assert paused["dropdown_value"] == 0
    assert "pausadas" in paused["status_text"]

    # Toggle again resumes with previous interval
    resumed = compute_update_controls_state(
        "updates-toggle-btn", 0, {"paused": True, "interval_ms": 5000}
    )
    assert resumed["paused"] is False
    assert resumed["interval_disabled"] is False
    assert resumed["interval_ms"] == 5000
    assert resumed["aria_pressed"] == "false"
    assert resumed["dropdown_value"] == 5000

    # Dropdown changes interval and resumes
    changed = compute_update_controls_state(
        "interval-select", 2000, {"paused": True, "interval_ms": 1000}
    )
    assert changed["paused"] is False
    assert changed["interval_disabled"] is False
    assert changed["interval_ms"] == 2000
    assert "2s" in changed["status_text"]

    # Dropdown selecting 0 (Pausado) disables interval
    dd_paused = compute_update_controls_state(
        "interval-select", 0, {"paused": False, "interval_ms": 2000}
    )
    assert dd_paused["paused"] is True
    assert dd_paused["interval_disabled"] is True
    assert dd_paused["interval_ms"] == 2000


def test_compute_ledger_alert_state_deduplicates():
    # Transition True -> False emits alert once
    msg, next_ok = compute_ledger_alert_state(False, True)
    assert msg == LEDGER_ALERT_MESSAGE
    assert next_ok is False

    # Repeated False -> False deduplicates (None -> dash.no_update)
    msg_dup, next_ok_dup = compute_ledger_alert_state(False, False)
    assert msg_dup is None
    assert next_ok_dup is False

    # Recovery False -> True clears alert
    msg_clear, next_ok_clear = compute_ledger_alert_state(True, False)
    assert msg_clear == ""
    assert next_ok_clear is True

    # Steady True -> True does not emit redundant updates
    msg_steady, next_ok_steady = compute_ledger_alert_state(True, True)
    assert msg_steady is None
    assert next_ok_steady is True
