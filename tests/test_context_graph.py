"""The context graph is a fork-only view: the private repo never had it, so a sync that
copies memory_views.py across drops it silently. That happened on 2026-10-30 and the
README kept advertising /memory/graph for a month. These checks fail the sync instead."""
from app.views import memory_views as mv


def _paths():
    return {r.path for r in mv.router.routes}


def test_graph_routes_exist():
    assert {"/api/memory/graph", "/memory/graph"} <= _paths()


def test_graph_js_is_injected_into_both_pages():
    for html in (mv._render_page(), mv._render_graph_page()):
        assert "%%GRAPH_JS%%" not in html
        assert "function loadGraph(" in html


def test_ai_memory_page_has_the_graph_tab():
    html = mv._render_page()
    assert 'data-p="graph"' in html and 'id="pane-graph"' in html
