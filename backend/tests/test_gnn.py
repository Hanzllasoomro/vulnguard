"""GNN graph-extraction + detector tests (skipped if torch is absent)."""
import pytest

from vulnguard.ml.graph import ast_nodes_and_edges


def test_ast_graph_extraction():
    res = ast_nodes_and_edges("int add(int a, int b){ return a + b; }", "c")
    assert res is not None
    types, esrc, edst = res
    assert len(types) > 3                  # several AST nodes
    assert len(esrc) == len(edst)          # undirected edge pairs
    assert "function_definition" in types


def test_ast_graph_python():
    res = ast_nodes_and_edges("def f(x):\n    return x + 1", "python")
    assert res is not None and "function_definition" in res[0]


def test_gnn_detector_predicts():
    torch = pytest.importorskip("torch")
    pytest.importorskip("torch_geometric")
    from vulnguard.ml.gnn import GNN_MODEL_PATH, GNNDetector
    if not GNN_MODEL_PATH.exists():
        pytest.skip("gnn.pt not trained")
    det = GNNDetector.load()
    # rule layer guarantees this is flagged regardless of the GNN score
    r = det.predict("void f(char* s){ char b[8]; strcpy(b, s); }", "c")
    assert r.is_vulnerable and r.predicted_cwe == "CWE-120"
    assert "gnn_score" in r.metrics
    # benign code is safe
    assert not det.predict("def add(a, b):\n    return a + b", "python").is_vulnerable
