"""Graph Attention Network detector (phase-2 research prototype).

A GAT over AST graphs classifies a function as vulnerable/safe based on its
*structure* rather than its tokens — the direction the proposal argues is needed
to beat lexical false positives. It implements the same ``Detector`` interface
as the sklearn model, so it drops into the registry with no other changes.
"""
from __future__ import annotations

from typing import Optional

from ..config import MODELS_DIR
from ..features.metrics import structural_metrics
from .detector import Detector, DetectionResult, resolve_verdict, _collect_signals

GNN_MODEL_PATH = MODELS_DIR / "gnn.pt"


def build_model(vocab_size: int, emb_dim: int = 64, hidden: int = 64,
                heads: int = 4, num_classes: int = 2):
    import torch
    import torch.nn.functional as F
    from torch import nn
    from torch_geometric.nn import GATConv, global_mean_pool

    class GAT(nn.Module):
        def __init__(self):
            super().__init__()
            self.emb = nn.Embedding(vocab_size, emb_dim)
            self.g1 = GATConv(emb_dim, hidden, heads=heads, dropout=0.2)
            self.g2 = GATConv(hidden * heads, hidden, heads=1, dropout=0.2)
            self.lin = nn.Linear(hidden, num_classes)

        def forward(self, x, edge_index, batch):
            h = self.emb(x)
            h = F.elu(self.g1(h, edge_index))
            h = F.elu(self.g2(h, edge_index))
            h = global_mean_pool(h, batch)
            return self.lin(h)

    return GAT()


class GNNDetector(Detector):
    name = "gnn_gat"

    def __init__(self, model, vocab: dict, threshold: float = 0.5,
                 ml_threshold: float = 0.72, metadata: Optional[dict] = None):
        import torch
        self._torch = torch
        self.model = model
        self.model.eval()
        self.vocab = vocab
        self.threshold = threshold
        self.ml_threshold = ml_threshold
        self.metadata = metadata or {}

    @classmethod
    def load(cls, path: Optional[str] = None) -> "GNNDetector":
        import torch
        path = path or GNN_MODEL_PATH
        ckpt = torch.load(path, map_location="cpu", weights_only=False)
        model = build_model(len(ckpt["vocab"]), **ckpt.get("arch", {}))
        model.load_state_dict(ckpt["state_dict"])
        return cls(model, ckpt["vocab"], ckpt.get("threshold", 0.5),
                   ckpt.get("ml_threshold", 0.72), ckpt.get("metadata"))

    def _gnn_score(self, code: str, language: str) -> float:
        from .graph import code_to_data
        data = code_to_data(code, language, self.vocab)
        if data is None:
            return 0.0
        torch = self._torch
        with torch.no_grad():
            batch = torch.zeros(data.num_nodes, dtype=torch.long)
            logits = self.model(data.x, data.edge_index, batch)
            prob = torch.softmax(logits, dim=1)[0, 1].item()
        return float(prob)

    def predict(self, code: str, language: str) -> DetectionResult:
        language = (language or "unknown").lower()
        gnn_score = self._gnn_score(code, language)
        v = resolve_verdict(gnn_score, code, language, self.threshold, self.ml_threshold)
        metrics = structural_metrics(code, language)
        signals = _collect_signals(code, language, metrics)
        if v["rationale"]:
            signals.insert(0, f"{v['cwe']}: {v['rationale']}")
        if not v["is_vuln"] and v["safe"]:
            signals.insert(0, "Secure pattern detected: " + ", ".join(v["safe"]))
        result = DetectionResult(
            is_vulnerable=v["is_vuln"], score=round(v["score"], 4), language=language,
            predicted_cwe=v["cwe"], cwe_confidence=v["cwe_conf"], detector=self.name,
            metrics=metrics, signals=signals)
        result.metrics["cwe_source"] = v["cwe_source"]
        result.metrics["gnn_score"] = round(gnn_score, 4)
        return result
