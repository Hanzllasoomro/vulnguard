"""Train the Graph Attention Network detector on AST graphs.

    python -m vulnguard.ml.train_gnn [--epochs 25]

Saves a checkpoint to data/models/gnn.pt and metrics to gnn_metrics.json.
Runs on CPU (small graphs + small model), no GPU required.
"""
from __future__ import annotations

import argparse
import json
from collections import Counter

from ..config import MODELS_DIR
from .dataset import load_dataset
from .graph import build_vocab, code_to_data
from .gnn import build_model, GNN_MODEL_PATH


def _make_graphs(records, labels, vocab):
    import torch
    data_list = []
    for rec, y in zip(records, labels):
        d = code_to_data(rec["code"], rec["language"], vocab)
        if d is None:
            continue
        d.y = torch.tensor([int(y)], dtype=torch.long)
        data_list.append(d)
    return data_list


def train(epochs: int = 25, seed: int = 42, test_size: float = 0.2, report: bool = True):
    import torch
    import torch.nn.functional as F
    from torch_geometric.loader import DataLoader
    from sklearn.model_selection import train_test_split
    from sklearn.metrics import precision_recall_fscore_support, roc_auc_score

    torch.manual_seed(seed)
    ds = load_dataset()
    if len(ds) < 40:
        raise RuntimeError(f"Only {len(ds)} samples; run bootstrap first.")

    vocab = build_vocab(zip((r["code"] for r in ds.records),
                            (r["language"] for r in ds.records)))
    idx = list(range(len(ds)))
    tr, te = train_test_split(idx, test_size=test_size, random_state=seed,
                              stratify=ds.labels)
    tr_recs = [ds.records[i] for i in tr]; tr_lbl = [ds.labels[i] for i in tr]
    te_recs = [ds.records[i] for i in te]; te_lbl = [ds.labels[i] for i in te]

    train_graphs = _make_graphs(tr_recs, tr_lbl, vocab)
    test_graphs = _make_graphs(te_recs, te_lbl, vocab)
    if report:
        print(f"[gnn] vocab={len(vocab)} train_graphs={len(train_graphs)} test={len(test_graphs)}")

    arch = {"emb_dim": 64, "hidden": 64, "heads": 4}
    model = build_model(len(vocab), **arch)
    opt = torch.optim.Adam(model.parameters(), lr=1e-3, weight_decay=1e-4)

    counts = Counter(g.y.item() for g in train_graphs)
    total = sum(counts.values())
    weight = torch.tensor([total / (2 * counts.get(0, 1)), total / (2 * counts.get(1, 1))],
                          dtype=torch.float)

    train_loader = DataLoader(train_graphs, batch_size=32, shuffle=True)
    test_loader = DataLoader(test_graphs, batch_size=64)

    for epoch in range(1, epochs + 1):
        model.train()
        tot = 0.0
        for batch in train_loader:
            opt.zero_grad()
            out = model(batch.x, batch.edge_index, batch.batch)
            loss = F.cross_entropy(out, batch.y.view(-1), weight=weight)
            loss.backward()
            opt.step()
            tot += loss.item() * batch.num_graphs
        if report and (epoch % 5 == 0 or epoch == 1):
            print(f"[gnn] epoch {epoch:2d} loss={tot / max(1, len(train_graphs)):.4f}")

    # evaluate
    model.eval()
    y_true, y_pred, y_score = [], [], []
    with torch.no_grad():
        for batch in test_loader:
            out = model(batch.x, batch.edge_index, batch.batch)
            prob = torch.softmax(out, dim=1)[:, 1]
            y_score.extend(prob.tolist())
            y_pred.extend((prob >= 0.5).long().tolist())
            y_true.extend(batch.y.view(-1).tolist())
    p, r, f1, _ = precision_recall_fscore_support(y_true, y_pred, average="binary",
                                                  zero_division=0)
    auc = float(roc_auc_score(y_true, y_score)) if len(set(y_true)) > 1 else None

    ckpt = {
        "state_dict": model.state_dict(), "vocab": vocab, "arch": arch,
        "threshold": 0.5, "ml_threshold": 0.72,
        "metadata": {"n_samples": len(ds), "vocab_size": len(vocab),
                     "trained_graphs": len(train_graphs)},
    }
    torch.save(ckpt, GNN_MODEL_PATH)
    metrics = {"precision": round(float(p), 4), "recall": round(float(r), 4),
               "f1": round(float(f1), 4), "roc_auc": round(auc, 4) if auc else None,
               "n_train": len(train_graphs), "n_test": len(test_graphs),
               "vocab_size": len(vocab)}
    (MODELS_DIR / "gnn_metrics.json").write_text(json.dumps(metrics, indent=2))
    if report:
        print(f"[gnn] GAT  P={p:.3f} R={r:.3f} F1={f1:.3f} AUC={auc}")
        print(f"[gnn] saved -> {GNN_MODEL_PATH}")
    return metrics


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--epochs", type=int, default=25)
    args = ap.parse_args()
    train(epochs=args.epochs)
