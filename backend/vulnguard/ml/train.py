"""Train + evaluate the vulnerability detector.

Builds two scikit-learn pipelines that share the fused feature space:
  * **vuln**  — binary  (vulnerable vs safe)
  * **cwe**   — multiclass CWE, trained on the vulnerable subset only.

Saves a joblib bundle to ``settings.model_path`` and an evaluation report
(precision / recall / F1 / confusion matrix) alongside it.
"""
from __future__ import annotations

import json
from collections import Counter
from pathlib import Path
from typing import Optional

import joblib
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.preprocessing import MaxAbsScaler
from sklearn.metrics import (
    classification_report, confusion_matrix, precision_recall_fscore_support,
    roc_auc_score,
)
from sklearn.model_selection import train_test_split
from sklearn.pipeline import Pipeline, FeatureUnion

from ..config import settings, MODELS_DIR
from .dataset import load_dataset, Dataset
from .features import CodeTextExtractor, StructuralFeatures

_MIN_CWE_SUPPORT = 5   # need a few examples per CWE to include it


def build_vuln_pipeline() -> Pipeline:
    features = FeatureUnion([
        ("lexical", Pipeline([
            ("extract", CodeTextExtractor()),
            ("tfidf", TfidfVectorizer(
                ngram_range=(1, 2), min_df=2, max_features=20000, sublinear_tf=True,
            )),
        ])),
        ("structural", Pipeline([
            ("metrics", StructuralFeatures()),
            ("scale", MaxAbsScaler()),
        ])),
    ])
    return Pipeline([
        ("features", features),
        ("clf", LogisticRegression(
            max_iter=5000, class_weight="balanced", C=4.0, n_jobs=-1,
        )),
    ])


def build_cwe_pipeline() -> Pipeline:
    features = FeatureUnion([
        ("lexical", Pipeline([
            ("extract", CodeTextExtractor()),
            ("tfidf", TfidfVectorizer(
                ngram_range=(1, 2), min_df=1, max_features=20000, sublinear_tf=True,
            )),
        ])),
        ("structural", Pipeline([
            ("metrics", StructuralFeatures()),
            ("scale", MaxAbsScaler()),
        ])),
    ])
    return Pipeline([
        ("features", features),
        ("clf", LogisticRegression(max_iter=5000, class_weight="balanced", C=4.0)),
    ])


def _split(ds: Dataset, test_size: float, seed: int):
    idx = list(range(len(ds)))
    strat = ds.labels if min(Counter(ds.labels).values()) >= 2 else None
    tr, te = train_test_split(idx, test_size=test_size, random_state=seed, stratify=strat)
    pick = lambda src, ids: [src[i] for i in ids]
    return (
        pick(ds.records, tr), pick(ds.labels, tr), pick(ds.cwes, tr), pick(ds.sources, tr),
        pick(ds.records, te), pick(ds.labels, te), pick(ds.cwes, te), pick(ds.sources, te),
    )


def train(model_path: Optional[str] = None, test_size: float = 0.2,
          seed: int = 42, report: bool = True) -> dict:
    ds = load_dataset()
    if len(ds) < 20:
        raise RuntimeError(
            f"Only {len(ds)} samples in DB. Run ingestion/bootstrap first."
        )
    if min(ds.label_counts.values()) < 2:
        raise RuntimeError(f"Need both classes present; got {ds.label_counts}.")

    Xtr, ytr, ctr, str_, Xte, yte, cte, ste = _split(ds, test_size, seed)

    # --- binary vulnerability model --------------------------------------
    # A real CVE's post-fix function is ~identical to its vulnerable version, so
    # it cannot be separated lexically (this is what phase-2 CPG/GNN is for).
    # We therefore exclude real "fixed" negatives from binary TRAINING and train
    # the detector as vulnerable-vs-benign; those samples still power matching,
    # remediation, and the CWE model. Real vulnerable POSITIVES are kept.
    _REAL = {"github", "cvefixes", "osv", "nvd"}
    bin_idx = [i for i in range(len(Xtr)) if not (ytr[i] == 0 and str_[i] in _REAL)]
    Xtr_b = [Xtr[i] for i in bin_idx]
    ytr_b = [ytr[i] for i in bin_idx]
    vuln = build_vuln_pipeline()
    vuln.fit(Xtr_b, ytr_b)

    # Headline metrics reflect the detector's actual task (vulnerable vs benign),
    # so post-fix near-duplicates (real label-0) are excluded from the headline
    # test set too; they are evaluated separately as the "hard" case below.
    keep_te = [i for i in range(len(Xte)) if not (yte[i] == 0 and ste[i] in _REAL)]
    Xte_h = [Xte[i] for i in keep_te]
    yte_h = [yte[i] for i in keep_te]
    ypred = vuln.predict(Xte_h)
    try:
        yscore = vuln.predict_proba(Xte_h)[:, 1]
        auc = float(roc_auc_score(yte_h, yscore)) if len(set(yte_h)) > 1 else None
    except Exception:
        auc = None
    p, r, f1, _ = precision_recall_fscore_support(
        yte_h, ypred, average="binary", zero_division=0)
    ypred_full = vuln.predict(Xte)   # for per-source / recall breakdowns below

    # Per-source breakdown: real CVE data is far harder than synthetic, so we
    # report them separately for an honest picture.
    _REAL = {"github", "cvefixes", "osv", "nvd"}
    def _subset_f1(pred_true):
        rows = [(pp, tt) for pp, tt, keep in pred_true if keep]
        if len({t for _, t in rows}) < 2:
            return None
        pp = [x for x, _ in rows]; tt = [y for _, y in rows]
        _, _, sf1, _ = precision_recall_fscore_support(tt, pp, average="binary", zero_division=0)
        return round(float(sf1), 4)
    triples = list(zip(ypred_full, yte, ste))
    f1_real = _subset_f1([(pp, tt, (sc in _REAL)) for pp, tt, sc in triples])
    f1_syn = _subset_f1([(pp, tt, (sc not in _REAL)) for pp, tt, sc in triples])
    # Deployment-relevant: recall on REAL vulnerable code, and specificity on benign.
    real_pos = [pp for pp, tt, sc in triples if tt == 1 and sc in _REAL]
    real_recall = round(sum(real_pos) / len(real_pos), 4) if real_pos else None
    benign = [pp for pp, tt, sc in zip(ypred_full, yte, ste)
              if tt == 0 and sc in ("synthetic-benign",)]
    benign_specificity = round(sum(1 for x in benign if x == 0) / len(benign), 4) if benign else None

    # --- CWE multiclass (vulnerable rows with sufficiently common CWEs) ---
    cwe_pipeline = None
    cwe_report = None
    vuln_idx = [i for i, (lbl, c) in enumerate(zip(ytr, ctr)) if lbl == 1 and c]
    cwe_counts = Counter(ctr[i] for i in vuln_idx)
    keep = {c for c, n in cwe_counts.items() if n >= _MIN_CWE_SUPPORT}
    if len(keep) >= 2:
        cx = [Xtr[i] for i in vuln_idx if ctr[i] in keep]
        cy = [ctr[i] for i in vuln_idx if ctr[i] in keep]
        cwe_pipeline = build_cwe_pipeline()
        cwe_pipeline.fit(cx, cy)
        # evaluate on vulnerable test rows with known kept CWEs
        te_idx = [i for i, (lbl, c) in enumerate(zip(yte, cte)) if lbl == 1 and c in keep]
        if te_idx:
            cxe = [Xte[i] for i in te_idx]
            cye = [cte[i] for i in te_idx]
            cwe_report = classification_report(
                cye, cwe_pipeline.predict(cxe), zero_division=0, output_dict=True)

    # --- hybrid (rules + ML) CWE accuracy on vulnerable test rows ---------
    from .cwe_rules import classify_cwe_rules
    hy_total = hy_correct = rule_fired = ml_only_total = ml_only_correct = 0
    for rec, lbl, true_cwe in zip(Xte, yte, cte):
        if lbl != 1 or not true_cwe:
            continue
        hy_total += 1
        hint = classify_cwe_rules(rec["code"], rec["language"])
        if hint is not None:
            pred = hint.cwe
            rule_fired += 1
        elif cwe_pipeline is not None:
            pred = str(cwe_pipeline.predict([rec])[0])
        else:
            pred = None
        if pred == true_cwe:
            hy_correct += 1
        # ML-only baseline (no rules) for comparison
        if cwe_pipeline is not None:
            ml_only_total += 1
            if str(cwe_pipeline.predict([rec])[0]) == true_cwe:
                ml_only_correct += 1
    hybrid_acc = round(hy_correct / hy_total, 4) if hy_total else None
    ml_acc = round(ml_only_correct / ml_only_total, 4) if ml_only_total else None
    rule_cov = round(rule_fired / hy_total, 4) if hy_total else None

    bundle = {
        "name": "tfidf_lr",
        "vuln": vuln,
        "cwe": cwe_pipeline,
        "threshold": 0.5,
        "metadata": {
            "n_samples": len(ds),
            "label_counts": ds.label_counts,
            "cwe_classes": sorted(keep) if cwe_pipeline else [],
        },
    }
    model_path = model_path or settings.model_path
    Path(model_path).parent.mkdir(parents=True, exist_ok=True)
    joblib.dump(bundle, model_path)

    metrics = {
        "n_samples": len(ds),
        "label_counts": ds.label_counts,
        "test_size": test_size,
        "vuln": {
            "precision": round(float(p), 4),
            "recall": round(float(r), 4),
            "f1": round(float(f1), 4),
            "roc_auc": round(auc, 4) if auc is not None else None,
            "f1_real_only": f1_real,
            "f1_synthetic_only": f1_syn,
            "real_vuln_recall": real_recall,
            "benign_specificity": benign_specificity,
            "confusion_matrix": confusion_matrix(yte_h, ypred).tolist(),
            "report": classification_report(yte_h, ypred, zero_division=0, output_dict=True),
            "note": ("Headline metrics = vulnerable vs benign (the detector's task). "
                     "Real post-fix near-duplicates are excluded here and handled by "
                     "matching/remediation; f1_real_only shows the hard fixed-vs-vulnerable case."),
        },
        "cwe": {
            "classes": sorted(keep) if cwe_pipeline else [],
            "hybrid_accuracy": hybrid_acc,
            "ml_only_accuracy": ml_acc,
            "rule_coverage": rule_cov,
            "n_eval": hy_total,
            "report": cwe_report,
        },
        "model_path": str(model_path),
    }
    # Write metrics next to the model so a test run (temp model_path) never
    # clobbers the production report.
    report_path = Path(model_path).parent / "metrics.json"
    report_path.write_text(json.dumps(metrics, indent=2))

    if report:
        print(f"[train] samples={len(ds)} labels={ds.label_counts}")
        print(f"[train] VULN  P={p:.3f} R={r:.3f} F1={f1:.3f} AUC={auc}")
        print(f"[train] VULN  F1 by source: real={f1_real} synthetic={f1_syn}")
        print(f"[train] VULN  real-vuln recall={real_recall} benign specificity={benign_specificity}")
        print(f"[train] CWE classes: {sorted(keep) if cwe_pipeline else 'n/a'}")
        print(f"[train] CWE accuracy: hybrid={hybrid_acc} ml_only={ml_acc} "
              f"rule_coverage={rule_cov} (n={hy_total})")
        print(f"[train] saved model -> {model_path}")
        print(f"[train] saved metrics -> {report_path}")
    return metrics


if __name__ == "__main__":
    train()
