"""Ingestion tests: seed balance, benign, dedupe, untangling."""
from collections import Counter

from vulnguard.ingestion.seed_dataset import generate_seed_samples
from vulnguard.ingestion.benign import generate_benign_samples
from vulnguard.ingestion.untangle import changed_function_samples


def test_seed_is_balanced_and_multilang():
    s = generate_seed_samples()
    assert len(s) >= 100
    labels = Counter(x["label"] for x in s)
    assert labels[0] > 0 and labels[1] > 0
    langs = {x["language"] for x in s}
    assert {"c", "cpp", "java", "python"} <= langs
    # every sample has required keys
    for x in s[:20]:
        assert x["source"] == "synthetic-seed"
        assert x["cwe_id"].startswith("CWE-")


def test_seed_is_deterministic():
    assert generate_seed_samples(6) == generate_seed_samples(6)


def test_benign_all_safe():
    b = generate_benign_samples()
    assert all(x["label"] == 0 for x in b)
    assert {"c", "cpp", "java", "python"} <= {x["language"] for x in b}


def test_untangle_detects_changed_function():
    before = "def login(u, p):\n    q = \"SELECT * FROM users WHERE u='\" + u + \"'\"\n    return db.execute(q)\n"
    after = "def login(u, p):\n    return db.execute(\"SELECT * FROM users WHERE u=%s\", (u,))\n"
    samples = changed_function_samples(before, after, "python",
                                       cve_id="CVE-0000-0001", source="test")
    labels = {s["label"] for s in samples}
    assert 1 in labels and 0 in labels  # vulnerable before + fixed after
    assert all(s["func_name"] == "login" for s in samples)


def test_untangle_ignores_unchanged():
    code = "def stable(x):\n    return x + 1\n"
    assert changed_function_samples(code, code, "python") == []


def test_upsert_dedupe(trained):
    # `trained` already seeded the temp DB; re-inserting the same seed is a no-op.
    from vulnguard.ingestion.persist import upsert_samples, dataset_stats
    before = dataset_stats()["total"]
    upsert_samples(generate_seed_samples())
    after = dataset_stats()["total"]
    assert after == before  # duplicates skipped by fingerprint
