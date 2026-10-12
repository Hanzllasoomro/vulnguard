"""End-to-end detector tests (hybrid ML + rules)."""


def test_flags_sql_injection(detector):
    code = 'def q(u):\n    cur.execute("SELECT * FROM users WHERE n=" + u)\n'
    r = detector.predict(code, "python")
    assert r.is_vulnerable
    assert r.predicted_cwe == "CWE-89"
    assert r.score >= 0.5


def test_flags_buffer_overflow(detector):
    r = detector.predict("void f(char*s){char b[8]; strcpy(b,s);}", "c")
    assert r.is_vulnerable
    assert r.predicted_cwe == "CWE-120"


def test_benign_code_is_safe(detector):
    assert not detector.predict("def add(a, b):\n    return a + b\n", "python").is_vulnerable
    assert not detector.predict("int mx(int a,int b){return a>b?a:b;}", "c").is_vulnerable


def test_result_serializable(detector):
    r = detector.predict("import pickle\npickle.loads(x)", "python")
    d = r.to_dict()
    assert set(("is_vulnerable", "score", "predicted_cwe", "signals", "metrics")) <= set(d)
    assert d["predicted_cwe"] == "CWE-502"


def test_score_is_probability(detector):
    r = detector.predict("def add(a,b): return a+b", "python")
    assert 0.0 <= r.score <= 1.0
