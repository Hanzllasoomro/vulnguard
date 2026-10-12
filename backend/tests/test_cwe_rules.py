"""High-precision CWE rule-layer tests."""
import pytest

from vulnguard.ml.cwe_rules import classify_cwe_rules


@pytest.mark.parametrize("code,lang,expected", [
    ('cur.execute("SELECT * FROM users WHERE id=" + uid)', "python", "CWE-89"),
    ('void f(char*s){char b[8]; strcpy(b,s);}', "c", "CWE-120"),
    ('import pickle\npickle.loads(data)', "python", "CWE-502"),
    ('os.system("ping " + host)', "python", "CWE-78"),
    ('password = "hunter2secret"', "python", "CWE-798"),
    ('open("/data/" + request.args["f"]).read()', "python", "CWE-22"),
])
def test_rules_fire(code, lang, expected):
    hint = classify_cwe_rules(code, lang)
    assert hint is not None and hint.cwe == expected
    assert 0.5 <= hint.confidence <= 1.0


@pytest.mark.parametrize("code,lang", [
    ('cur.execute("SELECT * FROM t WHERE id=%s", (uid,))', "python"),  # parameterised
    ('def add(a, b):\n    return a + b', "python"),                     # benign
    ('int max(int a,int b){return a>b?a:b;}', "c"),                     # benign
])
def test_rules_abstain_on_safe(code, lang):
    assert classify_cwe_rules(code, lang) is None
