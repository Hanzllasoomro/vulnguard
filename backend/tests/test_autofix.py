"""Auto-fix generation tests."""
import pytest

from vulnguard.remediation.autofix import generate_fix


@pytest.mark.parametrize("lang,cwe,code,must_contain", [
    ("c", "CWE-120", "void f(char*s){ char b[16]; strcpy(b, s); }", "strncpy"),
    ("python", "CWE-89", 'cur.execute("SELECT * FROM t WHERE n = " + name)', "?"),
    ("python", "CWE-502", "import yaml\nd = yaml.load(raw)", "safe_load"),
    ("python", "CWE-78", 'import os\nos.system("ping " + host)', "subprocess"),
    ("javascript", "CWE-79", 'el.innerHTML = "Hi " + user', "textContent"),
    ("python", "CWE-798", 'password = "hunter2secret"', "environ"),
    ("javascript", "CWE-94", "const r = eval(userInput)", "JSON.parse"),
])
def test_autofix_changes_and_verifies(lang, cwe, code, must_contain):
    r = generate_fix(code, lang, cwe)
    assert r.changed
    assert must_contain in r.fixed_code
    assert r.fixed_code != code
    # the fix must not introduce a syntax error
    assert (r.verified or {}).get("status") != "failed"
    assert r.diff  # a unified diff is produced


def test_autofix_noop_for_unknown_cwe():
    r = generate_fix("int add(int a,int b){return a+b;}", "c", "CWE-000")
    assert not r.changed


def test_autofix_parameterised_sql_not_reflagged():
    from vulnguard.ml.cwe_rules import classify_cwe_rules
    r = generate_fix('cur.execute("SELECT * FROM t WHERE n = " + name)', "python", "CWE-89")
    # the produced fix should no longer trip the SQLi rule
    assert classify_cwe_rules(r.fixed_code, "python") is None


@pytest.mark.parametrize("lang,code", [
    ("python", 'cur.execute("SELECT * FROM t WHERE n=" + u)'),
    ("c", "void f(char* s){ char b[16]; strcpy(b, s); }"),
    ("go", 'func q(db *sql.DB, n string){ db.Query("SELECT * WHERE n=" + n) }'),
    ("python", "import yaml\nd = yaml.load(raw)"),
    ("javascript", 'function ping(h){ exec("ping " + h) }'),
])
def test_applied_fix_reads_as_safe(detector, lang, code):
    """The whole point: applying the suggested fix must clear the verdict."""
    from vulnguard.ml.cwe_rules import classify_cwe_rules
    cwe = None
    hint = classify_cwe_rules(code, lang)
    cwe = hint.cwe if hint else None
    fix = generate_fix(code, lang, cwe)
    assert fix.changed, f"no fix generated for {lang}"
    # re-scan the fixed code: it must NOT be flagged vulnerable
    assert not detector.predict(fix.fixed_code, lang).is_vulnerable
