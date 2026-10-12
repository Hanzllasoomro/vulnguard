"""Repository scanning + SARIF export tests."""
from vulnguard.scanning import scan_files, to_sarif, parse_repo_url


def test_parse_repo_url():
    assert parse_repo_url("https://github.com/owner/repo") == ("owner", "repo", None)
    assert parse_repo_url("https://github.com/owner/repo/tree/dev")[2] == "dev"
    assert parse_repo_url("https://github.com/owner/repo.git")[:2] == ("owner", "repo")
    assert parse_repo_url("not a url") is None


def test_scan_files_finds_vulnerabilities(trained):
    files = [
        ("app/db.py", 'def q(u):\n    cur.execute("SELECT * FROM t WHERE n=" + u)\n'),
        ("util/math.py", "def add(a, b):\n    return a + b\n"),
        ("legacy/copy.c", "void f(char* s){ char b[8]; strcpy(b, s); }\n"),
        ("README.md", "# not scanned"),
    ]
    res = scan_files(files)
    assert res.files_scanned == 3          # .md skipped
    assert res.files_skipped == 1
    cwes = {f.cwe for f in res.findings if f.is_vulnerable}
    assert "CWE-89" in cwes and "CWE-120" in cwes
    files_flagged = {f.file for f in res.findings if f.is_vulnerable}
    assert "util/math.py" not in files_flagged   # benign not flagged


def test_sarif_is_well_formed(trained):
    files = [("db.py", 'cur.execute("SELECT * FROM t WHERE n=" + u)\n')]
    sarif = to_sarif(scan_files(files).to_dict())
    assert sarif["version"] == "2.1.0"
    assert len(sarif["runs"]) == 1
    run = sarif["runs"][0]
    assert run["tool"]["driver"]["name"] == "VulnGuard"
    assert run["results"], "expected at least one SARIF result"
    r0 = run["results"][0]
    assert r0["ruleId"].startswith("CWE-")
    assert r0["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] == "db.py"
    assert r0["level"] in ("error", "warning", "note")
