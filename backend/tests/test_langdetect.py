"""Content-based language detection tests."""
import pytest

from vulnguard.features.langdetect import detect_language_from_content


@pytest.mark.parametrize("code,expected", [
    ("def get_user(db, name):\n    import os\n    return db.execute(name)", "python"),
    ("public class A {\n  public static void main(String[] a){ System.out.println(1); }\n}", "java"),
    ("#include <string.h>\nvoid f(char* s){ char b[8]; strcpy(b, s); printf(b); }", "c"),
    ("#include <iostream>\nusing namespace std;\nint main(){ std::cout << x << endl; }", "cpp"),
    ("int getIndex(const std::vector<int>& v, int i){ return v[i]; }", "cpp"),
    ("import os\nos.system('ping ' + host)", "python"),
])
def test_detects_language(code, expected):
    g = detect_language_from_content(code)
    assert g.language == expected
    assert 0.0 <= g.confidence <= 1.0


def test_empty_returns_none():
    g = detect_language_from_content("")
    assert g.language is None
    assert g.confidence == 0.0


def test_scores_present_for_all_langs():
    from vulnguard.features.parser import SUPPORTED_LANGUAGES
    g = detect_language_from_content("def f():\n    return 1")
    assert set(g.scores) == set(SUPPORTED_LANGUAGES)


@pytest.mark.parametrize("code,expected", [
    ("package main\nimport \"fmt\"\nfunc main(){ x := 1; fmt.Println(x) }", "go"),
    ("const f = (u) => { console.log(u); return q(u) }", "javascript"),
    ("function f(u: string): number { const x: number = 1; return x }", "typescript"),
    ("<?php\n$id = $_GET['id'];\necho $id;", "php"),
    ("def run(u)\n  puts u\n  system(u)\nend", "ruby"),
    ("using System;\nclass A { static void Main(){ Console.WriteLine(1); } }", "csharp"),
])
def test_detects_new_languages(code, expected):
    assert detect_language_from_content(code).language == expected
