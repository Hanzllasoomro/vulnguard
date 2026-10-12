"""Parser + structural metrics tests."""
from vulnguard.features.parser import CodeParser, detect_language
from vulnguard.features.metrics import (
    structural_metrics, find_dangerous_apis, count_dangerous_apis,
)


def test_detect_language():
    assert detect_language("a.py") == "python"
    assert detect_language("b.c") == "c"
    assert detect_language("c.cpp") == "cpp"
    assert detect_language("D.java") == "java"
    assert detect_language("x.txt") is None


def test_extract_functions_c():
    cp = CodeParser()
    code = "int add(int a, int b){ return a+b; }\nvoid g(void){ ; }"
    funcs = cp.extract_functions(code, "c")
    names = {f.name for f in funcs}
    assert "add" in names and "g" in names


def test_extract_functions_python():
    cp = CodeParser()
    code = "def foo(x):\n    return x\n\ndef bar(y):\n    return y*2\n"
    funcs = cp.extract_functions(code, "python")
    assert {f.name for f in funcs} == {"foo", "bar"}


def test_extract_functions_java():
    cp = CodeParser()
    code = "class A { public int f(int x){ return x; } }"
    funcs = cp.extract_functions(code, "java")
    assert any(f.name == "f" for f in funcs)


def test_dangerous_api_word_boundary():
    # 'cursor.execute' must NOT match the 'exec' dangerous API (substring bug).
    assert "exec" not in find_dangerous_apis("cursor.execute(q)", "python")
    assert "exec" in find_dangerous_apis("exec(user_input)", "python")
    assert "strcpy" in find_dangerous_apis("strcpy(a,b);", "c")


def test_structural_metrics_shape():
    m = structural_metrics("int f(){ if(x){return 1;} return 0; }", "c")
    for key in ("loc", "nloc", "cyclomatic", "num_dangerous_apis"):
        assert key in m
    assert m["cyclomatic"] >= 2  # one 'if'
    assert count_dangerous_apis("gets(buf);", "c") == 1
