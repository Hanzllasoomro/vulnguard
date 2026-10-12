"""Lightweight structural metrics for a code fragment.

These are cheap, language-agnostic signals that (a) feed the ML detector as
numeric features and (b) power the dashboard analytics. They approximate the
CVEfixes maintainability metrics (NLOC, cyclomatic complexity) without needing
a full compiler.
"""
from __future__ import annotations

import re

# Known-dangerous / vulnerability-adjacent APIs per language. Presence of these
# is a strong, human-interpretable feature (buffer overflows, injection, etc.).
DANGEROUS_APIS: dict[str, list[str]] = {
    "c": ["strcpy", "strcat", "sprintf", "gets", "memcpy", "scanf", "system",
          "exec", "malloc", "alloca", "realloc", "vsprintf", "strncpy"],
    "cpp": ["strcpy", "strcat", "sprintf", "gets", "memcpy", "system", "atoi",
            "std::system", "printf"],
    "java": ["Runtime.exec", "ProcessBuilder", "Statement", "eval",
             "ObjectInputStream", "readObject", "createStatement",
             "loadLibrary", "setSecurityManager"],
    "python": ["eval", "exec", "os.system", "subprocess", "pickle.load",
               "yaml.load", "input", "__import__", "marshal.loads", "os.popen"],
    "go": ["exec.Command", "exec.CommandContext", "os/exec", "fmt.Sprintf",
           "template.HTML", "md5.", "des.", "ioutil.ReadFile", "os.Open",
           "unsafe.", "db.Query", "db.Exec"],
    "javascript": ["eval", "Function", "child_process", "exec", "execSync",
                   "innerHTML", "document.write", "dangerouslySetInnerHTML",
                   "setTimeout", "vm.runInContext", "require", "deserialize"],
    "typescript": ["eval", "Function", "child_process", "exec", "execSync",
                   "innerHTML", "document.write", "dangerouslySetInnerHTML",
                   "vm.runInContext", "require", "deserialize"],
    "php": ["eval", "exec", "system", "shell_exec", "passthru", "popen",
            "proc_open", "mysqli_query", "mysql_query", "unserialize",
            "include", "require", "extract", "assert", "preg_replace"],
    "ruby": ["eval", "system", "exec", "send", "Marshal.load", "YAML.load",
             "constantize", "File.read", "open", "%x", "instance_eval"],
    "csharp": ["Process.Start", "SqlCommand", "ExecuteReader", "ExecuteNonQuery",
               "BinaryFormatter", "Deserialize", "XmlSerializer", "Assembly.Load",
               "Eval", "DataContractSerializer"],
}

_CONTROL_KEYWORDS = ("if", "for", "while", "case", "catch", "&&", "||", "?",
                     "elif", "except")


def find_dangerous_apis(code: str, language: str) -> list[str]:
    """Return the distinct dangerous APIs used, matched on identifier
    boundaries so ``cursor.execute`` does NOT match ``exec``."""
    apis = DANGEROUS_APIS.get((language or "").lower(), [])
    hits: list[str] = []
    for api in apis:
        pattern = r"(?<![A-Za-z0-9_])" + re.escape(api) + r"(?![A-Za-z0-9_])"
        if re.search(pattern, code):
            hits.append(api)
    return hits


def count_dangerous_apis(code: str, language: str) -> int:
    apis = DANGEROUS_APIS.get((language or "").lower(), [])
    total = 0
    for api in apis:
        pattern = r"(?<![A-Za-z0-9_])" + re.escape(api) + r"(?![A-Za-z0-9_])"
        total += len(re.findall(pattern, code))
    return total


def _cyclomatic(code: str) -> int:
    """McCabe-style approximation: 1 + number of decision points."""
    count = 1
    for kw in _CONTROL_KEYWORDS:
        if kw.isalpha():
            count += len(re.findall(rf"\b{kw}\b", code))
        else:
            count += code.count(kw)
    return count


def _max_nesting(code: str) -> int:
    depth = max_depth = 0
    for ch in code:
        if ch == "{":
            depth += 1
            max_depth = max(max_depth, depth)
        elif ch == "}":
            depth = max(0, depth - 1)
    if max_depth == 0:  # python-style: use indentation
        for line in code.splitlines():
            stripped = line.lstrip(" ")
            if stripped:
                max_depth = max(max_depth, (len(line) - len(stripped)) // 4)
    return max_depth


def structural_metrics(code: str, language: str) -> dict[str, float]:
    lines = code.splitlines()
    nloc = sum(1 for ln in lines if ln.strip() and not ln.strip().startswith(("//", "#", "*")))
    dangerous_hits = count_dangerous_apis(code, language)
    return {
        "loc": float(len(lines)),
        "nloc": float(nloc),
        "num_chars": float(len(code)),
        "cyclomatic": float(_cyclomatic(code)),
        "max_nesting": float(_max_nesting(code)),
        "num_dangerous_apis": float(dangerous_hits),
        "num_pointers": float(code.count("*") + code.count("->")),
        "num_calls": float(len(re.findall(r"\w+\s*\(", code))),
        "has_alloc": 1.0 if re.search(r"\b(malloc|calloc|alloca|new)\b", code) else 0.0,
        "has_free": 1.0 if re.search(r"\b(free|delete)\b", code) else 0.0,
    }
