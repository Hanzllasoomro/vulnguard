"""High-precision CWE rule layer (hybrid with the ML classifier).

Short code fragments and a small training set make a pure ML multi-class CWE
head unreliable (it memorises template boilerplate). We therefore resolve CWE
with a **hybrid** strategy: fast, interpretable regex rules fire first for
vulnerability classes with unambiguous signatures; the ML classifier is the
fallback for everything else. This is a common, defensible SAST design and
makes the dashboard's CWE label trustworthy for a demo/defence.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Optional


@dataclass
class CWEHint:
    cwe: str
    confidence: float
    rationale: str


_SQL_KEYWORDS = re.compile(r"\b(SELECT|INSERT|UPDATE|DELETE|DROP)\b.*\b(FROM|INTO|SET|WHERE|TABLE)\b",
                           re.IGNORECASE | re.DOTALL)
# concatenation / interpolation of a variable into a string, across languages
_CONCAT = re.compile(
    r"""(\+\s*\w|["']\s*\+|%\s*\(|%s|\.format\s*\(|f["']"""
    r"""|\$\{|#\{|["']\s*\.\s*\$?\w|\.\s*\$\w)""")
_EXEC_SQL = re.compile(
    r"\b(execute|executeQuery|executeUpdate|query|cursor\.execute|mysqli_query|"
    r"mysql_query|ExecuteReader|ExecuteNonQuery|db\.Query|db\.Exec|\.raw|\.where|"
    r"\.exec)\s*\(", re.IGNORECASE)


_ORM_QUERY = re.compile(r"\.(where|raw|whereRaw|find_by_sql|order|having)\s*\(")


def _sql_injection(code: str, language: str) -> Optional[CWEHint]:
    sql_present = _SQL_KEYWORDS.search(code) or _ORM_QUERY.search(code)
    if sql_present and _EXEC_SQL.search(code) and _CONCAT.search(code):
        # A parameterised call (placeholders passed separately) is NOT vulnerable.
        if re.search(r"execute\s*\([^,]+,\s*[\(\[]", code):
            return None
        return CWEHint("CWE-89", 0.9,
                       "SQL built by string concatenation/formatting then executed")
    return None


def _command_injection(code: str, language: str) -> Optional[CWEHint]:
    patterns = [
        r"os\.system\s*\(", r"subprocess\.(call|run|Popen)\s*\([^)]*shell\s*=\s*True",
        r"os\.popen\s*\(", r"Runtime\.getRuntime\(\)\.exec\s*\(",
        r"\bpopen\s*\(", r"\bsystem\s*\(",
        # go / js / php / ruby / c#
        r"exec\.Command\s*\(", r"child_process", r"\.exec(Sync)?\s*\(",
        r"\b(shell_exec|passthru|proc_open)\s*\(", r"%x[\(\[{]",
        r"Process\.Start\s*\(", r"Runtime\.exec\s*\(",
    ]
    # JS/TS: bare exec()/execSync() (destructured from child_process)
    if language in ("javascript", "typescript"):
        patterns.append(r"(?<![A-Za-z0-9_.])exec(Sync)?\s*\(")
    for p in patterns:
        if re.search(p, code):
            if _CONCAT.search(code) or re.search(
                    r"\b(argv|request|input|param|user|host|cmd|\$_(GET|POST|REQUEST))\b", code, re.I):
                return CWEHint("CWE-78", 0.85,
                               "External command built from untrusted input")
    return None


def _code_injection(code: str, language: str) -> Optional[CWEHint]:
    # eval / dynamic code execution of untrusted input (CWE-94)
    if re.search(r"(?<![A-Za-z0-9_.])eval\s*\(", code) and _CONCAT.search(code):
        return CWEHint("CWE-94", 0.8, "Dynamic code execution via eval()")
    if language in ("javascript", "typescript") and \
            re.search(r"\bnew\s+Function\s*\(", code) and _CONCAT.search(code):
        return CWEHint("CWE-94", 0.75, "Dynamic code execution via new Function()")
    return None


def _buffer_overflow(code: str, language: str) -> Optional[CWEHint]:
    if language not in ("c", "cpp"):
        return None
    unsafe = re.search(r"(?<![A-Za-z0-9_])(strcpy|strcat|sprintf|gets|scanf)\s*\(", code)
    if unsafe:
        return CWEHint("CWE-120", 0.85,
                       f"Unbounded buffer operation: {unsafe.group(1)}")
    return None


def _path_traversal(code: str, language: str) -> Optional[CWEHint]:
    opens = re.search(r"(open|File|Paths\.get|FileReader|fopen)\s*\(", code)
    if opens and _CONCAT.search(code) and re.search(r"\b(request|param|input|user|filename|path|name)\b", code, re.I):
        if re.search(r"(realpath|canonical|abspath|normpath|basename|startswith)", code, re.I):
            return None  # looks sanitised
        return CWEHint("CWE-22", 0.8,
                       "File path built from untrusted input without canonicalisation")
    return None


def _hardcoded_creds(code: str, language: str) -> Optional[CWEHint]:
    if re.search(r"(?i)\b(password|passwd|pwd|secret|api[_-]?key|token|credential)\b\s*[=:]\s*['\"][^'\"]{3,}['\"]", code):
        return CWEHint("CWE-798", 0.8, "Hard-coded credential/secret literal")
    return None


def _insecure_deser(code: str, language: str) -> Optional[CWEHint]:
    if re.search(r"pickle\.(load|loads)\s*\(", code):
        return CWEHint("CWE-502", 0.85, "pickle deserialisation of untrusted data")
    if re.search(r"yaml\.load\s*\(", code) and not re.search(r"Safe(Loader|_load)", code):
        return CWEHint("CWE-502", 0.8, "yaml.load without SafeLoader")
    if re.search(r"(ObjectInputStream|readObject)\s*\(?", code):
        return CWEHint("CWE-502", 0.8, "Java native object deserialisation")
    if re.search(r"\bunserialize\s*\(", code):  # php
        return CWEHint("CWE-502", 0.8, "PHP unserialize() of untrusted data")
    if re.search(r"\b(Marshal\.load|YAML\.load)\s*\(", code):  # ruby
        return CWEHint("CWE-502", 0.8, "Ruby Marshal/YAML.load of untrusted data")
    if re.search(r"\b(BinaryFormatter|DataContractSerializer)\b", code):  # c#
        return CWEHint("CWE-502", 0.8, ".NET insecure deserialiser")
    return None


def _use_after_free(code: str, language: str) -> Optional[CWEHint]:
    if language not in ("c", "cpp"):
        return None
    m = re.search(r"\bfree\s*\(\s*([A-Za-z_]\w*)\s*\)", code)
    if not m:
        return None
    var = m.group(1)
    after = code[m.end():]
    # reassigned or nulled after free → safe; otherwise re-used → UAF
    if re.search(rf"\b{re.escape(var)}\s*=", after):
        return None
    if re.search(rf"(\*\s*{re.escape(var)}|\b{re.escape(var)}\s*(->|\[))", after):
        return CWEHint("CWE-416", 0.75, f"'{var}' used after free()")
    return None


def _null_deref(code: str, language: str) -> Optional[CWEHint]:
    if language not in ("c", "cpp"):
        return None
    m = re.search(r"\b([A-Za-z_]\w*)\s*=\s*(?:\([^)]*\)\s*)?(?:malloc|calloc|realloc)\s*\(", code)
    if not m:
        return None
    var = m.group(1)
    after = code[m.end():]
    # a NULL check on the pointer before use makes it safe
    if re.search(rf"(if\s*\(\s*!?\s*{re.escape(var)}|{re.escape(var)}\s*(==|!=)\s*NULL|NULL\s*(==|!=)\s*{re.escape(var)})", after):
        return None
    if re.search(rf"(\*\s*{re.escape(var)}|\b{re.escape(var)}\s*(->|\[))", after):
        return CWEHint("CWE-476", 0.65, f"'{var}' dereferenced without a NULL check after allocation")
    return None


def _integer_overflow(code: str, language: str) -> Optional[CWEHint]:
    if language not in ("c", "cpp"):
        return None
    # size arithmetic inside an allocation is a classic overflow vector
    if re.search(r"\b(malloc|calloc|realloc|alloca)\s*\([^)]*[A-Za-z_]\w*\s*[*+]\s*[A-Za-z_]\w*", code):
        return CWEHint("CWE-190", 0.6, "Unchecked arithmetic in allocation size")
    return None


def _xss(code: str, language: str) -> Optional[CWEHint]:
    # PHP: echoing request data directly is XSS even without concatenation.
    if language == "php" and re.search(
            r"\b(echo|print)\b[^;]*\$_(GET|POST|REQUEST|COOKIE)", code) and \
            not re.search(r"htmlspecialchars|htmlentities|strip_tags", code):
        return CWEHint("CWE-79", 0.8, "Request data echoed to output without escaping")
    web_sink = re.search(
        r"(innerHTML|outerHTML|document\.write|response\.write|getWriter\(\)\.write"
        r"|render_template_string|dangerouslySetInnerHTML|\becho\b|\bprint\b)", code)
    if web_sink and _CONCAT.search(code):
        if re.search(r"(escape|encode|sanitize|bleach|htmlspecialchars|DOMPurify|textContent)",
                     code, re.I):
            return None
        # only treat echo/print as XSS when user input is present (php/ruby web)
        if web_sink.group(0) in ("echo", "print") and not re.search(
                r"\$_(GET|POST|REQUEST|COOKIE)|params\[", code):
            return None
        return CWEHint("CWE-79", 0.75, "Unescaped input written to HTML output")
    return None


# Ordered by signature strength (strongest / least ambiguous first).
_RULES = (_sql_injection, _insecure_deser, _command_injection, _code_injection,
          _buffer_overflow, _hardcoded_creds, _path_traversal, _xss,
          _use_after_free, _null_deref, _integer_overflow)


def classify_cwe_rules(code: str, language: str) -> Optional[CWEHint]:
    for rule in _RULES:
        hint = rule(code, (language or "").lower())
        if hint:
            return hint
    return None


# High-precision SECURE idioms. When no vulnerable rule fires but one of these
# is present, the code uses a known-safe pattern, so a "vulnerable" ML score is
# treated as a false positive. This is what makes an applied fix read as SAFE.
_SAFE_PATTERNS = (
    # parameterised / prepared SQL (placeholders + separate params)
    (re.compile(r"(execute|query|Query|executeQuery)\s*\(\s*[^,]+,\s*[\(\[]"), "parameterised query"),
    (re.compile(r"(PreparedStatement|bind_param|\.setString\s*\(|AddWithValue|\.Parameters\.Add)"), "prepared statement"),
    # a quoted string ending in a '?' placeholder followed by params, or $N / :name
    (re.compile(r"""\?\s*[\"'`]\s*,|\$\d+\b|[=\s]:\w+\b"""), "query placeholders"),
    # safe deserialisation / parsing
    (re.compile(r"(yaml\.safe_load|YAML\.safe_load|json\.loads?\s*\(|JSON\.parse\s*\(|json_decode\s*\(|ast\.literal_eval)"), "safe parser"),
    # command execution without a shell
    (re.compile(r"(execFile\s*\(|shlex\.split|shell\s*=\s*False|exec\.Command\s*\()"), "no-shell exec"),
    # safe HTML output
    (re.compile(r"(textContent|htmlspecialchars|htmlentities|DOMPurify|bleach\.clean)"), "output escaping"),
    # bounded buffer operations
    (re.compile(r"(?<![A-Za-z0-9_])(strncpy|snprintf|strncat|fgets)\s*\("), "bounded buffer op"),
    # secrets from the environment
    (re.compile(r"(os\.environ|getenv\s*\(|process\.env|ENV\s*\[|GetEnvironmentVariable|os\.Getenv)"), "secret from env"),
)


def safe_idioms(code: str, language: str) -> list[str]:
    """Return the names of secure idioms present in the code."""
    return [name for pat, name in _SAFE_PATTERNS if pat.search(code or "")]
