"""Automated code fixing (offline, rule-based).

Given a vulnerable fragment and its CWE, produce a *corrected version of the
submitted code* using conservative, deterministic source transformations — no
external services. Every candidate patch is re-parsed through the verification
sandbox; if a transform would break the syntax it is discarded.

When a safe automatic patch can't be produced (structural changes, unusual
patterns), we fall back to **guidance**: the CWE-specific secure pattern to
apply, so "Generate fix" always returns something actionable.
"""
from __future__ import annotations

import difflib
import re
from dataclasses import dataclass, field
from typing import Callable, Optional

from .sandbox import get_sandbox


@dataclass
class FixResult:
    changed: bool
    fixed_code: str
    explanation: str = ""
    diff: str = ""
    verified: Optional[dict] = None
    notes: list[str] = field(default_factory=list)
    kind: str = "patch"          # "patch" (rewrites your code) | "guidance" (example)

    def to_dict(self) -> dict:
        return {
            "available": self.changed,
            "fixed_code": self.fixed_code if self.changed else None,
            "explanation": self.explanation,
            "diff": self.diff,
            "verified": self.verified,
            "notes": self.notes,
            "kind": self.kind,
        }


# --- helpers ---------------------------------------------------------------
def _split_top(expr: str, sep: str = "+") -> list[str]:
    """Split on a top-level operator, respecting quotes/brackets."""
    parts, cur, depth, instr = [], "", 0, None
    for ch in expr:
        if instr:
            cur += ch
            if ch == instr:
                instr = None
        elif ch in "\"'`":
            instr = ch
            cur += ch
        elif ch in "([{":
            depth += 1
            cur += ch
        elif ch in ")]}":
            depth -= 1
            cur += ch
        elif ch == sep and depth == 0:
            parts.append(cur)
            cur = ""
        else:
            cur += ch
    parts.append(cur)
    return parts


def _is_str_literal(tok: str) -> bool:
    tok = tok.strip()
    return len(tok) >= 2 and tok[0] in "\"'" and tok[-1] == tok[0]


def _parameterize(expr: str) -> Optional[tuple[str, list[str]]]:
    """Turn a dynamically-built query expression into (sql_with_?, [params])."""
    expr = expr.strip()

    # f-string:  f"... {x} ..."
    m = re.match(r"""^[rb]*f[rb]*(["'])(.*)\1$""", expr, re.S)
    if m and "{" in m.group(2):
        params: list[str] = []
        sql = re.sub(r"\{([^{}]+)\}", lambda mm: (params.append(mm.group(1).strip()) or "?"),
                     m.group(2))
        return sql, params

    # template literal:  `... ${x} ...`
    m = re.match(r"^`(.*)`$", expr, re.S)
    if m and "${" in m.group(1):
        params = []
        sql = re.sub(r"\$\{([^{}]+)\}", lambda mm: (params.append(mm.group(1).strip()) or "?"),
                     m.group(1))
        return sql, params

    # printf-style:  "... %s ..." % (a, b)
    m = re.match(r"""^(["'])(.*)\1\s*%\s*(.+)$""", expr, re.S)
    if m:
        args = m.group(3).strip()
        if args.startswith("(") and args.endswith(")"):
            args = args[1:-1]
        params = [a.strip() for a in _split_top(args, ",") if a.strip()]
        sql = re.sub(r"%\(\w+\)s|%[sdifr]", "?", m.group(2))
        return sql, params

    # concatenation:  "..." + x + "..."
    if "+" in expr:
        parts = _split_top(expr, "+")
        if len(parts) >= 2:
            sql, params = "", []
            for p in parts:
                p = p.strip()
                if _is_str_literal(p):
                    sql += p[1:-1]
                elif p:
                    sql += "?"
                    params.append(p)
            if params:
                return sql, params
    return None


def _emit_params(sql: str, params: list[str], language: str) -> str:
    joined = ", ".join(params)
    if language == "python":
        return '"%s", (%s,)' % (sql, joined)
    if language == "go":
        return '"%s", %s' % (sql, joined)
    return '"%s", [%s]' % (sql, joined)          # js / ts


# --- CWE-89 SQL injection --------------------------------------------------
def _fix_sql(code: str, language: str):
    if language not in ("python", "go", "javascript", "typescript"):
        return None
    notes, changed = [], [False]

    def repl_call(m):
        call, expr = m.group(1), m.group(2)
        r = _parameterize(expr)
        if not r or not r[1]:
            return m.group(0)
        changed[0] = True
        notes.append("query values passed as bound parameters")
        return "%s(%s)" % (call, _emit_params(r[0], r[1], language))

    call_re = r"(\.(?:execute|query|Query|executeQuery|executeUpdate))\(\s*(.+?)\s*\)"
    new = re.sub(call_re, repl_call, code, flags=re.S | re.I)

    # assigned-then-executed:  q = <expr> ... execute(q)
    if not changed[0]:
        for am in re.finditer(
                r"^([ \t]*(?:const|let|var|final)?\s*)([A-Za-z_]\w*)\s*=\s*(.+?)\s*$", code, re.M):
            var, expr = am.group(2), am.group(3)
            r = _parameterize(expr)
            if not r or not r[1]:
                continue
            if not re.search(r"(?:execute|query|Query)\s*\(\s*%s\s*\)" % re.escape(var), code):
                continue
            sql, params = r
            tail = _emit_params(sql, params, language)
            # strip the leading '"sql", ' so we keep the existing var + append params
            plist = tail[tail.index(",") + 1:].strip()
            new = code.replace(am.group(0), '%s%s = "%s"' % (am.group(1), var, sql), 1)
            new = re.sub(r"((?:execute|query|Query)\s*\()\s*%s\s*\)" % re.escape(var),
                         lambda mm: "%s%s, %s)" % (mm.group(1), var, plist), new)
            changed[0] = True
            notes.append("query values passed as bound parameters")
            break

    if changed[0] and new != code:
        return new, "Rewrote the query to use parameter binding instead of string building.", notes
    return None


# --- CWE-120 buffer overflow (C/C++) ---------------------------------------
def _fix_buffer(code: str, language: str):
    if language not in ("c", "cpp"):
        return None
    notes = []
    new = code

    def strcpy_repl(m):
        d, s = m.group(1).strip(), m.group(2)
        notes.append("strcpy → bounded strncpy + explicit NUL terminator")
        return "strncpy(%s, %s, sizeof(%s) - 1); %s[sizeof(%s) - 1] = '\\0'" % (d, s, d, d, d)
    new = re.sub(r"\bstrcpy\s*\(\s*([^,]+?)\s*,\s*([^)]+?)\s*\)", strcpy_repl, new)

    def strcat_repl(m):
        d = m.group(1).strip()
        notes.append("strcat → strncat with remaining space")
        return "strncat(%s, %s, sizeof(%s) - strlen(%s) - 1)" % (d, m.group(2), d, d)
    new = re.sub(r"\bstrcat\s*\(\s*([^,]+?)\s*,\s*([^)]+?)\s*\)", strcat_repl, new)

    def sprintf_repl(m):
        d = m.group(1).strip()
        notes.append("sprintf → snprintf with sizeof")
        return "snprintf(%s, sizeof(%s), " % (d, d)
    new = re.sub(r"\bsprintf\s*\(\s*([^,]+?)\s*,\s*", sprintf_repl, new)

    def gets_repl(m):
        b = m.group(1).strip()
        notes.append("gets → fgets with a bound")
        return "fgets(%s, sizeof(%s), stdin)" % (b, b)
    new = re.sub(r"\bgets\s*\(\s*([^)]+?)\s*\)", gets_repl, new)

    if new != code:
        return new, "Replaced unbounded buffer operations with bounded, NUL-terminated ones.", notes
    return None


# --- CWE-190 integer overflow (C/C++) --------------------------------------
def _fix_integer_overflow(code: str, language: str):
    if language not in ("c", "cpp"):
        return None
    # malloc(a * b) -> calloc(a, b) (calloc checks the multiplication for overflow)
    new = re.sub(r"\bmalloc\s*\(\s*([A-Za-z_]\w*)\s*\*\s*([A-Za-z_]\w*(?:\([^)]*\))?)\s*\)",
                 r"calloc(\1, \2)", code)
    if new != code:
        return new, "malloc(a * b) → calloc(a, b), which detects size-multiplication overflow.", \
            ["malloc(a*b) → calloc(a,b)"]
    return None


# --- CWE-476 NULL deref (C/C++) --------------------------------------------
def _fix_null_deref(code: str, language: str):
    if language not in ("c", "cpp"):
        return None
    m = re.search(r"([A-Za-z_]\w*)\s*=\s*(?:\([^)]*\)\s*)?(?:malloc|calloc|realloc)\s*\([^;]*;", code)
    if not m:
        return None
    var = m.group(1)
    after = code[m.end():]
    if re.search(rf"(if\s*\(\s*!?\s*{re.escape(var)}\b|{re.escape(var)}\s*(==|!=)\s*NULL)", after):
        return None  # already checked
    line_start = code.rfind("\n", 0, m.start()) + 1
    indent = re.match(r"[ \t]*", code[line_start:]).group(0)
    guard = "\n%sif (%s == NULL) return NULL;" % (indent, var)
    new = code[:m.end()] + guard + code[m.end():]
    return new, "Added a NULL check after allocation before the pointer is used.", \
        ["inserted `if (%s == NULL) return NULL;`" % var]


# --- CWE-416 use after free (C/C++) ----------------------------------------
def _fix_uaf(code: str, language: str):
    if language not in ("c", "cpp"):
        return None
    def repl(m):
        return "%s = NULL;" % m.group(1) if False else m.group(0)
    # set pointer to NULL right after free() to neutralise dangling use
    new = re.sub(r"\bfree\s*\(\s*([A-Za-z_]\w*)\s*\)\s*;",
                 lambda m: "free(%s); %s = NULL;" % (m.group(1), m.group(1)), code)
    if new != code:
        return new, "Set freed pointers to NULL to prevent use-after-free.", \
            ["`free(p);` → `free(p); p = NULL;`"]
    return None


# --- CWE-78 command injection ----------------------------------------------
def _fix_command(code: str, language: str):
    notes = []
    new = code
    if language == "python":
        new = re.sub(r"\bos\.system\s*\(\s*(.+?)\s*\)",
                     lambda m: "subprocess.run(shlex.split(%s), shell=False)" % m.group(1),
                     new, flags=re.S)
        if new != code:
            pre = ""
            if "import subprocess" not in new:
                pre += "import subprocess\n"
            if "import shlex" not in new:
                pre += "import shlex\n"
            notes.append("os.system → subprocess.run(shlex.split(...), shell=False)")
            return pre + new, "Replaced the shell call with an argument-list exec (no shell).", notes
    if language in ("javascript", "typescript"):
        new = re.sub(r"child_process\.exec\s*\(", "child_process.execFile(", new)
        new = re.sub(r"(?<![A-Za-z0-9_.])exec\s*\(", "execFile(", new)
        if new != code:
            notes.append("exec → execFile (arguments not shell-interpreted)")
            return new, "Switched to execFile so arguments are not shell-interpreted.", notes
    return None


# --- CWE-22 path traversal -------------------------------------------------
def _fix_path(code: str, language: str):
    notes = []
    new = code
    if language == "python":
        # open("<base>" + user)  ->  open(os.path.join("<base>", os.path.basename(user)))
        def repl(m):
            base, var = m.group(1), m.group(2).strip()
            notes.append("confined the path with os.path.basename()")
            return 'open(os.path.join(%s, os.path.basename(%s))' % (base, var)
        new = re.sub(r"open\(\s*(\"[^\"]*\"|'[^']*')\s*\+\s*([^)]+?)\s*(?=\))", repl, new)
        if new != code:
            pre = "import os\n" if "import os" not in new else ""
            return pre + new, "Confined the file path to its base directory (basename only).", notes
    if language in ("javascript", "typescript"):
        new = re.sub(r"(readFileSync|readFile|createReadStream)\(\s*([^)]+?\+[^)]+?)\)",
                     lambda m: "%s(path.basename(%s))" % (m.group(1), m.group(2)), new)
        if new != code:
            notes.append("wrapped the path in path.basename()")
            return new, "Confined the file path with path.basename().", notes
    if language == "php":
        new = re.sub(r"(fopen|file_get_contents)\(\s*([^),]+?\.\s*\$[^),]+?)",
                     lambda m: "%s(basename(%s)" % (m.group(1), m.group(2)), new)
        if new != code:
            notes.append("wrapped the path in basename()")
            return new, "Confined the file path with basename().", notes
    return None


# --- CWE-502 insecure deserialisation --------------------------------------
def _fix_deser(code: str, language: str):
    notes = []
    new = code
    if language == "python":
        new = re.sub(r"yaml\.load\s*\(\s*([^,)]+)(?:\s*,[^)]*)?\)", r"yaml.safe_load(\1)", new)
        if re.search(r"\bpickle\.loads?\s*\(", new):
            new = re.sub(r"\bpickle\.loads\s*\(", "json.loads(", new)
            new = re.sub(r"\bpickle\.load\s*\(", "json.load(", new)
            notes.append("pickle → json (data must be JSON; add `import json`)")
        if "yaml.safe_load" in new and "yaml.safe_load" not in code:
            notes.append("yaml.load → yaml.safe_load")
    elif language == "php":
        new = re.sub(r"\bunserialize\s*\(", "json_decode(", new)
        if new != code:
            notes.append("unserialize → json_decode (use a safe format)")
    elif language == "ruby":
        new = re.sub(r"\bYAML\.load\s*\(", "YAML.safe_load(", new)
        new = re.sub(r"\bMarshal\.load\s*\(", "JSON.parse(", new)
        if new != code:
            notes.append("Marshal/YAML.load → safe parser")
    if new != code:
        return new, "Replaced the unsafe deserialiser with a safe one.", notes
    return None


# --- CWE-79 XSS ------------------------------------------------------------
def _fix_xss(code: str, language: str):
    notes = []
    new = code
    if language in ("javascript", "typescript"):
        new = re.sub(r"\.innerHTML(\s*)=", r".textContent\1=", new)
        if new != code:
            notes.append("innerHTML → textContent")
            return new, "Assigned user data as text instead of parsed HTML.", notes
    if language == "php":
        new = re.sub(r"\becho\s+(\$\w+(?:\[[^\]]+\])?)",
                     lambda m: "echo htmlspecialchars(%s)" % m.group(1), new)
        if new != code:
            notes.append("wrapped output in htmlspecialchars()")
            return new, "Escaped output with htmlspecialchars().", notes
    return None


# --- CWE-798 hard-coded credentials ----------------------------------------
def _fix_secret(code: str, language: str):
    notes = []
    env = {
        "python": lambda n: 'os.environ.get("%s")' % n.upper(),
        "javascript": lambda n: "process.env.%s" % n.upper(),
        "typescript": lambda n: "process.env.%s" % n.upper(),
        "php": lambda n: 'getenv("%s")' % n.upper(),
        "ruby": lambda n: 'ENV["%s"]' % n.upper(),
        "java": lambda n: 'System.getenv("%s")' % n.upper(),
        "csharp": lambda n: 'Environment.GetEnvironmentVariable("%s")' % n.upper(),
        "go": lambda n: 'os.Getenv("%s")' % n.upper(),
    }.get(language)
    if not env:
        return None

    def repl(m):
        notes.append("moved %s to an environment variable" % m.group(1))
        return "%s%s%s" % (m.group(1), m.group(2), env(m.group(1)))
    new = re.sub(
        r"(?i)\b(password|passwd|pwd|secret|api[_-]?key|token|credential)\b(\s*[=:]\s*)"
        r"['\"][^'\"]{3,}['\"]", repl, code)
    if new != code:
        return new, "Replaced the hard-coded secret with an environment lookup.", notes
    return None


# --- CWE-94 eval -----------------------------------------------------------
def _fix_eval(code: str, language: str):
    if language in ("javascript", "typescript"):
        new = re.sub(r"(?<![A-Za-z0-9_.])eval\s*\(", "JSON.parse(", code)
        if new != code:
            return new, "Replaced eval() with JSON.parse() (only if the input is JSON).", \
                ["eval → JSON.parse; validate the input format"]
    if language == "python":
        new = re.sub(r"(?<![A-Za-z0-9_.])eval\s*\(", "ast.literal_eval(", code)
        if new != code:
            pre = "import ast\n" if "import ast" not in new else ""
            return pre + new, "Replaced eval() with ast.literal_eval() for safe literals.", \
                ["eval → ast.literal_eval"]
    return None


_FIXERS: dict[str, list[Callable]] = {
    "CWE-120": [_fix_buffer], "CWE-787": [_fix_buffer],
    "CWE-89": [_fix_sql],
    "CWE-190": [_fix_integer_overflow],
    "CWE-476": [_fix_null_deref],
    "CWE-416": [_fix_uaf],
    "CWE-78": [_fix_command],
    "CWE-22": [_fix_path],
    "CWE-502": [_fix_deser],
    "CWE-79": [_fix_xss],
    "CWE-798": [_fix_secret],
    "CWE-94": [_fix_eval],
}

# Secure-pattern templates for the guidance fallback (when no auto-patch fits).
_TEMPLATES: dict[str, dict] = {
    "CWE-89": {
        "java": 'PreparedStatement ps = conn.prepareStatement(\n'
                '    "SELECT * FROM users WHERE name = ?");\n'
                'ps.setString(1, name);\nResultSet rs = ps.executeQuery();',
        "php": '$stmt = $conn->prepare("SELECT * FROM users WHERE name = ?");\n'
               '$stmt->bind_param("s", $name);\n$stmt->execute();',
        "csharp": 'var cmd = new SqlCommand("SELECT * FROM users WHERE name = @name", conn);\n'
                  'cmd.Parameters.AddWithValue("@name", name);',
        "ruby": 'Model.where("name = ?", name)   # bound parameter, not #{name}',
        "_": 'Use parameter binding: pass the query with "?" placeholders and the\n'
             'user values as a separate list — never build SQL by string joining.',
    },
    "CWE-78": {"_": "Pass the command and its arguments as a list to an exec API with\n"
                    "shell disabled; validate/allow-list any user-controlled parts."},
    "CWE-476": {"_": "Check the pointer/return value for NULL before dereferencing it."},
    "CWE-416": {"_": "Set pointers to NULL right after free(); never dereference a freed pointer.\n"
                     "Prefer RAII / smart pointers in C++."},
    "CWE-190": {"_": "Use overflow-checked arithmetic or calloc(count, size); validate sizes\n"
                     "before allocating."},
    "CWE-22": {"_": "Canonicalise the path and confine it to an allow-listed base directory;\n"
                    "reject any '..' segments (use basename/realpath)."},
    "CWE-502": {"_": "Do not deserialise untrusted data with native serialisers; use JSON\n"
                     "or a safe loader with an explicit schema."},
    "CWE-79": {"_": "Apply context-aware output encoding/escaping, or assign as text\n"
                    "(textContent) instead of HTML."},
    "CWE-798": {"_": "Load secrets from environment variables or a secrets manager;\n"
                     "never commit credentials to source."},
    "CWE-94": {"_": "Never eval untrusted input; use a safe parser (JSON/AST literal) or an\n"
                    "allow-list of permitted operations."},
}


def _guidance(cwe: str, language: str) -> Optional[FixResult]:
    tpl = _TEMPLATES.get(cwe)
    if not tpl:
        return None
    example = tpl.get(language, tpl.get("_"))
    return FixResult(
        changed=True, fixed_code=example, kind="guidance",
        explanation="No safe automatic patch for this exact pattern — apply the "
                    "secure pattern below by hand.",
        notes=["guidance (example to adapt), not an automatic rewrite of your code"],
        verified=None,
    )


def generate_fix(code: str, language: str, cwe: Optional[str]) -> FixResult:
    language = (language or "").lower()
    # 1. try to produce a verified, real patch of the submitted code
    for fixer in _FIXERS.get(cwe or "", []):
        try:
            out = fixer(code, language)
        except Exception:
            out = None
        if not out:
            continue
        new_code, explanation, notes = out
        if new_code == code:
            continue
        verified = get_sandbox().verify(new_code, language).to_dict()
        if verified.get("status") == "failed":
            continue  # a broken patch is worse than none
        diff = "".join(difflib.unified_diff(
            code.splitlines(keepends=True), new_code.splitlines(keepends=True),
            fromfile="vulnerable", tofile="fixed"))
        return FixResult(True, new_code, explanation, diff, verified, notes, kind="patch")

    # 2. fall back to secure-pattern guidance so the user always gets help
    g = _guidance(cwe, language)
    if g is not None:
        return g
    return FixResult(False, code)
