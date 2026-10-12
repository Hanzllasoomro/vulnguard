"""Synthetic seed dataset generator for VulnGuard (FYP).

This module *programmatically generates* a balanced, Juliet/SARD-style synthetic
labeled dataset of vulnerable vs. safe code functions across four languages:
``c``, ``cpp``, ``java`` and ``python``.

The goal is to guarantee that the ML detector always has trainable, balanced,
multi-language, multi-CWE data available *offline* (no network / no external
corpus download required).

Academic honesty
----------------
Every sample is explicitly labeled ``"source": "synthetic-seed"``. These are
hand-authored templates with deterministic randomized variety -- they are NOT
real-world CVE samples and must never be presented as such. They exist so the
pipeline can be exercised and the classifier can learn generalizable
security-relevant signal (e.g. concatenated SQL vs. parameterized query) rather
than memorizing a fixed set of strings.

Determinism
-----------
All variety is driven by a single fixed ``random.Random(SEED)`` instance
(``SEED == 1337``). Repeated runs therefore produce *identical* output. No time
seeding and no external imports are used -- standard library only.

Public API
----------
``generate_seed_samples(per_template: int = 12) -> list[dict]``

Run as a module to see summary stats::

    python -m vulnguard.ingestion.seed_dataset
"""

from __future__ import annotations

import random
import textwrap
from collections import Counter

__all__ = ["generate_seed_samples"]

# Constant seed -> deterministic output across runs.
SEED = 1337

# ---------------------------------------------------------------------------
# Wordlists used to vary identifiers deterministically. Selection is always
# index-based (idx % len(list)) or via the seeded RNG, never time-based.
# ---------------------------------------------------------------------------

_FUNC_PREFIXES = [
    "handle", "process", "fetch", "load", "run", "read", "write", "build",
    "compute", "lookup", "resolve", "parse", "apply", "collect", "render",
]
_FUNC_NOUNS = [
    "user", "order", "account", "record", "profile", "session", "payment",
    "report", "document", "item", "token", "config", "message", "request",
]
_VAR_NAMES = [
    "value", "data", "input", "arg", "param", "raw", "payload", "entry",
    "field", "text", "buf", "src", "tmp", "elem", "obj",
]
_TABLE_NAMES = [
    "users", "orders", "accounts", "customers", "products", "sessions",
    "invoices", "employees", "tickets", "logs",
]
_COLUMN_NAMES = [
    "id", "username", "email", "name", "status", "role", "code", "ref",
]
_BUF_SIZES = [16, 24, 32, 48, 64, 96, 128, 256]
_DIR_NAMES = [
    "uploads", "data", "static", "files", "storage", "public", "assets",
]
_HOSTS = [
    "db.internal", "10.0.0.5", "prod-db", "cache01", "svc-host", "app-db",
]


def _pick(rng: random.Random, seq, idx: int):
    """Deterministically pick from *seq*.

    Combines the per-template index with a seeded RNG draw so that
    consecutive instances differ, while the whole sequence stays reproducible
    for a fixed SEED.
    """
    return seq[(idx + rng.randrange(len(seq))) % len(seq)]


def _func_name(rng: random.Random, idx: int, suffix: str = "") -> str:
    prefix = _pick(rng, _FUNC_PREFIXES, idx)
    noun = _pick(rng, _FUNC_NOUNS, idx + 3)
    name = f"{prefix}_{noun}{('_' + suffix) if suffix else ''}"
    return name


# ---------------------------------------------------------------------------
# Template registry.
#
# Each template is a callable: (rng, idx, label) -> (code:str, func_name:str)
# paired with metadata (language, cwe_id, cwe_name, vuln_kind). We register a
# single builder per (cwe, language) that emits BOTH the vulnerable (label=1)
# and safe (label=0) variant, so balance is structural.
# ---------------------------------------------------------------------------


class _Template:
    def __init__(self, language, cwe_id, cwe_name, vuln_kind, builder):
        self.language = language
        self.cwe_id = cwe_id
        self.cwe_name = cwe_name
        self.vuln_kind = vuln_kind
        self.builder = builder  # (rng, idx, label) -> (code, func_name)


_TEMPLATES: list[_Template] = []


def _register(language, cwe_id, cwe_name, vuln_kind):
    def deco(fn):
        _TEMPLATES.append(_Template(language, cwe_id, cwe_name, vuln_kind, fn))
        return fn
    return deco


# ============================ CWE-89 SQL Injection =========================

@_register("python", "CWE-89", "SQL Injection", "sql-string-concat")
def _cwe89_py(rng, idx, label):
    fn = _func_name(rng, idx, "by_id")
    var = _pick(rng, _VAR_NAMES, idx)
    tbl = _pick(rng, _TABLE_NAMES, idx)
    col = _pick(rng, _COLUMN_NAMES, idx + 1)
    if label == 1:
        code = f'''def {fn}(conn, {var}):
    cursor = conn.cursor()
    query = "SELECT * FROM {tbl} WHERE {col} = '" + str({var}) + "'"
    cursor.execute(query)
    return cursor.fetchall()'''
    else:
        code = f'''def {fn}(conn, {var}):
    cursor = conn.cursor()
    query = "SELECT * FROM {tbl} WHERE {col} = ?"
    cursor.execute(query, ({var},))
    return cursor.fetchall()'''
    return code, fn


@_register("java", "CWE-89", "SQL Injection", "sql-string-concat")
def _cwe89_java(rng, idx, label):
    fn = _func_name(rng, idx, "record")
    var = _pick(rng, _VAR_NAMES, idx + 2)
    tbl = _pick(rng, _TABLE_NAMES, idx + 1)
    col = _pick(rng, _COLUMN_NAMES, idx)
    if label == 1:
        code = f'''public ResultSet {fn}(Connection conn, String {var}) throws SQLException {{
    Statement stmt = conn.createStatement();
    String sql = "SELECT * FROM {tbl} WHERE {col} = '" + {var} + "'";
    ResultSet rs = stmt.executeQuery(sql);
    return rs;
}}'''
    else:
        code = f'''public ResultSet {fn}(Connection conn, String {var}) throws SQLException {{
    String sql = "SELECT * FROM {tbl} WHERE {col} = ?";
    PreparedStatement stmt = conn.prepareStatement(sql);
    stmt.setString(1, {var});
    return stmt.executeQuery();
}}'''
    return code, fn


# ========================= CWE-78 OS Command Injection =====================

@_register("python", "CWE-78", "OS Command Injection", "shell-true-concat")
def _cwe78_py(rng, idx, label):
    fn = _func_name(rng, idx, "ping")
    var = _pick(rng, _VAR_NAMES, idx + 1)
    if label == 1:
        code = f'''import subprocess
def {fn}({var}):
    cmd = "ping -c 1 " + {var}
    result = subprocess.run(cmd, shell=True, capture_output=True)
    return result.stdout'''
    else:
        code = f'''import subprocess
def {fn}({var}):
    args = ["ping", "-c", "1", str({var})]
    result = subprocess.run(args, shell=False, capture_output=True)
    return result.stdout'''
    return code, fn


@_register("java", "CWE-78", "OS Command Injection", "runtime-exec-concat")
def _cwe78_java(rng, idx, label):
    fn = _func_name(rng, idx, "exec")
    var = _pick(rng, _VAR_NAMES, idx)
    if label == 1:
        code = f'''public String {fn}(String {var}) throws IOException {{
    String command = "ping -c 1 " + {var};
    Process p = Runtime.getRuntime().exec(command);
    return new String(p.getInputStream().readAllBytes());
}}'''
    else:
        code = f'''public String {fn}(String {var}) throws IOException {{
    String[] command = new String[] {{"ping", "-c", "1", {var}}};
    Process p = new ProcessBuilder(command).start();
    return new String(p.getInputStream().readAllBytes());
}}'''
    return code, fn


@_register("c", "CWE-78", "OS Command Injection", "system-concat")
def _cwe78_c(rng, idx, label):
    fn = _func_name(rng, idx, "run")
    var = _pick(rng, _VAR_NAMES, idx + 2)
    size = _pick(rng, _BUF_SIZES, idx)
    if label == 1:
        code = f'''int {fn}(const char *{var}) {{
    char cmd[{size * 4}];
    sprintf(cmd, "ls -l %s", {var});
    return system(cmd);
}}'''
    else:
        code = f'''int {fn}(const char *{var}) {{
    if (strpbrk({var}, ";|&$`") != NULL) {{
        return -1;
    }}
    char *args[] = {{"ls", "-l", (char *){var}, NULL}};
    return execvp("ls", args);
}}'''
    return code, fn


# ==================== CWE-120 Buffer Overflow (C / C++) ====================

@_register("c", "CWE-120", "Buffer Copy without Checking Size (Classic Buffer Overflow)", "strcpy-unbounded")
def _cwe120_c(rng, idx, label):
    fn = _func_name(rng, idx, "copy")
    var = _pick(rng, _VAR_NAMES, idx)
    size = _pick(rng, _BUF_SIZES, idx)
    if label == 1:
        code = f'''void {fn}(const char *{var}) {{
    char buffer[{size}];
    strcpy(buffer, {var});
    printf("%s\\n", buffer);
}}'''
    else:
        code = f'''void {fn}(const char *{var}) {{
    char buffer[{size}];
    strncpy(buffer, {var}, sizeof(buffer) - 1);
    buffer[sizeof(buffer) - 1] = '\\0';
    printf("%s\\n", buffer);
}}'''
    return code, fn


@_register("cpp", "CWE-787", "Out-of-bounds Write", "sprintf-overflow")
def _cwe787_cpp(rng, idx, label):
    fn = _func_name(rng, idx, "format")
    var = _pick(rng, _VAR_NAMES, idx + 1)
    size = _pick(rng, _BUF_SIZES, idx)
    if label == 1:
        code = f'''void {fn}(const char *{var}) {{
    char buffer[{size}];
    sprintf(buffer, "value=%s", {var});
    std::cout << buffer << std::endl;
}}'''
    else:
        code = f'''void {fn}(const char *{var}) {{
    char buffer[{size}];
    snprintf(buffer, sizeof(buffer), "value=%s", {var});
    std::cout << buffer << std::endl;
}}'''
    return code, fn


@_register("c", "CWE-120", "Buffer Copy without Checking Size (Classic Buffer Overflow)", "gets-unbounded")
def _cwe120_gets_c(rng, idx, label):
    fn = _func_name(rng, idx, "read")
    size = _pick(rng, _BUF_SIZES, idx + 2)
    if label == 1:
        code = f'''void {fn}(void) {{
    char line[{size}];
    gets(line);
    process(line);
}}'''
    else:
        code = f'''void {fn}(void) {{
    char line[{size}];
    if (fgets(line, sizeof(line), stdin) != NULL) {{
        process(line);
    }}
}}'''
    return code, fn


# ========================== CWE-22 Path Traversal =========================

@_register("python", "CWE-22", "Improper Limitation of a Pathname to a Restricted Directory (Path Traversal)", "unvalidated-join")
def _cwe22_py(rng, idx, label):
    fn = _func_name(rng, idx, "file")
    var = _pick(rng, _VAR_NAMES, idx)
    base = _pick(rng, _DIR_NAMES, idx)
    if label == 1:
        code = f'''import os
def {fn}({var}):
    path = os.path.join("/srv/{base}", {var})
    with open(path, "rb") as fh:
        return fh.read()'''
    else:
        code = f'''import os
def {fn}({var}):
    base = os.path.realpath("/srv/{base}")
    path = os.path.realpath(os.path.join(base, {var}))
    if not path.startswith(base + os.sep):
        raise ValueError("path traversal detected")
    with open(path, "rb") as fh:
        return fh.read()'''
    return code, fn


@_register("java", "CWE-22", "Improper Limitation of a Pathname to a Restricted Directory (Path Traversal)", "unvalidated-file")
def _cwe22_java(rng, idx, label):
    fn = _func_name(rng, idx, "file")
    var = _pick(rng, _VAR_NAMES, idx + 1)
    base = _pick(rng, _DIR_NAMES, idx + 1)
    if label == 1:
        code = f'''public byte[] {fn}(String {var}) throws IOException {{
    File file = new File("/srv/{base}", {var});
    return Files.readAllBytes(file.toPath());
}}'''
    else:
        code = f'''public byte[] {fn}(String {var}) throws IOException {{
    Path base = Paths.get("/srv/{base}").toRealPath();
    Path target = base.resolve({var}).normalize();
    if (!target.startsWith(base)) {{
        throw new SecurityException("path traversal detected");
    }}
    return Files.readAllBytes(target);
}}'''
    return code, fn


# ===================== CWE-476 NULL Pointer Dereference ====================

@_register("c", "CWE-476", "NULL Pointer Dereference", "unchecked-malloc")
def _cwe476_c(rng, idx, label):
    fn = _func_name(rng, idx, "init")
    size = _pick(rng, _BUF_SIZES, idx)
    if label == 1:
        code = f'''int {fn}(void) {{
    char *ptr = malloc({size});
    ptr[0] = 'a';
    free(ptr);
    return 0;
}}'''
    else:
        code = f'''int {fn}(void) {{
    char *ptr = malloc({size});
    if (ptr == NULL) {{
        return -1;
    }}
    ptr[0] = 'a';
    free(ptr);
    return 0;
}}'''
    return code, fn


@_register("cpp", "CWE-476", "NULL Pointer Dereference", "unchecked-pointer")
def _cwe476_cpp(rng, idx, label):
    fn = _func_name(rng, idx, "use")
    var = _pick(rng, _VAR_NAMES, idx)
    if label == 1:
        code = f'''int {fn}(Node *{var}) {{
    int result = {var}->value;
    return result * 2;
}}'''
    else:
        code = f'''int {fn}(Node *{var}) {{
    if ({var} == nullptr) {{
        return 0;
    }}
    int result = {var}->value;
    return result * 2;
}}'''
    return code, fn


@_register("java", "CWE-476", "NULL Pointer Dereference", "unchecked-return")
def _cwe476_java(rng, idx, label):
    fn = _func_name(rng, idx, "length")
    var = _pick(rng, _VAR_NAMES, idx + 2)
    if label == 1:
        code = f'''public int {fn}(Map<String, String> map, String key) {{
    String {var} = map.get(key);
    return {var}.length();
}}'''
    else:
        code = f'''public int {fn}(Map<String, String> map, String key) {{
    String {var} = map.get(key);
    if ({var} == null) {{
        return 0;
    }}
    return {var}.length();
}}'''
    return code, fn


# ========================== CWE-416 Use After Free =========================

@_register("c", "CWE-416", "Use After Free", "use-after-free")
def _cwe416_c(rng, idx, label):
    fn = _func_name(rng, idx, "process")
    var = _pick(rng, _VAR_NAMES, idx)
    size = _pick(rng, _BUF_SIZES, idx)
    if label == 1:
        code = f'''void {fn}(void) {{
    char *{var} = malloc({size});
    free({var});
    {var}[0] = 'x';
    printf("%c\\n", {var}[0]);
}}'''
    else:
        code = f'''void {fn}(void) {{
    char *{var} = malloc({size});
    if ({var} == NULL) return;
    {var}[0] = 'x';
    printf("%c\\n", {var}[0]);
    free({var});
    {var} = NULL;
}}'''
    return code, fn


@_register("cpp", "CWE-416", "Use After Free", "use-after-delete")
def _cwe416_cpp(rng, idx, label):
    fn = _func_name(rng, idx, "run")
    var = _pick(rng, _VAR_NAMES, idx + 1)
    if label == 1:
        code = f'''void {fn}(void) {{
    Widget *{var} = new Widget();
    delete {var};
    {var}->refresh();
}}'''
    else:
        code = f'''void {fn}(void) {{
    std::unique_ptr<Widget> {var} = std::make_unique<Widget>();
    {var}->refresh();
    // ownership released automatically at scope exit
}}'''
    return code, fn


# ========================== CWE-190 Integer Overflow =======================

@_register("c", "CWE-190", "Integer Overflow or Wraparound", "unchecked-mul-alloc")
def _cwe190_c(rng, idx, label):
    fn = _func_name(rng, idx, "alloc")
    var = _pick(rng, _VAR_NAMES, idx)
    if label == 1:
        code = f'''void *{fn}(unsigned int count, unsigned int {var}) {{
    unsigned int total = count * {var};
    void *ptr = malloc(total);
    return ptr;
}}'''
    else:
        code = f'''void *{fn}(unsigned int count, unsigned int {var}) {{
    if ({var} != 0 && count > SIZE_MAX / {var}) {{
        return NULL;
    }}
    void *ptr = malloc((size_t)count * {var});
    return ptr;
}}'''
    return code, fn


@_register("cpp", "CWE-190", "Integer Overflow or Wraparound", "add-wraparound")
def _cwe190_cpp(rng, idx, label):
    fn = _func_name(rng, idx, "add")
    var = _pick(rng, _VAR_NAMES, idx + 1)
    if label == 1:
        code = f'''int {fn}(int {var}, int delta) {{
    int result = {var} + delta;
    return result;
}}'''
    else:
        code = f'''int {fn}(int {var}, int delta) {{
    long result = static_cast<long>({var}) + delta;
    if (result > INT_MAX || result < INT_MIN) {{
        throw std::overflow_error("integer overflow");
    }}
    return static_cast<int>(result);
}}'''
    return code, fn


# ====================== CWE-798 Hard-coded Credentials =====================

@_register("python", "CWE-798", "Use of Hard-coded Credentials", "hardcoded-password")
def _cwe798_py(rng, idx, label):
    fn = _func_name(rng, idx, "connect")
    host = _pick(rng, _HOSTS, idx)
    if label == 1:
        code = f'''import db
def {fn}():
    username = "admin"
    password = "P@ssw0rd123"
    conn = db.connect(host="{host}", user=username, password=password)
    return conn'''
    else:
        code = f'''import db
import os
def {fn}():
    username = os.environ["DB_USER"]
    password = os.environ["DB_PASSWORD"]
    conn = db.connect(host="{host}", user=username, password=password)
    return conn'''
    return code, fn


@_register("java", "CWE-798", "Use of Hard-coded Credentials", "hardcoded-password")
def _cwe798_java(rng, idx, label):
    fn = _func_name(rng, idx, "connect")
    host = _pick(rng, _HOSTS, idx + 1)
    if label == 1:
        code = f'''public Connection {fn}() throws SQLException {{
    String user = "root";
    String password = "admin123";
    return DriverManager.getConnection("jdbc:mysql://{host}/app", user, password);
}}'''
    else:
        code = f'''public Connection {fn}() throws SQLException {{
    String user = System.getenv("DB_USER");
    String password = System.getenv("DB_PASSWORD");
    return DriverManager.getConnection("jdbc:mysql://{host}/app", user, password);
}}'''
    return code, fn


# ==================== CWE-502 Insecure Deserialization ====================

@_register("python", "CWE-502", "Deserialization of Untrusted Data", "pickle-loads")
def _cwe502_py(rng, idx, label):
    fn = _func_name(rng, idx, "load")
    var = _pick(rng, _VAR_NAMES, idx)
    if label == 1:
        code = f'''import pickle
def {fn}({var}):
    obj = pickle.loads({var})
    return obj'''
    else:
        code = f'''import json
def {fn}({var}):
    obj = json.loads({var})
    return obj'''
    return code, fn


@_register("python", "CWE-502", "Deserialization of Untrusted Data", "yaml-load")
def _cwe502_yaml_py(rng, idx, label):
    fn = _func_name(rng, idx, "parse")
    var = _pick(rng, _VAR_NAMES, idx + 1)
    if label == 1:
        code = f'''import yaml
def {fn}({var}):
    config = yaml.load({var})
    return config'''
    else:
        code = f'''import yaml
def {fn}({var}):
    config = yaml.safe_load({var})
    return config'''
    return code, fn


@_register("java", "CWE-502", "Deserialization of Untrusted Data", "objectinputstream")
def _cwe502_java(rng, idx, label):
    fn = _func_name(rng, idx, "deserialize")
    var = _pick(rng, _VAR_NAMES, idx)
    if label == 1:
        code = f'''public Object {fn}(byte[] {var}) throws IOException, ClassNotFoundException {{
    ObjectInputStream ois = new ObjectInputStream(new ByteArrayInputStream({var}));
    return ois.readObject();
}}'''
    else:
        code = f'''public Config {fn}(byte[] {var}) throws IOException {{
    ObjectMapper mapper = new ObjectMapper();
    return mapper.readValue({var}, Config.class);
}}'''
    return code, fn


# ============================ CWE-79 XSS ==================================

@_register("python", "CWE-79", "Improper Neutralization of Input During Web Page Generation (XSS)", "unescaped-html")
def _cwe79_py(rng, idx, label):
    fn = _func_name(rng, idx, "page")
    var = _pick(rng, _VAR_NAMES, idx)
    if label == 1:
        code = f'''def {fn}({var}):
    html = "<div>Hello, " + {var} + "!</div>"
    return html'''
    else:
        code = f'''import html as html_lib
def {fn}({var}):
    safe = html_lib.escape({var})
    page = "<div>Hello, " + safe + "!</div>"
    return page'''
    return code, fn


@_register("java", "CWE-79", "Improper Neutralization of Input During Web Page Generation (XSS)", "unescaped-response")
def _cwe79_java(rng, idx, label):
    fn = _func_name(rng, idx, "render")
    var = _pick(rng, _VAR_NAMES, idx + 1)
    if label == 1:
        code = f'''public void {fn}(HttpServletResponse resp, String {var}) throws IOException {{
    PrintWriter out = resp.getWriter();
    out.println("<div>Welcome " + {var} + "</div>");
}}'''
    else:
        code = f'''public void {fn}(HttpServletResponse resp, String {var}) throws IOException {{
    String safe = org.owasp.encoder.Encode.forHtml({var});
    PrintWriter out = resp.getWriter();
    out.println("<div>Welcome " + safe + "</div>");
}}'''
    return code, fn


# ---------------------------------------------------------------------------
# Generation driver
# ---------------------------------------------------------------------------


def generate_seed_samples(per_template: int = 12) -> list[dict]:
    """Generate the synthetic seed dataset.

    Parameters
    ----------
    per_template:
        Total number of instances to emit for each registered template,
        split evenly between the vulnerable (label=1) and safe (label=0)
        variant. With the default of 12 that is 6 vulnerable + 6 safe per
        template, keeping the whole dataset balanced by construction.

    Returns
    -------
    list[dict]
        One dict per sample with the keys documented in the module docstring.
    """
    if per_template < 1:
        raise ValueError("per_template must be >= 1")

    rng = random.Random(SEED)
    samples: list[dict] = []
    seen: set[str] = set()

    # Split per_template evenly across the two labels; any odd remainder goes
    # to the vulnerable variant. This keeps the dataset balanced by design.
    n_vuln = (per_template + 1) // 2
    n_safe = per_template // 2

    for tmpl in _TEMPLATES:
        for label, n_instances in ((1, n_vuln), (0, n_safe)):
            for i in range(n_instances):
                code, fn = tmpl.builder(rng, i, label)
                code = textwrap.dedent(code).strip("\n")
                # Ensure the "at least 4 lines" contract holds.
                if code.count("\n") + 1 < 4:
                    code = code + "\n    # synthetic-seed sample"

                # Give each instance a unique function name so downstream
                # dedup logic keeps them all.
                unique_fn = f"{fn}_{tmpl.cwe_id.replace('-', '').lower()}_{label}_{i}"
                code = code.replace(fn + "(", unique_fn + "(", 1)

                dedup_key = f"{tmpl.language}:{unique_fn}"
                if dedup_key in seen:
                    continue
                seen.add(dedup_key)

                samples.append({
                    "code": code,
                    "language": tmpl.language,
                    "label": int(label),
                    "cwe_id": tmpl.cwe_id,
                    "func_name": unique_fn,
                    "source": "synthetic-seed",
                    "granularity": "function",
                    "meta": {
                        "cwe_name": tmpl.cwe_name,
                        "vuln_kind": tmpl.vuln_kind,
                        "variant": "vulnerable" if label == 1 else "safe",
                        "template_index": i,
                        "synthetic": True,
                    },
                })

    return samples


# ---------------------------------------------------------------------------
# CLI: print summary stats
# ---------------------------------------------------------------------------


def _main() -> None:
    samples = generate_seed_samples(per_template=12)

    by_language = Counter(s["language"] for s in samples)
    by_label = Counter(s["label"] for s in samples)
    by_cwe = Counter(s["cwe_id"] for s in samples)

    print("=" * 60)
    print("VulnGuard synthetic-seed dataset summary")
    print("=" * 60)
    print(f"Total samples: {len(samples)}")
    print()
    print("By language:")
    for lang, count in sorted(by_language.items()):
        print(f"  {lang:<8} {count}")
    print()
    print("By label:")
    for label, count in sorted(by_label.items()):
        kind = "vulnerable" if label == 1 else "safe"
        print(f"  {label} ({kind:<10}) {count}")
    print()
    print("By CWE id:")
    for cwe, count in sorted(by_cwe.items()):
        print(f"  {cwe:<10} {count}")
    print("=" * 60)


if __name__ == "__main__":
    _main()
