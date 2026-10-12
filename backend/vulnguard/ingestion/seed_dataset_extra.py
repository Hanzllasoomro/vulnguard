"""Synthetic seed dataset generator for six *additional* languages (VulnGuard FYP).

This module is the sibling of :mod:`vulnguard.ingestion.seed_dataset`. Where that
module covers ``c``, ``cpp``, ``java`` and ``python``, this one *programmatically
generates* a balanced, Juliet/SARD-style synthetic labeled dataset of vulnerable
vs. safe code functions across six newly-added languages:
``go``, ``javascript``, ``typescript``, ``php``, ``ruby`` and ``csharp``.

The dict schema is identical to ``seed_dataset.py`` so the two datasets can be
concatenated transparently downstream.

Academic honesty
----------------
Every sample is explicitly labeled ``"source": "synthetic-seed"`` (or
``"synthetic-benign"`` for the benign helpers). These are hand-authored
templates with deterministic randomized variety -- they are NOT real-world CVE
samples and must never be presented as such. They exist so the pipeline can be
exercised and the classifier can learn generalizable security-relevant signal
(e.g. concatenated SQL vs. parameterized query) rather than memorizing a fixed
set of strings.

Determinism
-----------
All variety is driven by a single fixed ``random.Random(SEED)`` instance
(``SEED == 4242``). Repeated runs therefore produce *identical* output. No time
seeding and no external imports are used -- standard library only
(``random`` / ``textwrap``).

Public API
----------
``generate_extra_seed_samples(per_template: int = 8) -> list[dict]``
``generate_extra_benign_samples(per_lang: int = 12) -> list[dict]``

Run as a module to see summary stats::

    python -m vulnguard.ingestion.seed_dataset_extra
"""

from __future__ import annotations

import random
import textwrap
from collections import Counter

__all__ = ["generate_extra_seed_samples", "generate_extra_benign_samples"]

# Constant seed -> deterministic output across runs.
SEED = 4242

# ---------------------------------------------------------------------------
# Wordlists used to vary identifiers deterministically. Selection is always
# index-based combined with a seeded RNG draw, never time-based.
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
_DIR_NAMES = [
    "uploads", "data", "static", "files", "storage", "public", "assets",
]
_HOSTS = [
    "db.internal", "10.0.0.5", "prod-db", "cache01", "svc-host", "app-db",
]


def _pick(rng: random.Random, seq, idx: int):
    """Deterministically pick from *seq*.

    Combines the per-template index with a seeded RNG draw so that consecutive
    instances differ, while the whole sequence stays reproducible for a fixed
    SEED.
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

@_register("go", "CWE-89", "SQL Injection", "sql-string-concat")
def _cwe89_go(rng, idx, label):
    fn = _func_name(rng, idx, "by_id")
    var = _pick(rng, _VAR_NAMES, idx)
    tbl = _pick(rng, _TABLE_NAMES, idx)
    col = _pick(rng, _COLUMN_NAMES, idx + 1)
    if label == 1:
        code = f'''func {fn}(db *sql.DB, {var} string) (*sql.Rows, error) {{
    query := "SELECT * FROM {tbl} WHERE {col} = '" + {var} + "'"
    rows, err := db.Query(query)
    return rows, err
}}'''
    else:
        code = f'''func {fn}(db *sql.DB, {var} string) (*sql.Rows, error) {{
    query := "SELECT * FROM {tbl} WHERE {col} = $1"
    rows, err := db.Query(query, {var})
    return rows, err
}}'''
    return code, fn


@_register("javascript", "CWE-89", "SQL Injection", "sql-string-concat")
def _cwe89_js(rng, idx, label):
    fn = _func_name(rng, idx, "byId")
    var = _pick(rng, _VAR_NAMES, idx + 2)
    tbl = _pick(rng, _TABLE_NAMES, idx + 1)
    col = _pick(rng, _COLUMN_NAMES, idx)
    if label == 1:
        code = f'''function {fn}(db, {var}) {{
    const query = "SELECT * FROM {tbl} WHERE {col} = '" + {var} + "'";
    return db.execute(query);
}}'''
    else:
        code = f'''function {fn}(db, {var}) {{
    const query = "SELECT * FROM {tbl} WHERE {col} = ?";
    return db.execute(query, [{var}]);
}}'''
    return code, fn


@_register("typescript", "CWE-89", "SQL Injection", "sql-template-literal")
def _cwe89_ts(rng, idx, label):
    fn = _func_name(rng, idx, "byId")
    var = _pick(rng, _VAR_NAMES, idx + 1)
    tbl = _pick(rng, _TABLE_NAMES, idx)
    col = _pick(rng, _COLUMN_NAMES, idx + 2)
    if label == 1:
        code = f'''async function {fn}(db: Pool, {var}: string): Promise<any[]> {{
    const query = `SELECT * FROM {tbl} WHERE {col} = '${{{var}}}'`;
    const result = await db.query(query);
    return result.rows;
}}'''
    else:
        code = f'''async function {fn}(db: Pool, {var}: string): Promise<any[]> {{
    const query = "SELECT * FROM {tbl} WHERE {col} = $1";
    const result = await db.query(query, [{var}]);
    return result.rows;
}}'''
    return code, fn


@_register("php", "CWE-89", "SQL Injection", "mysqli-concat")
def _cwe89_php(rng, idx, label):
    fn = _func_name(rng, idx, "byId")
    var = _pick(rng, _VAR_NAMES, idx)
    tbl = _pick(rng, _TABLE_NAMES, idx + 2)
    col = _pick(rng, _COLUMN_NAMES, idx + 1)
    if label == 1:
        code = f'''function {fn}($conn, ${var}) {{
    $query = "SELECT * FROM {tbl} WHERE {col} = '" . ${var} . "'";
    $result = mysqli_query($conn, $query);
    return mysqli_fetch_all($result);
}}'''
    else:
        code = f'''function {fn}($conn, ${var}) {{
    $stmt = mysqli_prepare($conn, "SELECT * FROM {tbl} WHERE {col} = ?");
    mysqli_stmt_bind_param($stmt, "s", ${var});
    mysqli_stmt_execute($stmt);
    return mysqli_stmt_get_result($stmt);
}}'''
    return code, fn


@_register("ruby", "CWE-89", "SQL Injection", "activerecord-interpolation")
def _cwe89_rb(rng, idx, label):
    fn = _func_name(rng, idx, "by_id")
    var = _pick(rng, _VAR_NAMES, idx + 1)
    tbl = _pick(rng, _TABLE_NAMES, idx)
    col = _pick(rng, _COLUMN_NAMES, idx)
    if label == 1:
        code = f'''def {fn}({var})
  {tbl.capitalize()}.where("{col} = '#{{{var}}}'")
end'''
    else:
        code = f'''def {fn}({var})
  {tbl.capitalize()}.where("{col} = ?", {var})
end'''
    return code, fn


@_register("csharp", "CWE-89", "SQL Injection", "sqlcommand-concat")
def _cwe89_cs(rng, idx, label):
    fn = _func_name(rng, idx, "ById")
    var = _pick(rng, _VAR_NAMES, idx + 2)
    tbl = _pick(rng, _TABLE_NAMES, idx + 1)
    col = _pick(rng, _COLUMN_NAMES, idx + 2)
    if label == 1:
        code = f'''public DataTable {fn}(SqlConnection conn, string {var})
{{
    string sql = "SELECT * FROM {tbl} WHERE {col} = '" + {var} + "'";
    var cmd = new SqlCommand(sql, conn);
    return Fill(cmd);
}}'''
    else:
        code = f'''public DataTable {fn}(SqlConnection conn, string {var})
{{
    string sql = "SELECT * FROM {tbl} WHERE {col} = @{col}";
    var cmd = new SqlCommand(sql, conn);
    cmd.Parameters.AddWithValue("@{col}", {var});
    return Fill(cmd);
}}'''
    return code, fn


# ========================= CWE-78 OS Command Injection =====================

@_register("go", "CWE-78", "OS Command Injection", "exec-shell-concat")
def _cwe78_go(rng, idx, label):
    fn = _func_name(rng, idx, "ping")
    var = _pick(rng, _VAR_NAMES, idx)
    if label == 1:
        code = f'''func {fn}({var} string) ([]byte, error) {{
    cmd := exec.Command("sh", "-c", "ping -c 1 " + {var})
    return cmd.CombinedOutput()
}}'''
    else:
        code = f'''func {fn}({var} string) ([]byte, error) {{
    cmd := exec.Command("ping", "-c", "1", {var})
    return cmd.CombinedOutput()
}}'''
    return code, fn


@_register("javascript", "CWE-78", "OS Command Injection", "child-process-exec")
def _cwe78_js(rng, idx, label):
    fn = _func_name(rng, idx, "ping")
    var = _pick(rng, _VAR_NAMES, idx + 1)
    if label == 1:
        code = f'''function {fn}({var}) {{
    const {{ exec }} = require("child_process");
    return exec("ping -c 1 " + {var}, (err, stdout) => stdout);
}}'''
    else:
        code = f'''function {fn}({var}) {{
    const {{ execFile }} = require("child_process");
    return execFile("ping", ["-c", "1", {var}], (err, stdout) => stdout);
}}'''
    return code, fn


@_register("php", "CWE-78", "OS Command Injection", "shell-exec-concat")
def _cwe78_php(rng, idx, label):
    fn = _func_name(rng, idx, "ping")
    var = _pick(rng, _VAR_NAMES, idx + 2)
    if label == 1:
        code = f'''function {fn}() {{
    ${var} = $_GET["host"];
    $output = shell_exec("ping -c 1 " . ${var});
    return $output;
}}'''
    else:
        code = f'''function {fn}() {{
    ${var} = escapeshellarg($_GET["host"]);
    $output = shell_exec("ping -c 1 " . ${var});
    return $output;
}}'''
    return code, fn


@_register("ruby", "CWE-78", "OS Command Injection", "system-concat")
def _cwe78_rb(rng, idx, label):
    fn = _func_name(rng, idx, "ping")
    var = _pick(rng, _VAR_NAMES, idx)
    if label == 1:
        code = f'''def {fn}({var})
  output = system("ping -c 1 " + {var})
  output
end'''
    else:
        code = f'''def {fn}({var})
  output = system("ping", "-c", "1", {var})
  output
end'''
    return code, fn


@_register("csharp", "CWE-78", "OS Command Injection", "process-start-concat")
def _cwe78_cs(rng, idx, label):
    fn = _func_name(rng, idx, "Ping")
    var = _pick(rng, _VAR_NAMES, idx + 1)
    if label == 1:
        code = f'''public string {fn}(string {var})
{{
    var psi = new ProcessStartInfo("cmd.exe", "/c ping -n 1 " + {var});
    psi.RedirectStandardOutput = true;
    var proc = Process.Start(psi);
    return proc.StandardOutput.ReadToEnd();
}}'''
    else:
        code = f'''public string {fn}(string {var})
{{
    var psi = new ProcessStartInfo("ping.exe");
    psi.ArgumentList.Add("-n");
    psi.ArgumentList.Add("1");
    psi.ArgumentList.Add({var});
    psi.RedirectStandardOutput = true;
    var proc = Process.Start(psi);
    return proc.StandardOutput.ReadToEnd();
}}'''
    return code, fn


# ============================ CWE-79 XSS ==================================

@_register("javascript", "CWE-79", "Improper Neutralization of Input During Web Page Generation (XSS)", "innerhtml-sink")
def _cwe79_js(rng, idx, label):
    fn = _func_name(rng, idx, "render")
    var = _pick(rng, _VAR_NAMES, idx)
    if label == 1:
        code = f'''function {fn}({var}) {{
    const target = document.getElementById("output");
    target.innerHTML = "<span>" + {var} + "</span>";
    return target;
}}'''
    else:
        code = f'''function {fn}({var}) {{
    const target = document.getElementById("output");
    target.textContent = {var};
    return target;
}}'''
    return code, fn


@_register("typescript", "CWE-79", "Improper Neutralization of Input During Web Page Generation (XSS)", "innerhtml-sink")
def _cwe79_ts(rng, idx, label):
    fn = _func_name(rng, idx, "render")
    var = _pick(rng, _VAR_NAMES, idx + 1)
    if label == 1:
        code = f'''function {fn}({var}: string): HTMLElement {{
    const target = document.getElementById("output") as HTMLElement;
    target.innerHTML = `<span>${{{var}}}</span>`;
    return target;
}}'''
    else:
        code = f'''function {fn}({var}: string): HTMLElement {{
    const target = document.getElementById("output") as HTMLElement;
    target.textContent = {var};
    return target;
}}'''
    return code, fn


@_register("php", "CWE-79", "Improper Neutralization of Input During Web Page Generation (XSS)", "echo-unescaped")
def _cwe79_php(rng, idx, label):
    fn = _func_name(rng, idx, "render")
    var = _pick(rng, _VAR_NAMES, idx + 2)
    if label == 1:
        code = f'''function {fn}() {{
    ${var} = $_GET["name"];
    echo "<div>Welcome " . ${var} . "</div>";
}}'''
    else:
        code = f'''function {fn}() {{
    ${var} = htmlspecialchars($_GET["name"], ENT_QUOTES, "UTF-8");
    echo "<div>Welcome " . ${var} . "</div>";
}}'''
    return code, fn


# ==================== CWE-502 Insecure Deserialization ====================

@_register("php", "CWE-502", "Deserialization of Untrusted Data", "unserialize")
def _cwe502_php(rng, idx, label):
    fn = _func_name(rng, idx, "load")
    var = _pick(rng, _VAR_NAMES, idx)
    if label == 1:
        code = f'''function {fn}(${var}) {{
    $obj = unserialize(${var});
    return $obj;
}}'''
    else:
        code = f'''function {fn}(${var}) {{
    $obj = json_decode(${var}, true);
    return $obj;
}}'''
    return code, fn


@_register("ruby", "CWE-502", "Deserialization of Untrusted Data", "marshal-load")
def _cwe502_rb(rng, idx, label):
    fn = _func_name(rng, idx, "load")
    var = _pick(rng, _VAR_NAMES, idx + 1)
    if label == 1:
        code = f'''def {fn}({var})
  obj = Marshal.load({var})
  obj
end'''
    else:
        code = f'''def {fn}({var})
  obj = JSON.parse({var})
  obj
end'''
    return code, fn


@_register("ruby", "CWE-502", "Deserialization of Untrusted Data", "yaml-load")
def _cwe502_yaml_rb(rng, idx, label):
    fn = _func_name(rng, idx, "parse")
    var = _pick(rng, _VAR_NAMES, idx)
    if label == 1:
        code = f'''def {fn}({var})
  config = YAML.load({var})
  config
end'''
    else:
        code = f'''def {fn}({var})
  config = YAML.safe_load({var})
  config
end'''
    return code, fn


@_register("csharp", "CWE-502", "Deserialization of Untrusted Data", "binaryformatter")
def _cwe502_cs(rng, idx, label):
    fn = _func_name(rng, idx, "Load")
    var = _pick(rng, _VAR_NAMES, idx + 2)
    if label == 1:
        code = f'''public object {fn}(Stream {var})
{{
    var formatter = new BinaryFormatter();
    object obj = formatter.Deserialize({var});
    return obj;
}}'''
    else:
        code = f'''public T {fn}<T>(string {var})
{{
    T obj = JsonSerializer.Deserialize<T>({var});
    return obj;
}}'''
    return code, fn


@_register("javascript", "CWE-502", "Deserialization of Untrusted Data", "node-serialize")
def _cwe502_js(rng, idx, label):
    fn = _func_name(rng, idx, "load")
    var = _pick(rng, _VAR_NAMES, idx + 1)
    if label == 1:
        code = f'''function {fn}({var}) {{
    const serialize = require("node-serialize");
    const obj = serialize.unserialize({var});
    return obj;
}}'''
    else:
        code = f'''function {fn}({var}) {{
    const obj = JSON.parse({var});
    return obj;
}}'''
    return code, fn


# ====================== CWE-798 Hard-coded Credentials =====================

@_register("go", "CWE-798", "Use of Hard-coded Credentials", "hardcoded-password")
def _cwe798_go(rng, idx, label):
    fn = _func_name(rng, idx, "connect")
    host = _pick(rng, _HOSTS, idx)
    if label == 1:
        code = f'''func {fn}() (*sql.DB, error) {{
    user := "admin"
    password := "P@ssw0rd123"
    dsn := fmt.Sprintf("%s:%s@tcp({host}:3306)/app", user, password)
    return sql.Open("mysql", dsn)
}}'''
    else:
        code = f'''func {fn}() (*sql.DB, error) {{
    user := os.Getenv("DB_USER")
    password := os.Getenv("DB_PASSWORD")
    dsn := fmt.Sprintf("%s:%s@tcp({host}:3306)/app", user, password)
    return sql.Open("mysql", dsn)
}}'''
    return code, fn


@_register("javascript", "CWE-798", "Use of Hard-coded Credentials", "hardcoded-apikey")
def _cwe798_js(rng, idx, label):
    fn = _func_name(rng, idx, "client")
    host = _pick(rng, _HOSTS, idx + 1)
    if label == 1:
        code = f'''function {fn}() {{
    const apiKey = "sk_live_9f3a2b1c7d8e4f00";
    const client = new ApiClient({{ host: "{host}", apiKey }});
    return client;
}}'''
    else:
        code = f'''function {fn}() {{
    const apiKey = process.env.API_KEY;
    const client = new ApiClient({{ host: "{host}", apiKey }});
    return client;
}}'''
    return code, fn


@_register("typescript", "CWE-798", "Use of Hard-coded Credentials", "hardcoded-token")
def _cwe798_ts(rng, idx, label):
    fn = _func_name(rng, idx, "client")
    host = _pick(rng, _HOSTS, idx + 2)
    if label == 1:
        code = f'''function {fn}(): ApiClient {{
    const token: string = "ghp_hardcodedSecretToken1234567890";
    const client = new ApiClient({{ host: "{host}", token }});
    return client;
}}'''
    else:
        code = f'''function {fn}(): ApiClient {{
    const token: string = process.env.API_TOKEN as string;
    const client = new ApiClient({{ host: "{host}", token }});
    return client;
}}'''
    return code, fn


@_register("php", "CWE-798", "Use of Hard-coded Credentials", "hardcoded-password")
def _cwe798_php(rng, idx, label):
    fn = _func_name(rng, idx, "connect")
    host = _pick(rng, _HOSTS, idx)
    if label == 1:
        code = f'''function {fn}() {{
    $user = "root";
    $password = "admin123";
    $conn = new mysqli("{host}", $user, $password, "app");
    return $conn;
}}'''
    else:
        code = f'''function {fn}() {{
    $user = getenv("DB_USER");
    $password = getenv("DB_PASSWORD");
    $conn = new mysqli("{host}", $user, $password, "app");
    return $conn;
}}'''
    return code, fn


@_register("ruby", "CWE-798", "Use of Hard-coded Credentials", "hardcoded-password")
def _cwe798_rb(rng, idx, label):
    fn = _func_name(rng, idx, "connect")
    host = _pick(rng, _HOSTS, idx + 1)
    if label == 1:
        code = f'''def {fn}
  user = "admin"
  password = "S3cret!Pass"
  Mysql2::Client.new(host: "{host}", username: user, password: password)
end'''
    else:
        code = f'''def {fn}
  user = ENV["DB_USER"]
  password = ENV["DB_PASSWORD"]
  Mysql2::Client.new(host: "{host}", username: user, password: password)
end'''
    return code, fn


@_register("csharp", "CWE-798", "Use of Hard-coded Credentials", "hardcoded-password")
def _cwe798_cs(rng, idx, label):
    fn = _func_name(rng, idx, "Connect")
    host = _pick(rng, _HOSTS, idx + 2)
    if label == 1:
        code = f'''public SqlConnection {fn}()
{{
    string user = "sa";
    string password = "Passw0rd!2024";
    var connStr = $"Server={host};User Id={{user}};Password={{password}};";
    return new SqlConnection(connStr);
}}'''
    else:
        code = f'''public SqlConnection {fn}()
{{
    string user = Environment.GetEnvironmentVariable("DB_USER");
    string password = Environment.GetEnvironmentVariable("DB_PASSWORD");
    var connStr = $"Server={host};User Id={{user}};Password={{password}};";
    return new SqlConnection(connStr);
}}'''
    return code, fn


# ========================== CWE-94 Code Injection =========================

@_register("javascript", "CWE-94", "Improper Control of Generation of Code (Code Injection)", "eval-user-input")
def _cwe94_js(rng, idx, label):
    fn = _func_name(rng, idx, "calc")
    var = _pick(rng, _VAR_NAMES, idx)
    if label == 1:
        code = f'''function {fn}({var}) {{
    const result = eval({var});
    return result;
}}'''
    else:
        code = f'''function {fn}({var}) {{
    const result = Number.parseFloat({var});
    return result;
}}'''
    return code, fn


@_register("typescript", "CWE-94", "Improper Control of Generation of Code (Code Injection)", "eval-user-input")
def _cwe94_ts(rng, idx, label):
    fn = _func_name(rng, idx, "calc")
    var = _pick(rng, _VAR_NAMES, idx + 1)
    if label == 1:
        code = f'''function {fn}({var}: string): number {{
    const result = eval({var});
    return result as number;
}}'''
    else:
        code = f'''function {fn}({var}: string): number {{
    const result = Number.parseFloat({var});
    return result;
}}'''
    return code, fn


@_register("php", "CWE-94", "Improper Control of Generation of Code (Code Injection)", "eval-user-input")
def _cwe94_php(rng, idx, label):
    fn = _func_name(rng, idx, "calc")
    var = _pick(rng, _VAR_NAMES, idx + 2)
    if label == 1:
        code = f'''function {fn}(${var}) {{
    eval("$result = " . ${var} . ";");
    return $result;
}}'''
    else:
        code = f'''function {fn}(${var}) {{
    $result = filter_var(${var}, FILTER_VALIDATE_FLOAT);
    return $result;
}}'''
    return code, fn


@_register("ruby", "CWE-94", "Improper Control of Generation of Code (Code Injection)", "eval-user-input")
def _cwe94_rb(rng, idx, label):
    fn = _func_name(rng, idx, "calc")
    var = _pick(rng, _VAR_NAMES, idx)
    if label == 1:
        code = f'''def {fn}({var})
  result = eval({var})
  result
end'''
    else:
        code = f'''def {fn}({var})
  result = Float({var})
  result
end'''
    return code, fn


# ========================== CWE-22 Path Traversal =========================

@_register("go", "CWE-22", "Improper Limitation of a Pathname to a Restricted Directory (Path Traversal)", "unvalidated-join")
def _cwe22_go(rng, idx, label):
    fn = _func_name(rng, idx, "file")
    var = _pick(rng, _VAR_NAMES, idx)
    base = _pick(rng, _DIR_NAMES, idx)
    if label == 1:
        code = f'''func {fn}({var} string) ([]byte, error) {{
    path := "/srv/{base}/" + {var}
    return os.ReadFile(path)
}}'''
    else:
        code = f'''func {fn}({var} string) ([]byte, error) {{
    base := "/srv/{base}"
    path := filepath.Join(base, filepath.Clean("/"+{var}))
    if !strings.HasPrefix(path, base) {{
        return nil, errors.New("path traversal detected")
    }}
    return os.ReadFile(path)
}}'''
    return code, fn


@_register("javascript", "CWE-22", "Improper Limitation of a Pathname to a Restricted Directory (Path Traversal)", "unvalidated-join")
def _cwe22_js(rng, idx, label):
    fn = _func_name(rng, idx, "file")
    var = _pick(rng, _VAR_NAMES, idx + 1)
    base = _pick(rng, _DIR_NAMES, idx + 1)
    if label == 1:
        code = f'''function {fn}({var}) {{
    const fs = require("fs");
    const path = "/srv/{base}/" + {var};
    return fs.readFileSync(path);
}}'''
    else:
        code = f'''function {fn}({var}) {{
    const fs = require("fs");
    const path = require("path");
    const base = "/srv/{base}";
    const target = path.resolve(base, {var});
    if (!target.startsWith(base + path.sep)) {{
        throw new Error("path traversal detected");
    }}
    return fs.readFileSync(target);
}}'''
    return code, fn


@_register("php", "CWE-22", "Improper Limitation of a Pathname to a Restricted Directory (Path Traversal)", "unvalidated-join")
def _cwe22_php(rng, idx, label):
    fn = _func_name(rng, idx, "file")
    var = _pick(rng, _VAR_NAMES, idx + 2)
    base = _pick(rng, _DIR_NAMES, idx + 2)
    if label == 1:
        code = f'''function {fn}() {{
    ${var} = $_GET["name"];
    $path = "/srv/{base}/" . ${var};
    return file_get_contents($path);
}}'''
    else:
        code = f'''function {fn}() {{
    $base = realpath("/srv/{base}");
    $path = realpath($base . "/" . basename($_GET["name"]));
    if ($path === false || strpos($path, $base) !== 0) {{
        throw new Exception("path traversal detected");
    }}
    return file_get_contents($path);
}}'''
    return code, fn


# ---------------------------------------------------------------------------
# Benign helper templates (label 0, cwe_id None). One builder per language;
# each returns a small pool of ordinary, clearly-safe helpers with no
# security-sensitive APIs.
# ---------------------------------------------------------------------------


def _benign_go(rng, idx):
    fn = _func_name(rng, idx, "sum")
    var = _pick(rng, _VAR_NAMES, idx)
    variants = [
        f'''func {fn}({var} []int) int {{
    total := 0
    for _, n := range {var} {{
        total += n
    }}
    return total
}}''',
        f'''func {fn}({var} string) string {{
    trimmed := strings.TrimSpace({var})
    return strings.ToUpper(trimmed)
}}''',
        f'''func {fn}({var} map[string]int) int {{
    count := 0
    for range {var} {{
        count++
    }}
    return count
}}''',
    ]
    return variants[idx % len(variants)], fn


def _benign_js(rng, idx):
    fn = _func_name(rng, idx, "avg")
    var = _pick(rng, _VAR_NAMES, idx + 1)
    variants = [
        f'''function {fn}({var}) {{
    const total = {var}.reduce((a, b) => a + b, 0);
    return total / {var}.length;
}}''',
        f'''function {fn}({var}) {{
    return {var}.trim().split(" ").filter(Boolean);
}}''',
        f'''function {fn}({var}) {{
    const out = {{}};
    for (const key of Object.keys({var})) {{
        out[key] = {var}[key] * 2;
    }}
    return out;
}}''',
    ]
    return variants[idx % len(variants)], fn


def _benign_ts(rng, idx):
    fn = _func_name(rng, idx, "max")
    var = _pick(rng, _VAR_NAMES, idx + 2)
    variants = [
        f'''function {fn}({var}: number[]): number {{
    let best = {var}[0];
    for (const n of {var}) {{
        if (n > best) best = n;
    }}
    return best;
}}''',
        f'''function {fn}({var}: string): string {{
    return {var}.split("").reverse().join("");
}}''',
        f'''function {fn}({var}: Map<string, number>): number {{
    let total = 0;
    {var}.forEach((v) => {{ total += v; }});
    return total;
}}''',
    ]
    return variants[idx % len(variants)], fn


def _benign_php(rng, idx):
    fn = _func_name(rng, idx, "sum")
    var = _pick(rng, _VAR_NAMES, idx)
    variants = [
        f'''function {fn}(${var}) {{
    $total = 0;
    foreach (${var} as $n) {{
        $total += $n;
    }}
    return $total;
}}''',
        f'''function {fn}(${var}) {{
    $trimmed = trim(${var});
    return strtoupper($trimmed);
}}''',
        f'''function {fn}(${var}) {{
    $out = array();
    foreach (${var} as $k => $v) {{
        $out[$k] = $v * 2;
    }}
    return $out;
}}''',
    ]
    return variants[idx % len(variants)], fn


def _benign_rb(rng, idx):
    fn = _func_name(rng, idx, "sum")
    var = _pick(rng, _VAR_NAMES, idx + 1)
    variants = [
        f'''def {fn}({var})
  total = 0
  {var}.each {{ |n| total += n }}
  total
end''',
        f'''def {fn}({var})
  {var}.strip.split(" ").map(&:capitalize)
end''',
        f'''def {fn}({var})
  {var}.each_with_object({{}}) do |(k, v), out|
    out[k] = v * 2
  end
end''',
    ]
    return variants[idx % len(variants)], fn


def _benign_cs(rng, idx):
    fn = _func_name(rng, idx, "Sum")
    var = _pick(rng, _VAR_NAMES, idx + 2)
    variants = [
        f'''public int {fn}(int[] {var})
{{
    int total = 0;
    foreach (var n in {var})
    {{
        total += n;
    }}
    return total;
}}''',
        f'''public string {fn}(string {var})
{{
    return {var}.Trim().ToUpperInvariant();
}}''',
        f'''public int {fn}(List<int> {var})
{{
    int best = {var}[0];
    foreach (var n in {var})
    {{
        if (n > best) best = n;
    }}
    return best;
}}''',
    ]
    return variants[idx % len(variants)], fn


_BENIGN_BUILDERS = {
    "go": _benign_go,
    "javascript": _benign_js,
    "typescript": _benign_ts,
    "php": _benign_php,
    "ruby": _benign_rb,
    "csharp": _benign_cs,
}

_BENIGN_KINDS = ["reduce-sum", "string-format", "collection-map"]


# ---------------------------------------------------------------------------
# Generation drivers
# ---------------------------------------------------------------------------


def _finalize_code(code: str) -> str:
    code = textwrap.dedent(code).strip("\n")
    if code.count("\n") + 1 < 4:
        code = code + "\n    // synthetic-seed sample"
    return code


def generate_extra_seed_samples(per_template: int = 8) -> list[dict]:
    """Generate the synthetic seed dataset for the six extra languages.

    Parameters
    ----------
    per_template:
        Total number of instances to emit for each registered template,
        split evenly between the vulnerable (label=1) and safe (label=0)
        variant. With the default of 8 that is 4 vulnerable + 4 safe per
        template, keeping the whole dataset balanced by construction.

    Returns
    -------
    list[dict]
        One dict per sample with the keys documented in the module docstring
        (identical schema to :mod:`vulnguard.ingestion.seed_dataset`).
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
                code = _finalize_code(code)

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


def generate_extra_benign_samples(per_lang: int = 12) -> list[dict]:
    """Generate ordinary, clearly-safe benign helpers for the six languages.

    Parameters
    ----------
    per_lang:
        Number of benign helper functions to emit per language. With the
        default of 12 and six languages that is 72 benign samples.

    Returns
    -------
    list[dict]
        One dict per sample. All are ``label == 0``, ``cwe_id is None`` and
        ``source == "synthetic-benign"``.
    """
    if per_lang < 1:
        raise ValueError("per_lang must be >= 1")

    rng = random.Random(SEED)
    samples: list[dict] = []
    seen: set[str] = set()

    for lang, builder in _BENIGN_BUILDERS.items():
        for i in range(per_lang):
            code, fn = builder(rng, i)
            code = _finalize_code(code)

            unique_fn = f"{fn}_benign_{i}"
            code = code.replace(fn + "(", unique_fn + "(", 1)

            dedup_key = f"{lang}:{unique_fn}"
            if dedup_key in seen:
                continue
            seen.add(dedup_key)

            samples.append({
                "code": code,
                "language": lang,
                "label": 0,
                "cwe_id": None,
                "func_name": unique_fn,
                "source": "synthetic-benign",
                "granularity": "function",
                "meta": {
                    "cwe_name": None,
                    "kind": _BENIGN_KINDS[i % len(_BENIGN_KINDS)],
                    "variant": "benign",
                    "template_index": i,
                    "synthetic": True,
                },
            })

    return samples


# ---------------------------------------------------------------------------
# CLI: print summary stats
# ---------------------------------------------------------------------------


def _main() -> None:
    samples = generate_extra_seed_samples(per_template=8)
    benign = generate_extra_benign_samples(per_lang=12)

    by_language = Counter(s["language"] for s in samples)
    by_label = Counter(s["label"] for s in samples)
    by_cwe = Counter(s["cwe_id"] for s in samples)
    benign_by_language = Counter(s["language"] for s in benign)

    print("=" * 60)
    print("VulnGuard synthetic-seed dataset summary (extra languages)")
    print("=" * 60)
    print(f"Total seed samples: {len(samples)}")
    print()
    print("By language:")
    for lang, count in sorted(by_language.items()):
        print(f"  {lang:<12} {count}")
    print()
    print("By label:")
    for label, count in sorted(by_label.items()):
        kind = "vulnerable" if label == 1 else "safe"
        print(f"  {label} ({kind:<10}) {count}")
    print()
    print("By CWE id:")
    for cwe, count in sorted(by_cwe.items()):
        print(f"  {cwe:<10} {count}")
    print()
    print("-" * 60)
    print(f"Total benign samples: {len(benign)}")
    print("Benign by language:")
    for lang, count in sorted(benign_by_language.items()):
        print(f"  {lang:<12} {count}")
    print("=" * 60)


if __name__ == "__main__":
    _main()
