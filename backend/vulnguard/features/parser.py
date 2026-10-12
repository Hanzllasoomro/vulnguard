"""Multi-language source parsing via tree-sitter.

Handles C, C++, Java, and Python (the proposal's multi-language target). If the
``tree_sitter_language_pack`` grammars are unavailable for a language, a regex
fallback still extracts function-like blocks so the pipeline degrades
gracefully instead of crashing.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Optional

SUPPORTED_LANGUAGES = (
    "c", "cpp", "java", "python",
    "go", "javascript", "typescript", "php", "ruby", "csharp",
)

LANG_BY_EXT = {
    ".c": "c", ".h": "c",
    ".cpp": "cpp", ".cc": "cpp", ".cxx": "cpp", ".hpp": "cpp", ".hh": "cpp",
    ".java": "java",
    ".py": "python", ".pyw": "python",
    ".go": "go",
    ".js": "javascript", ".jsx": "javascript", ".mjs": "javascript", ".cjs": "javascript",
    ".ts": "typescript", ".tsx": "typescript",
    ".php": "php", ".phtml": "php",
    ".rb": "ruby",
    ".cs": "csharp",
}

# tree-sitter node types that denote a "function/method" per language
_FUNC_NODES = {
    "c": {"function_definition"},
    "cpp": {"function_definition"},
    "java": {"method_declaration", "constructor_declaration"},
    "python": {"function_definition"},
    "go": {"function_declaration", "method_declaration"},
    "javascript": {"function_declaration", "method_definition", "function_expression"},
    "typescript": {"function_declaration", "method_definition", "function_expression"},
    "php": {"function_definition", "method_declaration"},
    "ruby": {"method", "singleton_method"},
    "csharp": {"method_declaration", "constructor_declaration", "local_function_statement"},
}

_NAME_FIELDS = {  # how to pull a readable name out of a function node
    "c": None,        # name nested in declarator; handled specially
    "cpp": None,
    "java": "name",
    "python": "name",
    "go": "name",
    "javascript": "name",
    "typescript": "name",
    "php": "name",
    "ruby": "name",
    "csharp": "name",
}


@dataclass
class Function:
    name: str
    code: str
    start_line: int
    end_line: int
    language: str
    meta: dict = field(default_factory=dict)


_PARSER_SINGLETON: Optional["CodeParser"] = None


def get_parser_singleton() -> "CodeParser":
    """Shared CodeParser (grammars are cached, so reuse avoids re-init cost)."""
    global _PARSER_SINGLETON
    if _PARSER_SINGLETON is None:
        _PARSER_SINGLETON = CodeParser()
    return _PARSER_SINGLETON


def detect_language(filename: str) -> Optional[str]:
    filename = filename.lower()
    for ext, lang in LANG_BY_EXT.items():
        if filename.endswith(ext):
            return lang
    return None


class CodeParser:
    """Thin wrapper around tree-sitter with a regex safety net."""

    # (module name, factory function) providing a Language for each language
    _GRAMMAR_MODULES = {
        "c": ("tree_sitter_c", "language"),
        "cpp": ("tree_sitter_cpp", "language"),
        "java": ("tree_sitter_java", "language"),
        "python": ("tree_sitter_python", "language"),
        "go": ("tree_sitter_go", "language"),
        "javascript": ("tree_sitter_javascript", "language"),
        "typescript": ("tree_sitter_typescript", "language_typescript"),
        "php": ("tree_sitter_php", "language_php"),
        "ruby": ("tree_sitter_ruby", "language"),
        "csharp": ("tree_sitter_c_sharp", "language"),
    }

    def __init__(self) -> None:
        self._parsers: dict[str, object] = {}
        self._languages: dict[str, object] = {}
        self._available = False
        try:  # tree_sitter is optional at import time
            import tree_sitter  # noqa: F401
            self._ts = tree_sitter
            self._available = True
        except Exception:  # pragma: no cover - environment dependent
            self._ts = None

    # -- public API --------------------------------------------------------
    @property
    def tree_sitter_available(self) -> bool:
        return self._available

    def extract_functions(self, code: str, language: str) -> list[Function]:
        language = _normalize_lang(language)
        if self._available and language in _FUNC_NODES:
            try:
                return self._extract_ts(code, language)
            except Exception:
                pass
        return self._extract_regex(code, language)

    # -- tree-sitter path --------------------------------------------------
    def _get_parser(self, language: str):
        if language not in self._parsers:
            import importlib
            mod_name, fn_name = self._GRAMMAR_MODULES[language]
            mod = importlib.import_module(mod_name)
            lang = self._ts.Language(getattr(mod, fn_name)())
            self._languages[language] = lang
            self._parsers[language] = self._ts.Parser(lang)
        return self._parsers[language]

    def _extract_ts(self, code: str, language: str) -> list[Function]:
        parser = self._get_parser(language)
        data = code.encode("utf-8", "ignore")
        tree = parser.parse(data)
        wanted = _FUNC_NODES[language]
        out: list[Function] = []

        def walk(node):
            if node.type in wanted:
                snippet = data[node.start_byte:node.end_byte].decode("utf-8", "ignore")
                out.append(
                    Function(
                        name=_node_name(node, language, data),
                        code=snippet,
                        start_line=node.start_point[0] + 1,
                        end_line=node.end_point[0] + 1,
                        language=language,
                    )
                )
                # do not descend into nested functions for clarity
                return
            for child in node.children:
                walk(child)

        walk(tree.root_node)
        return out

    # -- regex fallback ----------------------------------------------------
    def _extract_regex(self, code: str, language: str) -> list[Function]:
        if language == "python":
            return _regex_python(code, language)
        return _regex_braced(code, language)


# --- helpers ---------------------------------------------------------------
def _normalize_lang(language: str) -> str:
    language = (language or "").lower().strip()
    aliases = {
        "c++": "cpp", "cplusplus": "cpp", "py": "python", "h": "c",
        "js": "javascript", "node": "javascript", "ts": "typescript",
        "golang": "go", "c#": "csharp", "cs": "csharp", "rb": "ruby",
    }
    return aliases.get(language, language)


def _node_name(node, language: str, data: bytes) -> str:
    field = _NAME_FIELDS.get(language)
    if field:
        n = node.child_by_field_name(field)
        if n is not None:
            return data[n.start_byte:n.end_byte].decode("utf-8", "ignore")
    # C/C++: dig for an identifier inside the declarator
    decl = node.child_by_field_name("declarator")
    cursor = decl
    for _ in range(6):
        if cursor is None:
            break
        if cursor.type in ("identifier", "field_identifier", "qualified_identifier"):
            return data[cursor.start_byte:cursor.end_byte].decode("utf-8", "ignore")
        cursor = cursor.child_by_field_name("declarator") or (
            cursor.children[0] if cursor.children else None
        )
    return "<anonymous>"


def _regex_python(code: str, language: str) -> list[Function]:
    out: list[Function] = []
    lines = code.splitlines()
    pattern = re.compile(r"^(\s*)def\s+(\w+)\s*\(")
    i = 0
    while i < len(lines):
        m = pattern.match(lines[i])
        if not m:
            i += 1
            continue
        indent = len(m.group(1))
        start = i
        j = i + 1
        while j < len(lines):
            ln = lines[j]
            if ln.strip() and (len(ln) - len(ln.lstrip())) <= indent and not ln.lstrip().startswith("#"):
                break
            j += 1
        out.append(Function(
            name=m.group(2),
            code="\n".join(lines[start:j]),
            start_line=start + 1, end_line=j, language=language,
        ))
        i = j
    return out


def _regex_braced(code: str, language: str) -> list[Function]:
    """Very rough brace-matching extractor for C/C++/Java."""
    out: list[Function] = []
    header = re.compile(
        r"([A-Za-z_][\w:\*&<>,\s]*?\s+[A-Za-z_]\w*\s*\([^;{}]*\)\s*)\{"
    )
    for m in header.finditer(code):
        brace_start = m.end() - 1
        depth = 0
        k = brace_start
        while k < len(code):
            if code[k] == "{":
                depth += 1
            elif code[k] == "}":
                depth -= 1
                if depth == 0:
                    break
            k += 1
        snippet = code[m.start():k + 1]
        name_m = re.search(r"([A-Za-z_]\w*)\s*\(", m.group(1))
        out.append(Function(
            name=name_m.group(1) if name_m else "<anonymous>",
            code=snippet,
            start_line=code[:m.start()].count("\n") + 1,
            end_line=code[:k].count("\n") + 1,
            language=language,
        ))
    return out
