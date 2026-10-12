"""Benign (non-security-relevant) code generator.

The negative class from CVE fixes consists of *fixed vulnerabilities* — code
that still contains security-adjacent tokens. Without ordinary, neutral
functions in the safe class, the detector over-fires on trivial code. This
generator adds plain getters, math, string, and collection helpers (label 0)
so the model learns what everyday safe code looks like.
"""
from __future__ import annotations

import random

_RNG = random.Random(2024)
_NOUNS = ["total", "count", "value", "result", "items", "buffer", "index",
          "name", "score", "amount", "size", "length", "offset", "data"]


def _py(i: int) -> str:
    n = _NOUNS[i % len(_NOUNS)]
    variants = [
        f"def get_{n}(self):\n    return self._{n}\n",
        f"def add_{n}(a, b):\n    total = a + b\n    return total\n",
        f"def average_{n}(values):\n    if not values:\n        return 0\n    return sum(values) / len(values)\n",
        f"def format_{n}(x):\n    return \"{n}=\" + str(x)\n",
        f"def to_upper_{n}(text):\n    return text.strip().upper()\n",
        f"def count_{n}(items):\n    return len([x for x in items if x])\n",
    ]
    return variants[i % len(variants)]


def _c(i: int) -> str:
    n = _NOUNS[i % len(_NOUNS)]
    variants = [
        f"int get_{n}(struct obj *o) {{\n    return o->{n};\n}}\n",
        f"int add_{n}(int a, int b) {{\n    return a + b;\n}}\n",
        f"int max_{n}(int a, int b) {{\n    return a > b ? a : b;\n}}\n",
        f"double average_{n}(int *arr, int len) {{\n    if (len == 0) return 0.0;\n    long s = 0;\n    for (int i = 0; i < len; i++) s += arr[i];\n    return (double)s / len;\n}}\n",
        # --- safe memory-management idioms (teach the model these are NOT bugs) ---
        f"void free_{n}(Node *head) {{\n    while (head) {{\n        Node *tmp = head;\n        head = head->next;\n        free(tmp);\n    }}\n}}\n",
        f"Node* new_{n}(int v) {{\n    Node *node = malloc(sizeof(Node));\n    if (!node) return NULL;\n    node->val = v;\n    node->next = NULL;\n    return node;\n}}\n",
        f"int sum_{n}(Node *head) {{\n    int s = 0;\n    while (head) {{\n        s += head->val;\n        head = head->next;\n    }}\n    return s;\n}}\n",
        f"void remove_{n}(Node **head, int v) {{\n    Node *curr = *head;\n    while (curr && curr->next) {{\n        if (curr->next->val == v) {{\n            Node *tmp = curr->next;\n            curr->next = tmp->next;\n            free(tmp);\n        }} else {{\n            curr = curr->next;\n        }}\n    }}\n}}\n",
        f"char* dup_{n}(const char *s) {{\n    size_t len = strlen(s) + 1;\n    char *p = malloc(len);\n    if (p) memcpy(p, s, len);\n    return p;\n}}\n",
        f"Node* reverse_{n}(Node *head) {{\n    Node *prev = NULL;\n    while (head) {{\n        Node *next = head->next;\n        head->next = prev;\n        prev = head;\n        head = next;\n    }}\n    return prev;\n}}\n",
        f"int count_{n}(Node *head) {{\n    int c = 0;\n    while (head) {{ c++; head = head->next; }}\n    return c;\n}}\n",
    ]
    return variants[i % len(variants)]


def _cpp(i: int) -> str:
    n = _NOUNS[i % len(_NOUNS)]
    variants = [
        f"int get_{n}() const {{\n    return {n}_;\n}}\n",
        f"std::string format_{n}(int x) {{\n    return \"{n}=\" + std::to_string(x);\n}}\n",
        f"int sum_{n}(const std::vector<int>& v) {{\n    int s = 0;\n    for (int x : v) s += x;\n    return s;\n}}\n",
        f"void free_{n}(Node *head) {{\n    while (head) {{\n        Node *tmp = head;\n        head = head->next;\n        delete tmp;\n    }}\n}}\n",
        f"std::unique_ptr<Node> make_{n}(int v) {{\n    auto node = std::make_unique<Node>();\n    node->val = v;\n    return node;\n}}\n",
        f"int at_{n}(const std::vector<int>& v, size_t i) {{\n    if (i >= v.size()) return -1;\n    return v[i];\n}}\n",
    ]
    return variants[i % len(variants)]


def _java(i: int) -> str:
    n = _NOUNS[i % len(_NOUNS)].capitalize()
    variants = [
        f"public int get{n}() {{\n    return this.{n.lower()};\n}}\n",
        f"public int add{n}(int a, int b) {{\n    return a + b;\n}}\n",
        f"public String format{n}(int x) {{\n    return \"{n}=\" + x;\n}}\n",
        f"public double average{n}(List<Integer> v) {{\n    if (v.isEmpty()) return 0;\n    int s = 0;\n    for (int x : v) s += x;\n    return (double) s / v.size();\n}}\n",
    ]
    return variants[i % len(variants)]


_GENERATORS = {"python": _py, "c": _c, "cpp": _cpp, "java": _java}


def generate_benign_samples(per_lang: int = 24) -> list[dict]:
    out: list[dict] = []
    for lang, gen in _GENERATORS.items():
        for i in range(per_lang):
            out.append({
                "code": gen(i + _RNG.randint(0, 3)),
                "language": lang,
                "label": 0,
                "cwe_id": None,
                "func_name": f"benign_{lang}_{i}",
                "source": "synthetic-benign",
                "granularity": "function",
                "meta": {"kind": "benign"},
            })
    return out


if __name__ == "__main__":
    from collections import Counter
    s = generate_benign_samples()
    print("benign total:", len(s), dict(Counter(x["language"] for x in s)))
