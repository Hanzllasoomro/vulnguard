"""Code → graph conversion for the GNN detector.

Builds a graph from the tree-sitter syntax tree: nodes are AST nodes (featurised
by their node-type), edges are parent↔child links (undirected). This is a
lightweight stand-in for a full Code Property Graph — the same interface a
Joern-backed CPG would satisfy in phase 2.
"""
from __future__ import annotations

from typing import Optional

from ..features.parser import get_parser_singleton, SUPPORTED_LANGUAGES

UNK = "<unk>"


def ast_nodes_and_edges(code: str, language: str, max_nodes: int = 1200):
    """Return (node_type_list, edge_src, edge_dst) from the syntax tree."""
    language = (language or "").lower()
    parser = get_parser_singleton()
    if language not in SUPPORTED_LANGUAGES or not parser.tree_sitter_available:
        return None
    try:
        ts = parser._get_parser(language)
        tree = ts.parse((code or "").encode("utf-8", "ignore"))
    except Exception:
        return None

    types: list[str] = []
    esrc: list[int] = []
    edst: list[int] = []
    stack = [(tree.root_node, -1)]
    idx = 0
    while stack and idx < max_nodes:
        node, parent = stack.pop()
        my = idx
        idx += 1
        types.append(node.type)
        if parent >= 0:
            esrc.extend((parent, my))
            edst.extend((my, parent))
        for ch in reversed(node.children):
            stack.append((ch, my))
    if not types:
        return None
    return types, esrc, edst


def build_vocab(samples, min_freq: int = 1) -> dict[str, int]:
    """Build a node-type → id vocabulary from (code, language) samples."""
    from collections import Counter
    counter: Counter = Counter()
    for code, language in samples:
        res = ast_nodes_and_edges(code, language)
        if res:
            counter.update(res[0])
    vocab = {UNK: 0}
    for t, c in counter.most_common():
        if c >= min_freq:
            vocab[t] = len(vocab)
    return vocab


def code_to_data(code: str, language: str, vocab: dict[str, int]):
    """Build a PyG Data object (import torch lazily so the package loads without it)."""
    import torch
    from torch_geometric.data import Data

    res = ast_nodes_and_edges(code, language)
    if res is None:
        return None
    types, esrc, edst = res
    unk = vocab.get(UNK, 0)
    x = torch.tensor([vocab.get(t, unk) for t in types], dtype=torch.long)
    if esrc:
        edge_index = torch.tensor([esrc, edst], dtype=torch.long)
    else:
        edge_index = torch.zeros((2, 0), dtype=torch.long)
    return Data(x=x, edge_index=edge_index, num_nodes=len(types))
