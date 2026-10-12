"""Detector registry — the plug-point for swapping models.

Register a new detector (e.g. a phase-2 GNN) under a key and select it via
``VULNGUARD_ACTIVE_DETECTOR`` with no changes to callers.
"""
from __future__ import annotations

from typing import Callable, Optional

from ..config import settings
from .detector import Detector, load_detector

_FACTORIES: dict[str, Callable[[], Detector]] = {}
_CACHE: dict[str, Detector] = {}


def register_detector(key: str, factory: Callable[[], Detector]) -> None:
    _FACTORIES[key] = factory


def available_detectors() -> list[str]:
    return sorted(_FACTORIES)


def get_detector(key: Optional[str] = None) -> Detector:
    key = key or settings.active_detector
    if key not in _CACHE:
        if key not in _FACTORIES:
            raise KeyError(f"Unknown detector '{key}'. Available: {available_detectors()}")
        _CACHE[key] = _FACTORIES[key]()
    return _CACHE[key]


def reset_cache() -> None:
    _CACHE.clear()


# --- built-in registrations ------------------------------------------------
register_detector("tfidf_lr", lambda: load_detector())


def _load_gnn():
    from .gnn import GNNDetector
    return GNNDetector.load()


# GNN detector (phase-2 prototype) — same Detector interface, structural model.
# Select with VULNGUARD_ACTIVE_DETECTOR=gnn_gat (requires torch + a trained gnn.pt).
register_detector("gnn_gat", _load_gnn)
