"""Machine-learning layer.

The detector is exposed behind the :class:`Detector` interface so today's
CPU-friendly TF-IDF + structural model can be swapped for a Graph Neural
Network (phase 2) without touching the API or UI.
"""
from .detector import Detector, DetectionResult, load_detector
from .registry import get_detector, register_detector, available_detectors

__all__ = [
    "Detector", "DetectionResult", "load_detector",
    "get_detector", "register_detector", "available_detectors",
]
