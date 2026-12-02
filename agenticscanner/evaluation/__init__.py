"""Offline acceptance reports; importing this package starts no scanner or service."""

from .offline import EvaluationError, evaluate, evaluate_files, load_corpus, load_observations

__all__ = ["EvaluationError", "evaluate", "evaluate_files", "load_corpus", "load_observations"]
