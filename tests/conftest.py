"""Pytest bootstrap: force offline + a stable secret key so importing the engine never touches the
network (HuggingFace) or emits an ephemeral-key warning during collection."""
import os

os.environ.setdefault("HF_HUB_OFFLINE", "1")
os.environ.setdefault("TRANSFORMERS_OFFLINE", "1")
os.environ.setdefault("SCANNER_SECRET_KEY", "ci-test-key-not-secret")
os.environ.setdefault("KALI_SSH_ENABLED", "false")
