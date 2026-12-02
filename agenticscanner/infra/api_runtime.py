"""Task-local, transient API event delivery; no transport or persistent raw data."""
from contextlib import contextmanager
from contextvars import ContextVar

_observer = ContextVar("api_runtime_observer", default=None)


def emit_http(url, method, headers, body, status_code, error):
    callback = _observer.get()
    if callback is not None:
        callback("http", {"url": url, "method": method, "headers": headers,
                          "body": body, "status_code": status_code, "error": error})


def emit_contract(document, base_url):
    callback = _observer.get()
    if callback is not None:
        callback("contract", {"document": document, "base_url": base_url})


@contextmanager
def observe_api_events(callback):
    token = _observer.set(callback)
    try:
        yield
    finally:
        _observer.reset(token)
