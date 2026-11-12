"""Compatibility wrapper: ``python -m scripts.preflight_lab``.

The implementation lives in :mod:`agenticscanner.lab_preflight` so that the
installed console script can import it without relying on this checkout-level
directory (a ``scripts`` namespace also exists in some site-packages).
"""

from agenticscanner.lab_preflight import (COMPONENTS, WORDLISTS, check_browser,  # noqa: F401
                                          check_wordlists, chromium_executable, main,
                                          report, run_checks)


if __name__ == "__main__":
    raise SystemExit(main())
