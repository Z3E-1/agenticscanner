# Environment & Terminal Rules
- Shell is **PowerShell 7 (pwsh)** on Windows.
- NEVER use cd /d; use Set-Location or cd without flags.
- NEVER use Linux commands like head, 	ail, or grep; use PowerShell equivalents (Select-Object -First N, Select-String).
- The Python virtual environment executable is .venv\Scripts\python.exe (NOT .venv\python.exe). Run tests with .venv\Scripts\python.exe -m pytest.
