import time
import subprocess

start = int(time.time())
end = start + 180

cmd = [
    "python", "-m", "agenticscanner.cli", "scan", "http://127.0.0.1:8080",
    "--policy-mode", "observe",
    "--policy-tools", "web_audit",
    "--policy-max-calls", "30",
    "--policy-max-requests", "100",
    "--policy-duration", "180",
    "--policy-start", str(start),
    "--policy-end", str(start + 180)
]

print(f"Running scan with start={start}, end={start + 180}")
print("NOTE: You'll need to type 'y' when prompted for authorization")
subprocess.run(cmd)