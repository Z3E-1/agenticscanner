import subprocess

cmd = [
    "python", "-m", "agenticscanner.cli", "scan", "http://127.0.0.1:8080",
]

print("Running legacy scan against the local authorized target")
print("NOTE: You'll need to type 'y' when prompted for authorization")
subprocess.run(cmd)