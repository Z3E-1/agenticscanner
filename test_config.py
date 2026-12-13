from agenticscanner.config import config
import os

print('=== SSH Config ===')
print(f'  enabled: {config.ssh.enabled}')
print(f'  host: {config.ssh.host}')
print(f'  port: {config.ssh.port}')
print(f'  user: {config.ssh.username}')
print(f'  key_file: {config.ssh.key_file}')
print(f'  timeout: {config.ssh.timeout}')
print(f'  runner_profile: {config.ssh.runner_profile}')
print()
print('=== Metasploit RPC Env (for reference) ===')
for k in ['METASPLOIT_RPC_HOST', 'METASPLOIT_RPC_PORT', 'METASPLOIT_RPC_USER', 'METASPLOIT_RPC_PASS']:
    print(f'  {k}: {os.getenv(k, "NOT SET")}')