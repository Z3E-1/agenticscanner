"""Launch comprehensive bug bounty scan against testphp.vulnweb.com"""
import asyncio
import os
import json

os.environ['LOG_LEVEL'] = 'INFO'

from agenticscanner.agents.agentic_pentest import AgenticPentestEngine
from agenticscanner.ai.provider import AIProvider
from agenticscanner.config import AppConfig

ai = AIProvider(AppConfig())
# Force Groq as primary
if 'groq' in ai._providers:
    ai._provider_order = ['groq'] + [p for p in ai._provider_order if p != 'groq']
    print(f'AI: groq (primary), fallback: {ai._provider_order[1:]}')
else:
    print(f'AI: {ai._provider_order}')

engine = AgenticPentestEngine(
    target='http://testphp.vulnweb.com',
    max_iterations=60,
    output_dir='./reports',
    ai=ai,
    enable_rag=True,
)

result = asyncio.run(engine.run())
findings = result.get('findings', [])
print(f'\n=== SCAN COMPLETE: {len(findings)} findings ===')
for f in findings:
    sev = f.get('severity', '?').upper() if isinstance(f, dict) else getattr(f, 'severity', '?').upper()
    title = f.get('title', '?') if isinstance(f, dict) else getattr(f, 'title', '?')
    cat = f.get('category', '?') if isinstance(f, dict) else getattr(f, 'category', '?')
    print(f'  [{sev}] {title} - {cat}')
