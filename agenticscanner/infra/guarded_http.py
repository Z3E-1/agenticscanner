"""Small synchronous GET adapter over the reviewed, cancellable HTTP transport."""

import asyncio
from concurrent.futures import ThreadPoolExecutor
import json
from types import SimpleNamespace

from agenticscanner.infra.guarded_curl import PolicyBlockedError


class GuardedSession:
    def __init__(self, permit, headers=None):
        self.permit = permit
        self.headers = dict(headers or {})

    def get(self, url, *, timeout=15, verify=False):
        from agenticscanner.scanners.web_audit import HttpClient, Request

        async def fetch():
            async with HttpClient(timeout=timeout, default_headers=self.headers,
                                  verify=verify, request_guard=self.permit) as client:
                response = await client.send(Request(url=url))
                if client.policy_denials:
                    raise PolicyBlockedError("guarded_http_incomplete")
                return response

        async def bounded():
            return await asyncio.wait_for(fetch(), timeout=timeout)

        try:
            with ThreadPoolExecutor(max_workers=1) as pool:
                response = pool.submit(asyncio.run, bounded()).result()
            return SimpleNamespace(text=response.text, status_code=response.status,
                                   headers=response.headers, url=response.url,
                                   json=lambda: json.loads(response.text))
        except PolicyBlockedError:
            raise
        except Exception:
            raise PolicyBlockedError("guarded_http_transport_failed") from None
