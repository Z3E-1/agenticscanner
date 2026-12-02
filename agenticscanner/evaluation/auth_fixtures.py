"""Stateful, deterministic authentication fixtures with no HTTP/socket transport.

The fixture models form and session semantics, independently of scanner payloads.
Every client has its own session and request history. Credentials are public test
data; none are loaded from configuration or the environment.
"""
from copy import deepcopy
import html
from urllib.parse import parse_qs, urlsplit

from agenticscanner.scanners.web_audit import Request, Response


ORIGIN = "https://auth-fixture.invalid"
ROLES = ("anonymous", "user", "admin")
SCENARIOS = ("good", "wrong_password", "expired_session", "public_marker", "redirect_login")


class AuthFixtureClient:
    def __init__(self, role="user", scenario="good"):
        if role not in ROLES or scenario not in SCENARIOS:
            raise ValueError("unsupported fixture role or scenario")
        self.role = role
        self.scenario = scenario
        self._session_role = None
        self._closed = False
        self._requests = []
        self._companions = {"csrf_token": "csrf&fixture=one", "tenant": "fixture<tenant>",
                            "return_to": "/account?view=full&tab=profile", "submit": "Sign in & continue"}

    @property
    def success_marker(self):
        return f"Fixture {self.role} account verified"

    @property
    def login_config(self):
        return {"url": ORIGIN + "/login", "username": f"fixture-{self.role}",
                "password": "incorrect" if self.scenario == "wrong_password" else f"fixture-password-{self.role}",
                "verify_url": ORIGIN + ("/public" if self.scenario == "public_marker" else "/account"),
                "success_marker": self.success_marker, "role": self.role}

    @property
    def requests(self):
        return deepcopy(self._requests)

    @property
    def authenticated_role(self):
        return self._session_role

    @property
    def closed(self):
        return self._closed

    def close(self):
        self._closed = True
        self._session_role = None

    def reset_auth_session(self):
        """Start fresh proof without erasing the history of earlier attempts."""
        self._session_role = None

    def _reply(self, request, status, text, headers=None):
        response_headers = {"content-type": "text/html; charset=utf-8", **(headers or {})}
        return Response(status=status, text=text, headers=response_headers, url=request.url,
                        first_status=status, chain_set_cookie="set-cookie" in response_headers)

    def _form(self):
        hidden = "".join(f'<input type="hidden" name="{name}" value="{html.escape(value, quote=True)}">'
                         for name, value in self._companions.items() if name != "submit")
        return ('<html><body><form action="/login" method="post">' + hidden +
                '<input type="text" name="username"><input type="password" name="password">'
                f'<input type="submit" name="submit" value="{html.escape(self._companions["submit"], quote=True)}">'
                '</form></body></html>')

    async def send(self, request: Request, follow_redirects=None):
        if self._closed:
            raise RuntimeError("fixture client is closed")
        if not isinstance(request, Request):
            raise TypeError("fixture requires a Request")
        if follow_redirects not in (None, False, True):
            raise ValueError("follow_redirects must be a boolean or None")
        self._requests.append(deepcopy(request))
        parsed = urlsplit(request.url)
        if f"{parsed.scheme}://{parsed.netloc}" != ORIGIN:
            return self._reply(request, 404, "Unknown fixture origin")
        method, path = request.method.upper(), parsed.path
        if method == "GET" and path == "/login":
            return self._reply(request, 200, self._form())
        if method == "POST" and path == "/login":
            try:
                fields = parse_qs(request.body or "", keep_blank_values=True, strict_parsing=True)
            except ValueError:
                fields = {}
            expected = {**self._companions, "username": f"fixture-{self.role}", "password": f"fixture-password-{self.role}"}
            valid = self.role != "anonymous" and fields == {key: [value] for key, value in expected.items()}
            self._session_role = None
            if valid and self.scenario != "redirect_login":
                self._session_role = self.role
                return self._reply(request, 302, "Continue to account", {"location": "/account", "set-cookie": f"fixture_session={self.role}; Path=/; HttpOnly"})
            if self.scenario == "redirect_login":
                return self._reply(request, 302, "Return to login", {"location": "/login", "set-cookie": "fixture_session=guest; Path=/; HttpOnly"})
            return self._reply(request, 200, self._form() + "Invalid credentials or companion fields", {"set-cookie": "fixture_session=guest; Path=/; HttpOnly"})
        if method == "GET" and path == "/public":
            return self._reply(request, 200, f"<html><h1>{self.success_marker}</h1><p>Public identical marker</p></html>")
        if method == "GET" and path in ("/account", "/admin"):
            if self.scenario == "expired_session":
                self._session_role = None
            if not self._session_role:
                return self._reply(request, 401, "Authentication required")
            if path == "/admin" and self._session_role != "admin":
                return self._reply(request, 403, "Administrator role required")
            marker = f"Fixture {self._session_role} account verified"
            return self._reply(request, 200, f'<html><body data-role="{self._session_role}"><h1>{marker}</h1></body></html>')
        return self._reply(request, 404, "Fixture route not found")
