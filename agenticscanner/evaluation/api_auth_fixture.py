"""Independent JSON API role fixture; all requests execute in memory.

``authenticate`` is a fixture helper, not product JSON-login support. A raw
successful login response never installs its bearer token automatically.
"""
from copy import deepcopy
import json
import secrets
from urllib.parse import urlsplit

from agenticscanner.scanners.web_audit import Request, Response


API_ORIGIN = "https://api-auth-fixture.invalid"
IDENTITIES = ("anonymous", "user", "admin")


def _unique_object(pairs):
    value = {}
    for key, item in pairs:
        if key in value:
            raise ValueError("duplicate JSON field")
        value[key] = item
    return value


class ApiAuthFixtureClient:
    def __init__(self, identity="anonymous"):
        if identity not in IDENTITIES:
            raise ValueError("unsupported fixture identity")
        self.identity = identity
        self.default_headers = {}
        self._tokens = {}
        self._requests = []
        self._closed = False
        self._profiles = {role: {"display_name": f"Fixture {role}"} for role in ("user", "admin")}
        self._notice = "Fixture administration"

    @property
    def role(self):
        return self.identity

    @property
    def success_marker(self):
        return f"api-fixture-{self.identity}-profile"

    @property
    def login_request(self):
        return Request(method="POST", url=API_ORIGIN + "/api/session", content_type="json",
                       headers={"Content-Type": "application/json"},
                       body=json.dumps({"username": f"api-{self.identity}", "password": f"api-password-{self.identity}"}))

    @property
    def verify_request(self):
        return Request(method="GET", url=API_ORIGIN + "/api/profile")

    @property
    def requests(self):
        return deepcopy(self._requests)

    def reset_auth_session(self):
        self._tokens.clear()
        self.default_headers = {key: value for key, value in self.default_headers.items()
                                if key.lower() not in ("authorization", "cookie")}

    def close(self):
        self.reset_auth_session()
        self._closed = True

    async def authenticate(self):
        """Fixture-only explicit JSON authentication and protected-profile proof."""
        self.reset_auth_session()
        if self.identity == "anonymous":
            return False
        login = await self.send(self.login_request, follow_redirects=False)
        if login.status != 200 or login.error:
            return False
        token = json.loads(login.text).get("access_token")
        if not isinstance(token, str) or not token:
            return False
        self.default_headers["Authorization"] = "Bearer " + token
        profile = await self.send(self.verify_request, follow_redirects=False)
        result = json.loads(profile.text)
        verified = profile.status == 200 and result.get("role") == self.identity and result.get("marker") == self.success_marker
        if not verified:
            self.reset_auth_session()
        return verified

    def _reply(self, request, status, value, headers=None):
        return Response(status=status, text=json.dumps(value, sort_keys=True),
                        headers={"content-type": "application/json", **(headers or {})}, url=request.url, first_status=status)

    @staticmethod
    def _body(request):
        headers = {key.lower(): value for key, value in request.headers.items()}
        if headers.get("content-type", "").split(";", 1)[0].strip().lower() != "application/json":
            return None, 415
        try:
            value = json.loads(request.body or "", object_pairs_hook=_unique_object,
                               parse_constant=lambda _: (_ for _ in ()).throw(ValueError("invalid JSON number")))
        except (TypeError, ValueError):
            return None, 400
        return (value, None) if isinstance(value, dict) else (None, 400)

    async def send(self, request: Request, follow_redirects=None):
        if self._closed:
            raise RuntimeError("fixture client is closed")
        if not isinstance(request, Request):
            raise TypeError("fixture requires a Request")
        if follow_redirects not in (None, False, True):
            raise ValueError("follow_redirects must be a boolean or None")
        effective = deepcopy(request)
        headers = {key.lower(): value for key, value in self.default_headers.items()}
        headers.update({key.lower(): value for key, value in request.headers.items()})
        effective.headers = headers
        self._requests.append(effective)
        parsed = urlsplit(request.url)
        if f"{parsed.scheme}://{parsed.netloc}" != API_ORIGIN:
            return self._reply(request, 404, {"error": "unknown fixture origin"})
        method, path = request.method, parsed.path
        allowed = {"/api/session": ("POST",), "/api/profile": ("GET", "PATCH"), "/api/admin": ("GET", "PATCH")}
        if path not in allowed:
            return self._reply(request, 404, {"error": "unknown fixture route"})
        if method not in allowed[path]:
            return self._reply(request, 405, {"error": "method not allowed"}, {"allow": ", ".join(allowed[path])})
        if path == "/api/session":
            body, error = self._body(effective)
            if error:
                return self._reply(request, error, {"error": "JSON object required"})
            role = next((role for role in ("user", "admin") if body == {"username": f"api-{role}", "password": f"api-password-{role}"}), None)
            if role is None:
                return self._reply(request, 401, {"error": "invalid credentials"})
            token = secrets.token_hex(32)
            self._tokens[token] = role
            return self._reply(request, 200, {"access_token": token, "token_type": "Bearer"})
        authorization = headers.get("authorization", "")
        role = self._tokens.get(authorization[7:]) if authorization.startswith("Bearer ") else None
        if role is None:
            return self._reply(request, 401, {"error": "authentication required"})
        if path == "/api/admin" and role != "admin":
            return self._reply(request, 403, {"error": "administrator role required"})
        if method == "PATCH":
            body, error = self._body(effective)
            if error:
                return self._reply(request, error, {"error": "JSON object required"})
            field = "display_name" if path == "/api/profile" else "notice"
            if set(body) != {field} or not isinstance(body[field], str) or not body[field] or len(body[field]) > 200:
                return self._reply(request, 400, {"error": "invalid editable fields"})
            if path == "/api/profile":
                self._profiles[role][field] = body[field]
            else:
                self._notice = body[field]
        value = {"role": role, "marker": f"api-fixture-{role}-profile", **self._profiles[role]} if path == "/api/profile" else {"role": role, "notice": self._notice}
        return self._reply(request, 200, value)
