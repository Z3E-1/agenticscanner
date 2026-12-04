"""Fixed HTTP-shaped applications for canonical-template acceptance; no sockets."""
from copy import deepcopy
import base64
import html
from types import SimpleNamespace
from urllib.parse import parse_qsl, unquote, urlsplit


ORIGIN = "https://template-fixture.invalid"
TARGET = ORIGIN + "/reflect?q=original&guard=keep"
MODES = ("reflected_html", "escaped_html", "constant_html", "transport_error", "blocked")
BEHAVIOR_MODES = ("vulnerable", "safe", "transport_error", "blocked")


class TemplateRequestError(Exception):
    """Fixture transport failure, shaped like requests.RequestException."""


class TemplateScopeError(ValueError):
    """An attempted operation lies outside the built-in fixture."""


class TemplateFixture:
    def __init__(self, mode):
        if mode not in MODES:
            raise ValueError("Unknown template fixture")
        self.mode = mode
        self._requests = []
        self.failed = False
        self.blocked = False

    @property
    def requests(self):
        return deepcopy(self._requests)

    def get(self, url, *, timeout=10, verify=False):
        if not isinstance(url, str) or len(url) > 8192 or len(self._requests) >= 16:
            raise TemplateScopeError("Fixture request limit")
        parsed = urlsplit(url)
        if (parsed.scheme != "https" or parsed.netloc != "template-fixture.invalid"
                or parsed.path != "/reflect" or parsed.fragment):
            raise TemplateScopeError("Request outside template fixture")
        pairs = parse_qsl(parsed.query, keep_blank_values=True, max_num_fields=10)
        if sorted(name for name, _ in pairs) != ["guard", "q"] or dict(pairs)["guard"] != "keep":
            raise TemplateScopeError("Invalid template fixture parameters")
        if timeout != 10 or verify is not False:
            raise TemplateScopeError("Unsupported fixture HTTP options")
        self._requests.append({"url": url, "method": "GET"})
        if self.mode == "transport_error":
            self.failed = True
            raise TemplateRequestError("Fixture transport failed")
        if self.mode == "blocked":
            self.blocked = True
            return SimpleNamespace(status_code=403, text="Access denied")
        value = dict(pairs)["q"]
        if self.mode == "reflected_html":
            text = "<article>" + value + "</article>"
        elif self.mode == "escaped_html":
            text = "<article>" + html.escape(value, quote=True) + "</article>"
        else:
            # Independent static content; q never influences this response.
            text = "<article>Static reference</article><script>alert(document.cookie)</script>"
        return SimpleNamespace(status_code=200, text=text)


class TemplateBehaviorFixture:
    """In-memory HTTP-shaped behavior for every registered template.

    It recognizes only the fixed fixture origin. Responses are synthetic and do
    not represent a real vulnerable service or perform external operations.
    """

    MAX_REQUESTS = 128

    def __init__(self, template_type, mode):
        if mode not in BEHAVIOR_MODES:
            raise ValueError("Unknown behavior fixture mode")
        self.template_type = template_type
        self.mode = mode
        self._requests = []
        self.failed = False
        self.blocked = False

    @property
    def requests(self):
        return deepcopy(self._requests)

    def _request(self, method, url, *, timeout, verify, params=None, data=None,
                 json=None, files=None, headers=None, allow_redirects=None):
        if not isinstance(url, str) or len(url) > 8192 or len(self._requests) >= self.MAX_REQUESTS:
            raise TemplateScopeError("Fixture request limit")
        parsed = urlsplit(url)
        if parsed.scheme != "https" or parsed.hostname != "template-fixture.invalid":
            raise TemplateScopeError("Request outside template fixture")
        if parsed.fragment or parsed.username or parsed.password:
            raise TemplateScopeError("Invalid fixture request")
        if parsed.path != "/reflect":
            raise TemplateScopeError("Path outside template fixture")
        if timeout not in (10, 15) or verify is not False:
            raise TemplateScopeError("Unsupported fixture HTTP options")
        if method not in {"GET", "POST"}:
            raise TemplateScopeError("Method outside template fixture")
        self._requests.append({
            "url": url, "method": method, "has_body": any(value is not None for value in (data, json, files)),
        })
        if self.mode == "transport_error":
            self.failed = True
            raise TemplateRequestError("Fixture transport failed")
        if self.mode == "blocked":
            self.blocked = True
            return SimpleNamespace(status_code=403, text="Access denied", headers={})

        raw = unquote(url)
        payload = ""
        if data:
            payload = str(data)
        if json is not None:
            payload += str(json)
        if params:
            payload += str(params)
        if files:
            payload += str(tuple(files))
        raw = (raw + " " + payload).lower()

        if self.mode == "safe":
            if self.template_type == "file_upload":
                return SimpleNamespace(status_code=415, text="", headers={})
            return SimpleNamespace(status_code=200, text="clean", headers={})

        if self.template_type == "sqli":
            if "information_schema.columns" in raw:
                text = "id,username,email"
            elif "information_schema.tables" in raw or "sqlite_master" in raw or "pg_tables" in raw:
                text = "users,accounts"
            elif any(name in raw for name in ("extractvalue", "version()", "@@version",
                                                "utl_inaddr", "sqlite_version")):
                text = "fixture database error oracle"
            else:
                text = "database probe"
        elif self.template_type == "ssrf":
            text = "fixture-metadata: synthetic-role\n"
            if "security-credentials" in raw and "synthetic-role" in raw:
                text = "synthetic credential material from fixture"
        elif self.template_type == "ssti":
            text = "49" if any(value in raw for value in ("7*7", "7%2a7")) else "uid=1000(fixture)"
        elif self.template_type == "xxe":
            text = "root:x:0:0:fixture:/root:/bin/sh"
        elif self.template_type == "lfi":
            if "php://filter" in raw:
                text = base64.b64encode(b"<?php echo 'fixture'; ?>").decode()
            else:
                text = "root:x:0:0:fixture:/root:/bin/sh\nfixture-only"
        elif self.template_type == "rce":
            text = "normal command output" if "benign" in raw else "uid=1000(fixture) gid=1000(fixture)"
        elif self.template_type == "nosql_injection":
            text = ("baseline" if '{"test": 1}' in raw else "x" * 220)
        elif self.template_type == "idor":
            text = ("x" * 120) if ("q=1" in raw or "'1'" in payload) else ("x" * 220)
        elif self.template_type == "jwt":
            text = "administrator fixture dashboard"
        elif self.template_type == "open_redirect":
            return SimpleNamespace(status_code=302, text="", headers={
                "Location": "https://evil.com/fixture",
            })
        elif self.template_type == "crlf":
            return SimpleNamespace(status_code=200, text="fixture", headers={
                "Set-Cookie": "injected=1",
                "X-Injected": "1",
            })
        elif self.template_type == "file_upload":
            return SimpleNamespace(status_code=201, text="accepted synthetic file", headers={})
        elif self.template_type == "auth_bypass":
            return SimpleNamespace(status_code=302, text="fixture dashboard",
                                   headers={"Location": "/dashboard"})
        elif self.template_type == "deserialization":
            text = "fixture deserialization exception" if "benign" not in raw else "baseline"
        elif self.template_type == "path_traversal":
            text = "root:x:0:0:fixture:/root:/bin/sh" if "benign" not in raw and "q=1" not in raw else "normal"
        else:
            raise TemplateScopeError("No behavior profile for template")
        return SimpleNamespace(status_code=200, text=text, headers={})

    def get(self, url, **kwargs):
        return self._request("GET", url, params=kwargs.pop("params", None),
                             headers=kwargs.pop("headers", None),
                             allow_redirects=kwargs.pop("allow_redirects", None), **kwargs)

    def post(self, url, **kwargs):
        return self._request(
            "POST", url, data=kwargs.pop("data", None), json=kwargs.pop("json", None),
            files=kwargs.pop("files", None), headers=kwargs.pop("headers", None),
            allow_redirects=kwargs.pop("allow_redirects", None), **kwargs)
