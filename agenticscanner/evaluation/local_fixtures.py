"""In-memory application semantics for detector regression, without network I/O.

SQLite executes SELECT against a disposable database; reflected HTML is rendered
directly or escaped. Neither implementation recognises scanner payload strings.
These fixtures verify narrow detector behavior, not browser execution or VM support.
"""

from dataclasses import dataclass
from copy import deepcopy
import html
import json
import re
import sqlite3
from urllib.parse import parse_qsl, urlencode, urlsplit

from agenticscanner.scanners.web_audit import Request, Response


ORIGIN = "https://fixture.example.test"
_COOKIE = "fixture_session=authenticated-user"
_CSRF = "fixture-csrf-token"
_ROWS = (("apple",), ("banana",), ("pear",))


class FixtureRequestError(ValueError):
    """The request falls outside the declared in-memory fixture contract."""


@dataclass(frozen=True)
class FixtureCase:
    id: str
    surface: str
    auth_state: str
    detector: str
    vulnerable: bool
    expected_categories: tuple[str, ...]
    expected_status: str = "tested"
    param: str = "q"

    @property
    def kind(self):
        return "query" if self.surface == "web" else "body"

    @property
    def path(self):
        return {"web": "/search" if self.detector in {"sqli", "nosql_injection", "ssrf",
                                                      "open_redirect"} else "/reflect",
                "api": "/api/search", "auth": "/account/search"}[self.surface]

    @property
    def request(self):
        if self.surface == "web":
            original = {
                "lfi": "home.txt",
                "ssti": "hello",
                "cmdi": "host.example",
                "ssrf": "https://public.example.test/item",
                "open_redirect": "https://app.example.test/home",
                "crlf": "plain",
                "xxe": "document.xml",
                "nosql_injection": "apple",
            }.get(self.detector, "apple")
            return Request(url=ORIGIN + self.path + "?" + urlencode({"q": original}))
        if self.surface == "api":
            return Request(method="POST", url=ORIGIN + self.path,
                           headers={"Content-Type": "application/json"},
                           body=json.dumps({"q": "apple"}), content_type="json")
        headers = {"Content-Type": "application/x-www-form-urlencoded"}
        if self.auth_state == "authenticated-user":
            headers["Cookie"] = _COOKIE
        return Request(method="POST", url=ORIGIN + self.path, headers=headers,
                       body=urlencode({"q": "apple", "csrf_token": _CSRF, "submit": "Search"}),
                       content_type="form")

    def create_transport(self):
        if self not in make_cases():
            raise ValueError("Only declared local fixture cases are supported")
        return LocalFixtureTransport(self)


def make_cases() -> tuple[FixtureCase, ...]:
    cases = []
    for identity, surface, auth, detector in (
        ("web-sqli", "web", "anonymous", "sqli"),
        ("web-xss", "web", "anonymous", "xss"),
        ("api-json-sqli", "api", "anonymous", "sqli"),
        ("auth-form-sqli", "auth", "authenticated-user", "sqli"),
    ):
        for vulnerable in (True, False):
            cases.append(FixtureCase(identity + ("-vulnerable" if vulnerable else "-safe"),
                                     surface, auth, detector, vulnerable,
                                     (detector,) if vulnerable else ()))
    cases.append(FixtureCase("auth-form-unauthenticated", "auth", "unauthenticated", "sqli",
                             True, (), expected_status="blocked"))
    for detector, category in (
        ("lfi", "lfi"),
        ("ssti", "ssti"),
        ("cmdi", "rce"),
        ("ssrf", "ssrf"),
        ("open_redirect", "open_redirect"),
        ("crlf", "crlf"),
        ("xxe", "xxe"),
        ("nosql_injection", "nosql_injection"),
    ):
        for vulnerable in (True, False):
            cases.append(FixtureCase(
                "web-" + detector + ("-vulnerable" if vulnerable else "-safe"),
                "web", "anonymous", detector, vulnerable,
                (category,) if vulnerable else (),
            ))
    return tuple(cases)


class LocalFixtureTransport:
    """An async client-shaped adapter with no sockets or external processes."""

    def __init__(self, case):
        if case not in make_cases():
            raise ValueError("Unknown fixture case")
        self.case = case
        self.requests = 0
        self.max_requests = 2000
        self._request_log = []
        self._closed = False
        self._db = sqlite3.connect(":memory:")
        self._db.execute("CREATE TABLE products (name TEXT NOT NULL)")
        self._db.executemany("INSERT INTO products(name) VALUES (?)", _ROWS)
        self._db.commit()
        # Python 3.10 lacks setlimit. The input bound, progress handler and
        # restrictive authorizer apply on all supported Python versions.
        if hasattr(self._db, "setlimit"):
            self._db.setlimit(sqlite3.SQLITE_LIMIT_LENGTH, 1024 * 1024)
            self._db.setlimit(sqlite3.SQLITE_LIMIT_SQL_LENGTH, 32768)
            self._db.setlimit(sqlite3.SQLITE_LIMIT_EXPR_DEPTH, 100)
            self._db.setlimit(sqlite3.SQLITE_LIMIT_COMPOUND_SELECT, 10)
        self._db.set_authorizer(self._authorize)
        self._db.set_progress_handler(lambda: 1, 10000)

    @staticmethod
    def _authorize(action, arg1, arg2, _database, _trigger):
        if action == sqlite3.SQLITE_SELECT:
            return sqlite3.SQLITE_OK
        if action == sqlite3.SQLITE_READ and arg1 == "products":
            return sqlite3.SQLITE_OK
        if action == sqlite3.SQLITE_FUNCTION and str(arg2).lower() in {
            "abs", "char", "coalesce", "ifnull", "length", "lower", "nullif",
            "sqlite_version", "substr", "substring", "trim", "typeof",
            "unicode", "upper",
        }:
            return sqlite3.SQLITE_OK
        return sqlite3.SQLITE_DENY

    @property
    def request_log(self):
        return tuple(deepcopy(self._request_log))

    def close(self):
        if not self._closed:
            self._closed = True
            self._db.close()

    def _response(self, request, status, body, content_type="text/html; charset=utf-8"):
        return Response(status=status, headers={"content-type": content_type}, text=body,
                        url=request.url, first_status=status, elapsed_ms=0)

    @staticmethod
    def _pairs(raw, strict_encoding=True):
        try:
            pairs = parse_qsl(raw, keep_blank_values=True, strict_parsing=True,
                              encoding="utf-8", errors="strict" if strict_encoding else "replace",
                              max_num_fields=8)
        except (ValueError, UnicodeError) as exc:
            raise FixtureRequestError("Invalid fixture parameter encoding") from exc
        if len({key for key, _value in pairs}) != len(pairs):
            raise FixtureRequestError("Duplicate fixture parameters")
        return dict(pairs)

    async def send(self, request: Request, follow_redirects=None) -> Response:
        if follow_redirects is not None and type(follow_redirects) is not bool:
            raise FixtureRequestError("Invalid redirect option")
        # Fixture endpoints never issue redirects, regardless of the option.
        if self._closed:
            raise FixtureRequestError("Fixture transport is closed")
        if self.requests >= self.max_requests:
            raise FixtureRequestError("Fixture request budget exhausted")
        self.requests += 1
        if not isinstance(request, Request):
            raise FixtureRequestError("Expected a production Request")
        if not isinstance(request.url, str) or len(request.url) > 65536:
            raise FixtureRequestError("Invalid fixture URL")
        self._request_log.append(deepcopy(request))
        parsed = urlsplit(request.url)
        if (parsed.scheme != "https" or parsed.netloc != "fixture.example.test"
                or parsed.fragment or parsed.path != self.case.path):
            raise FixtureRequestError("Request outside exact fixture origin/path")
        if not isinstance(request.headers, dict) or any(not isinstance(k, str) or not isinstance(v, str)
                                                       for k, v in request.headers.items()):
            raise FixtureRequestError("Invalid fixture headers")
        headers = {key.lower(): value for key, value in request.headers.items()}
        if len(headers) != len(request.headers):
            raise FixtureRequestError("Duplicate case-insensitive headers")
        if self.case.surface == "web":
            if self.case.detector == "lfi" and request.method == "POST":
                if not isinstance(request.body, str) or not request.body.startswith("<?php"):
                    raise FixtureRequestError("LFI POST is only valid for the php://input probe")
                params = self._pairs(parsed.query, strict_encoding=False)
            if self.case.detector == "xxe" and request.method == "POST":
                if request.content_type:
                    raise FixtureRequestError("XXE probe content_type metadata must remain empty")
                if not isinstance(request.body, str):
                    raise FixtureRequestError("XXE probe requires XML text")
                params = {"q": request.body}
            elif request.method == "GET":
                if request.method != "GET" or request.body is not None or request.content_type:
                    raise FixtureRequestError("Web fixture requires a query-only GET")
                params = self._pairs(parsed.query, strict_encoding=self.case.detector != "lfi")
            elif self.case.detector != "lfi":
                raise FixtureRequestError("Unexpected web fixture method")
        else:
            if request.method != "POST" or parsed.query or not isinstance(request.body, str):
                raise FixtureRequestError("Body fixture requires query-free POST")
            expected_type = "json" if self.case.surface == "api" else "form"
            expected_header = "application/json" if expected_type == "json" else "application/x-www-form-urlencoded"
            if request.content_type != expected_type or headers.get("content-type") != expected_header:
                raise FixtureRequestError("Fixture body content type was not retained")
            if expected_type == "json":
                def unique(pairs):
                    obj = {}
                    for key, value in pairs:
                        if key in obj:
                            raise FixtureRequestError("Duplicate JSON field")
                        obj[key] = value
                    return obj
                try:
                    params = json.loads(request.body, object_pairs_hook=unique)
                except (json.JSONDecodeError, ValueError) as exc:
                    raise FixtureRequestError("Invalid fixture JSON") from exc
                if not isinstance(params, dict):
                    raise FixtureRequestError("Fixture JSON must be an object")
            else:
                params = self._pairs(request.body)
        fields = {"q", "csrf_token", "submit"} if self.case.surface == "auth" else {"q"}
        if set(params) != fields or not isinstance(params.get("q"), str) or len(params["q"]) > 16384:
            raise FixtureRequestError("Unexpected fixture fields or value")
        if self.case.surface == "auth":
            if headers.get("cookie") != _COOKIE:
                return self._response(request, 401, "Authentication required")
            if params["csrf_token"] != _CSRF or params["submit"] != "Search":
                return self._response(request, 403, "Invalid form context")
        if self.case.detector == "xss":
            value = params["q"] if self.case.vulnerable else html.escape(params["q"], quote=True)
            return self._response(request, 200, "<html><body><p>Search: " + value + "</p></body></html>")
        value = params["q"]
        if self.case.detector == "lfi":
            body = ("root:x:0:0:fixture:/root:/bin/sh" if self.case.vulnerable
                    and (".." in value or value.startswith("php://") or value.startswith("file://"))
                    else "<html>ordinary file response</html>")
            return self._response(request, 200, body)
        if self.case.detector == "ssti":
            body = "<html>hello</html>"
            if self.case.vulnerable:
                for match in re.finditer(r"(\d{2,6})\s*\*\s*(\d{2,6})", value):
                    body = "<html>" + str(int(match.group(1)) * int(match.group(2))) + "</html>"
                    break
                if "popen('id')" in value and "popen(\"id\")" not in value:
                    body = "<html>uid=1000(fixture) gid=1000(fixture)</html>"
            return self._response(request, 200, body)
        if self.case.detector == "cmdi":
            body = "<html>normal host response</html>"
            if self.case.vulnerable and re.search(r"(?:^|[;&|`$])\s*(?:id|echo)\b", value):
                body = "<html>uid=1000(fixture) gid=1000(fixture)</html>"
            return self._response(request, 200, body)
        if self.case.detector == "ssrf":
            body = "<html>public URL preview</html>"
            if self.case.vulnerable and (
                "169.254.169.254" in value or "metadata.google.internal" in value
                or "file://" in value or "127.0.0.1" in value
            ):
                body = "instance-id i-fixture-1 ami-id ami-fixture accountId 123456789 region fixture-1"
            return self._response(request, 200, body)
        if self.case.detector == "open_redirect":
            if self.case.vulnerable and value.startswith(("http://", "https://", "//", "/\\", "\\/")):
                host = (re.search(r"(?:https?:)?//([^/]+)", value.replace("\\", "/")) or [None, ""])[1]
                if host and host != "app.example.test":
                    response = self._response(request, 302, "", "text/plain")
                    response.headers["location"] = "https://" + host + "/"
                    return response
            return self._response(request, 200, "<html>redirect target rejected</html>")
        if self.case.detector == "crlf":
            response = self._response(request, 200, "<html>ordinary response</html>")
            if self.case.vulnerable:
                match = re.search(r"(x-crlf-[a-z0-9]+):\s*(inj[a-z0-9]+)", value, re.I)
                if match:
                    response.headers[match.group(1).lower()] = match.group(2)
            return response
        if self.case.detector == "xxe":
            if request.method == "POST" and self.case.vulnerable and (
                    "file:///etc/passwd" in request.body or "file:///c:/windows/win.ini" in request.body
                    or "XInclude" in request.body):
                return self._response(request, 200, "root:x:0:0:fixture:/root:/bin/sh")
            return self._response(request, 200, "<xml>fixture</xml>", "application/xml")
        if self.case.detector == "nosql_injection":
            if self.case.vulnerable and ("'1'=='2" in value or '"1"=="2' in value
                                        or "'7'=='8" in value or '"7"=="8' in value):
                body = "denied"
            else:
                body = "records:" + ("fixture-row;" * 30)
            return self._response(request, 200, "<html>" + body + "</html>")
        try:
            if self.case.vulnerable:
                rows = self._db.execute("SELECT name FROM products WHERE name = '" + params["q"] + "'").fetchall()
            else:
                rows = self._db.execute("SELECT name FROM products WHERE name = ?", (params["q"],)).fetchall()
        except sqlite3.Error as exc:
            body = type(exc).__module__ + "." + type(exc).__name__ + ": " + str(exc)
            return self._response(request, 500, body, "application/json" if self.case.surface == "api" else "text/html")
        if self.case.surface == "api":
            return self._response(request, 200, json.dumps({"results": [row[0] for row in rows]}), "application/json")
        return self._response(request, 200, "<html><body>Products:<ul>" +
                              "".join("<li>" + html.escape(str(row[0])) + "</li>" for row in rows) +
                              "</ul></body></html>")
