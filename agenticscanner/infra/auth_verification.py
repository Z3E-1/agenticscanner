"""Pure login proof contract. No credential, cookie or HTTP-success-only proof."""

from collections.abc import Mapping
from html.parser import HTMLParser
import ipaddress
import posixpath
import re
from urllib.parse import parse_qsl, unquote, urljoin, urlsplit, urlunsplit


_MAX_BODY = 2 * 1024 * 1024
_HEADER_NAME = re.compile(r"[!#$%&'*+.^_`|~0-9A-Za-z-]+\Z")


def _normalized_url(value):
    if not isinstance(value, str) or not value or len(value) > 8192 or any(ord(c) <= 32 or ord(c) == 127 for c in value) or "\\" in value:
        raise ValueError("Invalid verification URL")
    try:
        parts = urlsplit(value)
        if parts.scheme not in {"http", "https"} or not parts.hostname or parts.username is not None or parts.password is not None or parts.fragment:
            raise ValueError("Invalid verification URL")
        port = parts.port
        if port is None:
            port = 443 if parts.scheme == "https" else 80
        if not 1 <= port <= 65535:
            raise ValueError("Invalid verification URL")
        host = parts.hostname.lower()
        try:
            address = ipaddress.ip_address(host)
        except ValueError:
            host = host.encode("idna").decode("ascii")
            if len(host) > 253 or any(not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label) for label in host.split(".")):
                raise ValueError("Invalid verification URL")
            authority = host
        else:
            host = str(address)
            authority = "[" + host + "]" if address.version == 6 else host
        path = parts.path or "/"
        if re.search(r"%(?![0-9A-Fa-f]{2})", path) or re.search(r"%(?:2f|5c|25)", path, re.I):
            raise ValueError("Ambiguous verification path")
        decoded = unquote(path, errors="strict")
        if any(ord(c) < 32 or ord(c) == 127 for c in decoded):
            raise ValueError("Invalid verification path")
        path_identity = posixpath.normpath("/" + decoded.lstrip("/")).rstrip("/") or "/"
        if port != (443 if parts.scheme == "https" else 80):
            authority += ":" + str(port)
        return urlunsplit((parts.scheme, authority, path, parts.query, "")), (parts.scheme, host, port), path_identity
    except (ValueError, UnicodeError):
        raise ValueError("Invalid verification URL") from None


def validate_login_verification(login_url, verify_url, success_marker, role="user"):
    login, login_origin, login_path = _normalized_url(login_url)
    verify, verify_origin, verify_path = _normalized_url(verify_url)
    if login_origin != verify_origin or login_path == verify_path:
        raise ValueError("Verification requires a distinct path on the login origin")
    if not isinstance(success_marker, str) or not success_marker.strip() or len(success_marker) > 512 or any(ord(c) < 32 or ord(c) == 127 for c in success_marker):
        raise ValueError("Invalid verification marker")
    if (not isinstance(role, str) or not re.fullmatch(r"[A-Za-z][A-Za-z0-9_-]{0,31}", role)
            or role in {"anonymous", "unverified_identity"}):
        raise ValueError("Invalid verification role")
    return {"login_url": login, "verify_url": verify, "success_marker": success_marker, "role": role}


class _LoginFormParser(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.in_form = False
        self.inert = []
        self.found = False

    def handle_starttag(self, tag, attrs):
        if tag in {"template", "noscript", "textarea", "title", "xmp", "iframe", "noembed", "noframes"}:
            self.inert.append(tag)
        if self.inert:
            return
        if tag == "form":
            self.in_form = True
        if tag == "input" and self.in_form:
            if any(name == "type" and (value or "").lower() == "password" for name, value in attrs):
                self.found = True

    def handle_endtag(self, tag):
        if self.inert:
            if tag == self.inert[-1]:
                self.inert.pop()
            return
        if tag == "form":
            self.in_form = False


def _has_login_form(body):
    parser = _LoginFormParser()
    parser.feed(body)
    parser.close()
    return parser.found


class _CredentialForms(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.forms = []
        self.current = None
        self.inert = []
        self.invalid = False
        self.disabled_fieldsets = []

    def handle_starttag(self, tag, attrs):
        if tag in {"template", "noscript", "textarea", "title", "xmp", "iframe", "noembed", "noframes"}:
            self.inert.append(tag)
        if self.inert:
            return
        if tag == "fieldset":
            self.disabled_fieldsets.append("disabled" in dict(attrs))
            return
        if tag == "form":
            if self.current is not None:
                self.invalid = True
            self.current = []
            self.forms.append(self.current)
        elif tag in {"input", "button"} and self.current is not None:
            values = dict(attrs)
            if len(values) != len(attrs):
                self.invalid = True
            name = values.get("name")
            kind = (values.get("type") or ("submit" if tag == "button" else "text")).lower()
            if not name or "disabled" in values or any(self.disabled_fieldsets) or kind in {"reset", "button", "file", "image"}:
                return
            if kind in {"checkbox", "radio"} and "checked" not in values:
                return
            value = values.get("value")
            if value is None:
                value = "on" if kind in {"checkbox", "radio"} else ""
            self.current.append((name, value, kind))

    def handle_endtag(self, tag):
        if self.inert:
            if tag == self.inert[-1]:
                self.inert.pop()
            return
        if tag == "form":
            self.current = None
        elif tag == "fieldset" and self.disabled_fieldsets:
            self.disabled_fieldsets.pop()


def build_login_fields(html, user_field, pass_field, username, password, extra_data=""):
    """Preserve successful controls from exactly one declared credential form."""
    if (not isinstance(html, str) or len(html) > _MAX_BODY
            or any(not isinstance(value, str) or not value or len(value) > 4096
                   for value in (user_field, pass_field, username, password))
            or user_field == pass_field or not isinstance(extra_data, str) or len(extra_data) > 16384):
        raise ValueError("Invalid login form inputs")
    parser = _CredentialForms()
    parser.feed(html)
    parser.close()
    candidates = [controls for controls in parser.forms
                  if any(name == user_field for name, _value, _kind in controls)
                  and any(name == pass_field and kind == "password" for name, _value, kind in controls)]
    if parser.invalid or len(candidates) != 1:
        raise ValueError("Missing or ambiguous credential form")
    result = {}
    for name, value, _kind in candidates[0]:
        if name in result:
            raise ValueError("Ambiguous login form controls")
        result[name] = value
    if re.search(r"%(?![0-9A-Fa-f]{2})", extra_data):
        raise ValueError("Invalid extra login fields")
    try:
        extras = parse_qsl(extra_data, keep_blank_values=True, strict_parsing=True,
                           encoding="utf-8", errors="strict", max_num_fields=64)
    except (ValueError, UnicodeError):
        raise ValueError("Invalid extra login fields") from None
    if len({key for key, _value in extras}) != len(extras) or any(not key or key in {user_field, pass_field} for key, _value in extras):
        raise ValueError("Ambiguous extra login fields or credential override")
    result.update(extras)
    result[user_field], result[pass_field] = username, password
    return result


def _response(value, verify_url):
    if not isinstance(value, Mapping) or not {"status", "body", "headers", "url", "error"} <= set(value):
        raise ValueError("Invalid response")
    if type(value["status"]) is not int or not 100 <= value["status"] <= 599 or not isinstance(value["body"], str) or len(value["body"]) > _MAX_BODY or not isinstance(value["error"], str):
        raise ValueError("Invalid response")
    normalized, _origin, _path = _normalized_url(value["url"])
    if normalized != verify_url or not isinstance(value["headers"], Mapping):
        raise ValueError("Unexpected verification resource")
    headers = {}
    for name, content in value["headers"].items():
        if not isinstance(name, str) or not _HEADER_NAME.fullmatch(name) or not isinstance(content, str) or any(ord(c) < 32 and c != "\t" or ord(c) == 127 for c in content) or name.lower() in headers:
            raise ValueError("Invalid response headers")
        headers[name.lower()] = content.strip()
    return value["status"], value["body"], headers, value["error"]


def evaluate_login_verification(config, anonymous, authenticated):
    role = "user"
    def result(reason, verified=False):
        return {"verified": verified, "status": "verified" if verified else "unverified", "reason": reason, "role": role}
    try:
        if not isinstance(config, Mapping) or set(config) != {"login_url", "verify_url", "success_marker", "role"}:
            return result("invalid_configuration")
        config = validate_login_verification(**config)
        role = config["role"]
    except (ValueError, TypeError):
        return result("invalid_configuration")
    try:
        anon_status, anon_body, anon_headers, anon_error = _response(anonymous, config["verify_url"])
        auth_status, auth_body, auth_headers, auth_error = _response(authenticated, config["verify_url"])
    except (ValueError, TypeError):
        return result("invalid_response")
    if anon_error or auth_error:
        return result("transport_error")
    marker = config["success_marker"]
    if marker in anon_body:
        return result("marker_present_anonymously")
    denied = anon_status in {401, 403}
    if 300 <= anon_status < 400:
        try:
            _login, origin, path = _normalized_url(config["login_url"])
            _redirect, redirect_origin, redirect_path = _normalized_url(urljoin(config["verify_url"], anon_headers.get("location", "")))
            denied = bool(anon_headers.get("location")) and redirect_origin == origin and redirect_path == path
        except ValueError:
            denied = False
    if anon_status == 200 and _has_login_form(anon_body):
        denied = True
    if not denied:
        return result("anonymous_access_not_denied")
    if not 200 <= auth_status < 300 or "location" in auth_headers:
        return result("authenticated_response_not_successful")
    if _has_login_form(auth_body):
        return result("authenticated_login_form")
    if marker not in auth_body:
        return result("authenticated_marker_missing")
    return result("protected_resource_marker_confirmed", True)


def parse_raw_http_response(text, exit_code=0, error=""):
    """Parse one curl -i no-follow response; caller must set its request URL."""
    failure = {"status": 0, "body": "", "headers": {}, "url": "", "error": "invalid_http_response"}
    if type(exit_code) is not int or exit_code != 0 or not isinstance(error, str) or error:
        return {**failure, "error": "transport_error"}
    if not isinstance(text, str) or len(text) > _MAX_BODY or "\x00" in text:
        return failure
    normalized = text.replace("\r\n", "\n")
    if "\r" in normalized or "\n\n" not in normalized:
        return failure
    head, body = normalized.split("\n\n", 1)
    lines = head.split("\n")
    match = re.fullmatch(r"HTTP/(?:1\.0|1\.1|2|3) ([1-5][0-9]{2})(?: [^\x00-\x1f\x7f]*)?", lines[0])
    if not match or int(match.group(1)) < 200 or re.search(r"(?:^|\n)HTTP/(?:1\.[01]|2|3) [1-5][0-9]{2}(?: |\n|$)", body):
        return failure
    headers = {}
    for line in lines[1:]:
        name, sep, value = line.partition(":")
        name = name.lower()
        if not sep or not _HEADER_NAME.fullmatch(name) or any(ord(c) < 32 and c != "\t" or ord(c) == 127 for c in value):
            return failure
        if name in headers:
            if name != "set-cookie":
                return failure
            # Cookies are irrelevant to this proof; retain no ambiguous values.
            headers[name] = "<multiple>"
        else:
            headers[name] = value.strip()
    return {"status": int(match.group(1)), "body": body, "headers": headers, "url": "", "error": ""}
