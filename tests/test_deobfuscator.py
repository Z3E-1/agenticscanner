"""Unit tests for multi-language static deobfuscator, SAST integration, and endpoint extraction."""
from __future__ import annotations

import base64
import codecs
import zlib

from agenticscanner.scanners.deobfuscator import (
    analyze_obfuscated_source,
    deobfuscate_text,
    extract_endpoints_and_assets,
)


def test_deobfuscate_js_escapes_charcode_and_atob():
    b64 = base64.b64encode(b"fetch('/api/v1/secret')").decode()
    src = f'var a = "\\x65\\x76\\x61\\x6c"; var b = String.fromCharCode(47,97,112,105,47,104,105); var c = atob("{b64}");'
    res = deobfuscate_text(src)
    assert res.obfuscated is True
    assert "eval" in res.decoded_text
    assert "/api/hi" in res.decoded_text
    assert "/api/v1/secret" in res.decoded_text
    assert {"hex_escape", "fromCharCode", "base64_decode"}.issubset(set(res.techniques))


def test_deobfuscate_js_packer():
    packed = (
        "eval(function(p,a,c,k,e,d){e=function(c){return c.toString(36)};"
        "if(!''.replace(/^/,String)){while(c--){d[c.toString(a)]=k[c]||c.toString(a)}"
        "k=[function(e){return d[e]}];e=function(){return'\\\\w+'};c=1};"
        "while(c--){if(k[c]){p=p.replace(new RegExp('\\\\b'+e(c)+'\\\\b','g'),k[c])}}"
        "return p}('0(\"/1/2\");',3,3,'fetch|api|admin'.split('|'),0,{}))"
    )
    res = deobfuscate_text(packed)
    assert "js_packer" in res.techniques
    assert 'fetch("/api/admin");' in res.decoded_text


def test_deobfuscate_php_nested_gzinflate_rot13_and_strrev():
    inner = "system($_GET['c']);"
    gz_raw = zlib.compress(inner.encode())[2:-4]  # raw deflate for gzinflate
    gz_b64 = base64.b64encode(gz_raw).decode()
    rot_val = codecs.encode("unserialize", "rot_13")
    rev_val = "esolrev"[::-1]

    php_src = f"""<?php
    eval(gzinflate(base64_decode('{gz_b64}')));
    $f = str_rot13('{rot_val}');
    $r = strrev('{rev_val}');
    """
    res = deobfuscate_text(php_src)
    assert "php_gzinflate_base64" in res.techniques
    assert "rot13" in res.techniques
    assert "strrev" in res.techniques
    assert "system($_GET['c']);" in res.decoded_text
    assert "unserialize" in res.decoded_text
    assert "esolrev" in res.decoded_text


def test_deobfuscate_python_and_powershell():
    py_inner = "os.system('id')"
    py_b64 = base64.b64encode(zlib.compress(py_inner.encode())).decode()
    py_src = f"import zlib, base64\nexec(zlib.decompress(base64.b64decode('{py_b64}')))"
    res_py = deobfuscate_text(py_src)
    assert "python_zlib_base64" in res_py.techniques
    assert "os.system('id')" in res_py.decoded_text

    ps_b64 = base64.b64encode("https://sub.example.com/api/v2/health".encode("utf-16le")).decode()
    res_ps = deobfuscate_text(f"powershell -EncodedCommand {ps_b64}")
    assert "powershell_utf16_b64" in res_ps.techniques
    assert "https://sub.example.com/api/v2/health" in res_ps.decoded_text


def test_full_pipeline_sast_and_asset_extraction():
    secret = "AKIA1234567890ABCDEF"
    hidden_src = f'const k = "{secret}"; fetch("/api/v3/orders"); const u = "https://dev.example.com/graphql";'
    b64 = base64.b64encode(hidden_src.encode()).decode()
    result = analyze_obfuscated_source(f'atob("{b64}")', "bundle.js", root_domain="example.com")

    assert result["deobfuscation"]["obfuscated"] is True
    assert any(f["category"] == "secrets" and f["source_layer"] == "deobfuscated" for f in result["findings"])
    for f in result["findings"]:
        assert secret not in f["evidence"]
    assert "/api/v3/orders" in result["assets"]["routes"]
    assert "dev.example.com" in result["assets"]["hosts"]

    ext = extract_endpoints_and_assets('wss://ws.example.com/socket "https://other.org/x"', root_domain="example.com")
    assert ext["hosts"] == ["ws.example.com"]
