"""Unit tests for AssetGraph, hostname normalization, and crt.sh passive parser."""
from __future__ import annotations

import json

import pytest

from agenticscanner.infra.asset_graph import (
    AssetGraph,
    is_subdomain_of,
    merge_subdomains,
    normalize_hostname,
    parse_crtsh_json,
)


def test_normalize_and_scope_checks():
    assert normalize_hostname("https://*.API.Example.COM:8443/v1") == "api.example.com"
    assert is_subdomain_of("api.example.com", "example.com") is True
    assert is_subdomain_of("example.com", "example.com") is True
    assert is_subdomain_of("evilexample.com", "example.com") is False


def test_parse_crtsh_json_filters_and_deduplicates():
    raw = json.dumps([
        {"name_value": "*.dev.example.com\napi.example.com", "common_name": "example.com"},
        {"name_value": "evil.other.org", "common_name": "other.org"},
        {"name_value": "API.example.com"},
    ])
    hosts = parse_crtsh_json(raw, "example.com")
    assert hosts == ["api.example.com", "dev.example.com", "example.com"]


def test_merge_subdomains_deduplicates_in_scope():
    merged = merge_subdomains(
        "example.com",
        ["https://a.example.com/login", "b.example.com"],
        ["A.example.com", "out.scope.net"],
    )
    assert merged == ["a.example.com", "b.example.com"]


def test_asset_graph_dedup_lineage_and_summary():
    graph = AssetGraph()
    count = graph.ingest_subdomains(
        "example.com",
        ["api.example.com", "staging.example.com", "evil.other.com"],
        source="subfinder",
    )
    assert count == 2
    root = graph.find_by_dedup_key("root_domain:example.com")
    assert root is not None
    children = graph.get_children(root.node_id)
    assert {c.value for c in children} == {"api.example.com", "staging.example.com"}

    # Re-upsert from a second source merges sources instead of duplicating
    api_node = graph.upsert("subdomain", "API.example.com", source="crtsh", attributes={"cdn": "none"})
    assert api_node.sources == ["subfinder", "crtsh"]
    assert api_node.attributes["cdn"] == "none"

    summary = graph.summary()
    assert summary["total_assets"] == 3
    assert summary["by_type"] == {"root_domain": 1, "subdomain": 2}

    with pytest.raises(ValueError):
        graph.upsert("invalid_type", "x")
