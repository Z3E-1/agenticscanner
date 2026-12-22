"""Deterministic Asset Graph and passive subdomain normalization helpers.

Provides a unified, deduplicated hierarchy:
    root_domain -> subdomain -> ip -> service -> app -> endpoint

Also includes zero-external-dependency helpers for normalizing hostnames,
filtering in-scope subdomains, and parsing Certificate Transparency (crt.sh)
JSON responses.
"""
from __future__ import annotations

import hashlib
import json
import re
from dataclasses import asdict, dataclass, field
from typing import Iterable
from urllib.parse import urlsplit


ASSET_TYPES = frozenset({
    "root_domain",
    "subdomain",
    "ip",
    "service",
    "app",
    "endpoint",
})

_HOSTNAME_RE = re.compile(
    r"^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$"
)


def normalize_hostname(value: str) -> str:
    """Normalize a hostname or URL to a lowercase bare domain (strips wildcard/port)."""
    text = str(value or "").strip().lower()
    if not text:
        return ""
    if "://" in text:
        try:
            text = (urlsplit(text).hostname or "").strip().lower()
        except ValueError:
            return ""
    else:
        text = text.split("/", 1)[0].split("?", 1)[0].split("#", 1)[0]
        if ":" in text and not text.startswith("["):
            text = text.split(":", 1)[0]
    text = text.lstrip("*.").rstrip(".")
    return text


def is_subdomain_of(candidate: str, root_domain: str) -> bool:
    """Return True if *candidate* equals *root_domain* or is a subdomain under it."""
    host = normalize_hostname(candidate)
    root = normalize_hostname(root_domain)
    if not host or not root:
        return False
    return host == root or host.endswith("." + root)


def parse_crtsh_json(raw_json: str, root_domain: str) -> list[str]:
    """Parse a crt.sh JSON response into sorted, deduplicated in-scope hostnames."""
    root = normalize_hostname(root_domain)
    if not root or not raw_json:
        return []
    try:
        rows = json.loads(raw_json)
    except Exception:
        return []
    if not isinstance(rows, list):
        return []

    found: set[str] = set()
    for row in rows:
        if not isinstance(row, dict):
            continue
        for field_name in ("name_value", "common_name"):
            raw_val = str(row.get(field_name) or "")
            for line in raw_val.splitlines():
                host = normalize_hostname(line)
                if host and _HOSTNAME_RE.match(host) and is_subdomain_of(host, root):
                    found.add(host)
    return sorted(found)


def merge_subdomains(root_domain: str, *sources: Iterable[str]) -> list[str]:
    """Merge hostnames from multiple discovery tools into one deduplicated in-scope list."""
    root = normalize_hostname(root_domain)
    merged: set[str] = set()
    for source in sources:
        for item in source or ():
            host = normalize_hostname(item)
            if host and (not root or is_subdomain_of(host, root)):
                merged.add(host)
    return sorted(merged)


@dataclass
class AssetNode:
    """Single node in the AssetGraph with deterministic deduplication key."""

    node_id: str
    asset_type: str
    value: str
    dedup_key: str
    parent_id: str = ""
    sources: list[str] = field(default_factory=list)
    attributes: dict = field(default_factory=dict)

    def to_dict(self) -> dict:
        return asdict(self)


def _compute_dedup_key(asset_type: str, value: str, parent_id: str = "") -> str:
    norm = str(value or "").strip().lower()
    if asset_type in {"root_domain", "subdomain"}:
        norm = normalize_hostname(norm)
    return f"{asset_type}:{norm}:{parent_id}" if asset_type in {"service", "endpoint"} else f"{asset_type}:{norm}"


class AssetGraph:
    """In-memory deduplicated asset graph for attack-surface discovery."""

    def __init__(self) -> None:
        self._nodes: dict[str, AssetNode] = {}
        self._by_dedup: dict[str, str] = {}

    def upsert(
        self,
        asset_type: str,
        value: str,
        *,
        parent_id: str = "",
        source: str = "",
        attributes: dict | None = None,
    ) -> AssetNode:
        if asset_type not in ASSET_TYPES:
            raise ValueError(f"Unsupported asset_type: {asset_type!r}")
        dedup_key = _compute_dedup_key(asset_type, value, parent_id)
        existing_id = self._by_dedup.get(dedup_key)
        if existing_id is not None:
            node = self._nodes[existing_id]
            if source and source not in node.sources:
                node.sources.append(source)
            if attributes:
                node.attributes.update(attributes)
            if parent_id and not node.parent_id:
                node.parent_id = parent_id
            return node

        node_id = hashlib.sha256(dedup_key.encode("utf-8")).hexdigest()[:16]
        norm_val = normalize_hostname(value) if asset_type in {"root_domain", "subdomain"} else str(value).strip()
        node = AssetNode(
            node_id=node_id,
            asset_type=asset_type,
            value=norm_val,
            dedup_key=dedup_key,
            parent_id=parent_id,
            sources=[source] if source else [],
            attributes=dict(attributes or {}),
        )
        self._nodes[node_id] = node
        self._by_dedup[dedup_key] = node_id
        return node

    def find_by_dedup_key(self, dedup_key: str) -> AssetNode | None:
        node_id = self._by_dedup.get(dedup_key)
        return self._nodes.get(node_id) if node_id else None

    def get_children(self, parent_id: str) -> list[AssetNode]:
        return [n for n in self._nodes.values() if n.parent_id == parent_id]

    def ingest_subdomains(self, root_domain: str, subdomains: Iterable[str], *, source: str = "passive") -> int:
        root = normalize_hostname(root_domain)
        if not root:
            return 0
        root_node = self.upsert("root_domain", root, source=source)
        added = 0
        for sub in subdomains or ():
            host = normalize_hostname(sub)
            if not host or not is_subdomain_of(host, root) or host == root:
                continue
            self.upsert("subdomain", host, parent_id=root_node.node_id, source=source)
            added += 1
        return added

    def summary(self) -> dict:
        by_type: dict[str, int] = {}
        for node in self._nodes.values():
            by_type[node.asset_type] = by_type.get(node.asset_type, 0) + 1
        return {
            "total_assets": len(self._nodes),
            "by_type": by_type,
        }

    def to_dict(self) -> dict:
        return {
            "summary": self.summary(),
            "nodes": [n.to_dict() for n in self._nodes.values()],
        }


def build_asset_graph_from_discovery(
    root_domain: str,
    *,
    subfinder_out: str = "",
    amass_out: str = "",
    crtsh_json: str = "",
    js_hosts: Iterable[str] = (),
    endpoints: Iterable[str] = (),
) -> AssetGraph:
    """Merge subfinder, amass, crt.sh JSON, JS hosts, and endpoints into one AssetGraph."""
    graph = AssetGraph()
    root = normalize_hostname(root_domain)
    if not root:
        return graph
    root_node = graph.upsert("root_domain", root, source="seed")

    if subfinder_out:
        subs = [line.strip() for line in subfinder_out.splitlines() if line.strip()]
        graph.ingest_subdomains(root, subs, source="subfinder")
    if amass_out:
        subs = [line.strip() for line in amass_out.splitlines() if line.strip()]
        graph.ingest_subdomains(root, subs, source="amass")
    if crtsh_json:
        graph.ingest_subdomains(root, parse_crtsh_json(crtsh_json, root), source="crtsh")
    if js_hosts:
        graph.ingest_subdomains(root, js_hosts, source="js_analysis")

    for ep in endpoints or ():
        text = str(ep or "").strip()
        if not text:
            continue
        ep_host = normalize_hostname(text)
        parent = root_node
        if ep_host and ep_host != root and is_subdomain_of(ep_host, root):
            parent = graph.upsert("subdomain", ep_host, parent_id=root_node.node_id, source="discovery")
        graph.upsert("endpoint", text, parent_id=parent.node_id, source="discovery")

    return graph
