import json
import hashlib
import math
import sys
from types import SimpleNamespace

import pytest

from agenticscanner.intel.rag import OllamaEmbeddingFunction, RAGSystem


class FakeCollection:
    def __init__(self):
        self.documents = {}
        self.metadatas = {}
        self.metadata = {}
        self.deleted = []

    def count(self):
        return len(self.documents)

    def get(self, where=None, include=None):
        ids = list(self.documents)
        if where:
            ids = [
                item_id for item_id in ids
                if all(self.metadatas[item_id].get(key) == value for key, value in where.items())
            ]
        return {
            "ids": ids,
            "metadatas": [self.metadatas[item_id] for item_id in ids],
        }

    def delete(self, ids):
        self.deleted.extend(ids)
        for item_id in ids:
            self.documents.pop(item_id, None)
            self.metadatas.pop(item_id, None)

    def upsert(self, ids, documents, metadatas):
        for item_id, document, metadata in zip(ids, documents, metadatas):
            self.documents[item_id] = document
            self.metadatas[item_id] = metadata

    def query(self, query_texts, n_results):
        ids = list(self.documents)[:n_results]
        return {
            "documents": [[self.documents[item_id] for item_id in ids]],
            "metadatas": [[self.metadatas[item_id] for item_id in ids]],
            "distances": [[0.25 for _ in ids]],
        }


def initialized_rag(tmp_path):
    rag = RAGSystem(persist_dir=str(tmp_path))
    rag._initialized = True
    rag._collections = {
        "methodology": FakeCollection(),
        "scan_results": FakeCollection(),
    }
    return rag


def test_ingest_document_is_idempotent_and_replaces_changed_source(tmp_path):
    rag = initialized_rag(tmp_path)
    original = "A" * 100
    changed = "B" * 100

    assert rag.ingest_document(original, source="guide.md") == 1
    assert rag.ingest_document(original, source="guide.md") == 0
    assert rag._collections["methodology"].count() == 1
    assert rag.ingest_document(changed, source="guide.md") == 1

    collection = rag._collections["methodology"]
    assert collection.count() == 1
    assert next(iter(collection.documents.values())) == changed


def test_ingest_document_protects_internal_metadata_fields(tmp_path):
    rag = initialized_rag(tmp_path)

    assert rag.ingest_document(
        "A" * 100,
        source="trusted-guide.md",
        metadata={"source": "spoofed", "document_id": "spoofed", "title": "spoofed"},
    ) == 1

    metadata = next(iter(rag._collections["methodology"].metadatas.values()))
    assert metadata["source"] == "trusted-guide.md"
    assert metadata["title"] == "trusted-guide.md"
    assert metadata["document_id"] != "spoofed"


def test_ingest_document_does_not_delete_old_version_before_upsert(tmp_path):
    rag = initialized_rag(tmp_path)
    collection = rag._collections["methodology"]
    assert rag.ingest_document("A" * 100, source="guide.md") == 1
    old_id = next(iter(collection.documents))
    old_document = collection.documents[old_id]

    def failed_upsert(**_kwargs):
        raise RuntimeError("offline embedder")

    collection.upsert = failed_upsert
    with pytest.raises(RuntimeError, match="offline embedder"):
        rag.ingest_document("B" * 100, source="guide.md")

    assert collection.documents[old_id] == old_document


def test_ingest_document_repairs_partial_interrupted_ingest(tmp_path):
    rag = initialized_rag(tmp_path)
    collection = rag._collections["methodology"]
    source = "large-guide.md"
    text = "A" * 1500
    content_hash = hashlib.sha256(text.encode()).hexdigest()
    document_id = hashlib.sha256(
        f"{source}|{source}|".encode()
    ).hexdigest()[:24]
    collection.upsert(
        ids=[f"doc_{document_id[:12]}_0"],
        documents=["A" * 900],
        metadatas=[{
            "source": source,
            "title": source,
            "document_id": document_id,
            "content_sha256": content_hash,
            "chunk": 0,
        }],
    )

    assert rag.ingest_document(text, source=source) == 2
    assert collection.count() == 2
    assert {metadata["chunk"] for metadata in collection.metadatas.values()} == {0, 1}


def test_ingest_scan_report_redacts_secrets_and_keeps_citations(tmp_path):
    rag = initialized_rag(tmp_path)
    report = tmp_path / "scan.json"
    report.write_text(json.dumps({
        "target": "https://example.test/?api_key=supersecretvalue",
        "timestamp": "2025-03-01",
        "technologies": ["ExampleCMS"],
        "findings": [{
            "category": "xss",
            "severity": "medium",
            "title": "Reflected XSS",
            "url": "https://example.test/search",
            "description": "password=highlysecretvalue",
        }],
    }), encoding="utf-8")

    assert rag.ingest_scan_report(str(report)) > 0
    collection = rag._collections["scan_results"]
    stored_text = "\n".join(collection.documents.values())
    stored_metadata = str(collection.metadatas.values())
    assert "supersecretvalue" not in stored_text + stored_metadata
    assert "highlysecretvalue" not in stored_text
    assert "[REDACTED]" in stored_text
    assert "Reflected XSS" in stored_text


def test_pdf_ingestion_cites_pages_and_removes_stale_pages(tmp_path, monkeypatch):
    rag = initialized_rag(tmp_path)
    pdf_path = tmp_path / "guide.pdf"
    collection = rag._collections["methodology"]
    collection.upsert(
        ids=["old-page"],
        documents=["outdated content"],
        metadatas=[{
            "source": str(pdf_path),
            "document_id": "old-document",
            "format": "pdf",
            "page": 99,
        }],
    )

    class Page:
        def __init__(self, text):
            self.text = text

        def extract_text(self):
            return self.text

    fake_pypdf = SimpleNamespace(PdfReader=lambda _path: SimpleNamespace(pages=[
        Page("Extractable page one content. " * 5),
        Page("short"),
    ]))
    monkeypatch.setitem(sys.modules, "pypdf", fake_pypdf)

    assert rag._ingest_pdf(pdf_path, "methodology") == 1
    assert "old-page" not in collection.documents
    assert collection.count() == 1
    metadata = next(iter(collection.metadatas.values()))
    assert metadata["page"] == 1
    assert metadata["format"] == "pdf"

    assert rag._ingest_pdf(pdf_path, "methodology") == 0
    assert collection.count() == 1


def test_retrieval_returns_source_and_pdf_page_citation(tmp_path):
    rag = initialized_rag(tmp_path)
    rag._collections["methodology"].upsert(
        ids=["page-one"],
        documents=["Relevant methodology content."],
        metadatas=[{"source": "manual.pdf", "title": "Manual", "page": 12}],
    )

    result = rag.retrieve_for("methodology")

    assert "[Manual, p. 12]" in result
    assert "Relevant methodology content." in result


@pytest.mark.parametrize("vectors", [
    [[0.0, 0.0]],
    [[1.0, math.nan]],
    [[1.0], [1.0]],
    [],
])
def test_embedding_validation_rejects_invalid_vectors(vectors):
    with pytest.raises(ValueError):
        RAGSystem._validate_embeddings(vectors, expected_count=1)


def test_embedding_validation_accepts_finite_nonzero_vector():
    assert RAGSystem._validate_embeddings([[0.1, -0.2, 0.3]]) == 3


def test_ollama_embedder_uses_batch_api(monkeypatch):
    import httpx

    seen = {}

    class Response:
        status_code = 200

        def raise_for_status(self):
            return None

        def json(self):
            return {"embeddings": [[0.1, 0.2], [0.2, 0.3]]}

    def fake_post(url, json, timeout):
        seen.update(url=url, payload=json, timeout=timeout)
        return Response()

    monkeypatch.setitem(sys.modules, "httpx", SimpleNamespace(post=fake_post))
    result = OllamaEmbeddingFunction()(["first", "second"])

    assert seen["url"].endswith("/api/embed")
    assert seen["payload"]["input"] == ["first", "second"]
    assert len(result) == 2


def test_ollama_embedder_splits_batches_rejected_by_server(monkeypatch):
    seen_batch_sizes = []

    class Response:
        def __init__(self, status_code, count):
            self.status_code = status_code
            self.count = count

        def raise_for_status(self):
            if self.status_code >= 400:
                raise RuntimeError(f"HTTP {self.status_code}")

        def json(self):
            return {"embeddings": [[0.1, 0.2] for _ in range(self.count)]}

    def fake_post(_url, json, timeout):
        size = len(json["input"])
        seen_batch_sizes.append(size)
        return Response(400 if size > 1 else 200, size)

    monkeypatch.setitem(sys.modules, "httpx", SimpleNamespace(post=fake_post))
    result = OllamaEmbeddingFunction()(["one", "two", "three", "four"])

    assert len(result) == 4
    assert seen_batch_sizes == [4, 2, 1, 1, 2, 1, 1]


def test_safe_metadata_redacts_secrets_and_rejects_nonfinite_values():
    metadata = RAGSystem._safe_metadata({
        "authorization": "Bearer abcdefghijklmnop",
        "password": "topsecretvalue",
        "score": float("inf"),
        "valid": 2.0,
        "invalid key": "discard me",
    })

    assert metadata["authorization"] == "******"
    assert metadata["password"] == "[REDACTED]"
    assert "score" not in metadata
    assert metadata["valid"] == 2.0
    assert "invalid key" not in metadata


def test_initialize_reports_missing_chromadb_without_crashing(tmp_path, monkeypatch):
    import builtins

    original_import = builtins.__import__

    def import_without_chromadb(name, *args, **kwargs):
        if name == "chromadb" or name.startswith("chromadb."):
            raise ImportError("test chromadb unavailable")
        return original_import(name, *args, **kwargs)

    monkeypatch.setattr(builtins, "__import__", import_without_chromadb)
    rag = RAGSystem(persist_dir=str(tmp_path))

    rag.initialize()

    assert not rag._initialized
    assert rag.stats["status"] == "unavailable"
    assert "chromadb is not installed" in rag.stats["error"]
