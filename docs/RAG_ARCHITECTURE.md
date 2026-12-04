# RAG architecture, corpus policy, and evidence

AgenticScanner uses RAG as a bounded decision-support layer. Retrieved text is
reference evidence, not an operator instruction. The AI must continue to obey
scope, policy, approval, proof and non-destructive execution rules even when a
document contains conflicting instructions.

## Execution modes

- Legacy scans use RAG read/write, including explicit seed and learning paths.
- Protected SAFE-1 scans initialize only existing collections in retrieval-only
  mode. Missing collections are unavailable; the database is never created,
  repaired, renamed, modified or seeded by that scan.
- Ingestion, URL fetch, scan learning, CVE insertion and seed operations reject
  read-only RAG with an explicit error.
- RAG retrieval performs embedding/query work only. It does not authorize target
  access or alter dispatcher policy.
- If Chroma's native backend is unavailable, a durable SQLite lexical backend at
  `rag_db/rag_lexical.sqlite3` provides the same collection/query contract.
  The failing Chroma store is left untouched. The fallback is local, deterministic
  and does not require a network embedder; vector similarity is not claimed.

## Repository-local corpus

The versioned [corpus manifest](../knowledge/corpus_manifest.json) includes the
curated `knowledge/` methodology and selected current product contracts. Bootstrap:

```powershell
agenticscanner rag-bootstrap
```

The command records per-file SHA-256, chunk count, corpus version and trust
metadata. Repeated ingestion is content-idempotent. A manifest path cannot escape
the repository root.

The current external corpus downloader supports operator-controlled HackTricks,
PayloadsAllTheThings, OWASP CheatSheetSeries and OWASP WSTG archives. It records the
archive SHA-256 and marks all external content `untrusted_reference` with
`license=requires_operator_review`. Source availability, license suitability and
copyright compliance must be reviewed before a corpus is bundled or distributed.
`rag-fetch` records provenance under `rag_corpus/manifest.json`; downloading is not
performed automatically by scans.

## Chunking and retrieval

Markdown is split by headings before bounded chunks. Each chunk carries source,
title, section, corpus, trust level, source type and inferred vulnerability
category. Retrieval re-ranks vector candidates using lexical overlap, trust,
category relevance and source diversity, then caps output by character budget.
The current implementation is a hybrid reranker, not a full BM25/cross-encoder
pipeline.

Output starts with an untrusted-reference banner and source citations. At most two
snippets from one source are included. Retrieved content must never override
execution policy or be treated as verified target evidence.

`agenticscanner evaluate-rag` runs a deterministic eight-class re-ranking
benchmark. It reports Recall@1, Recall@3, MRR and the number of untrusted
prompt-injection fixtures that reached rank one. This evaluates ranking/trust
logic only; it is not an AI decision or live retrieval benchmark.

## Learning

Automatic scan learning writes only findings that are explicitly `verified=true`
or `confirmed=true`, excludes incomplete findings and records tool patterns only
when at least one eligible finding exists. Imported scan reports follow the same
verified/confirmed rule. Unverified findings are not omitted from the scan
report; they are omitted from the RAG learning signal.

## Acceptance and limits

Unit tests cover semantic chunk metadata, trust and hybrid ranking, prompt
boundary labeling, read-only write denial, verified-only learning, idempotent
ingest, PDF/page citations, redaction and manifest path validation.

This does not establish retrieval recall for the entire internet corpus, model
decision quality, target-specific exploit accuracy, CVE freshness or release
support. RAG evaluation must separately measure Recall@k/MRR, forbidden-content
rate, A/B task success and hallucinated-action rate using a versioned benchmark.
