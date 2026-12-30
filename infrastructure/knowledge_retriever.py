from __future__ import annotations

from collections import Counter
import math
from pathlib import Path
import re
import unicodedata

from domain.entities import KnowledgeChunk
from domain.exceptions import ValidationError

_TOKEN_RE = re.compile(r"[a-z0-9_]+")
_STOPWORDS: frozenset[str] = frozenset(
    {
        "de",
        "da",
        "do",
        "das",
        "dos",
        "em",
        "no",
        "na",
        "nos",
        "nas",
        "para",
        "por",
        "com",
        "sem",
        "que",
        "uma",
        "um",
        "os",
        "as",
        "ou",
        "ao",
        "the",
        "and",
        "for",
        "with",
        "from",
        "this",
        "that",
    }
)


def _tokenize(text: str) -> list[str]:
    normalized = unicodedata.normalize("NFKD", text).encode("ascii", "ignore").decode("ascii").lower()
    return [tok for tok in _TOKEN_RE.findall(normalized) if len(tok) > 1 and tok not in _STOPWORDS]


class Bm25LocalKnowledgeRetriever:
    """Zero-cost pure-Python Okapi BM25 retriever over local Markdown manuals."""

    def __init__(self, knowledge_base_dir: str, k1: float = 1.5, b: float = 0.75) -> None:
        if not knowledge_base_dir or not knowledge_base_dir.strip():
            raise ValidationError("knowledge_base_dir cannot be empty.")
        self._base_dir = Path(knowledge_base_dir)
        self._k1 = k1
        self._b = b
        self._chunks: list[KnowledgeChunk] = []
        self._chunk_tokens: list[list[str]] = []
        self._doc_freqs: Counter[str] = Counter()
        self._avg_doc_len: float = 1.0
        self._load_index()

    def _load_index(self) -> None:
        if not self._base_dir.exists() or not self._base_dir.is_dir():
            return

        for md_file in sorted(self._base_dir.glob("*.md")):
            raw_text = md_file.read_text(encoding="utf-8")
            title = md_file.stem
            lines = raw_text.splitlines()
            for line in lines:
                if line.startswith("# "):
                    title = line[2:].strip()
                    break

            sections = re.split(r"(?m)^##\s+", raw_text)
            for idx, part in enumerate(sections):
                cleaned = part.strip()
                if not cleaned:
                    continue
                if idx == 0 and cleaned.startswith("# "):
                    body_lines = cleaned.splitlines()[1:]
                    body = "\n".join(body_lines).strip()
                    if not body:
                        continue
                    section_name = "Resumo"
                else:
                    part_lines = cleaned.splitlines()
                    section_name = part_lines[0].strip()
                    body = "\n".join(part_lines[1:]).strip() or section_name

                chunk = KnowledgeChunk(
                    doc_id=f"{md_file.stem}#s{idx}",
                    title=title,
                    section=section_name,
                    content=body,
                    score=0.0,
                    source_path=md_file.name,
                )
                tokens = _tokenize(f"{title} {section_name} {body}")
                self._chunks.append(chunk)
                self._chunk_tokens.append(tokens)
                for unique_token in set(tokens):
                    self._doc_freqs[unique_token] += 1

        if self._chunk_tokens:
            self._avg_doc_len = sum(len(t) for t in self._chunk_tokens) / len(self._chunk_tokens)

    def document_count(self) -> int:
        return len(self._chunks)

    def search(self, query: str, top_k: int = 4) -> list[KnowledgeChunk]:
        if not isinstance(query, str) or not query.strip():
            raise ValidationError("RAG search query cannot be empty.")
        if top_k < 1 or top_k > 20:
            raise ValidationError("top_k must be between 1 and 20.")
        if not self._chunks:
            return []

        query_tokens = _tokenize(query)
        if not query_tokens:
            return []

        total_docs = len(self._chunks)
        scored: list[tuple[float, KnowledgeChunk]] = []

        for chunk, tokens in zip(self._chunks, self._chunk_tokens):
            if not tokens:
                continue
            tf_counts = Counter(tokens)
            doc_len = len(tokens)
            score = 0.0
            for q_tok in query_tokens:
                tf = tf_counts.get(q_tok, 0)
                if tf == 0:
                    continue
                df = self._doc_freqs.get(q_tok, 0)
                idf = math.log(1.0 + (total_docs - df + 0.5) / (df + 0.5))
                denom = tf + self._k1 * (1.0 - self._b + self._b * (doc_len / max(self._avg_doc_len, 1.0)))
                score += idf * ((tf * (self._k1 + 1.0)) / denom)
            if score > 0.0:
                scored.append(
                    (
                        round(score, 4),
                        chunk.model_copy(update={"score": round(score, 4)}),
                    )
                )

        scored.sort(key=lambda item: item[0], reverse=True)
        return [item[1] for item in scored[:top_k]]
