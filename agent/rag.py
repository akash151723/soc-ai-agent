"""RAG, version 1: find the most relevant pieces of security knowledge for an alert.

How it works (simple version, no installs):
  1. Read every .md file in the knowledge/ folder and cut it into chunks (one chunk per '##' section).
  2. Turn each chunk into a bag of words.
  3. Score chunks against the alert with BM25 (a classic search formula) and return the best ones.
Later we can replace step 2-3 with embeddings and a vector database (ChromaDB) for meaning-based search.
"""
import math
import os
import re
from collections import Counter

KB_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "knowledge")
STOP = {"the", "a", "an", "and", "or", "of", "to", "in", "on", "is", "are", "was", "it", "as", "at", "by",
        "for", "with", "from", "that", "this", "be", "can", "may", "if", "then", "so", "such", "not", "no"}

def tokenize(text):
    return [w for w in re.findall(r"[a-z0-9]+", text.lower()) if w not in STOP and len(w) > 1]

class KnowledgeBase:
    def __init__(self, folder=KB_DIR):
        self.chunks = []
        for name in sorted(os.listdir(folder)):
            if not name.endswith(".md"):
                continue
            with open(os.path.join(folder, name), encoding="utf-8") as f:
                text = f.read()
            title = text.splitlines()[0].lstrip("# ").strip()
            for part in re.split(r"\n(?=## )", text)[1:]:
                section = part.splitlines()[0].lstrip("# ").strip()
                body = "\n".join(part.splitlines()[1:]).strip()
                tokens = tokenize(f"{title} {section} {body}")
                self.chunks.append({"source": name, "title": title, "section": section,
                                    "text": body, "tf": Counter(tokens), "len": len(tokens)})
        n = len(self.chunks)
        df = Counter(t for c in self.chunks for t in c["tf"])
        self.idf = {t: math.log(1 + (n - d + 0.5) / (d + 0.5)) for t, d in df.items()}
        self.avg_len = sum(c["len"] for c in self.chunks) / max(n, 1)

    def search(self, query, k=3):
        q = tokenize(query)
        k1, b = 1.5, 0.75
        scored = []
        for c in self.chunks:
            score = 0.0
            for t in q:
                f = c["tf"].get(t, 0)
                if f:
                    score += self.idf[t] * f * (k1 + 1) / (f + k1 * (1 - b + b * c["len"] / self.avg_len))
            if score > 0:
                scored.append((score, c))
        scored.sort(key=lambda x: -x[0])
        return [{"source": c["source"], "title": c["title"], "section": c["section"],
                 "text": c["text"], "score": round(s, 2)} for s, c in scored[:k]]

_kb = None

def search(query, k=3):
    global _kb
    if _kb is None:
        _kb = KnowledgeBase()
    return _kb.search(query, k)
