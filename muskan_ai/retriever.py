# muskan_ai/retriever.py
import os, json
from pathlib import Path
from sentence_transformers import SentenceTransformer
import numpy as np
import faiss

ROOT = Path.cwd()
KB_DIR = ROOT / "kb"
INDEX_PATH = KB_DIR / "faiss.index"
META_PATH = KB_DIR / "meta.jsonl"
EMBED_MODEL = os.environ.get("MUSKAN_EMBED_MODEL", "all-MiniLM-L6-v2")
embedder = SentenceTransformer(EMBED_MODEL)

def retrieve(query: str, k: int = 5):
    if not INDEX_PATH.exists() or not META_PATH.exists():
        return []
    qv = embedder.encode(query).astype("float32").reshape(1, -1)
    index = faiss.read_index(str(INDEX_PATH))
    D, I = index.search(qv, k)
    metas = [json.loads(l) for l in META_PATH.read_text().splitlines()]
    out = []
    for idx in I[0]:
        if idx < len(metas):
            out.append(metas[idx])
    return out
