# utils/retrieval.py
import json
from sentence_transformers import SentenceTransformer
import faiss
import numpy as np
from pathlib import Path

MODEL_NAME = "all-MiniLM-L6-v2"
INDEX_PATH = Path("data/faiss.index")
METAS_PATH = Path("data/faiss_metas.json")

class Retriever:
    def __init__(self):
        self.model = SentenceTransformer(MODEL_NAME)
        self.index = None
        self.metas = []
        if INDEX_PATH.exists() and METAS_PATH.exists():
            try:
                self.index = faiss.read_index(str(INDEX_PATH))
                with open(METAS_PATH, "r", encoding="utf-8") as fh:
                    self.metas = json.load(fh)
            except Exception as e:
                print("[retriever] failed loading index:", e)

    def available(self):
        return self.index is not None and len(self.metas) > 0

    def retrieve(self, query, k=5):
        """
        Returns list of dicts like: {"score": float, "meta": {...}, "text": "..."}
        """
        if not self.available():
            return []
        qv = self.model.encode([query], convert_to_numpy=True)
        D, I = self.index.search(qv.astype("float32"), k)
        out = []
        for dist, idx in zip(D[0], I[0]):
            if idx < 0 or idx >= len(self.metas):
                continue
            m = self.metas[idx]
            out.append({"score": float(dist), "meta": m})
        return out

# singleton helper
_retriever = None
def get_retriever():
    global _retriever
    if _retriever is None:
        _retriever = Retriever()
    return _retriever
