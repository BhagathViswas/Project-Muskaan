# utils/model_client.py
import json
import os
import logging
from pathlib import Path
from sentence_transformers import SentenceTransformer, util

logger = logging.getLogger("muskan.model_client")

# Load embedding model
embedder = SentenceTransformer("all-MiniLM-L6-v2")

# Load FAISS index if exists
INDEX_PATH = Path("data/faiss_index")
EMBEDDINGS_PATH = Path("data/embeddings")

def _load_corpus():
    """Load stored embeddings + metadata"""
    texts, metas = [], []
    if EMBEDDINGS_PATH.exists():
        for file in EMBEDDINGS_PATH.glob("*.json"):
            with open(file, "r") as f:
                chunk = json.load(f)
                texts.append(chunk["text"])
                metas.append(chunk)
    return texts, metas

corpus_texts, corpus_metas = _load_corpus()
if corpus_texts:
    corpus_embeddings = embedder.encode(corpus_texts, convert_to_tensor=True)
else:
    corpus_embeddings, corpus_metas = None, []

def query_model_with_retrieval(system_prompt, user_message, top_k=5):
    """Retrieve top writeups and generate a contextual response."""
    logger.info(f"[RAG] user asked: {user_message}")

    sources = []
    context = ""

    if corpus_embeddings is not None:
        query_emb = embedder.encode(user_message, convert_to_tensor=True)
        hits = util.semantic_search(query_emb, corpus_embeddings, top_k=top_k)[0]
        for h in hits:
            meta = corpus_metas[h["corpus_id"]]
            sources.append(meta)
            context += f"- {meta.get('url','')} :: {meta.get('text','')[:300].replace(chr(10),' ')}\n"

    # Compose input for the LLM
    prompt = (
        f"{system_prompt}\n\n"
        f"User message: {user_message}\n\n"
        f"Relevant writeups:\n{context}\n\n"
        f"Answer conversationally and provide actionable bug bounty tips."
    )

    # --- Mocked AI reply for now ---
    reply = f"(RAG) I considered {len(sources)} writeups. Suggestion based on retrieved data:\nTry targeted testing for '{user_message}'."

    return {"reply": reply, "sources": sources, "prompt": prompt}
