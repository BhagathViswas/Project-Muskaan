#!/usr/bin/env python3
"""
Robust FAISS index builder.
Reads JSON chunk files from data/embeddings/ and builds data/faiss.index + data/faiss_metas.json.
Accepted text keys inside JSON: "text", "content", "chunk", "body".
"""
import pathlib, json, sys
from sentence_transformers import SentenceTransformer
import numpy as np
import faiss

EMB_DIR = pathlib.Path("data/embeddings")
OUT_INDEX = pathlib.Path("data/faiss.index")
OUT_METAS = pathlib.Path("data/faiss_metas.json")
MODEL_NAME = "all-MiniLM-L6-v2"

def gather_texts(embed_dir: pathlib.Path):
    files = sorted([p for p in embed_dir.glob("*.json")])
    texts = []
    metas = []
    for p in files:
        try:
            d = json.loads(p.read_text(encoding="utf-8"))
        except Exception as e:
            print(f"Skipping {p} (invalid json): {e}")
            continue
        # Accept common keys
        txt = None
        for k in ("text","content","chunk","body"):
            if k in d and isinstance(d[k], str) and d[k].strip():
                txt = d[k].strip()
                break
        if not txt:
            # try to join values
            vals = []
            for v in d.values():
                if isinstance(v, str) and v.strip():
                    vals.append(v.strip())
            txt = " ".join(vals[:1]) if vals else ""
        if not txt:
            print(f"Skipping {p} (no text field found).")
            continue
        texts.append(txt)
        metas.append({"source": str(p.name), "meta": d.get("meta", {})})
    return texts, metas

def main():
    if not EMB_DIR.exists() or not EMB_DIR.is_dir():
        print(f"No embeddings directory found at {EMB_DIR}. Run ingest_writeups.py first.")
        sys.exit(1)

    texts, metas = gather_texts(EMB_DIR)
    if not texts:
        print(f"No text chunks found in {EMB_DIR}. Make sure ingest_writeups.py wrote chunk JSONs there.")
        sys.exit(1)

    print(f"Found {len(texts)} chunks. Encoding with model {MODEL_NAME} ...")
    model = SentenceTransformer(MODEL_NAME)
    vecs = model.encode(texts, show_progress_bar=True, convert_to_numpy=True)

    # Ensure vecs is 2D (n, dim)
    if vecs.ndim == 1:
        vecs = np.expand_dims(vecs, axis=0)

    n, dim = vecs.shape
    print(f"Embedding matrix shape: {vecs.shape}")

    index = faiss.IndexFlatL2(dim)
    index.add(vecs.astype("float32"))
    OUT_INDEX.parent.mkdir(parents=True, exist_ok=True)
    faiss.write_index(index, str(OUT_INDEX))
    with OUT_METAS.open("w", encoding="utf-8") as fh:
        json.dump(metas, fh, ensure_ascii=False, indent=2)
    print(f"Wrote {OUT_INDEX} and {OUT_METAS}")

if __name__ == "__main__":
    main()
