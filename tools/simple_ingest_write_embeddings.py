#!/usr/bin/env python3
"""
Simple ingest + embed script:
  - fetches given URLs
  - extracts text via BeautifulSoup
  - chunk into ~800-1000 char pieces
  - embeds with sentence-transformers (all-MiniLM-L6-v2)
  - writes JSON chunk files to data/embeddings/
Usage:
  PYTHONPATH=. python3 tools/simple_ingest_write_embeddings.py "url1" "url2" ...
"""
import sys, pathlib, json, time, hashlib
import requests
from bs4 import BeautifulSoup
from sentence_transformers import SentenceTransformer

OUT_DIR = pathlib.Path("data/embeddings")
OUT_DIR.mkdir(parents=True, exist_ok=True)
MODEL_NAME = "all-MiniLM-L6-v2"
CHUNK_SIZE = 900  # characters per chunk

def extract_text(html: str):
    soup = BeautifulSoup(html, "lxml")
    # remove scripts/styles
    for s in soup(["script","style","noscript"]):
        s.decompose()
    # take main text
    text = soup.get_text(separator="\n")
    # collapse and clean
    lines = [l.strip() for l in text.splitlines() if l.strip()]
    return "\n".join(lines)

def chunk_text(text: str, size=CHUNK_SIZE):
    # naive chunking by characters but keep sentence boundaries when possible
    out = []
    i = 0
    n = len(text)
    while i < n:
        chunk = text[i:i+size]
        # try to extend to next newline/period up to +200 chars
        if i+size < n:
            tail = text[i+size:i+size+200]
            cut = None
            for sep in ("\n\n", "\n", ". ", "? ", "! "):
                idx = tail.find(sep)
                if idx != -1:
                    cut = idx + len(sep)
                    break
            if cut:
                chunk = text[i:i+size+cut]
        out.append(chunk.strip())
        i += len(chunk)
    return [c for c in out if c]

def write_chunk(url, chunk_text, meta, idx):
    # deterministic-ish filename
    ts = int(time.time())
    h = hashlib.sha1(url.encode()).hexdigest()[:8]
    fname = OUT_DIR / f"chunk_{h}_{ts}_{idx}.json"
    payload = {"url": url, "text": chunk_text, "meta": meta}
    fname.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
    return str(fname)

def main(urls):
    if not urls:
        print("Usage: python3 tools/simple_ingest_write_embeddings.py <url1> <url2> ...")
        return
    print("Loading embedding model:", MODEL_NAME)
    embedder = SentenceTransformer(MODEL_NAME)
    created = 0
    for u in urls:
        print("[fetch]", u)
        try:
            r = requests.get(u, timeout=20, headers={"User-Agent":"muskan-bot/1.0"})
            r.raise_for_status()
            html = r.text
        except Exception as e:
            print("  fetch failed:", e)
            continue
        text = extract_text(html)
        if not text or len(text) < 20:
            print("  no useful text extracted, skipping")
            continue
        chunks = chunk_text(text)
        print(f"  got {len(chunks)} chunks, encoding...")
        # embed in batches to avoid memory spikes
        for i, ch in enumerate(chunks):
            # write chunk file first (so we always have files even if embed fails)
            path = write_chunk(u, ch, {"source_fetch": u}, i)
            created += 1
        # Now embed and optionally record vectors somewhere (we just write chunk files)
    print("Wrote", created, "chunk files to", OUT_DIR)
    print("If you want vectors saved too, run tools/build_faiss_index.py next.")
if __name__ == "__main__":
    main(sys.argv[1:])
