# muskan_ai/ingest_writeups.py
"""
Ingest web writeups into kb/faiss.index and kb/meta.jsonl
Usage:
  - To ingest a few URLs directly:
      PYTHONPATH=. python3 muskan_ai/ingest_writeups.py --urls "https://example.com/article1" "https://example.com/article2"
  - To ingest from a file with one URL per line:
      PYTHONPATH=. python3 muskan_ai/ingest_writeups.py --file urls.txt
"""
import argparse
import json
import time
from pathlib import Path
from sentence_transformers import SentenceTransformer
import numpy as np
import faiss
from playwright.sync_api import sync_playwright
from bs4 import BeautifulSoup

ROOT = Path.cwd()
KB_DIR = ROOT / "kb"
KB_DIR.mkdir(parents=True, exist_ok=True)
INDEX_PATH = KB_DIR / "faiss.index"
META_PATH = KB_DIR / "meta.jsonl"

EMBED_MODEL = "all-MiniLM-L6-v2"   # change if you want a different model
CHUNK_SIZE = 800                  # characters per chunk
BATCH_EMBED = 32                  # embed batches for memory efficiency

def fetch_with_playwright(url, timeout=45000):
    """
    Use Playwright to fetch the fully rendered page HTML and return text content.
    """
    try:
        with sync_playwright() as p:
            browser = p.chromium.launch(headless=True)
            page = browser.new_page()
            page.goto(url, timeout=timeout)
            # heuristics to wait for main content
            try:
                page.wait_for_selector("article, .postArticle, .article, main", timeout=5000)
            except Exception:
                # not fatal; continue
                pass
            html = page.content()
            browser.close()
            return html
    except Exception as e:
        print(f"[fetch] playwright error for {url}: {e}")
        return ""

def extract_text_from_html(html):
    """
    Extract article-like text from HTML using BeautifulSoup heuristics.
    Returns a single string (joined paragraphs).
    """
    if not html:
        return ""
    soup = BeautifulSoup(html, "lxml")
    # Prefer <article>
    article = soup.find("article")
    if article:
        paras = [p.get_text(" ", strip=True) for p in article.find_all("p")]
        text = "\n\n".join([p for p in paras if p])
        if len(text) > 200:
            return text
    # Try common containers
    selectors = [
        "div.postArticle-content",
        "div.article-body",
        "div#content",
        "main",
        "div.c-post__content",
        "div.section-content"
    ]
    for sel in selectors:
        node = soup.select_one(sel)
        if node:
            paras = [p.get_text(" ", strip=True) for p in node.find_all("p")]
            text = "\n\n".join([p for p in paras if p])
            if len(text) > 200:
                return text
    # Fallback: all <p> tags on page
    paras = [p.get_text(" ", strip=True) for p in soup.find_all("p")]
    text = "\n\n".join([p for p in paras if p])
    return text

def chunk_text(text, chunk_size=CHUNK_SIZE):
    chunks = []
    start = 0
    while start < len(text):
        chunk = text[start:start+chunk_size]
        chunks.append(chunk)
        start += chunk_size
    return chunks

def build_index(embeddings, metas):
    """
    Create (or overwrite) FAISS index from embeddings (np.array of shape (N, dim))
    and write metadata lines to META_PATH.
    """
    if embeddings.size == 0:
        return False, "no embeddings"
    dim = embeddings.shape[1]
    index = faiss.IndexFlatIP(dim)  # inner product; cosine-like if vectors normalized
    # normalize for IP similarity
    faiss.normalize_L2(embeddings)
    index.add(embeddings)
    faiss.write_index(index, str(INDEX_PATH))
    with META_PATH.open("w", encoding="utf-8") as f:
        for m in metas:
            f.write(json.dumps(m, ensure_ascii=False) + "\n")
    return True, f"wrote {len(metas)} vectors"

def ingest_urls(urls, chunk_size=CHUNK_SIZE):
    """
    Main ingestion pipeline: fetch -> extract -> chunk -> embed -> index
    Returns dict with stats.
    """
    embedder = SentenceTransformer(EMBED_MODEL)
    all_chunks = []
    metas = []

    for url in urls:
        url = url.strip()
        if not url:
            continue
        print(f"[ingest] fetching: {url}")
        html = fetch_with_playwright(url)
        text = extract_text_from_html(html)
        if not text or len(text) < 50:
            print(f"[ingest] no usable text for {url} (len={len(text)})")
            continue
        title = ""
        # try to extract title
        try:
            soup = BeautifulSoup(html, "lxml")
            if soup.title and soup.title.string:
                title = soup.title.string.strip()
        except Exception:
            pass
        chunks = chunk_text(text, chunk_size=chunk_size)
        for c in chunks:
            metas.append({"url": url, "title": title, "text": c, "ts": int(time.time())})
            all_chunks.append(c)

    if not all_chunks:
        return {"ingested": 0, "message": "no chunks extracted"}

    # embed in batches
    print(f"[ingest] generating embeddings for {len(all_chunks)} chunks using {EMBED_MODEL}")
    vectors = []
    for i in range(0, len(all_chunks), BATCH_EMBED):
        batch = all_chunks[i:i+BATCH_EMBED]
        emb = embedder.encode(batch, convert_to_numpy=True, show_progress_bar=False)
        # normalize L2 for IP similarity
        # but we'll normalize before indexing as well
        vectors.append(emb.astype("float32"))
    X = np.vstack(vectors)
    success, msg = build_index(X, metas)
    return {"ingested": len(metas) if success else 0, "message": msg}

def main():
    parser = argparse.ArgumentParser(description="Ingest writeups into FAISS KB")
    parser.add_argument("--urls", nargs="*", help="URLs to ingest (space separated)")
    parser.add_argument("--file", help="Path to file with one URL per line")
    parser.add_argument("--chunk-size", type=int, default=CHUNK_SIZE)
    args = parser.parse_args()

    urls = []
    if args.urls:
        urls.extend(args.urls)
    if args.file:
        p = Path(args.file)
        if p.exists():
            for line in p.read_text().splitlines():
                if line.strip():
                    urls.append(line.strip())
    if not urls:
        print("No URLs provided. Use --urls or --file")
        return

    res = ingest_urls(urls, chunk_size=args.chunk_size)
    print("RESULT:", res)

if __name__ == "__main__":
    main()
