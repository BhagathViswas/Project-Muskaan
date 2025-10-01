# scripts/update_knowledge.py
"""
Simple orchestrator: ingest URLs (from file) using simple_ingest_write_embeddings.py
and then rebuild FAISS index.
Usage:
  python3 scripts/update_knowledge.py data/writeup_urls.txt
"""
import sys, subprocess, shlex, pathlib

def main(urls_file):
    urls_file = pathlib.Path(urls_file)
    if not urls_file.exists():
        print("urls file not found:", urls_file)
        return 1
    with urls_file.open() as fh:
        urls = [l.strip() for l in fh if l.strip() and not l.startswith("#")]
    # ingest sequentially to be polite
    for u in urls:
        print("ingesting", u)
        cmd = f'PYTHONPATH=. python3 tools/simple_ingest_write_embeddings.py "{u}"'
        rc = subprocess.call(cmd, shell=True)
        if rc != 0:
            print("ingest failed for:", u)
    # build faiss
    print("building faiss index")
    rc = subprocess.call("python3 tools/build_faiss_index.py", shell=True)
    print("done, rc=", rc)
    return rc

if __name__ == "__main__":
    if len(sys.argv) < 2:
        print("Usage: python3 scripts/update_knowledge.py <urls_file>")
        sys.exit(2)
    sys.exit(main(sys.argv[1]))
