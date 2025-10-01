# muskan_runner/playwright_crawler.py
from pathlib import Path
import time, json

def run_playwright_crawl(target: str, outdir: str, timeout: int = 20):
    outdir = Path(outdir)
    outdir.mkdir(parents=True, exist_ok=True)
    xhr_file = outdir / "xhr_endpoints.txt"
    try:
        from playwright.sync_api import sync_playwright
    except Exception as e:
        return {"error":"playwright not installed", "detail": str(e)}
    urls = set()
    try:
        with sync_playwright() as p:
            browser = p.chromium.launch(headless=True)
            context = browser.new_context()
            page = context.new_page()
            def on_request(req):
                urls.add(req.url)
            page.on("request", on_request)
            page.goto(target, wait_until="networkidle", timeout=timeout*1000)
            time.sleep(2)
            browser.close()
    except Exception as e:
        return {"error":"playwright crawl failed", "detail": str(e)}
    xhr_file.write_text("\n".join(sorted(urls)))
    return {"xhr_file": str(xhr_file), "count": len(urls)}
