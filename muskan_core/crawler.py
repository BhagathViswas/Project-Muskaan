"""
muskan_core.crawler
Lightweight crawler using Playwright to discover endpoints/links/forms.
"""

import json
from pathlib import Path
from playwright.sync_api import sync_playwright

def run_crawler(target: str, outpath: Path, max_pages: int = 50):
    """
    Crawl a target URL and return discovered endpoints.
    Stores them in outpath as JSON.
    """
    results = []
    visited = set()

    if not (target.startswith("http://") or target.startswith("https://")):
        target = "http://" + target

    with sync_playwright() as p:
        browser = p.chromium.launch(headless=True)
        context = browser.new_context()
        page = context.new_page()

        try:
            page.goto(target, timeout=15000)
        except Exception as e:
            print("[crawler] failed to open:", e)
            browser.close()
            return []

        to_visit = [target]
        count = 0

        while to_visit and count < max_pages:
            url = to_visit.pop(0)
            if url in visited:
                continue
            visited.add(url)
            count += 1

            try:
                page.goto(url, timeout=15000)
                # collect links
                links = page.eval_on_selector_all("a", "els => els.map(e => e.href)")
                forms = page.eval_on_selector_all("form", "els => els.map(e => e.action)")
                scripts = page.eval_on_selector_all("script[src]", "els => els.map(e => e.src)")
                results.append({"url": url, "links": links, "forms": forms, "scripts": scripts})
                for l in links:
                    if l.startswith("http") and target in l:
                        if l not in visited and l not in to_visit:
                            to_visit.append(l)
            except Exception as e:
                results.append({"url": url, "error": str(e)})
                continue

        browser.close()

    # save
    try:
        outpath.write_text(json.dumps(results, indent=2))
    except Exception:
        pass

    return results
