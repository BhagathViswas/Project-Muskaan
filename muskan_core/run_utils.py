# muskan_core/run_utils.py
from pathlib import Path
import time
import threading
import requests
from typing import Optional, Dict, Any

class RateLimiter:
    """
    Simple token-bucket rate limiter.
    allow `rate` requests per `per` seconds.
    """
    def __init__(self, rate: int = 5, per: float = 1.0):
        self.rate = max(1, int(rate))
        self.per = float(per)
        self._lock = threading.Lock()
        self._tokens = self.rate
        self._last = time.monotonic()

    def acquire(self):
        with self._lock:
            now = time.monotonic()
            elapsed = now - self._last
            refill = elapsed * (self.rate / self.per)
            if refill >= 1:
                self._tokens = min(self.rate, self._tokens + int(refill))
                self._last = now
            if self._tokens >= 1:
                self._tokens -= 1
                return True
            # not enough tokens -> sleep a small amount outside lock
        # outside lock
        time.sleep(max(0.1, self.per / self.rate))
        return self.acquire()

def safe_request_get(url: str,
                     session: Optional[requests.Session] = None,
                     headers: Optional[Dict[str,str]] = None,
                     timeout: float = 8.0,
                     limiter: Optional[RateLimiter] = None,
                     retries: int = 2,
                     allow_redirects: bool = True) -> Dict[str, Any]:
    """
    Wrapper around requests.get with optional rate limiting and retries.
    Returns dict with keys: ok(bool), status(int)|error(str), text(str), headers(dict)
    """
    if limiter:
        limiter.acquire()
    s = session or requests
    last_exc = None
    for attempt in range(max(1, retries+1)):
        try:
            r = s.get(url, headers=headers, timeout=timeout, allow_redirects=allow_redirects)
            return {"ok": True, "status": r.status_code, "text": r.text, "headers": dict(r.headers)}
        except Exception as e:
            last_exc = e
            time.sleep(0.5 * (attempt+1))
    return {"ok": False, "error": str(last_exc)}

def safe_request_post(url: str,
                      files=None,
                      data=None,
                      session: Optional[requests.Session] = None,
                      headers: Optional[Dict[str,str]] = None,
                      timeout: float = 12.0,
                      limiter: Optional[RateLimiter] = None,
                      retries: int = 1) -> Dict[str, Any]:
    if limiter:
        limiter.acquire()
    s = session or requests
    last_exc = None
    for attempt in range(max(1, retries+1)):
        try:
            r = s.post(url, headers=headers, files=files, data=data, timeout=timeout)
            return {"ok": True, "status": r.status_code, "text": r.text, "headers": dict(r.headers)}
        except Exception as e:
            last_exc = e
            time.sleep(0.5 * (attempt+1))
    return {"ok": False, "error": str(last_exc)}
