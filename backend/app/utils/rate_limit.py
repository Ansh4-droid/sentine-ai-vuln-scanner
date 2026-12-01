"""Small in-memory rate limiter for auth and scan creation."""

import time
from collections import defaultdict

_buckets: dict[str, list[float]] = defaultdict(list)


def allow(key: str, max_calls: int, window_seconds: int) -> bool:
    now = time.time()
    recent = [stamp for stamp in _buckets[key] if now - stamp < window_seconds]
    if len(recent) >= max_calls:
        _buckets[key] = recent
        return False
    recent.append(now)
    _buckets[key] = recent
    return True
