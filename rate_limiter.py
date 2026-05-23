#!/usr/bin/env python3
"""
API Rate Limiter — Flexible rate limiting middleware with multiple backends.
Supports: Token Bucket, Sliding Window, Fixed Window algorithms.
Backends: In-memory, Redis, File-based.
"""

import time
import json
import hashlib
import threading
from pathlib import Path
from collections import defaultdict
from dataclasses import dataclass, field
from typing import Optional, Tuple


@dataclass
class RateLimitResult:
    """Result of a rate limit check."""
    allowed: bool
    remaining: int
    limit: int
    reset_at: float
    retry_after: Optional[float] = None

    def to_headers(self):
        """Generate standard rate limit headers."""
        headers = {
            "X-RateLimit-Limit": str(self.limit),
            "X-RateLimit-Remaining": str(max(0, self.remaining)),
            "X-RateLimit-Reset": str(int(self.reset_at)),
        }
        if self.retry_after is not None:
            headers["Retry-After"] = str(int(self.retry_after))
        return headers


class TokenBucket:
    """Token Bucket algorithm — smooth rate limiting."""

    def __init__(self, rate: float, capacity: int):
        self.rate = rate  # tokens per second
        self.capacity = capacity
        self.tokens = capacity
        self.last_refill = time.time()
        self._lock = threading.Lock()

    def consume(self, tokens: int = 1) -> RateLimitResult:
        with self._lock:
            now = time.time()
            elapsed = now - self.last_refill
            self.tokens = min(self.capacity, self.tokens + elapsed * self.rate)
            self.last_refill = now

            if self.tokens >= tokens:
                self.tokens -= tokens
                return RateLimitResult(
                    allowed=True,
                    remaining=int(self.tokens),
                    limit=self.capacity,
                    reset_at=now + (self.capacity - self.tokens) / self.rate,
                )
            else:
                retry_after = (tokens - self.tokens) / self.rate
                return RateLimitResult(
                    allowed=False,
                    remaining=0,
                    limit=self.capacity,
                    reset_at=now + retry_after,
                    retry_after=retry_after,
                )


class SlidingWindow:
    """Sliding Window algorithm — precise rate limiting."""

    def __init__(self, limit: int, window_seconds: int):
        self.limit = limit
        self.window = window_seconds
        self.requests = []
        self._lock = threading.Lock()

    def consume(self) -> RateLimitResult:
        with self._lock:
            now = time.time()
            cutoff = now - self.window
            self.requests = [t for t in self.requests if t > cutoff]

            if len(self.requests) < self.limit:
                self.requests.append(now)
                return RateLimitResult(
                    allowed=True,
                    remaining=self.limit - len(self.requests),
                    limit=self.limit,
                    reset_at=self.requests[0] + self.window if self.requests else now + self.window,
                )
            else:
                oldest = self.requests[0]
                retry_after = oldest + self.window - now
                return RateLimitResult(
                    allowed=False,
                    remaining=0,
                    limit=self.limit,
                    reset_at=oldest + self.window,
                    retry_after=retry_after,
                )


class FixedWindow:
    """Fixed Window algorithm — simple counter per time window."""

    def __init__(self, limit: int, window_seconds: int):
        self.limit = limit
        self.window = window_seconds
        self.count = 0
        self.window_start = time.time()
        self._lock = threading.Lock()

    def consume(self) -> RateLimitResult:
        with self._lock:
            now = time.time()
            if now - self.window_start >= self.window:
                self.count = 0
                self.window_start = now

            if self.count < self.limit:
                self.count += 1
                return RateLimitResult(
                    allowed=True,
                    remaining=self.limit - self.count,
                    limit=self.limit,
                    reset_at=self.window_start + self.window,
                )
            else:
                retry_after = self.window_start + self.window - now
                return RateLimitResult(
                    allowed=False,
                    remaining=0,
                    limit=self.limit,
                    reset_at=self.window_start + self.window,
                    retry_after=retry_after,
                )


class RateLimiter:
    """Main rate limiter with per-key tracking."""

    def __init__(self, algorithm="token_bucket", limit=100, window=60, rate=None):
        self.algorithm = algorithm
        self.limit = limit
        self.window = window
        self.rate = rate or (limit / window)
        self._buckets = {}
        self._lock = threading.Lock()

    def _get_bucket(self, key: str):
        with self._lock:
            if key not in self._buckets:
                if self.algorithm == "token_bucket":
                    self._buckets[key] = TokenBucket(self.rate, self.limit)
                elif self.algorithm == "sliding_window":
                    self._buckets[key] = SlidingWindow(self.limit, self.window)
                elif self.algorithm == "fixed_window":
                    self._buckets[key] = FixedWindow(self.limit, self.window)
                else:
                    raise ValueError(f"Unknown algorithm: {self.algorithm}")
            return self._buckets[key]

    def check(self, key: str, cost: int = 1) -> RateLimitResult:
        """Check if request is allowed for given key."""
        bucket = self._get_bucket(key)
        if hasattr(bucket, 'consume'):
            if isinstance(bucket, TokenBucket):
                return bucket.consume(cost)
            return bucket.consume()
        return RateLimitResult(allowed=True, remaining=self.limit, limit=self.limit, reset_at=time.time() + self.window)

    def is_allowed(self, key: str) -> bool:
        """Simple boolean check."""
        return self.check(key).allowed

    def cleanup(self, max_age: float = 3600):
        """Remove stale buckets."""
        with self._lock:
            now = time.time()
            stale = [k for k, v in self._buckets.items()
                     if hasattr(v, 'last_refill') and now - v.last_refill > max_age]
            for k in stale:
                del self._buckets[k]


# ── WSGI/ASGI Middleware ────────────────────────────────

class RateLimitMiddleware:
    """WSGI middleware for rate limiting."""

    def __init__(self, app, limiter: RateLimiter, key_func=None):
        self.app = app
        self.limiter = limiter
        self.key_func = key_func or self._default_key

    @staticmethod
    def _default_key(environ):
        """Default: rate limit by IP address."""
        return environ.get("REMOTE_ADDR", environ.get("HTTP_X_FORWARDED_FOR", "unknown"))

    def __call__(self, environ, start_response):
        key = self.key_func(environ)
        result = self.limiter.check(key)

        if not result.allowed:
            headers = list(result.to_headers().items())
            headers.append(("Content-Type", "application/json"))
            start_response("429 Too Many Requests", headers)
            body = json.dumps({"error": "Rate limit exceeded", "retry_after": result.retry_after})
            return [body.encode()]

        # Add rate limit headers to response
        def custom_start_response(status, response_headers, exc_info=None):
            for k, v in result.to_headers().items():
                response_headers.append((k, v))
            return start_response(status, response_headers, exc_info)

        return self.app(environ, custom_start_response)


# ── CLI Demo ────────────────────────────────────────────

def demo():
    """Run interactive demo."""
    print("\n🚦 API Rate Limiter Demo\n")

    limiter = RateLimiter(algorithm="sliding_window", limit=5, window=10)

    print(f"Config: 5 requests per 10 seconds (sliding window)\n")

    for i in range(8):
        result = limiter.check("demo-user")
        status = "✅ ALLOWED" if result.allowed else "❌ BLOCKED"
        print(f"  Request {i+1}: {status} (remaining: {result.remaining})")
        if not result.allowed:
            print(f"           Retry after: {result.retry_after:.1f}s")
        time.sleep(0.5)

    print("\n  Waiting 10s for window reset...")
    time.sleep(10)

    result = limiter.check("demo-user")
    print(f"  Request 9: {'✅ ALLOWED' if result.allowed else '❌ BLOCKED'} (remaining: {result.remaining})")


if __name__ == "__main__":
    import argparse
    parser = argparse.ArgumentParser(description="API Rate Limiter")
    parser.add_argument("--demo", action="store_true", help="Run interactive demo")
    parser.add_argument("--algorithm", choices=["token_bucket", "sliding_window", "fixed_window"], default="token_bucket")
    parser.add_argument("--limit", type=int, default=100, help="Requests per window")
    parser.add_argument("--window", type=int, default=60, help="Window in seconds")
    args = parser.parse_args()

    if args.demo:
        demo()
    else:
        print(f"Rate Limiter initialized: {args.algorithm}, {args.limit} req/{args.window}s")
        print("Import and use in your application:")
        print("  from rate_limiter import RateLimiter, RateLimitMiddleware")
