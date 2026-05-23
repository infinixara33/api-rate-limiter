# API Rate Limiter

Flexible rate limiting library with multiple algorithms and WSGI middleware support.

## Features

- **3 algorithms** — Token Bucket, Sliding Window, Fixed Window
- **Per-key tracking** — rate limit by IP, API key, user ID, etc.
- **WSGI middleware** — drop-in middleware for any Python web framework
- **Standard headers** — X-RateLimit-Limit, Remaining, Reset, Retry-After
- **Thread-safe** — safe for multi-threaded applications
- **Zero dependencies** — pure Python, no external packages

## Installation

No dependencies required (pure Python 3.6+).

## Usage

### As a library

```python
from rate_limiter import RateLimiter

# 100 requests per minute per key
limiter = RateLimiter(algorithm="sliding_window", limit=100, window=60)

# Check if request is allowed
result = limiter.check("user-123")
if result.allowed:
    # Process request
    print(f"Remaining: {result.remaining}")
else:
    print(f"Rate limited. Retry after {result.retry_after}s")
```

### As WSGI middleware

```python
from rate_limiter import RateLimiter, RateLimitMiddleware

app = YourWSGIApp()
limiter = RateLimiter(algorithm="token_bucket", limit=50, window=60)
app = RateLimitMiddleware(app, limiter)
```

### CLI demo

```bash
python3 rate_limiter.py --demo
```

## Algorithms

| Algorithm | Best For | Behavior |
|-----------|----------|----------|
| Token Bucket | Smooth traffic | Allows bursts up to capacity |
| Sliding Window | Precise limiting | Exact count per rolling window |
| Fixed Window | Simple counting | Resets at window boundary |

## Project Structure

```
api-rate-limiter/
├── rate_limiter.py   ← Library + middleware + CLI
├── README.md
└── index.html        ← Live demo page
```
