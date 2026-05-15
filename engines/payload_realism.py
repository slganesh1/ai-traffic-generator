"""
Payload Realism Module

Provides realistic HTTP traffic characteristics:
  - Real browser User-Agent strings (Chrome, Firefox, Safari, Edge, mobile)
  - Realistic URL path library (REST APIs, CDN assets, web pages)
  - Header builder  (Accept, Accept-Encoding, cookies, auth tokens, etc.)
  - Variable body generator (tiny JSON, form data, JSON blobs, file uploads)
  - Response decompressor (gzip, deflate, brotli)

Usage
-----
    from engines.payload_realism import PayloadProfile, build_request_headers, \
                                        pick_url_path, generate_body, decompress

    profile = PayloadProfile(
        ua_class        = "chrome",      # "chrome"|"firefox"|"safari"|"edge"|"mobile"|"random"
        size_profile    = "medium",      # "tiny"|"small"|"medium"|"large"|"random"
        auth_type       = "bearer",      # "none"|"bearer"|"basic"|"cookie"|"apikey"
        accept_encoding = "gzip,br",     # forwarded verbatim to Accept-Encoding
        cookie_jar      = {},            # name→value pairs injected as Cookie header
    )
    headers = build_request_headers(profile, host="example.com", method="GET")
    path    = pick_url_path(category="api")
    body    = generate_body(profile, method="POST")
    data    = decompress(compressed_bytes, content_encoding="gzip")
"""

from __future__ import annotations

import gzip
import hashlib
import json
import os
import random
import string
import time
import zlib
from dataclasses import dataclass, field
from typing import Dict, Optional

# ── Optional brotli ───────────────────────────────────────────────────────────

try:
    import brotli as _brotli
    _BROTLI_AVAILABLE = True
except ImportError:
    _BROTLI_AVAILABLE = False


# ══════════════════════════════════════════════════════════════════════════════
# User-Agent pool
# ══════════════════════════════════════════════════════════════════════════════

_UA = {
    "chrome": [
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36",
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/123.0.6312.86 Safari/537.36",
        "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36",
        "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36",
    ],
    "firefox": [
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:125.0) Gecko/20100101 Firefox/125.0",
        "Mozilla/5.0 (Macintosh; Intel Mac OS X 14.4; rv:125.0) Gecko/20100101 Firefox/125.0",
        "Mozilla/5.0 (X11; Ubuntu; Linux x86_64; rv:125.0) Gecko/20100101 Firefox/125.0",
    ],
    "safari": [
        "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_4_1) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.4.1 Safari/605.1.15",
        "Mozilla/5.0 (Macintosh; Intel Mac OS X 13_6) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.0 Safari/605.1.15",
    ],
    "edge": [
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36 Edg/124.0.0.0",
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/123.0.0.0 Safari/537.36 Edg/123.0.2420.81",
    ],
    "mobile": [
        "Mozilla/5.0 (iPhone; CPU iPhone OS 17_4_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.4.1 Mobile/15E148 Safari/604.1",
        "Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.6367.82 Mobile Safari/537.36",
        "Mozilla/5.0 (Linux; Android 13; SM-S918B) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.6367.82 Mobile Safari/537.36",
        "Mozilla/5.0 (iPad; CPU OS 17_4 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) CriOS/124.0.6367.88 Mobile/15E148 Safari/604.1",
    ],
    "crawler": [
        "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)",
        "Mozilla/5.0 (compatible; bingbot/2.0; +http://www.bing.com/bingbot.htm)",
        "facebookexternalhit/1.1 (+http://www.facebook.com/externalhit_uatext.php)",
    ],
}

# ── All UAs flattened for "random" selection ──────────────────────────────────
_ALL_UAS: list[str] = [ua for group in _UA.values() for ua in group]


def pick_user_agent(ua_class: str = "random") -> str:
    """Return a User-Agent string from the given class (or random)."""
    if ua_class == "random":
        return random.choice(_ALL_UAS)
    pool = _UA.get(ua_class.lower())
    if not pool:
        raise ValueError(f"Unknown ua_class '{ua_class}'. "
                         f"Valid: {list(_UA.keys()) + ['random']}")
    return random.choice(pool)


# ══════════════════════════════════════════════════════════════════════════════
# URL path library
# ══════════════════════════════════════════════════════════════════════════════

_URL_PATHS: Dict[str, list[str]] = {
    "api": [
        "/api/v1/users",
        "/api/v1/users/{uid}",
        "/api/v2/sessions",
        "/api/v1/products?page={page}&limit=20",
        "/api/v1/orders/{oid}",
        "/api/v1/inventory/items",
        "/api/v2/analytics/events",
        "/api/v1/auth/token",
        "/api/v1/notifications?unread=true",
        "/api/v1/search?q={query}&type=all",
        "/api/v3/recommendations",
        "/api/v1/config/features",
        "/api/v1/metrics/summary?period=1h",
    ],
    "cdn": [
        "/static/js/main.{hash}.chunk.js",
        "/static/css/main.{hash}.css",
        "/assets/images/hero-{n}.webp",
        "/assets/fonts/inter-v13-latin-regular.woff2",
        "/static/media/logo.{hash}.svg",
        "/cdn-cgi/scripts/5c5dd728/cloudflare-static/email-decode.min.js",
        "/static/js/runtime-main.{hash}.js",
        "/favicon.ico",
        "/robots.txt",
        "/sitemap.xml",
    ],
    "web": [
        "/",
        "/login",
        "/signup",
        "/dashboard",
        "/profile/{uid}",
        "/settings/account",
        "/settings/security",
        "/feed",
        "/explore",
        "/notifications",
        "/messages",
        "/help/faq",
        "/about",
        "/pricing",
        "/contact",
    ],
    "health": [
        "/health",
        "/healthz",
        "/ready",
        "/livez",
        "/metrics",
        "/status",
        "/_status",
        "/ping",
        "/version",
    ],
    "media": [
        "/video/stream/{id}/manifest.m3u8",
        "/video/stream/{id}/segment_{n}.ts",
        "/audio/stream/{id}/index.m3u8",
        "/images/thumb/{id}?w=320&h=240&fit=crop",
        "/images/full/{id}?quality=85",
    ],
}

_URL_VARS = {
    "{uid}":   lambda: f"{random.randint(10000, 9999999)}",
    "{oid}":   lambda: f"ord-{random.randint(100000, 999999)}",
    "{page}":  lambda: str(random.randint(1, 50)),
    "{hash}":  lambda: ''.join(random.choices(string.hexdigits[:16], k=8)),
    "{n}":     lambda: str(random.randint(1, 20)),
    "{id}":    lambda: ''.join(random.choices(string.ascii_lowercase + string.digits, k=12)),
    "{query}": lambda: random.choice(["news", "weather", "python+tutorial",
                                       "buy+laptop", "api+docs", "login"]),
}


def pick_url_path(category: str = "random") -> str:
    """
    Return a realistic URL path.

    category: "api" | "cdn" | "web" | "health" | "media" | "random"
    """
    if category == "random":
        category = random.choice(list(_URL_PATHS.keys()))
    pool = _URL_PATHS.get(category)
    if not pool:
        raise ValueError(f"Unknown category '{category}'. "
                         f"Valid: {list(_URL_PATHS.keys()) + ['random']}")
    path = random.choice(pool)
    for placeholder, fn in _URL_VARS.items():
        if placeholder in path:
            path = path.replace(placeholder, fn())
    return path


# ══════════════════════════════════════════════════════════════════════════════
# Body generator
# ══════════════════════════════════════════════════════════════════════════════

# Approximate byte ranges
_SIZE_RANGES = {
    "tiny":   (16,    256),
    "small":  (256,   4_096),
    "medium": (4_096, 65_536),
    "large":  (65_536, 1_048_576),
}

_WORDS = (
    "account action address api application auth bearer body build cache call "
    "channel client config content cookie data device email endpoint event field "
    "filter format header host id image index info item json key label limit list "
    "login message method mode name network node object order page param path "
    "payload permission query record request resource response role route schema "
    "search server session sort source status stream tag target token type update "
    "user value version view"
).split()


def _random_json(target_bytes: int) -> bytes:
    """Generate a realistic-looking JSON payload near target_bytes in size."""
    obj: dict = {
        "id":        random.randint(1, 9_999_999),
        "timestamp": int(time.time()),
        "session":   hashlib.sha1(os.urandom(8)).hexdigest(),
        "user_id":   random.randint(1000, 999_999),
        "action":    random.choice(["create", "update", "delete", "query", "login"]),
        "metadata":  {},
    }
    # Pad with extra fields until we hit target_bytes
    while len(json.dumps(obj).encode()) < target_bytes:
        key = random.choice(_WORDS) + "_" + str(random.randint(0, 99))
        obj["metadata"][key] = ''.join(random.choices(string.ascii_letters, k=random.randint(8, 32)))
    return json.dumps(obj, separators=(",", ":")).encode()


def _random_form(target_bytes: int) -> bytes:
    """Generate application/x-www-form-urlencoded body."""
    pairs = [f"_ts={int(time.time())}", f"_nonce={os.urandom(4).hex()}"]
    while True:
        key = random.choice(_WORDS)
        val = ''.join(random.choices(string.ascii_letters + string.digits, k=random.randint(4, 24)))
        pairs.append(f"{key}={val}")
        if len("&".join(pairs).encode()) >= target_bytes:
            break
    return "&".join(pairs).encode()


def generate_body(size_profile: str = "small",
                  content_type: str = "json") -> tuple[bytes, str]:
    """
    Generate a request body of the given size profile.

    Returns (body_bytes, content_type_header_value).

    size_profile : "tiny" | "small" | "medium" | "large" | "random"
    content_type : "json" | "form" | "binary"
    """
    if size_profile == "random":
        size_profile = random.choice(list(_SIZE_RANGES.keys()))
    lo, hi = _SIZE_RANGES.get(size_profile, (256, 4096))
    target = random.randint(lo, hi)

    if content_type == "form":
        return _random_form(target), "application/x-www-form-urlencoded"
    if content_type == "binary":
        return os.urandom(target), "application/octet-stream"
    # default: JSON
    return _random_json(target), "application/json"


# ══════════════════════════════════════════════════════════════════════════════
# Header builder
# ══════════════════════════════════════════════════════════════════════════════

_ACCEPT_BY_CATEGORY = {
    "api":    "application/json, */*;q=0.8",
    "cdn":    "text/css,*/*;q=0.1",
    "web":    "text/html,application/xhtml+xml,application/xml;q=0.9,image/webp,*/*;q=0.8",
    "health": "*/*",
    "media":  "video/mp2t,application/x-mpegURL,*/*;q=0.8",
}

# Accept-Encoding that includes brotli when the library is available
_ACCEPT_ENCODING_FULL  = "br, gzip, deflate" if _BROTLI_AVAILABLE else "gzip, deflate"
_ACCEPT_ENCODING_BASIC = "gzip, deflate"


def _make_session_cookie() -> str:
    """Generate a plausible session cookie value."""
    return hashlib.sha256(os.urandom(16)).hexdigest()


def _make_bearer_token() -> str:
    """Generate a synthetic JWT-like Bearer token (header.payload.sig — not real crypto)."""
    header  = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9"                     # {"alg":"HS256","typ":"JWT"}
    payload = "eyJ1c2VyX2lkIjo" + hashlib.sha1(os.urandom(8)).hexdigest() # partial fake payload
    sig     = os.urandom(32).hex()[:43]
    return f"{header}.{payload}.{sig}"


def _make_basic_auth(username: str = "", password: str = "") -> str:
    """Return base64-encoded Basic auth credential."""
    import base64
    if not username:
        username = "user" + str(random.randint(1000, 9999))
    if not password:
        password = os.urandom(8).hex()
    cred = base64.b64encode(f"{username}:{password}".encode()).decode()
    return f"Basic {cred}"


def _make_api_key() -> str:
    """Generate a synthetic API key."""
    return "sk-" + os.urandom(24).hex()


@dataclass
class PayloadProfile:
    """
    Configuration that controls the realism of generated HTTP traffic.

    ua_class        : User-Agent pool — "chrome"|"firefox"|"safari"|"edge"|"mobile"|"crawler"|"random"
    url_category    : URL path category — "api"|"cdn"|"web"|"health"|"media"|"random"
    size_profile    : Body size — "tiny"|"small"|"medium"|"large"|"random"
    body_type       : Body encoding — "json"|"form"|"binary"
    auth_type       : "none"|"bearer"|"basic"|"cookie"|"apikey"
    auth_username   : Used with auth_type="basic"
    auth_password   : Used with auth_type="basic"
    cookie_jar      : Extra name→value cookies always injected
    extra_headers   : Additional headers merged last (override everything)
    accept_encoding : Explicit Accept-Encoding value; None = auto-detect
    compress_body   : Gzip-compress request body and add Content-Encoding header
    """
    ua_class:        str              = "random"
    url_category:    str              = "random"
    size_profile:    str              = "small"
    body_type:       str              = "json"
    auth_type:       str              = "none"
    auth_username:   str              = ""
    auth_password:   str              = ""
    cookie_jar:      Dict[str, str]   = field(default_factory=dict)
    extra_headers:   Dict[str, str]   = field(default_factory=dict)
    accept_encoding: Optional[str]    = None
    compress_body:   bool             = False


def build_request_headers(profile: PayloadProfile,
                          host:   str = "",
                          method: str = "GET",
                          path:   str = "/",
                          body:   Optional[bytes] = None,
                          connection: str = "keep-alive") -> Dict[str, str]:
    """
    Build a dict of HTTP request headers from a PayloadProfile.

    The caller is responsible for serialising these into the request line.
    """
    headers: Dict[str, str] = {}

    # Host (must be first per HTTP/1.1 spec — but dict ordering is preserved in py3.7+)
    if host:
        headers["Host"] = host

    # Connection
    headers["Connection"] = connection

    # User-Agent
    headers["User-Agent"] = pick_user_agent(profile.ua_class)

    # Accept
    category = profile.url_category if profile.url_category != "random" else "web"
    headers["Accept"] = _ACCEPT_BY_CATEGORY.get(category, "*/*")

    # Accept-Encoding
    if profile.accept_encoding is not None:
        enc = profile.accept_encoding
    else:
        enc = _ACCEPT_ENCODING_FULL
    if enc:
        headers["Accept-Encoding"] = enc

    # Accept-Language (browser-like)
    headers["Accept-Language"] = random.choice([
        "en-US,en;q=0.9",
        "en-GB,en;q=0.9",
        "en-US,en;q=0.9,fr;q=0.8",
        "de-DE,de;q=0.9,en;q=0.8",
        "fr-FR,fr;q=0.9,en-US;q=0.8",
        "ja-JP,ja;q=0.9,en;q=0.8",
        "zh-CN,zh;q=0.9,en;q=0.8",
    ])

    # Cache headers (simulate real browser behaviour)
    if method.upper() == "GET":
        headers["Cache-Control"] = random.choice(["no-cache", "max-age=0", "no-store"])
        if random.random() < 0.4:
            headers["Pragma"] = "no-cache"

    # Sec-Fetch hints (Chrome/Edge pattern)
    if profile.ua_class in ("chrome", "edge", "random"):
        headers["Sec-Fetch-Site"]  = random.choice(["same-origin", "cross-site", "none"])
        headers["Sec-Fetch-Mode"]  = "cors" if "api" in path else "navigate"
        headers["Sec-Fetch-Dest"]  = "empty" if "api" in path else "document"
        headers["Sec-Ch-Ua"]       = '"Chromium";v="124", "Google Chrome";v="124", "Not-A.Brand";v="99"'
        headers["Sec-Ch-Ua-Mobile"] = "?0"
        headers["Sec-Ch-Ua-Platform"] = '"Windows"'

    # Referer (inject ~60 % of the time to mimic navigation)
    if random.random() < 0.6 and host:
        headers["Referer"] = f"http://{host}/"

    # ── Authentication ─────────────────────────────────────────────────────────
    auth = profile.auth_type.lower()
    if auth == "bearer":
        headers["Authorization"] = f"Bearer {_make_bearer_token()}"
    elif auth == "basic":
        headers["Authorization"] = _make_basic_auth(
            profile.auth_username, profile.auth_password
        )
    elif auth == "apikey":
        headers["X-Api-Key"] = _make_api_key()
    elif auth == "cookie":
        # Auth delivered via cookie — see cookie section below
        pass

    # ── Cookies ────────────────────────────────────────────────────────────────
    cookies: Dict[str, str] = {}

    # Always add a session cookie
    cookies["session_id"] = _make_session_cookie()[:32]

    # CSRF token (common on authenticated pages)
    if random.random() < 0.5:
        cookies["csrftoken"] = os.urandom(16).hex()

    # Analytics cookie
    if random.random() < 0.7:
        cookies["_ga"] = f"GA1.2.{random.randint(100000000, 999999999)}.{int(time.time()) - random.randint(0, 86400*365)}"

    if auth == "cookie":
        cookies["auth_token"] = _make_bearer_token()

    # Merge caller-supplied cookies (override generated ones)
    cookies.update(profile.cookie_jar)

    if cookies:
        headers["Cookie"] = "; ".join(f"{k}={v}" for k, v in cookies.items())

    # ── Body-related headers ───────────────────────────────────────────────────
    if body and len(body) > 0 and method.upper() in ("POST", "PUT", "PATCH"):
        if profile.compress_body:
            headers["Content-Encoding"] = "gzip"
        headers["Content-Length"] = str(len(body))

    # ── Caller overrides (applied last) ───────────────────────────────────────
    for k, v in profile.extra_headers.items():
        headers[k] = v

    return headers


# ══════════════════════════════════════════════════════════════════════════════
# Body compression
# ══════════════════════════════════════════════════════════════════════════════

def compress_body(data: bytes, encoding: str = "gzip") -> bytes:
    """
    Compress request body bytes.

    encoding: "gzip" | "deflate" | "br"
    """
    enc = encoding.lower().strip()
    if enc == "gzip":
        return gzip.compress(data, compresslevel=6)
    if enc in ("deflate", "zlib"):
        return zlib.compress(data, 6)
    if enc == "br":
        if not _BROTLI_AVAILABLE:
            raise RuntimeError(
                "brotli package not installed. Run: pip install brotli"
            )
        return _brotli.compress(data)
    raise ValueError(f"Unsupported compression encoding: {encoding!r}")


# ══════════════════════════════════════════════════════════════════════════════
# Response decompression
# ══════════════════════════════════════════════════════════════════════════════

def decompress(data: bytes, content_encoding: str) -> bytes:
    """
    Decompress an HTTP response body according to Content-Encoding.

    content_encoding: value from the Content-Encoding response header.
    Multiple encodings (e.g. "gzip, br") are applied right-to-left per RFC 7231.
    Returns the original data unchanged if content_encoding is empty or "identity".
    Raises ValueError for unknown encodings.
    Raises RuntimeError if brotli is requested but the library is missing.
    """
    if not content_encoding:
        return data

    # Multiple encodings are comma-separated; apply in reverse order
    encodings = [e.strip().lower() for e in content_encoding.split(",")]

    result = data
    for enc in reversed(encodings):
        if enc in ("", "identity"):
            continue
        if enc == "gzip":
            result = gzip.decompress(result)
        elif enc == "deflate":
            # RFC 7230: servers sometimes send raw deflate, sometimes zlib-wrapped
            try:
                result = zlib.decompress(result)
            except zlib.error:
                result = zlib.decompress(result, -zlib.MAX_WBITS)
        elif enc == "br":
            if not _BROTLI_AVAILABLE:
                raise RuntimeError(
                    "Response is brotli-encoded but the 'brotli' package is not "
                    "installed. Run: pip install brotli"
                )
            result = _brotli.decompress(result)
        elif enc == "zstd":
            # zstandard support (optional)
            try:
                import zstandard as zstd
                dctx = zstd.ZstdDecompressor()
                result = dctx.decompress(result)
            except ImportError:
                raise RuntimeError(
                    "Response is zstd-encoded but 'zstandard' is not installed. "
                    "Run: pip install zstandard"
                )
        else:
            raise ValueError(f"Unsupported Content-Encoding: {enc!r}")

    return result
