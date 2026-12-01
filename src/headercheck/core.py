from __future__ import annotations

import urllib.error
import urllib.request

CHECKS = [
    ("Strict-Transport-Security", "Add 'Strict-Transport-Security: max-age=31536000; includeSubDomains'."),
    ("Content-Security-Policy", "Add a Content-Security-Policy to limit where scripts and resources load from."),
    ("X-Content-Type-Options", "Add 'X-Content-Type-Options: nosniff'."),
    ("Referrer-Policy", "Add 'Referrer-Policy: strict-origin-when-cross-origin' (or stricter)."),
    ("Permissions-Policy", "Add a Permissions-Policy to disable unused browser features."),
]


def evaluate(headers: dict) -> list:
    """Return a list of (header, ok, advice). headers: any mapping; matching is case-insensitive."""
    h = {k.lower(): v for k, v in headers.items()}
    results = []
    for name, advice in CHECKS:
        key = name.lower()
        ok = key in h
        if key == "x-content-type-options":
            ok = ok and h[key].strip().lower() == "nosniff"
        results.append((name, ok, "" if ok else advice))
    csp = h.get("content-security-policy", "")
    framing_ok = "x-frame-options" in h or "frame-ancestors" in csp.lower()
    results.append(("Clickjacking protection", framing_ok,
                    "" if framing_ok else "Add 'X-Frame-Options: DENY' or CSP 'frame-ancestors'."))
    if "server" in h and any(ch.isdigit() for ch in h["server"]):
        results.append(("Server version disclosure", False, "Hide the version number in the Server header."))
    return results


def fetch_headers(url: str, timeout: float = 10.0) -> dict:
    if not url.lower().startswith(("http://", "https://")):
        raise ValueError("URL must start with http:// or https://")
    req = urllib.request.Request(url, method="GET", headers={"User-Agent": "headercheck/0.1"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:  # noqa: S310 (scheme checked above)
            return dict(resp.headers.items())
    except urllib.error.HTTPError as e:
        # 4xx/5xx responses still carry headers worth checking.
        return dict(e.headers.items())
