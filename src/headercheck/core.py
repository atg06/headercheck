from __future__ import annotations

import re
import urllib.error
import urllib.request

from . import __version__

CHECKS = [
    ("Strict-Transport-Security", "Add 'Strict-Transport-Security: max-age=31536000; includeSubDomains'."),
    ("Content-Security-Policy", "Add a Content-Security-Policy to limit where scripts and resources load from."),
    ("X-Content-Type-Options", "Add 'X-Content-Type-Options: nosniff'."),
    ("Referrer-Policy", "Add 'Referrer-Policy: strict-origin-when-cross-origin' (or stricter)."),
    ("Permissions-Policy", "Add a Permissions-Policy to disable unused browser features."),
]

REFERRER_VALUES = {
    "no-referrer", "no-referrer-when-downgrade", "origin", "origin-when-cross-origin",
    "same-origin", "strict-origin", "strict-origin-when-cross-origin", "unsafe-url",
}


def _frame_ancestors(csp: str) -> list:
    """Return the frame-ancestors source list of each policy that has the directive."""
    found = []
    for policy in csp.lower().split(","):
        for directive in policy.split(";"):
            parts = directive.split()
            if parts and parts[0] == "frame-ancestors":
                found.append(parts[1:])
                break  # browsers ignore repeats within one policy
    return found


def evaluate(headers: dict) -> list:
    """Return a list of (header, ok, advice). headers: any mapping; matching is case-insensitive."""
    h = {k.lower(): v for k, v in headers.items()}
    results = []
    for name, advice in CHECKS:
        key = name.lower()
        ok = key in h
        if key == "x-content-type-options":
            ok = ok and h[key].strip().lower() == "nosniff"
        elif key == "strict-transport-security":
            # max-age=0 tells browsers to forget HSTS, so it is not protection.
            m = re.search(r"max-age\s*=\s*\"?(\d+)", h.get(key, ""), re.I)
            ok = ok and m is not None and int(m.group(1)) > 0
        elif key == "referrer-policy":
            # Browsers apply the last recognised token; these leak full URLs cross-origin.
            tokens = [t.strip().lower() for t in h.get(key, "").split(",") if t.strip().lower() in REFERRER_VALUES]
            ok = ok and bool(tokens) and tokens[-1] not in ("unsafe-url", "no-referrer-when-downgrade")
        results.append((name, ok, "" if ok else advice))
    csp = h.get("content-security-policy", "")
    # Only DENY and SAMEORIGIN are honoured; ALLOW-FROM and others are ignored by browsers.
    xfo_ok = h.get("x-frame-options", "").strip().lower() in ("deny", "sameorigin")
    ancestors = _frame_ancestors(csp)
    if ancestors:
        # frame-ancestors overrides X-Frame-Options; a wildcard or bare scheme lets any site frame the page.
        anyone = {"*", "http:", "https:", "http://*", "https://*"}
        framing_ok = any(anyone.isdisjoint(sources) for sources in ancestors)
        advice = "Restrict CSP 'frame-ancestors' (e.g. 'none' or 'self'); it overrides X-Frame-Options."
    else:
        framing_ok = xfo_ok
        advice = "Add 'X-Frame-Options: DENY' or CSP 'frame-ancestors'."
    results.append(("Clickjacking protection", framing_ok, "" if framing_ok else advice))
    if "server" in h and any(ch.isdigit() for ch in h["server"]):
        results.append(("Server version disclosure", False, "Hide the version number in the Server header."))
    return results


def fetch_headers(url: str, timeout: float = 10.0) -> dict:
    if not url.lower().startswith(("http://", "https://")):
        raise ValueError("URL must start with http:// or https://")
    req = urllib.request.Request(url, method="GET", headers={"User-Agent": f"headercheck/{__version__}"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:  # noqa: S310 (scheme checked above)
            return dict(resp.headers.items())
    except urllib.error.HTTPError as e:
        # 4xx/5xx responses still carry headers worth checking.
        return dict(e.headers.items())
