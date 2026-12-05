import argparse
import json
import sys

from . import __version__
from .core import evaluate, fetch_headers


def main(argv=None) -> int:
    p = argparse.ArgumentParser(prog="headercheck", description="Check HTTP security headers. Only scan sites you own or have permission to test.")
    p.add_argument("url")
    p.add_argument("--json", action="store_true", help="print results as JSON")
    p.add_argument("--version", action="version", version=f"headercheck {__version__}")
    args = p.parse_args(argv)
    try:
        headers = fetch_headers(args.url)
    except Exception as e:  # network errors, bad URL
        print(f"headercheck: cannot fetch {args.url}: {e}", file=sys.stderr)
        return 2
    results = evaluate(headers)
    failed = sum(1 for _, ok, _ in results if not ok)
    if args.json:
        print(json.dumps({
            "url": args.url,
            "checks": [{"check": n, "ok": ok, "advice": a} for n, ok, a in results],
            "failed": failed,
        }, indent=2))
        return 1 if failed else 0
    for name, ok, advice in results:
        print(f"{'PASS' if ok else 'FAIL'}  {name}" + ("" if ok else f"  -> {advice}"))
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
