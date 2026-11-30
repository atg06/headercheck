import argparse
import sys

from .core import evaluate, fetch_headers


def main(argv=None) -> int:
    p = argparse.ArgumentParser(prog="headercheck", description="Check HTTP security headers. Only scan sites you own or have permission to test.")
    p.add_argument("url")
    args = p.parse_args(argv)
    try:
        headers = fetch_headers(args.url)
    except Exception as e:  # network errors, bad URL
        print(f"error: {e}", file=sys.stderr)
        return 2
    failed = 0
    for name, ok, advice in evaluate(headers):
        print(f"{'PASS' if ok else 'FAIL'}  {name}" + ("" if ok else f"  -> {advice}"))
        failed += 0 if ok else 1
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
