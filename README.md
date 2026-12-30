# headercheck

Check a website's HTTP security headers and get fix suggestions.

Zero dependencies, Python 3.10+.

## Install

```sh
pip install git+https://github.com/atg06/headercheck
```

Or from a clone: `git clone https://github.com/atg06/headercheck && cd headercheck && pip install .`

> **Install only from this GitHub repository.** We have no PyPI account, so `headercheck` is not on PyPI. A package with the same name there is not ours; do not use `pip install headercheck`.

## Usage

```
headercheck https://example.com
headercheck --json https://example.com   # machine-readable result
```

Example output:

```
PASS  Strict-Transport-Security
PASS  Content-Security-Policy
PASS  X-Content-Type-Options
PASS  Referrer-Policy
FAIL  Permissions-Policy  -> Add a Permissions-Policy to disable unused browser features.
PASS  Clickjacking protection
```

Checks: Strict-Transport-Security (with `max-age` above 0), Content-Security-Policy, X-Content-Type-Options (`nosniff`), Referrer-Policy (fails on `unsafe-url`, `no-referrer-when-downgrade` or no recognised value), Permissions-Policy, clickjacking protection (X-Frame-Options or CSP `frame-ancestors`; `frame-ancestors` takes precedence and fails if it allows `*`, `http:` or `https:`) and a version number in the Server header.

Prints PASS/FAIL per header with a fix suggestion. Exit code 1 if any check fails, 2 on network errors. Error responses (4xx/5xx) are still checked. Only scan sites you own or have permission to test.

## Development

```
python -m unittest discover -s tests
```

Pull requests are welcome.

## License

Apache-2.0

Previously released under MIT; since 2026-12-17 licensed under Apache-2.0.
