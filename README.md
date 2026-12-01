# headercheck

Check a website's HTTP security headers and get fix suggestions.

Zero dependencies, Python 3.9+.

## Install

```
pip install .
```

## Usage

```
headercheck https://example.com
```

Prints PASS/FAIL per header with a fix suggestion. Exit code 1 if any check fails, 2 on network errors. Error responses (4xx/5xx) are still checked. Only scan sites you own or have permission to test.

## Development

```
python -m unittest discover -s tests
```

Pull requests are welcome.

## License

MIT
