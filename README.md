# headercheck

Check a website's HTTP security headers and get fix suggestions.

Zero dependencies, Python 3.9+.

## Install

```sh
pip install git+https://github.com/atg06/headercheck
```

Or from a clone: `git clone https://github.com/atg06/headercheck && cd headercheck && pip install .`

> **Install only from this GitHub repository.** We have no PyPI account, so `headercheck` is not on PyPI. A package with the same name there is not ours; do not use `pip install headercheck`.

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
