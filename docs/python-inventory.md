# Python inventory

Run a local scan from the Ciphermend checkout. Replace the path with the repository you want to inspect.

```sh
go run ./cmd/ciphermend scan -root /path/to/checkout
```

Start with `inventory.coverage.python`, which counts in-scope `.py` and `.pyw` files, including failed parses. Check `inventory.coverage.failed` and `inventory.gaps` before interpreting an empty result. The scanner excludes `.pyi` declaration stubs and `.venv` directories.

## Reading the results

`inventory.uses` records the provider, API, recognized algorithm, enclosing function, line and UTF-8 byte column. For example, `from hashlib import sha256 as digest` followed by `digest(data)` produces a `hashlib` observation with API `sha256` and algorithm `SHA-256`. Arguments, keys and source snippets stay out of the report.

The scanner follows static imports and simple aliases and checks for shadowing. It covers selected standard library calls, PyCA cryptography, PyCryptodome, PyNaCl, bcrypt, Argon2, Passlib and JWT APIs. A missing algorithm means the scanner could not identify one safely. Treat `possible call by name` as a hint. Confirm module origins, runtime reachability and security intent separately. Dynamic imports, reflection, wrappers, method dispatch and native extensions can hide or change calls.

`inventory.contexts` tracks direct callers in the same file using opaque identifiers. The controller can reuse successful parses by path and content digest within one repository grant. It rebuilds caller relationships and reads manifests on every scan.

## Dependency declarations

The scanner reads selected exact PyPI pins from requirements files, `pyproject.toml`, `Pipfile`, `Pipfile.lock`, `poetry.lock`, `uv.lock` and `pylock.toml`. Lockfiles can include transitive packages. Review gaps for skipped declarations. Ciphermend does not install packages, follow requirement includes, evaluate environment markers or establish which dependencies are active. PyPI declarations alone cannot authorize an upgrade.

## Host requirements and limits

Install a trusted CPython 3.9 or newer that understands the repository's syntax. Ciphermend looks for `/usr/bin/python3` and `/usr/local/bin/python3`. On macOS it first checks `/opt/homebrew/bin/python3` and `/opt/homebrew/opt/python@3.13/bin/python3.13`. It ignores `PATH`, virtual environments and Python startup hooks. The embedded parser runs with `-I -S -B`, a clean environment and working directory `/`. It reads UTF-8 source over stdin without executing or importing repository code.

Files are limited to 4 MiB. The parser has five seconds per file, 30 CPU seconds per scan and a 512 MiB address space ceiling on Linux. A syntax error or exceeded parser limit counts as a coverage failure. If no interpreter starts, the scanner marks Python source coverage as failed and retains limited lexical hints. Manifest scanning works independently.
