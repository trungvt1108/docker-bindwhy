# Contributing

Use Python 3.10 or newer. From a checkout run `python -m pip install -e ".[dev]"` and the [verification commands](docs/testing.md). Describe the failing syscall, expected errno, filesystem and observed identity in a small regression test. Keep Docker state collection out of the pure engine. An expected failure needs both the verdict and the responsible path.

Run fixture code only in a disposable test environment after reviewing it. Keep secrets, private paths, full inspect responses and launch material out of changes. Follow the [security policy](SECURITY.md) for vulnerabilities. Use English for code, tests and documentation.
