# cfsolve-python

Python bindings for cfsolve-auto (`distribution: cfsolve-python`, supported import: `cfsolve_auto_native`, native module: `cfsolve_auto_native._native`), powered by PyO3 and a native Rust execution engine. The legacy `import cfsolve` package is not included in the unified wheel.

Originally forked from [`chris124567/cfsolve`](https://github.com/chris124567/cfsolve) (MIT License).

## Quick Install & Usage

Requires Python `>=3.10`. Windows CPython 3.10/3.12 wheel build and isolated import are verified locally; Linux has a manylinux build/audit result but no glibc runtime proof, and macOS has no local build/run evidence.

```bash
uv add cfsolve-python
# or: pip install cfsolve-python
```

```python
import asyncio
from cfsolve_auto_native import Browser, Profile


async def main() -> None:
    browser = Browser.impersonate(Profile.SAFARI_26_IOS)
    outcome = await browser.solve("https://example.com/")
    print(outcome.kind, outcome.token or outcome.clearance)


asyncio.run(main())
```

`Profile.CHROME_149_LINUX` currently contains answers for an older reference build and fails closed with `ConfigError`. Recapture that profile with ProfileLab before using it; do not substitute Safari answers or bypass the reference digest check.

For full documentation — including architecture, API reference, `asyncio.Future` usage, `Options`, `SinkProtocol`, exception handling, and development/testing instructions — see the main repository [`README.md`](https://github.com/iqbalmh18/cfsolve-python#readme) (or [`../../README.md`](../../README.md) in this repository).
