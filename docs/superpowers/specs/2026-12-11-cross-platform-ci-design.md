# Cross-Platform CI and Release Design

## Intent

Make the existing GitHub workflows build native wheels for Linux, Windows, and macOS across Python 3.10–3.13, and make CI install its declared test dependencies on real Python 3.10 instead of relying on a polluted local environment.

## Selected Approach

Use a native GitHub Actions matrix with the already pinned Maturin action. Linux retains the manylinux container path and `python<version>` interpreter names. Windows/macOS use `actions/setup-python` and its absolute `python-path` output. Each operating system installs its own native build prerequisites. The CI Python job uses the same setup action and `uv run --extra dev` so pytest, pytest-asyncio, and jsonschema are present on fresh runners.

Alternatives considered: cibuildwheel would introduce a second build framework and new supply-chain dependencies; keeping Linux-only release would fail the cross-platform requirement. The selected approach makes the smallest change to existing pinned workflows.

## Constraints

- Every Action remains pinned to a verified full commit SHA.
- Linux, Windows, and macOS produce uniquely named wheel artifacts for Python 3.10, 3.11, 3.12, and 3.13.
- Linux uses manylinux_2_28; host builds use the setup-python absolute interpreter.
- No GitHub execution or native wheel success is claimed until the workflows actually run.
- Production remains native-only and gains no browser dependency.

## Verification

Offline tests assert the OS/Python matrices, per-OS interpreter selection and prerequisites, artifact uniqueness, test dependency installation, and full Action SHA pinning. `uv run pytest -v` and `uv lock --check` verify the local tree. GitHub execution remains NOT_RUN.
