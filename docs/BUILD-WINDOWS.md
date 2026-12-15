# Native Windows Build

`scripts/native-windows.ps1` is the supported local runner for native checks,
Rust tests, Clippy, and the unified Python wheel. It uses the existing portable
MSVC/SDK toolchain directly: signed Microsoft `cl.exe`, `link.exe`, `rc.exe`,
and `mt.exe`, with no alternative linker or linker-command wrapper.

## Prerequisites

- 64-bit Windows and Windows PowerShell 5.1 or later.
- Git, with the repository checked out normally or as a Git worktree.
- Migrated Cargo and Rustup under `.agents\cargo-home` and
  `.agents\rustup-home`; `rust-toolchain.toml` selects the pinned toolchain.
  The runner prepends `.agents\cargo-home\bin` itself, so a user-profile Cargo
  installation is not required.
- `uv`/`uvx` on `PATH` for Maturin.
- CPython 3.10 or newer. The runner uses `.venv\Scripts\python.exe` when it
  exists; otherwise it uses `python` on `PATH`. Pass `-Python` to select another
  interpreter explicitly.
- The pre-provisioned portable toolchain under the **main checkout's**
  `.agents` directory. This runner does not download or install it.

The required layout and versions are:

```text
.agents/
  cargo-home/bin/{cargo,rustc,rustup}.exe
  rustup-home/                           # migrated pinned Rust toolchains
  uv-cache/                              # runner-local uv cache
  zig-cache/                             # runner-local Zig global cache
  temp/                                  # runner-local TEMP and TMP
  msvc/
    crt/include/                         # includes vector and CRT headers
    crt/lib/x86_64/msvcrt.lib
    sdk/include/{ucrt,um,shared,winrt}/
    sdk/lib/{ucrt,um}/x86_64/
  llvm-23.1.7/LLVM/bin/libclang.dll
  tools/
    vc-14.44/Contents/VC/Tools/MSVC/14.44.35207/
      bin/Hostx64/x64/{cl,link,lib}.exe
    sdk-store-tools-full/Windows Kits/10/bin/10.0.26100.0/x64/{rc,mt}.exe
    nasm-2.16.03/nasm-2.16.03/nasm.exe
    ninja/ninja.exe
    native-python/Scripts/cmake.exe
```

The compiler, linker, resource compiler, and manifest tool must have valid
Microsoft Authenticode signatures. `Check` validates all required files and
signatures before generating configuration or starting a build. A failure
prints the missing paths; it does not fall back to another compiler or SDK.

## Repository and toolchain discovery

Run these commands from the repository root in PowerShell. The runner resolves
`git rev-parse --path-format=absolute --git-common-dir`, so an isolated
worktree uses the main checkout's `.agents` toolchain rather than looking for a
nested worktree-local copy.

To use a toolchain elsewhere, pass the directory that directly contains
`msvc`, `tools`, and `llvm-23.1.7`:

```powershell
& .\scripts\native-windows.ps1 -Task Check -ToolchainRoot 'D:\toolchains\cfsolve\.agents'
```

To select a particular wheel interpreter:

```powershell
& .\scripts\native-windows.ps1 -Task Wheel -Python 'C:\Python312\python.exe'
```

## Commands

Validate and print non-secret tool paths without compiling:

```powershell
& .\scripts\native-windows.ps1 -Task Check
```

Run the locked, all-features Cargo tests:

```powershell
& .\scripts\native-windows.ps1 -Task Test
```

Run the same Clippy command as CI:

```powershell
& .\scripts\native-windows.ps1 -Task Clippy
```

Build the unified `cfsolve-python` wheel into the main checkout's
`.agents\dist`:

```powershell
& .\scripts\native-windows.ps1 -Task Wheel
```

Build using only the existing Cargo cache:

```powershell
& .\scripts\native-windows.ps1 -Task Wheel -Offline
```

`-Offline` is opt-in for every task. Without it the runner removes an inherited
`CARGO_NET_OFFLINE` setting. With it, the runner sets
`CARGO_NET_OFFLINE=true`; missing crates then fail rather than being downloaded.
Cargo commands always retain `--locked`.

## Storage location guarantee

Before discovering Cargo or starting any build, the runner sets process-local
`CARGO_HOME`, `RUSTUP_HOME`, `UV_CACHE_DIR`, `ZIG_GLOBAL_CACHE_DIR`, `TEMP`,
and `TMP` to the corresponding directories under the resolved toolchain root.
It also prepends `<root>\cargo-home\bin` to `PATH`. With the normal discovery
layout, future runner cache, temporary, and build writes therefore stay under
the main checkout's `.agents` directory, not `C:\Users` or `%USERPROFILE%`.
An explicit `-ToolchainRoot` moves these storage locations with that root.
Missing cache/temp directories are created only beneath that root.

These settings affect only the runner process and its children; the script does
not write persistent user or machine environment variables. The pre-existing
shared uv cache is not claimed to have been migrated or deleted; new runner
uv-cache writes use `.agents\uv-cache`.

## Exported build environment

The runner exports the provisioned MSVC and SDK `INCLUDE`/`LIB` paths, the
signed compiler/linker/librarian, actual Windows SDK `rc.exe` and `mt.exe`,
`LIBCLANG_PATH`, NASM, Ninja, and CMake. It writes
`.agents/tools/msvc-toolchain.cmake` as UTF-8 without a BOM, containing the
actual SDK resource tools, `CMAKE_TRY_COMPILE_CONFIGURATION=Release`, and
`CMAKE_MSVC_RUNTIME_LIBRARY=MultiThreadedDLL`.

Tests use `CARGO_PROFILE_TEST_OPT_LEVEL=2`, no test debug information, and the
release MSVC runtime (`/MD`), because this portable toolchain does not include
the Visual Studio Debug CRT. Cargo artifacts go to `.agents/target-msvc`.
Environment changes apply only to the runner process and its children.

## Verification scope

A successful runner build establishes native compilation and packaging only.
It does not by itself establish a successful Cloudflare solve. See `docs/STATUS.md`
for the separately verified official Turnstile success, real clearance results,
and remaining stability/platform limitations.
