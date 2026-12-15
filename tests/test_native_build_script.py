"""Cross-platform contracts for the self-contained native Windows runner.

These tests invoke PowerShell's validation and generation functions with a
controlled filesystem. They do not require Windows, MSVC, or a Cargo build;
the provisioned toolchain is exercised separately by the real Check task.
"""

from __future__ import annotations

import json
import os
from pathlib import Path
import shutil
import subprocess

import pytest


REPO_ROOT = Path(__file__).resolve().parent.parent
SCRIPT = REPO_ROOT / "scripts" / "native-windows.ps1"
POWERSHELL = shutil.which("pwsh") or shutil.which("powershell")

requires_powershell = pytest.mark.skipif(
    POWERSHELL is None, reason="PowerShell is needed to exercise runner functions"
)


def invoke(expression: str, *args: object) -> subprocess.CompletedProcess[str]:
    """Load the runner without a task and invoke one of its real functions."""
    encoded_args = json.dumps([arg if isinstance(arg, bool) else str(arg) for arg in args])
    command = (
        f". '{SCRIPT.as_posix()}' -Task Check -DefineOnly; "
        f"$nativeTestArgs = ConvertFrom-Json '{encoded_args}'; "
        "if ($nativeTestArgs -isnot [array]) { $nativeTestArgs = @($nativeTestArgs) }; "
        f"{expression}"
    )
    return subprocess.run(
        [POWERSHELL or "pwsh", "-NoProfile", "-NonInteractive", "-Command", command],
        cwd=REPO_ROOT,
        text=True,
        capture_output=True,
        check=False,
    )


def test_pyo3_binding_tests_link_libpython_while_maturin_sets_extension_mode() -> None:
    """Cargo tests must not inherit extension-module's undefined Python symbols."""
    manifest = (REPO_ROOT / "bindings" / "python" / "Cargo.toml").read_text(encoding="utf-8")
    assert 'crate-type = ["cdylib", "rlib"]' in manifest
    assert 'pyo3 = { version = "0.30.1" }' in manifest
    assert 'features = ["extension-module"]' not in manifest


def make_toolchain(root: Path) -> dict[str, Path]:
    """Create the complete portable layout, with no real compiler execution."""
    paths = {
        "cl": root / "tools/vc-14.44/Contents/VC/Tools/MSVC/14.44.35207/bin/Hostx64/x64/cl.exe",
        "link": root / "tools/vc-14.44/Contents/VC/Tools/MSVC/14.44.35207/bin/Hostx64/x64/link.exe",
        "lib": root / "tools/vc-14.44/Contents/VC/Tools/MSVC/14.44.35207/bin/Hostx64/x64/lib.exe",
        "rc": root / "tools/sdk-store-tools-full/Windows Kits/10/bin/10.0.26100.0/x64/rc.exe",
        "mt": root / "tools/sdk-store-tools-full/Windows Kits/10/bin/10.0.26100.0/x64/mt.exe",
        "libclang": root / "llvm-23.1.7/LLVM/bin/libclang.dll",
        "nasm": root / "tools/nasm-2.16.03/nasm-2.16.03/nasm.exe",
        "ninja": root / "tools/ninja/ninja.exe",
        "cmake": root / "tools/native-python/Scripts/cmake.exe",
        "cargo": root / "cargo-home/bin/cargo.exe",
        "uvx": root / "uv/bin/uvx.exe",
        "python": root / "python/python.exe",
    }
    for path in paths.values():
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(b"test fixture")
    for relative in (
        "msvc/crt/include/vector",
        "msvc/crt/include/stdlib.h",
        "msvc/crt/lib/x86_64/msvcrt.lib",
        "msvc/sdk/include/ucrt/corecrt.h",
        "msvc/sdk/include/um/windows.h",
        "msvc/sdk/include/shared/windef.h",
        "msvc/sdk/include/winrt/windows.foundation.h",
        "msvc/sdk/lib/um/x86_64/kernel32.lib",
        "msvc/sdk/lib/ucrt/x86_64/ucrt.lib",
    ):
        path = root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(b"test fixture")
    return paths


@requires_powershell
def test_storage_defaults_stay_under_toolchain_root(tmp_path: Path) -> None:
    """Inherited user storage must not redirect native build writes to C:."""
    root = tmp_path / "toolchain"
    root.mkdir()
    cargo_name = "cargo.exe" if os.name == "nt" else "cargo"
    expression = (
        "$env:CARGO_HOME = 'C:\\Users\\old\\.cargo'; "
        "$env:RUSTUP_HOME = 'C:\\Users\\old\\.rustup'; "
        "$env:UV_CACHE_DIR = 'C:\\Users\\old\\uv-cache'; "
        "$env:ZIG_GLOBAL_CACHE_DIR = 'C:\\Users\\old\\zig-cache'; "
        "$env:TEMP = 'C:\\Users\\old\\temp'; $env:TMP = $env:TEMP; "
        "$env:PATH = 'C:\\Users\\old\\.cargo\\bin;' + $env:PATH; "
        "Set-NativeStorageEnvironment @nativeTestArgs; "
        "$storage = [ordered]@{ "
        "CARGO_HOME = $env:CARGO_HOME; RUSTUP_HOME = $env:RUSTUP_HOME; "
        "UV_CACHE_DIR = $env:UV_CACHE_DIR; ZIG_GLOBAL_CACHE_DIR = $env:ZIG_GLOBAL_CACHE_DIR; "
        "TEMP = $env:TEMP; TMP = $env:TMP; CargoBin = (Get-Command cargo).Source; "
        "FirstPath = ($env:PATH -split [IO.Path]::PathSeparator)[0] }; "
        "$storage | ConvertTo-Json -Compress"
    )
    (root / "cargo-home/bin").mkdir(parents=True)
    cargo = root / "cargo-home/bin" / cargo_name
    cargo.write_bytes(b"fixture")
    if os.name != "nt":
        cargo.chmod(0o755)

    result = invoke(expression, root)

    assert result.returncode == 0, result.stderr
    storage = json.loads(result.stdout)
    expected = {
        "CARGO_HOME": root / "cargo-home",
        "RUSTUP_HOME": root / "rustup-home",
        "UV_CACHE_DIR": root / "uv-cache",
        "ZIG_GLOBAL_CACHE_DIR": root / "zig-cache",
        "TEMP": root / "temp",
        "TMP": root / "temp",
        "CargoBin": cargo,
        "FirstPath": root / "cargo-home/bin",
    }
    assert storage == {key: str(value) for key, value in expected.items()}
    assert all(path.is_dir() for key, path in expected.items() if key != "CargoBin")
    assert "C:\\Users" not in result.stdout
    assert str(Path.home()) not in result.stdout


@requires_powershell
def test_task_validation_rejects_unknown_tasks_before_discovery() -> None:
    """A typo must fail through ValidateSet, not silently select a build."""
    result = subprocess.run(
        [
            POWERSHELL or "pwsh",
            "-NoProfile",
            "-NonInteractive",
            "-File",
            str(SCRIPT),
            "-Task",
            "Buidl",
        ],
        cwd=REPO_ROOT,
        text=True,
        capture_output=True,
        check=False,
    )
    assert result.returncode != 0
    assert "ValidateSet" in result.stderr.replace("\n", "")
    assert "Buidl" in result.stderr


@requires_powershell
def test_main_root_discovery_uses_git_common_directory(tmp_path: Path) -> None:
    """An isolated worktree must use the main checkout's shared .agents directory."""
    main = tmp_path / "main checkout"
    worktree = tmp_path / "isolated worktree"
    main.mkdir()
    subprocess.run(["git", "init", str(main)], check=True, capture_output=True)
    (main / "README.md").write_text("fixture\n", encoding="utf-8")
    subprocess.run(["git", "-C", str(main), "add", "README.md"], check=True)
    subprocess.run(
        [
            "git", "-C", str(main),
            "-c", "user.name=Native Test", "-c", "user.email=native@example.invalid",
            "commit", "-m", "fixture",
        ],
        check=True,
        capture_output=True,
    )
    subprocess.run(
        ["git", "-C", str(main), "worktree", "add", "--detach", str(worktree)],
        check=True,
        capture_output=True,
    )

    result = invoke("Resolve-MainRepositoryRoot @nativeTestArgs", worktree)

    assert result.returncode == 0, result.stderr
    assert result.stdout.strip().splitlines()[-1] == str(main.resolve())


@requires_powershell
def test_validation_reports_every_missing_required_path(tmp_path: Path) -> None:
    """Missing SDK resources and tools must fail closed with actionable paths."""
    root = tmp_path / "toolchain"
    paths = make_toolchain(root)
    paths["rc"].unlink()
    paths["libclang"].unlink()
    (root / "msvc/sdk/include/um/windows.h").unlink()

    result = invoke("Resolve-NativeToolchain @nativeTestArgs", root, paths["python"])

    assert result.returncode != 0
    # Windows PowerShell wraps native stderr for display; ignore that whitespace.
    diagnostics = "".join(result.stderr.split())
    for path in (
        paths["rc"],
        paths["libclang"],
        root / "msvc/sdk/include/um/windows.h",
    ):
        assert "".join(str(path).split()) in diagnostics
    assert "required native tool paths are missing" in result.stderr


@requires_powershell
def test_toolchain_generation_is_utf8_without_bom_and_uses_sdk_tools(
    tmp_path: Path,
) -> None:
    """CMake must receive actual rc/mt paths and the working Release runtime."""
    root = tmp_path / "toolchain"
    paths = make_toolchain(root)
    destination = root / "tools" / "msvc-toolchain.cmake"

    result = invoke(
        "Set-NativeStorageEnvironment $nativeTestArgs[0]; "
        "$native = Resolve-NativeToolchain @nativeTestArgs; "
        "Write-NativeToolchainFile -Native $native",
        root,
        paths["python"],
    )

    assert result.returncode == 0, result.stderr
    raw = destination.read_bytes()
    assert not raw.startswith(b"\xef\xbb\xbf")
    content = raw.decode("utf-8")
    assert f'set(CMAKE_RC_COMPILER "{paths["rc"].as_posix()}"' in content
    assert f'set(CMAKE_MT "{paths["mt"].as_posix()}"' in content
    assert "set(CMAKE_TRY_COMPILE_CONFIGURATION Release" in content
    assert 'set(CMAKE_MSVC_RUNTIME_LIBRARY "MultiThreadedDLL"' in content


@requires_powershell
def test_real_task_dispatch_uses_the_single_locked_command_plan(tmp_path: Path) -> None:
    """Execution must consume the planned argv, not a separate hardcoded switch."""
    root = tmp_path / "toolchain"
    paths = make_toolchain(root)
    # Use a minimal resolved tool object; no compiler execution is needed for argv.
    native_json = json.dumps(
        {
            "Root": str(root),
            "Python": str(paths["python"]),
            "Cargo": str(paths["cargo"]),
            "Uvx": str(paths["uvx"]),
        }
    )
    expression = (
        f"$native = ConvertFrom-Json '{native_json}'; "
        "foreach ($task in @('Test', 'Clippy', 'Wheel')) { "
        "Invoke-NativeTask -Task $task -Native $native -DryRun }"
    )
    result = invoke(expression)

    assert result.returncode == 0, result.stderr
    commands = [json.loads(line) for line in result.stdout.splitlines()]
    assert commands == [
        {
            "FilePath": str(paths["cargo"]),
            "Arguments": ["test", "--all-features", "--locked"],
        },
        {
            "FilePath": str(paths["cargo"]),
            "Arguments": [
                "clippy", "--all-targets", "--all-features", "--locked", "--", "-D", "warnings",
            ],
        },
        {
            "FilePath": str(paths["uvx"]),
            "Arguments": [
                "maturin", "build", "--release", "--locked", "-m",
                "bindings/python/Cargo.toml", "-i", str(paths["python"]),
                "--out", str(root / "dist"),
            ],
        },
    ]


@requires_powershell
def test_exported_offline_environment_is_explicit_and_clears_inherited_state(
    tmp_path: Path,
) -> None:
    """The actual exported environment must follow the parameter, not a plan string."""
    root = tmp_path / "toolchain"
    paths = make_toolchain(root)
    native_json = json.dumps(
        {
            key: str(value)
            for key, value in {
                "Root": root,
                "Tools": root / "tools",
                "SdkBin": paths["rc"].parent,
                "MsvcBin": paths["cl"].parent,
                "LlvmBin": paths["libclang"].parent,
                "Ninja": paths["ninja"],
                "NasmDir": paths["nasm"].parent,
                "CMake": paths["cmake"],
                "Cargo": paths["cargo"],
                "VcInclude": root / "tools/vc-14.44/Contents/VC/Tools/MSVC/14.44.35207/include",
                "CrtInclude": root / "msvc/crt/include",
                "UcrtInclude": root / "msvc/sdk/include/ucrt",
                "UmInclude": root / "msvc/sdk/include/um",
                "SharedInclude": root / "msvc/sdk/include/shared",
                "WinrtInclude": root / "msvc/sdk/include/winrt",
                "CrtLib": root / "msvc/crt/lib/x86_64",
                "UmLib": root / "msvc/sdk/lib/um/x86_64",
                "UcrtLib": root / "msvc/sdk/lib/ucrt/x86_64",
                "Cl": paths["cl"],
                "Link": paths["link"],
                "Lib": paths["lib"],
                "Nasm": paths["nasm"],
                "Rc": paths["rc"],
                "Mt": paths["mt"],
                "ToolchainFile": root / "tools/msvc-toolchain.cmake",
            }.items()
        }
    )
    expression = (
        f"$native = ConvertFrom-Json '{native_json}'; "
        "$env:CARGO_NET_OFFLINE = 'inherited'; "
        "Export-NativeEnvironment -Native $native -OfflineMode $false; "
        "Write-Output ('online=' + [bool](Test-Path Env:CARGO_NET_OFFLINE)); "
        "Export-NativeEnvironment -Native $native -OfflineMode $true; "
        "Write-Output ('offline=' + $env:CARGO_NET_OFFLINE); "
        "Write-Output ('test-opt=' + $env:CARGO_PROFILE_TEST_OPT_LEVEL)"
    )
    result = invoke(expression)

    assert result.returncode == 0, result.stderr
    assert result.stdout.splitlines() == ["online=False", "offline=true", "test-opt=2"]


@requires_powershell
def test_toolchain_file_uses_resolved_sdk_tool_values(tmp_path: Path) -> None:
    """Overridden resolved rc/mt values must not be replaced by reconstructed paths."""
    root = tmp_path / "toolchain"
    paths = make_toolchain(root)
    destination = root / "tools/msvc-toolchain.cmake"
    expression = (
        "Set-NativeStorageEnvironment $nativeTestArgs[0]; "
        "$native = Resolve-NativeToolchain @nativeTestArgs; "
        "$native.Rc = 'D:\\resolved-sdk\\rc.exe'; "
        "$native.Mt = 'D:\\resolved-sdk\\mt.exe'; "
        "Write-NativeToolchainFile -Native $native"
    )
    result = invoke(expression, root, paths["python"])

    assert result.returncode == 0, result.stderr
    content = destination.read_text(encoding="utf-8")
    assert 'set(CMAKE_RC_COMPILER "D:/resolved-sdk/rc.exe"' in content
    assert 'set(CMAKE_MT "D:/resolved-sdk/mt.exe"' in content


def test_runner_does_not_configure_lld_or_response_file_wrappers() -> None:
    """A linker workaround must not replace the signed Microsoft tools."""
    content = SCRIPT.read_text(encoding="utf-8")
    forbidden = (
        "lld-link",
        "clang-cl",
        "cargo-zigbuild",
        "RUSTFLAGS",
        "link.exe @",
        "link.exe\" @",
        "response-file",
        "response file wrapper",
    )
    assert all(token not in content for token in forbidden)
