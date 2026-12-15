#Requires -Version 5.1
<#
.SYNOPSIS
    Bootstrap the cfsolve-auto native build toolchain on Windows.

.DESCRIPTION
    Checks for required prerequisites (Rust, Python, uv) and installs only
    those that are missing.  Does NOT alter global Git configuration.

.PARAMETER SkipRust
    Skip Rust toolchain installation check.

.PARAMETER SkipPython
    Skip Python/uv installation check.

.EXAMPLE
    .\scripts\bootstrap-windows.ps1
    .\scripts\bootstrap-windows.ps1 -SkipRust
#>
param(
    [switch]$SkipRust,
    [switch]$SkipPython
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

function Test-Command {
    param([string]$Name)
    $cmd = Get-Command $Name -ErrorAction SilentlyContinue
    return ($null -ne $cmd)
}

function Install-Rust {
    Write-Host "Checking Rust toolchain..." -ForegroundColor Cyan

    if (Test-Command "rustup") {
        $version = rustup --version 2>&1
        Write-Host "  rustup found: $version" -ForegroundColor Green
    } else {
        Write-Host "  rustup not found. Installing via rustup-init..." -ForegroundColor Yellow
        $rustupInit = Join-Path $env:TEMP "rustup-init.exe"
        Invoke-WebRequest -Uri "https://win.rustup.rs/x86_64" -OutFile $rustupInit -UseBasicParsing
        & $rustupInit -y --default-toolchain stable
        Remove-Item $rustupInit -Force -ErrorAction SilentlyContinue

        # Refresh PATH for current session.
        $env:PATH = "$env:USERPROFILE\.cargo\bin;$env:PATH"
        Write-Host "  Rust installed successfully." -ForegroundColor Green
    }

    # Ensure the pinned toolchain from rust-toolchain.toml is installed.
    $toolchainFile = Join-Path (Join-Path $PSScriptRoot "..") "rust-toolchain.toml"
    if (Test-Path $toolchainFile) {
        Write-Host "  Installing pinned toolchain from rust-toolchain.toml..." -ForegroundColor Cyan
        rustup toolchain install 2>&1 | Out-Null
        rustup default 2>&1 | Out-Null
    }

    # Verify cargo is available.
    if (Test-Command "cargo") {
        $cargoVersion = cargo --version 2>&1
        Write-Host "  cargo: $cargoVersion" -ForegroundColor Green
    } else {
        Write-Warning "  cargo not found after Rust installation."
    }
}

function Install-Python {
    Write-Host "Checking Python and uv..." -ForegroundColor Cyan

    if (Test-Command "python") {
        $pyVersion = python --version 2>&1
        Write-Host "  Python found: $pyVersion" -ForegroundColor Green
    } else {
        Write-Warning "  Python not found. Please install Python 3.10+ from https://www.python.org/"
        return
    }

    if (Test-Command "uv") {
        $uvVersion = uv --version 2>&1
        Write-Host "  uv found: $uvVersion" -ForegroundColor Green
    } else {
        Write-Host "  uv not found. Installing..." -ForegroundColor Yellow
        pip install uv 2>&1 | Out-Null
        if (Test-Command "uv") {
            Write-Host "  uv installed successfully." -ForegroundColor Green
        } else {
            Write-Warning "  uv installation may have failed. Install manually: pip install uv"
        }
    }
}

function Install-Maturin {
    Write-Host "Checking maturin..." -ForegroundColor Cyan

    if (Test-Command "maturin") {
        $matVersion = maturin --version 2>&1
        Write-Host "  maturin found: $matVersion" -ForegroundColor Green
    } else {
        # Prefer user-local uv tool installation; fall back to pip --user.
        if (Test-Command "uv") {
            Write-Host "  maturin not found. Installing via uv tool..." -ForegroundColor Yellow
            uv tool install maturin 2>&1 | Out-Null
        } else {
            Write-Host "  maturin not found. Installing via pip --user..." -ForegroundColor Yellow
            pip install --user maturin 2>&1 | Out-Null
        }
        if (Test-Command "maturin") {
            Write-Host "  maturin installed successfully." -ForegroundColor Green
        } else {
            Write-Warning "  maturin installation may have failed. Install manually: uv tool install maturin"
        }
    }
}

# --- Main ---
Write-Host "=== cfsolve-auto Windows bootstrap ===" -ForegroundColor White
Write-Host ""

if (-not $SkipRust) {
    Install-Rust
    Write-Host ""
}

if (-not $SkipPython) {
    Install-Python
    Write-Host ""
}

Install-Maturin
Write-Host ""

Write-Host "=== Bootstrap complete ===" -ForegroundColor Green
Write-Host "Next steps:"
Write-Host "  uv run pytest -v                          # Run offline tests"
Write-Host "  cargo test --all-features --locked         # Run Rust tests"
Write-Host "  uvx maturin build --release -m bindings/python/Cargo.toml  # Build native extension"
