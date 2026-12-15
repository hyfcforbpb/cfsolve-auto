#Requires -Version 5.1
<#
.SYNOPSIS
    Validate and use the repository's portable native Windows toolchain.
.DESCRIPTION
    Resolves the main checkout through Git's common directory, validates every
    required tool and SDK resource, then runs one explicit native build task.
    The provisioned toolchain is not downloaded or modified by this script.
.PARAMETER ToolchainRoot
    Override the main checkout's .agents directory (the directory containing
    msvc, tools, and llvm-23.1.7).
.PARAMETER Python
    CPython 3.10+ interpreter used by Maturin. Defaults to the current venv,
    then python on PATH.
.PARAMETER Offline
    Explicitly set CARGO_NET_OFFLINE=true. Requires an already populated Cargo
    cache; offline mode does not install or update missing crates.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [ValidateSet('Check', 'Test', 'Clippy', 'Wheel')]
    [string]$Task,
    [string]$ToolchainRoot,
    [string]$Python,
    [switch]$Offline,
    # Allows cross-platform contract tests to invoke functions without building.
    [Parameter(DontShow = $true)]
    [switch]$DefineOnly
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Resolve-MainRepositoryRoot {
    param([Parameter(Mandatory = $true)][string]$StartPath)

    $start = (Resolve-Path -LiteralPath $StartPath).Path
    $common = & git -C $start rev-parse --path-format=absolute --git-common-dir
    if ($LASTEXITCODE -ne 0 -or -not $common) {
        throw "Cannot resolve the Git common directory from '$start'."
    }
    $commonPath = [System.IO.Path]::GetFullPath(($common | Select-Object -Last 1).Trim())
    if ([System.IO.Path]::GetFileName($commonPath) -ne '.git') {
        throw "Expected a main .git common directory, got '$commonPath'."
    }
    return [System.IO.Path]::GetDirectoryName($commonPath)
}

function Set-NativeStorageEnvironment {
    param([Parameter(Mandatory = $true)][string]$Root)

    $rootPath = [System.IO.Path]::GetFullPath($Root)
    $storage = [ordered]@{
        CARGO_HOME = Join-Path $rootPath 'cargo-home'
        RUSTUP_HOME = Join-Path $rootPath 'rustup-home'
        UV_CACHE_DIR = Join-Path $rootPath 'uv-cache'
        ZIG_GLOBAL_CACHE_DIR = Join-Path $rootPath 'zig-cache'
        TEMP = Join-Path $rootPath 'temp'
        TMP = Join-Path $rootPath 'temp'
        PLAYWRIGHT_BROWSERS_PATH = Join-Path $rootPath 'playwright-browsers'
        PLAYWRIGHT_TMPDIR = Join-Path $rootPath 'temp'
        PIP_CACHE_DIR = Join-Path $rootPath 'pip-cache'
    }
    foreach ($entry in $storage.GetEnumerator()) {
        # Process environment only: never persist user/machine variables.
        [System.IO.Directory]::CreateDirectory($entry.Value) | Out-Null
        Set-Item -Path "Env:$($entry.Key)" -Value $entry.Value
    }
    $cargoBin = Join-Path $storage.CARGO_HOME 'bin'
    $env:PATH = $cargoBin + [System.IO.Path]::PathSeparator + $env:PATH
}

function Resolve-NativeToolchain {
    param(
        [Parameter(Mandatory = $true)][string]$Root,
        [Parameter(Mandatory = $true)][string]$PythonPath
    )

    $rootPath = [System.IO.Path]::GetFullPath($Root)
    $tools = Join-Path $rootPath 'tools'
    $vc = Join-Path $tools 'vc-14.44\Contents\VC\Tools\MSVC\14.44.35207'
    $msvcBin = Join-Path $vc 'bin\Hostx64\x64'
    $sdkBin = Join-Path $tools 'sdk-store-tools-full\Windows Kits\10\bin\10.0.26100.0\x64'
    $llvmBin = Join-Path $rootPath 'llvm-23.1.7\LLVM\bin'
    $nasmDir = Join-Path $tools 'nasm-2.16.03\nasm-2.16.03'
    $nativeScripts = Join-Path $tools 'native-python\Scripts'

    $paths = [ordered]@{
        Root = $rootPath
        Tools = $tools
        VC = $vc
        MsvcBin = $msvcBin
        SdkBin = $sdkBin
        LlvmBin = $llvmBin
        NasmDir = $nasmDir
        Cl = Join-Path $msvcBin 'cl.exe'
        Link = Join-Path $msvcBin 'link.exe'
        Lib = Join-Path $msvcBin 'lib.exe'
        Rc = Join-Path $sdkBin 'rc.exe'
        Mt = Join-Path $sdkBin 'mt.exe'
        LibClang = Join-Path $llvmBin 'libclang.dll'
        Nasm = Join-Path $nasmDir 'nasm.exe'
        Ninja = Join-Path $tools 'ninja\ninja.exe'
        CMake = Join-Path $nativeScripts 'cmake.exe'
        Python = [System.IO.Path]::GetFullPath($PythonPath)
        VcInclude = Join-Path $vc 'include'
        CrtInclude = Join-Path $rootPath 'msvc\crt\include'
        UcrtInclude = Join-Path $rootPath 'msvc\sdk\include\ucrt'
        UmInclude = Join-Path $rootPath 'msvc\sdk\include\um'
        SharedInclude = Join-Path $rootPath 'msvc\sdk\include\shared'
        WinrtInclude = Join-Path $rootPath 'msvc\sdk\include\winrt'
        CrtLib = Join-Path $rootPath 'msvc\crt\lib\x86_64'
        UmLib = Join-Path $rootPath 'msvc\sdk\lib\um\x86_64'
        UcrtLib = Join-Path $rootPath 'msvc\sdk\lib\ucrt\x86_64'
        ToolchainFile = Join-Path $tools 'msvc-toolchain.cmake'
    }

    $required = [ordered]@{
        'Microsoft C compiler' = $paths.Cl
        'Microsoft linker' = $paths.Link
        'Microsoft librarian' = $paths.Lib
        'Windows SDK resource compiler' = $paths.Rc
        'Windows SDK manifest tool' = $paths.Mt
        'libclang' = $paths.LibClang
        'NASM' = $paths.Nasm
        'Ninja' = $paths.Ninja
        'CMake' = $paths.CMake
        'Python' = $paths.Python
        'MSVC vector header' = Join-Path $paths.CrtInclude 'vector'
        'MSVC CRT library' = Join-Path $paths.CrtLib 'msvcrt.lib'
        'UCRT header' = Join-Path $paths.UcrtInclude 'corecrt.h'
        'Windows SDK header' = Join-Path $paths.UmInclude 'windows.h'
        'Windows SDK shared header' = Join-Path $paths.SharedInclude 'windef.h'
        'Windows Runtime header' = Join-Path $paths.WinrtInclude 'windows.foundation.h'
        'Windows SDK library' = Join-Path $paths.UmLib 'kernel32.lib'
        'UCRT library' = Join-Path $paths.UcrtLib 'ucrt.lib'
    }
    $missing = @()
    foreach ($entry in $required.GetEnumerator()) {
        if (-not (Test-Path -LiteralPath $entry.Value -PathType Leaf)) {
            $missing += "$($entry.Key): $($entry.Value)"
        }
    }
    if ($missing.Count -gt 0) {
        $details = $missing -join [Environment]::NewLine
        throw "The required native tool paths are missing under '$rootPath':`n$details`nPass -ToolchainRoot with the main repository .agents directory."
    }

    $cargo = Get-Command cargo -CommandType Application -ErrorAction SilentlyContinue
    $uvx = Get-Command uvx -CommandType Application -ErrorAction SilentlyContinue
    $externalMissing = @()
    if ($null -eq $cargo) { $externalMissing += 'Cargo: cargo.exe not found on PATH (install the pinned Rust toolchain)' }
    if ($null -eq $uvx) { $externalMissing += 'Maturin launcher: uvx.exe not found on PATH (install uv)' }
    if ($externalMissing.Count -gt 0) {
        throw "The required native tool paths are missing:`n$($externalMissing -join [Environment]::NewLine)"
    }
    $paths.Cargo = $cargo.Source
    $paths.Uvx = $uvx.Source
    return [pscustomobject]$paths
}

function Write-NativeToolchainFile {
    param([Parameter(Mandatory = $true)]$Native)
    $content = @(
        "set(CMAKE_RC_COMPILER `"$($Native.Rc.Replace('\', '/'))`" CACHE FILEPATH `"`" FORCE)",
        "set(CMAKE_MT `"$($Native.Mt.Replace('\', '/'))`" CACHE FILEPATH `"`" FORCE)",
        'set(CMAKE_TRY_COMPILE_CONFIGURATION Release CACHE STRING "" FORCE)',
        'set(CMAKE_MSVC_RUNTIME_LIBRARY "MultiThreadedDLL" CACHE STRING "" FORCE)'
    ) -join "`n"
    $parent = [System.IO.Path]::GetDirectoryName([System.IO.Path]::GetFullPath($Native.ToolchainFile))
    [System.IO.Directory]::CreateDirectory($parent) | Out-Null
    # .NET's explicit UTF8Encoding($false) is identical on PowerShell 5.1/7+.
    [System.IO.File]::WriteAllText($Native.ToolchainFile, "$content`n", [System.Text.UTF8Encoding]::new($false))
}

function Get-NativeCommandPlan {
    param(
        [Parameter(Mandatory = $true)]
        [ValidateSet('Test', 'Clippy', 'Wheel')]
        [string]$Task,
        [Parameter(Mandatory = $true)]$Native
    )
    switch ($Task) {
        'Test' {
            return [pscustomobject]@{
                FilePath = $Native.Cargo
                Arguments = @('test', '--all-features', '--locked')
            }
        }
        'Clippy' {
            return [pscustomobject]@{
                FilePath = $Native.Cargo
                Arguments = @('clippy', '--all-targets', '--all-features', '--locked', '--', '-D', 'warnings')
            }
        }
        'Wheel' {
            return [pscustomobject]@{
                FilePath = $Native.Uvx
                Arguments = @(
                    'maturin', 'build', '--release', '--locked',
                    '-m', 'bindings/python/Cargo.toml', '-i', $Native.Python,
                    '--out', (Join-Path $Native.Root 'dist')
                )
            }
        }
    }
}

function Export-NativeEnvironment {
    param(
        [Parameter(Mandatory = $true)]$Native,
        [Parameter(Mandatory = $true)][bool]$OfflineMode
    )
    $env:PATH = @(
        $Native.SdkBin, $Native.MsvcBin, $Native.LlvmBin,
        (Split-Path -Parent $Native.Ninja), $Native.NasmDir,
        (Split-Path -Parent $Native.CMake), $Native.Tools,
        (Split-Path -Parent $Native.Cargo), $env:PATH
    ) -join ';'
    $env:INCLUDE = @(
        $Native.VcInclude, $Native.CrtInclude, $Native.UcrtInclude,
        $Native.UmInclude, $Native.SharedInclude, $Native.WinrtInclude
    ) -join ';'
    $env:LIB = @($Native.CrtLib, $Native.UmLib, $Native.UcrtLib) -join ';'
    $env:LIBCLANG_PATH = $Native.LlvmBin
    $env:CC = $Native.Cl
    $env:CXX = $Native.Cl
    $env:AR = $Native.Lib
    $env:ASM_NASM = $Native.Nasm
    $env:CMAKE_ASM_NASM_COMPILER = $Native.Nasm
    $env:CMAKE = $Native.CMake
    $env:CMAKE_GENERATOR = 'Ninja'
    $env:CMAKE_TOOLCHAIN_FILE = $Native.ToolchainFile
    $env:CMAKE_C_COMPILER = $Native.Cl
    $env:CMAKE_CXX_COMPILER = $Native.Cl
    $env:CMAKE_AR = $Native.Lib
    $env:CMAKE_RC_COMPILER = $Native.Rc
    $env:CMAKE_MT = $Native.Mt
    $env:CMAKE_LINKER = $Native.Link
    $env:CARGO_TARGET_X86_64_PC_WINDOWS_MSVC_LINKER = $Native.Link
    $env:CARGO_PROFILE_TEST_OPT_LEVEL = '2'
    $env:CARGO_PROFILE_TEST_DEBUG = '0'
    $env:CARGO_TARGET_DIR = Join-Path $Native.Root 'target-msvc'
    # The portable CRT has the release runtime, not the Visual Studio Debug CRT.
    $env:CFLAGS = '/MD'
    $env:CXXFLAGS = '/MD'
    Remove-Item Env:LDFLAGS -ErrorAction SilentlyContinue
    Remove-Item Env:CARGO_NET_OFFLINE -ErrorAction SilentlyContinue
    if ($OfflineMode) { $env:CARGO_NET_OFFLINE = 'true' }
}

function Assert-MicrosoftSignatures {
    param([Parameter(Mandatory = $true)]$Native)
    foreach ($path in @($Native.Cl, $Native.Link, $Native.Rc, $Native.Mt)) {
        $signature = Get-AuthenticodeSignature -LiteralPath $path
        if ($signature.Status -ne 'Valid' -or $null -eq $signature.SignerCertificate -or
            $signature.SignerCertificate.Subject -notmatch 'Microsoft') {
            throw "Expected a valid Microsoft signature for '$path', got '$($signature.Status)'."
        }
    }
}

function Invoke-NativeCommand {
    param(
        [Parameter(Mandatory = $true)][string]$FilePath,
        [Parameter(Mandatory = $true)][string[]]$Arguments
    )
    # Native tools write ordinary progress to stderr. PS 5.1 must not turn
    # those records into terminating errors; the process exit code is authoritative.
    $previousErrorPreference = $ErrorActionPreference
    try {
        $ErrorActionPreference = 'Continue'
        & $FilePath @Arguments
        $nativeExitCode = $LASTEXITCODE
    } finally {
        $ErrorActionPreference = $previousErrorPreference
    }
    if ($nativeExitCode -ne 0) {
        throw "Native command failed with exit code ${nativeExitCode}: $FilePath $($Arguments -join ' ')"
    }
}

function Invoke-NativeTask {
    param(
        [Parameter(Mandatory = $true)]
        [ValidateSet('Test', 'Clippy', 'Wheel')]
        [string]$Task,
        [Parameter(Mandatory = $true)]$Native,
        [switch]$DryRun
    )
    $command = Get-NativeCommandPlan -Task $Task -Native $Native
    if ($DryRun) {
        # Structured argv is the execution contract, not a display-only string.
        [pscustomobject]@{
            FilePath = $command.FilePath
            Arguments = @($command.Arguments)
        } | ConvertTo-Json -Compress
        return
    }
    if ($Task -eq 'Wheel') {
        [System.IO.Directory]::CreateDirectory((Join-Path $Native.Root 'dist')) | Out-Null
    }
    Invoke-NativeCommand -FilePath $command.FilePath -Arguments $command.Arguments
}

if ($DefineOnly) { return }

$repository = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '..')).Path
$mainRoot = Resolve-MainRepositoryRoot $repository
if (-not $ToolchainRoot) { $ToolchainRoot = Join-Path $mainRoot '.agents' }
# Redirect storage before Cargo/Rustup discovery or any native build process.
Set-NativeStorageEnvironment -Root $ToolchainRoot
if (-not $Python) {
    $venvPython = Join-Path $repository '.venv\Scripts\python.exe'
    if (Test-Path -LiteralPath $venvPython -PathType Leaf) {
        $Python = $venvPython
    } else {
        $pythonCommand = Get-Command python -CommandType Application -ErrorAction SilentlyContinue
        if ($null -eq $pythonCommand) { throw 'Python was not found; pass -Python with a CPython 3.10+ executable.' }
        $Python = $pythonCommand.Source
    }
}

# All discovery, file validation, and signature checks precede generation/builds.
$native = Resolve-NativeToolchain -Root $ToolchainRoot -PythonPath $Python
Assert-MicrosoftSignatures $native
Write-NativeToolchainFile -Native $native
Export-NativeEnvironment -Native $native -OfflineMode $Offline.IsPresent

Write-Host "Main repository: $mainRoot"
Write-Host "Toolchain root: $($native.Root)"
foreach ($name in @('Cl', 'Link', 'Lib', 'Rc', 'Mt', 'LibClang', 'Nasm', 'Ninja', 'CMake', 'Cargo', 'Uvx', 'Python', 'ToolchainFile')) {
    Write-Host ("{0}: {1}" -f $name, $native.$name)
}
Write-Host "Offline: $($Offline.IsPresent)"

Push-Location $repository
try {
    switch ($Task) {
        'Check' { Write-Host 'Native toolchain Check passed.' }
        'Test' {
            Invoke-NativeTask -Task Test -Native $native
            & $native.Cargo test --manifest-path bindings/python/Cargo.toml --lib --locked
            if ($LASTEXITCODE -ne 0) { throw "Python binding Cargo tests failed with exit code $LASTEXITCODE" }
        }
        'Clippy' {
            Invoke-NativeTask -Task Clippy -Native $native
            & $native.Cargo clippy --manifest-path bindings/python/Cargo.toml --lib --locked -- -D warnings
            if ($LASTEXITCODE -ne 0) { throw "Python binding Clippy failed with exit code $LASTEXITCODE" }
        }
        'Wheel' { Invoke-NativeTask -Task Wheel -Native $native }
    }
} finally {
    Pop-Location
}
