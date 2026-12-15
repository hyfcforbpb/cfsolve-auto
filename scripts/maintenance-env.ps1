# Process-local maintenance storage. Never writes user/machine environment variables.
$common = (& git -C $PSScriptRoot rev-parse --path-format=absolute --git-common-dir | Select-Object -Last 1).Trim()
$root = [IO.Path]::GetFullPath((Join-Path (Split-Path $common -Parent) '.agents'))
$vars = @{
  CARGO_HOME='cargo-home'; RUSTUP_HOME='rustup-home'; UV_CACHE_DIR='uv-cache';
  PIP_CACHE_DIR='pip-cache'; ZIG_GLOBAL_CACHE_DIR='zig-cache';
  PLAYWRIGHT_BROWSERS_PATH='playwright-browsers'; PLAYWRIGHT_TMPDIR='temp';
  TEMP='temp'; TMP='temp'; CARGO_TARGET_DIR='target-msvc'
}
foreach ($entry in $vars.GetEnumerator()) {
  $path = Join-Path $root $entry.Value
  [IO.Directory]::CreateDirectory($path) | Out-Null
  Set-Item "Env:$($entry.Key)" $path
}
Write-Output "Maintenance storage: $root"
