<#
.SYNOPSIS
  Builds the Windows release executable without personal paths in it.

.DESCRIPTION
  Compilers embed source paths such as C:\Users\<name>\.cargo\... in the binary.
  This script strips them, then scans the result and fails if any are left.

.EXAMPLE
  .\scripts\build-release.ps1

.EXAMPLE
  .\scripts\build-release.ps1 -Check path\to\file.exe
  Only scans an existing executable.
#>
param([string]$Check)

$ErrorActionPreference = 'Stop'
$root = Split-Path $PSScriptRoot -Parent
$userDir = $env:USERPROFILE.TrimEnd('\')

function Assert-NoPersonalPaths([string]$Path) {
    $bytes = [IO.File]::ReadAllBytes((Resolve-Path -LiteralPath $Path).ProviderPath)
    # Dropping NUL bytes also exposes UTF-16 strings.
    $text = [Text.Encoding]::GetEncoding(28591).GetString($bytes).Replace("`0", '')
    $name = [regex]::Escape((Split-Path $userDir -Leaf))
    $found = [regex]::Matches($text, "(?i)users[\\/]+$name(?![a-z0-9])")
    if ($found.Count -gt 0) {
        throw "$($found.Count) personal paths found in $Path. Do not publish it."
    }
    Write-Host "No personal paths in $Path"
}

if ($Check) {
    Assert-NoPersonalPaths $Check
    return
}

$version = (Get-Content "$root\src-tauri\tauri.conf.json" -Raw | ConvertFrom-Json).version
$targetDir = "$root\src-tauri\target\dist"
$exe = "$targetDir\descord-v$version-windows-x64.exe"

$vars = 'CARGO_ENCODED_RUSTFLAGS', 'CFLAGS', 'AWS_LC_SYS_CFLAGS'
$saved = @{}
foreach ($v in $vars) { $saved[$v] = [Environment]::GetEnvironmentVariable($v) }

try {
    # Rust code. Later flags win, so the repository gets its own label.
    $env:CARGO_ENCODED_RUSTFLAGS = @(
        "--remap-path-prefix=$userDir=home"
        "--remap-path-prefix=$root=descord"
    ) -join [char]0x1f
    # C code in dependencies (MSVC only).
    $env:CFLAGS = "/d1trimfile:$userDir\"
    $env:AWS_LC_SYS_CFLAGS = $env:CFLAGS

    Push-Location "$root\client"
    try {
        if (-not (Test-Path node_modules)) {
            npm ci
            if ($LASTEXITCODE) { throw 'npm ci failed' }
        }
        npm run build
        if ($LASTEXITCODE) { throw 'Client build failed' }
    } finally { Pop-Location }

    Push-Location "$root\src-tauri"
    try {
        # custom-protocol embeds the client instead of loading it from the dev server.
        cargo build --release --locked --features tauri/custom-protocol --target-dir $targetDir
        if ($LASTEXITCODE) { throw 'Desktop build failed' }
    } finally { Pop-Location }
} finally {
    foreach ($v in $vars) { [Environment]::SetEnvironmentVariable($v, $saved[$v]) }
}

$built = "$targetDir\release\descord-desktop.exe"
Assert-NoPersonalPaths $built
Copy-Item $built $exe -Force

Write-Host ''
Write-Host "File:    $exe"
Write-Host "SHA-256: $((Get-FileHash $exe).Hash)"
