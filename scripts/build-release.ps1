<#
.SYNOPSIS
  Builds the Windows release executable without personal paths in it.

.DESCRIPTION
  Go embeds source paths in the binary. -trimpath removes most of them, but not the
  ones of assembly files included by dependencies (C:\Users\<name>\go\pkg\mod\...).
  This script builds with a module cache outside the user folder, then scans the
  result and fails if any personal path is left.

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

$outDir = "$root\dist"
$exe = "$outDir\descord-windows-x64.exe"

$userCache = (go env GOMODCACHE).Replace('\', '/')
$proxy = go env GOPROXY
$vars = 'GOMODCACHE', 'GOCACHE', 'GOPROXY', 'GOFLAGS'
$saved = @{}
foreach ($v in $vars) { $saved[$v] = [Environment]::GetEnvironmentVariable($v) }

try {
    $env:GOMODCACHE = "$env:ProgramData\descord-gomod"
    # Separate build cache: with -trimpath Go would reuse objects that already contain the old paths.
    $env:GOCACHE = "$env:ProgramData\descord-gocache"
    # Reuse modules that are already downloaded, then fall back to the usual proxy.
    $env:GOPROXY = "file:///$userCache/cache/download,$proxy"
    $env:GOFLAGS = '-modcacherw'

    Push-Location "$root\client"
    try {
        if (-not (Test-Path node_modules)) {
            npm ci
            if ($LASTEXITCODE) { throw 'npm ci failed' }
        }
        npm run build
        if ($LASTEXITCODE) { throw 'Client build failed' }
    } finally { Pop-Location }

    Push-Location $root
    try {
        # Go links .syso files found next to main.go. The icon is kept elsewhere because
        # "wails build" adds its own copy, and two of them do not link.
        Copy-Item build\windows\icon_windows_amd64.syso .
        go build -trimpath -buildvcs=false -tags production -ldflags '-s -w -H windowsgui' -o $exe .
        if ($LASTEXITCODE) { throw 'Desktop build failed' }
    } finally {
        Remove-Item icon_windows_amd64.syso -ErrorAction SilentlyContinue
        Pop-Location
    }
} finally {
    foreach ($v in $vars) { [Environment]::SetEnvironmentVariable($v, $saved[$v]) }
}

Assert-NoPersonalPaths $exe

Write-Host ''
Write-Host "File:    $exe"
Write-Host "SHA-256: $((Get-FileHash $exe).Hash)"
