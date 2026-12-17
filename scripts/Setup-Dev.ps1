<#
.SYNOPSIS
    Create .venv and install what the build, tests and fleet tooling need (Windows).
.EXAMPLE
    .\scripts\Setup-Dev.ps1            # build + test
    .\scripts\Setup-Dev.ps1 -Publish   # also pyvelociraptor/grpc for stack.py and respond.py
#>
param([switch]$Publish)
$ErrorActionPreference = 'Stop'
$root = Split-Path $PSScriptRoot -Parent
# Works on Windows PowerShell 5.1 (no ?: operator). Prefer the py launcher when present.
if (-not (Test-Path "$root\.venv")) {
    if (Get-Command py -ErrorAction SilentlyContinue) { & py -3 -m venv "$root\.venv" }
    else { & python -m venv "$root\.venv" }
}
$pip = "$root\.venv\Scripts\python.exe"
& $pip -m pip install --upgrade pip | Out-Null
$req = if ($Publish) { "$root\requirements-publish.txt" } else { "$root\requirements.txt" }
& $pip -m pip install -r $req
& $pip -m pytest -q "$root\tests"
Write-Host "`nReady. Use $root\.venv\Scripts\python.exe for scripts\build.py, stack.py and respond.py."
