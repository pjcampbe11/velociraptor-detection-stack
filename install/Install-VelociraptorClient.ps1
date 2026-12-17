<#
.SYNOPSIS
    Enroll one Windows endpoint into a Velociraptor server (cloud or on-prem).

.DESCRIPTION
    Copies the Velociraptor binary and the server's client.config.yaml into
    C:\Program Files\Velociraptor and installs the "Velociraptor" service.
    Push it with your usual tooling (Intune, GPO startup script, SCCM, PSRemoting):
    it is idempotent and takes no input.

    Labels (used to target hunts) are set on the server after the client enrolls:
        python scripts/stack.py --api api.config.yaml label --hostname-regex "^WEB" --add prod-web

.EXAMPLE
    .\Install-VelociraptorClient.ps1 -Exe .\velociraptor-v0.77.4-windows-amd64.exe -Config .\client.config.yaml
.EXAMPLE
    Invoke-Command -ComputerName (Get-Content hosts.txt) -FilePath .\Install-VelociraptorClient.ps1 `
        -ArgumentList '\\share\velo\velociraptor.exe', '\\share\velo\client.config.yaml'
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)] [string]$Exe,
    [Parameter(Mandatory)] [string]$Config
)
$ErrorActionPreference = 'Stop'
$dir = 'C:\Program Files\Velociraptor'

$sig = Get-AuthenticodeSignature $Exe
if ($sig.Status -ne 'Valid') { throw "Velociraptor binary signature is $($sig.Status) - refusing to install." }

if (Get-Service Velociraptor -ErrorAction SilentlyContinue) {
    Write-Host 'Velociraptor client already installed.'
    return
}
New-Item -ItemType Directory -Force $dir | Out-Null
Copy-Item $Exe "$dir\velociraptor.exe" -Force
Copy-Item $Config "$dir\client.config.yaml" -Force
& "$dir\velociraptor.exe" --config "$dir\client.config.yaml" service install
Start-Sleep 5
Get-Service Velociraptor | Select-Object Name, Status, StartType
