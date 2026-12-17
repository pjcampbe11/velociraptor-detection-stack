<#
.SYNOPSIS
    Run the stack's artifacts on Windows hosts that have no Velociraptor agent, over WinRM.

.DESCRIPTION
    For each target, in parallel:
      1. open a PowerShell remoting session with the credentials you supply
      2. copy velociraptor.exe and the built artifact definitions to a temp folder
      3. run "velociraptor artifacts collect <artifacts> --definitions ..." there,
         which is the same read-only collection a hunt would run
      4. copy the result zip back to -OutDir\<host>.zip and delete everything it copied
    Then prints rows per artifact source per host.

    Nothing is installed and no service is created. The zips are normal Velociraptor
    collection containers: open them with scripts\summarize_collections.py, or import
    them into a server (GUI: Server.Utils.ImportCollection) to see them next to the
    agent results.

    Requirements on targets: WinRM enabled (Enable-PSRemoting, port 5985/5986 open from
    here) and an account that is local admin there. Use -UseSSL for 5986 outside a domain.

.PARAMETER ComputerName
    Host names or IPs. Feed it the 'no agent' list from: stack.py coverage ... --out uncovered.txt
.PARAMETER Credential
    You type it (Get-Credential). It is used only to open the sessions.
.PARAMETER Artifacts
    Defaults to the host artifacts that need no server: IOC sweep, Sigma, YARA, persistence, 4104, MCP tunnels.

.EXAMPLE
    $cred = Get-Credential CORP\svc-ir
    .\install\Invoke-AgentlessSweep.ps1 -ComputerName (Get-Content uncovered.txt) -Credential $cred `
        -VelociraptorExe C:\ProgramData\Velociraptor\bin\velociraptor.exe -OutDir .\results\agentless
.EXAMPLE
    # one host, quick IOC sweep only
    .\install\Invoke-AgentlessSweep.ps1 -ComputerName 10.0.0.42 -Credential (Get-Credential) `
        -VelociraptorExe .\velociraptor.exe -Artifacts Custom.Stack.IOCSweep
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)] [string[]]$ComputerName,
    [Parameter(Mandatory)] [pscredential]$Credential,
    [Parameter(Mandatory)] [string]$VelociraptorExe,
    [string]$ArtifactDir,       # default: <repo>\artifacts\build (set below)
    [string[]]$Artifacts = @('Custom.Stack.IOCSweep', 'Custom.Stack.Sigma', 'Custom.Stack.Yara',
                             'Custom.Stack.WindowsPersistence', 'Custom.Stack.PS4104', 'Custom.Stack.MCPTunnel'),
    [string]$OutDir = '.\results\agentless',
    [int]$ThrottleLimit = 8,
    [int]$TimeoutMinutes = 30,
    [switch]$UseSSL
)
$ErrorActionPreference = 'Stop'
# $PSScriptRoot is empty in param() defaults on Windows PowerShell 5.1 (-File), so resolve here.
$repoRoot = Split-Path (Split-Path -Parent $MyInvocation.MyCommand.Path) -Parent
if (-not $ArtifactDir) { $ArtifactDir = Join-Path $repoRoot 'artifacts\build' }
New-Item -ItemType Directory -Force $OutDir | Out-Null
$OutDir = (Resolve-Path $OutDir).Path
if (-not (Test-Path $VelociraptorExe)) { throw "Not found: $VelociraptorExe" }
$defs = Get-ChildItem $ArtifactDir -Filter *.yaml
if (-not $defs) { throw "No artifacts in $ArtifactDir - run scripts\build.py first." }

$sessOpt = New-PSSessionOption -OperationTimeout ($TimeoutMinutes * 60000) -IdleTimeout ([Math]::Max(240000, $TimeoutMinutes * 60000 * 2))
$sessions = @()
foreach ($c in $ComputerName) {
    try {
        $sessions += New-PSSession -ComputerName $c -Credential $Credential -UseSSL:$UseSSL -SessionOption $sessOpt
        Write-Host "  connected  $c"
    } catch {
        Write-Warning "  $c : cannot open WinRM session ($($_.Exception.Message.Split([Environment]::NewLine)[0]))"
    }
}
if (-not $sessions) { throw 'No sessions opened.' }

# Stage the binary and the definitions in a fresh temp folder on every target.
$remoteDir = "C:\Windows\Temp\vstack-$([guid]::NewGuid().ToString('N').Substring(0,8))"
Invoke-Command -Session $sessions -ScriptBlock { param($d) New-Item -ItemType Directory -Force "$d\defs" | Out-Null } -ArgumentList $remoteDir
foreach ($s in $sessions) {
    Copy-Item $VelociraptorExe -Destination "$remoteDir\velociraptor.exe" -ToSession $s
    foreach ($f in $defs) { Copy-Item $f.FullName -Destination "$remoteDir\defs\" -ToSession $s }
}

# Run the collection on all targets at once. Read-only artifacts; output is one zip per host.
$run = {
    param($d, $arts)
    $zip = "$d\$env:COMPUTERNAME.zip"
    $cliArgs = @('artifacts', 'collect') + $arts + @('--definitions', "$d\defs", '--output', $zip, '--format', 'jsonl')
    & "$d\velociraptor.exe" @cliArgs 2>"$d\collect.err" | Out-Null
    [pscustomobject]@{ Host = $env:COMPUTERNAME; Zip = $zip; Ok = (Test-Path $zip); Err = (Get-Content "$d\collect.err" -Tail 3 -ErrorAction SilentlyContinue) -join ' | ' }
}
$results = Invoke-Command -Session $sessions -ScriptBlock $run -ArgumentList $remoteDir, $Artifacts -ThrottleLimit $ThrottleLimit

foreach ($r in $results) {
    $s = $sessions | Where-Object ComputerName -eq $r.PSComputerName
    if ($r.Ok) {
        Copy-Item $r.Zip -Destination (Join-Path $OutDir "$($r.PSComputerName).zip") -FromSession $s
        Write-Host "  collected  $($r.PSComputerName) ($($r.Host))"
    } else {
        Write-Warning "  $($r.PSComputerName): collection failed: $($r.Err)"
    }
}

# Clean up everything this script put on the targets.
Invoke-Command -Session $sessions -ScriptBlock { param($d) Remove-Item $d -Recurse -Force -ErrorAction SilentlyContinue } -ArgumentList $remoteDir
$sessions | Remove-PSSession

$summ = Join-Path $repoRoot 'scripts\summarize_collections.py'
Write-Host "`nResults in $OutDir. Rows per source:"
python $summ $OutDir
