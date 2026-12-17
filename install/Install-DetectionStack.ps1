<#
.SYNOPSIS
    Install the detection stack on one Windows host: Velociraptor (server + client),
    Npcap, Suricata with the generated rules, and an API identity for scripts/stack.py.

.DESCRIPTION
    Built from a real install on a Windows 11 workstation. Every step that broke the
    first time is handled here, and the comment above it says what went wrong.

    Safe to re-run: each step checks whether it is already done and skips it.
    -DryRun prints what would happen and changes nothing.

    You download the three installers yourself (links and expected signers are in
    docs/dependencies.md) and pass their paths. The script checks their Authenticode
    signature before running them and stops if one is not valid.

    Layout it creates:
      C:\ProgramData\Velociraptor\         server + client configs (SYSTEM/Administrators only),
                                           datastore, logs, artifacts\ (left empty; the stack publishes via the API)
      Task  "Velociraptor Server"          frontend at boot as SYSTEM, bound to 127.0.0.1
      Svc   "Velociraptor"                 the client, enrolled to that server
      C:\Program Files\Suricata\           Suricata, override.yaml, threshold.config, rules\
      Svc   "suricata"                     IDS (alert-only) on the chosen interface
      Task  "Suricata Log Cleanup"         deletes Suricata logs older than -LogRetentionDays
      <repo>\api.config.yaml               API identity for stack.py (keep it secret: it is admin)

.PARAMETER VelociraptorExe
    The downloaded velociraptor-v0.77.x-windows-amd64.exe.
.PARAMETER NpcapInstaller
    npcap-<ver>.exe. The free edition has no silent mode: its window opens and you click through.
    Tick "Install Npcap in WinPcap API-compatible Mode".
.PARAMETER SuricataMsi
    Suricata-<ver>-1-64bit.msi from openinfosecfoundation.org.
.PARAMETER EtRulesTarball
    emerging.rules.tar.gz (ET Open). Optional; without it only the stack's own rules load.
.PARAMETER Interface
    Network adapter name Suricata listens on (Get-NetAdapter). Default: the first Up physical adapter.
.PARAMETER HomeNet
    Address list for HOME_NET. Add your IPv6 prefix if your traffic is mostly IPv6, or the
    pack IOC rules will never see it.
.PARAMETER SkipVelociraptor / SkipSuricata
    Install only one half.
.PARAMETER DryRun
    Print the plan, change nothing.

.EXAMPLE
    .\install\Install-DetectionStack.ps1 -VelociraptorExe $HOME\Downloads\velociraptor-v0.77.4-windows-amd64.exe `
        -NpcapInstaller $HOME\Downloads\npcap-1.90.exe -SuricataMsi $HOME\Downloads\Suricata-8.0.9-1-64bit.msi `
        -EtRulesTarball $HOME\Downloads\emerging.rules.tar.gz -HomeNet '[10.0.0.0/8,172.16.0.0/12,192.168.0.0/16,2001:db8:1::/64]'
#>
[CmdletBinding()]
param(
    [string]$VelociraptorExe,
    [string]$NpcapInstaller,
    [string]$SuricataMsi,
    [string]$EtRulesTarball,
    [string]$Interface,
    [string]$HomeNet = '[10.0.0.0/8,172.16.0.0/12,192.168.0.0/16,fd00::/8,fe80::/10]',
    [int]$LogRetentionDays = 14,
    [string]$RepoRoot,          # default: the repo this script sits in (set below)
    [switch]$SkipVelociraptor,
    [switch]$SkipSuricata,
    [switch]$DryRun
)

Set-StrictMode -Version Latest
# LESSON 8: in Windows PowerShell 5.1, $PSScriptRoot is empty inside param() defaults when the
# script is started with -File, so path defaults are resolved here instead.
if (-not $RepoRoot) { $RepoRoot = Split-Path (Split-Path -Parent $MyInvocation.MyCommand.Path) -Parent }
$ErrorActionPreference = 'Stop'

# ------------------------------------------------------------------------------------
# helpers
# ------------------------------------------------------------------------------------
function Step([string]$msg) { Write-Host "`n=== $msg" -ForegroundColor Cyan }
function Do-It([string]$what, [scriptblock]$action) {
    # Every change goes through here so -DryRun can show the plan without touching anything.
    if ($DryRun) { Write-Host "  [dry-run] $what" -ForegroundColor Yellow; return }
    Write-Host "  $what"
    & $action
}
function Assert-Signed([string]$path, [string]$expectSigner) {
    # Refuse to run an installer whose signature is not valid. The signer name is
    # printed so you can compare it with docs/dependencies.md.
    if (-not (Test-Path $path)) { throw "Not found: $path" }
    $sig = Get-AuthenticodeSignature $path
    $who = if ($sig.SignerCertificate) { $sig.SignerCertificate.Subject } else { '(unsigned)' }
    Write-Host "  $([IO.Path]::GetFileName($path)): $($sig.Status) - $who"
    if ($sig.Status -ne 'Valid') { throw "Signature on $path is $($sig.Status). Download it again from the official site." }
    if ($expectSigner -and $who -notmatch [regex]::Escape($expectSigner)) {
        Write-Warning "Signer does not contain '$expectSigner'. Check docs/dependencies.md before going on."
    }
}

$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
    [Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin -and -not $DryRun) { throw 'Run this from an elevated PowerShell (Run as administrator).' }

$VR    = 'C:\ProgramData\Velociraptor'
$VRBin = "$VR\bin\velociraptor.exe"
$SU    = 'C:\Program Files\Suricata'
$Build = Join-Path $RepoRoot 'artifacts\build'

# ====================================================================================
# 1. Velociraptor
# ====================================================================================
if (-not $SkipVelociraptor) {
    Step 'Velociraptor'
    if (-not $VelociraptorExe) { throw '-VelociraptorExe is required (or use -SkipVelociraptor).' }
    Assert-Signed $VelociraptorExe ''

    Do-It "create $VR (bin, artifacts, logs)" {
        New-Item -ItemType Directory -Force "$VR\bin", "$VR\artifacts", "$VR\logs" | Out-Null
        Copy-Item $VelociraptorExe $VRBin -Force
    }

    if (-not (Test-Path "$VR\server.config.yaml") -or (Get-Item "$VR\server.config.yaml").Length -eq 0) {
        # LESSON 1: passing the merge JSON inline (--merge '{...}') fails under Windows
        # PowerShell 5.1. It strips the inner double quotes before velociraptor.exe sees
        # them, config generate rejects the patch, and you get an EMPTY config file.
        # Write the JSON to a file and use --merge_file.
        # LESSON 2: use backslashes in the datastore/log paths. Velociraptor prefixes them
        # with \\?\ (long-path form), which does not translate forward slashes, and the
        # frontend dies with "The system cannot find the path specified".
        # Everything binds to 127.0.0.1: GUI, API, frontend. Nothing listens on the LAN.
        $merge = @'
{"Frontend":{"bind_address":"127.0.0.1","hostname":"localhost"},
 "GUI":{"bind_address":"127.0.0.1","bind_port":8889},
 "API":{"bind_address":"127.0.0.1"},
 "Monitoring":{"bind_address":"127.0.0.1"},
 "Datastore":{"location":"C:\\ProgramData\\Velociraptor\\datastore","filestore_directory":"C:\\ProgramData\\Velociraptor\\filestore"},
 "Logging":{"output_directory":"C:\\ProgramData\\Velociraptor\\logs","separate_logs_per_component":true}}
'@
        Do-It 'generate server.config.yaml and client.config.yaml (localhost only)' {
            Set-Content "$VR\merge.json" $merge -Encoding ascii
            & $VRBin config generate --merge_file "$VR\merge.json" 2>$null | Out-File "$VR\server.config.yaml" -Encoding ascii
            & $VRBin --config "$VR\server.config.yaml" config client 2>$null | Out-File "$VR\client.config.yaml" -Encoding ascii
            if ((Get-Item "$VR\server.config.yaml").Length -lt 1000) { throw 'server.config.yaml came out empty - see LESSON 1' }
            New-Item -ItemType Directory -Force "$VR\datastore", "$VR\filestore" | Out-Null
        }
    } else { Write-Host '  configs already exist - kept (delete them to regenerate; that also changes the CA)' }

    Do-It 'lock the folder to SYSTEM and Administrators (configs hold the CA private key)' {
        icacls $VR /inheritance:r /grant:r 'SYSTEM:(OI)(CI)F' 'Administrators:(OI)(CI)F' | Out-Null
    }

    # LESSON 9: artifacts loaded through --definitions become read-only "built-ins". An earlier
    # version of this script copied the build here, and every later publish of the same name
    # failed with "Unable to override built in artifact". The stack's artifacts are published
    # through the API instead (end of this section). Old copies are moved aside, not deleted.
    # @() so .Count works under StrictMode when there is exactly one file (PS 5.1)
    $stale = @(Get-ChildItem "$VR\artifacts\Custom.*.yaml" -ErrorAction SilentlyContinue)
    if ($stale.Count -gt 0) {
        Do-It "move $($stale.Count) old Custom.* definition(s) out of $VR\artifacts (they block publishing)" {
            $bak = "$VR\artifacts-moved-$(Get-Date -Format yyyyMMdd-HHmmss)"
            New-Item -ItemType Directory -Force $bak | Out-Null
            $stale | Move-Item -Destination $bak
            Write-Host "    moved to $bak"
        }
    }

    # The server has no Windows service mode of its own, so it runs as a SYSTEM task at boot.
    # --definitions stays (empty) for artifacts you want baked in; the stack publishes via the API.
    Do-It 'register task "Velociraptor Server" (SYSTEM, at boot) and start it' {
        $act = New-ScheduledTaskAction -Execute $VRBin -Argument "--config `"$VR\server.config.yaml`" frontend --definitions `"$VR\artifacts`""
        $set = New-ScheduledTaskSettingsSet -ExecutionTimeLimit 0 -RestartCount 3 -RestartInterval (New-TimeSpan -Minutes 1) -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries
        Register-ScheduledTask -TaskName 'Velociraptor Server' -Action $act -Trigger (New-ScheduledTaskTrigger -AtStartup) -Settings $set -User 'SYSTEM' -RunLevel Highest -Force | Out-Null
        Start-ScheduledTask -TaskName 'Velociraptor Server'
        for ($i = 0; $i -lt 45 -and -not (Get-NetTCPConnection -State Listen -LocalPort 8889 -ErrorAction SilentlyContinue); $i++) { Start-Sleep 2 }
        if (-not (Get-NetTCPConnection -State Listen -LocalPort 8889 -ErrorAction SilentlyContinue)) {
            throw "Server did not start. Run it in the foreground to see why: & '$VRBin' --config '$VR\server.config.yaml' frontend -v"
        }
    }

    if (-not (Get-Service Velociraptor -ErrorAction SilentlyContinue)) {
        Do-It 'install the client service and enroll it' { & $VRBin --config "$VR\client.config.yaml" service install 2>&1 | Select-Object -Last 2 }
    } else { Write-Host '  client service already installed' }

    $api = Join-Path $RepoRoot 'api.config.yaml'
    if (-not (Test-Path $api)) {
        Do-It "create API identity for scripts/stack.py -> $api" {
            & $VRBin --config "$VR\server.config.yaml" config api_client --name stack-publisher --role administrator $api 2>&1 | Select-Object -Last 2
            # LESSON 7: "administrator" alone is not enough for the gRPC API - every query fails with
            # "requires permission ANY_QUERY". The identity also needs the "api" role.
            # LESSON 1 again: Windows PowerShell 5.1 strips the inner quotes of a JSON argument, so
            # they are backslash-escaped here (tested; the unescaped form fails with "Invalid policy object").
            & $VRBin --config "$VR\server.config.yaml" acl grant stack-publisher '{\"roles\":[\"administrator\",\"api\"]}' 2>&1 | Out-Null
            # LESSON 3: users and API identities added from the command line land in the
            # datastore, but the running server only notices after a restart.
            Stop-ScheduledTask 'Velociraptor Server'; Start-Sleep 3; Start-ScheduledTask 'Velociraptor Server'
        }
    }
    # Publish the built artifacts through the API (needs the venv from scripts\Setup-Dev.ps1).
    $py = Join-Path $RepoRoot '.venv\Scripts\python.exe'
    if ((Test-Path $py) -and (Test-Path $api) -and (Test-Path $Build)) {
        Do-It "publish built artifacts through the API (stack.py publish)" {
            for ($i = 0; $i -lt 30 -and -not (Get-NetTCPConnection -State Listen -LocalPort 8001 -ErrorAction SilentlyContinue); $i++) { Start-Sleep 2 }
            $folders = @($Build) + @((Join-Path $RepoRoot 'artifacts\build-private') | Where-Object { Test-Path $_ })
            & $py (Join-Path $RepoRoot 'scripts\stack.py') --api $api publish @folders
        }
    } else {
        Write-Host '  publish later: python scripts\stack.py --api api.config.yaml publish artifacts\build (run scripts\Setup-Dev.ps1 first)'
    }

    Write-Host @"

  GUI login: create your own user (you type the password; LESSON 3 applies, so restart after):
    & '$VRBin' --config '$VR\server.config.yaml' user add <name> --role administrator
    Stop-ScheduledTask 'Velociraptor Server'; Start-ScheduledTask 'Velociraptor Server'
  then open https://127.0.0.1:8889 (self-signed certificate warning is expected).
"@
}

# ====================================================================================
# 2. Npcap + Suricata
# ====================================================================================
if (-not $SkipSuricata) {
    Step 'Npcap'
    if (-not (Test-Path "$env:windir\System32\Npcap\wpcap.dll")) {
        if (-not $NpcapInstaller) { throw '-NpcapInstaller is required (or use -SkipSuricata).' }
        Assert-Signed $NpcapInstaller 'Nmap Software LLC'
        Do-It 'run the Npcap installer (click through; tick WinPcap API-compatible Mode)' {
            Add-Type -AssemblyName PresentationFramework
            [System.Windows.MessageBox]::Show("Npcap installer opens next.`n`nTick 'Install Npcap in WinPcap API-compatible Mode', then Install, Next, Finish.", 'Detection stack') | Out-Null
            Start-Process $NpcapInstaller -Wait
        }
    } else { Write-Host '  Npcap already installed' }

    Step 'Suricata'
    if (-not (Test-Path "$SU\suricata.exe")) {
        if (-not $SuricataMsi) { throw '-SuricataMsi is required (or use -SkipSuricata).' }
        Assert-Signed $SuricataMsi 'Open Information Security Foundation'
        Do-It 'install Suricata MSI silently' {
            $p = Start-Process msiexec.exe -ArgumentList "/i `"$SuricataMsi`" /qn /norestart" -Wait -PassThru
            if ($p.ExitCode -ne 0) { throw "msiexec exit $($p.ExitCode)" }
        }
    } else { Write-Host '  Suricata already installed' }

    Do-It 'rules: ET Open (if given) + stack rules from the build' {
        New-Item -ItemType Directory -Force "$SU\rules", "$SU\log" | Out-Null
        if ($EtRulesTarball) { tar -xzf $EtRulesTarball -C $SU }       # unpacks into rules\
        Copy-Item (Join-Path $RepoRoot 'suricata\rules\stack.rules') "$SU\rules\" -Force
        $privRules = Join-Path $RepoRoot 'suricata\rules-private\stack-private.rules'
        if (Test-Path $privRules) { Copy-Item $privRules "$SU\rules\" -Force }
    }

    # LESSON 4: an --include file REPLACES whole top-level maps. Our first override set only
    # vars.address-groups.HOME_NET and wiped EXTERNAL_NET, HTTP_SERVERS and every port group:
    # 33,634 of 53,848 rules failed to load. The template carries the full vars map.
    # LESSON 5: modbus/dnp3/enip event rules need parsers that are off by default - left out.
    # LESSON 6: Realtek and most laptop NICs offload checksums, so captured packets look broken
    # and Suricata floods "invalid checksum" alerts. checksum-checks: no.
    Do-It 'write override.yaml (from suricata\override.template.yaml) and threshold.config' {
        $files = Get-ChildItem "$SU\rules" -Filter *.rules | Where-Object { $_.Name -notmatch '^(modbus|dnp3|enip)-events\.rules$' } |
                 Sort-Object Name | ForEach-Object { "  - $($_.Name)" }
        $tpl = Get-Content (Join-Path $RepoRoot 'suricata\override.template.yaml') -Raw
        $tpl = $tpl.Replace('{{HOME_NET}}', $HomeNet).Replace('{{RULE_FILES}}', ($files -join "`r`n")).Replace('{{SURICATA_DIR}}', $SU)
        Set-Content "$SU\override.yaml" $tpl -Encoding ascii
        Copy-Item (Join-Path $RepoRoot 'suricata\threshold.config') "$SU\threshold.config" -Force
    }

    Do-It 'test the config (suricata -T)' {
        $t = Join-Path $env:TEMP 'suricata-test'; New-Item -ItemType Directory -Force $t | Out-Null
        $out = & "$SU\suricata.exe" -T -c "$SU\suricata.yaml" --include "$SU\override.yaml" -l $t 2>&1 | Out-String
        ($out -split "`n" | Select-String 'rules successfully loaded') | ForEach-Object { Write-Host "  $_" }
        $kw = ($out -split "`n" | Select-String "unknown rule keyword '([^']+)'" -AllMatches | ForEach-Object { $_.Matches.Groups[1].Value } | Sort-Object -Unique)
        # file.magic needs libmagic, which the Windows build does not have. Those few rules
        # fail by design; anything else failing is a real problem.
        if ($kw | Where-Object { $_ -ne 'file.magic' }) { throw "Rules use unsupported keywords: $($kw -join ', ')" }
    }

    if (-not $Interface) {
        $Interface = (Get-NetAdapter -Physical | Where-Object Status -eq 'Up' | Select-Object -First 1).Name
    }
    $guid = (Get-NetAdapter -Name $Interface).InterfaceGuid
    $npf = "\Device\NPF_$guid"     # the GUID form survives DHCP address changes; an IP would not
    Write-Host "  capture interface: $Interface ($npf)"

    if (-not (Get-Service suricata -ErrorAction SilentlyContinue)) {
        Do-It 'install and start the suricata service (IDS, alert-only)' {
            Push-Location $SU
            .\suricata.exe --service-install -c "$SU\suricata.yaml" --include "$SU\override.yaml" -l "$SU\log" -i $npf 2>&1 | Select-Object -Last 2
            Pop-Location
            Set-Service suricata -StartupType Automatic
            Start-Service suricata
        }
    } else {
        Do-It 'restart suricata to load the new rules' { Restart-Service suricata }
    }

    # Windows Suricata has no logrotate. eve.json/fast.log rotate daily (override template);
    # this task removes old files so the disk does not fill.
    Do-It "register task 'Suricata Log Cleanup' (daily, keeps $LogRetentionDays days)" {
        $cmd = "Get-ChildItem '$SU\log' -Recurse -File | Where-Object LastWriteTime -lt (Get-Date).AddDays(-$LogRetentionDays) | Remove-Item -Force"
        $act = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument "-NoProfile -Command `"$cmd`""
        Register-ScheduledTask -TaskName 'Suricata Log Cleanup' -Action $act -Trigger (New-ScheduledTaskTrigger -Daily -At 3:17am) -User 'SYSTEM' -RunLevel Highest -Force | Out-Null
    }
}

Step 'Done'
Write-Host '  Next: python scripts\stack.py --api api.config.yaml clients'
Write-Host '        python scripts\stack.py --api api.config.yaml hunt'
