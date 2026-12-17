# LAN coverage: hunting hosts you don't have agents on

A hunt answers for enrolled clients only. On site and plant networks the hosts most worth asking (the old
jump box, the vendor laptop, the historian's Windows layer) are often the ones without an agent. This guide
is how to find them, and how to cover them anyway.

![LAN coverage](media/03-lan-coverage.gif)

<img src="images/lan-coverage.svg" alt="LAN coverage flow" width="880">

## 1. Discover (passive)

`Custom.Stack.LanDiscovery/Neighbors` reads each enrolled host's neighbour cache (`MSFT_NetNeighbor` over WMI):
every LAN address the host has recently talked to, with MAC, interface and state. It sends nothing on the wire.
Multicast and broadcast MACs are filtered out. IPv6 neighbours are off by default (link-local is noisy):
`IncludeIPv6=Y` turns them on.

```powershell
python scripts\stack.py --api api.config.yaml label --add site-north --cidr 10.40.0.0/16
python scripts\stack.py --api api.config.yaml hunt --artifacts Custom.Stack.LanDiscovery --labels site-north --expires-hours 2
```

Wait for the clients to report. One run from a few well-connected hosts (a DC, a file server, a jump host)
usually sees most of a subnet.

## 2. Compare

```powershell
python scripts\stack.py --api api.config.yaml coverage --hunt H.XXXX --cidr 10.40.0.0/16 --out uncovered.txt
```

For every address seen, `coverage` prints `agent: <hostname>` when an enrolled client was last seen from that
IP, or `NO AGENT`, plus which hosts saw it. `uncovered.txt` gets one IP per line.

Caveats: last-seen IPs drift on DHCP networks, and an agent behind NAT reports the NAT address. Treat
"NO AGENT" as "check this", not as proof.

## 3. Cover

| Option | When | How |
|---|---|---|
| Enroll | Windows hosts you're allowed to change | `install\Install-VelociraptorClient.ps1 -Exe velociraptor.exe -Config client.config.yaml` (via your software deployment) |
| Agentless sweep | change-controlled hosts, one-off checks | below |
| Wire | anything that can't run code (PLCs, appliances, IoT) | the pack's Suricata rules on a tap or span port |

### Agentless sweep over WinRM

```powershell
$cred = Get-Credential
.\install\Invoke-AgentlessSweep.ps1 -ComputerName (Get-Content uncovered.txt) -Credential $cred `
    -VelociraptorExe .\velociraptor.exe -ThrottleLimit 4 -TimeoutMinutes 30
python scripts\summarize_collections.py results\agentless
```

For each target: copy the binary and `artifacts\build\*.yaml` to a temp folder, run
`velociraptor artifacts collect` with the stack artifacts into a zip, copy the zip back, delete
everything it copied. Nothing is installed and nothing persists. Use `-UseSSL` for WinRM over HTTPS.

## The active sweep, and when not to use it

`LanDiscovery/Sweep` (`DoSweep=Y`) opens TCP connections from an enrolled host to every address in
`SweepCidr` (/24 max) on `SweepPorts` (default 445, 3389, 5985, 22, 80, 443) and reports what answered.
It finds quiet hosts the neighbour cache missed.

**Don't point it at control-system networks.** Some PLCs, RTUs, protection relays and older embedded
devices have crashed or reset on unexpected TCP connections. Use it on IT segments you're authorized to scan,
during a window, and tell the network team first.

```powershell
# one host, one IT /24, throttled
python scripts\stack.py --api api.config.yaml run --client C.xxxx --artifacts Custom.Stack.LanDiscovery `
    --param DoSweep=Y --param SweepCidr=10.40.1.0/24 --param SweepPorts=445,3389,5985 --cpu-limit 20
```
