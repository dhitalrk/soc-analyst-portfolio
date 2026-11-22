# Lab Architecture

## Network diagram

```mermaid
flowchart LR
    subgraph HOST["LAB-MSA2 (Windows 11 Pro + Hyper-V)"]
        GW["SOCLAB gateway<br/>10.0.50.1<br/>(host NAT)"]
        subgraph SOCLAB["Hyper-V internal switch: SOCLAB 10.0.50.0/24"]
            SIEM["siem-01<br/>10.0.50.10<br/>Ubuntu 24.04.5 + Wazuh 4.14"]
            WS["WS-FIN-01<br/>10.0.50.20<br/>Windows 11 Enterprise<br/>Sysmon + Wazuh agent"]
            KALI["kali-01<br/>10.0.50.30<br/>Kali Linux 2026.3"]
        end
    end
    INET(("Internet<br/>(updates only)"))
    MAC["MacBook<br/>(remote admin)"]

    WS -- "logs (TCP 1514)" --> SIEM
    KALI -. "simulated attacks" .-> WS
    SOCLAB --- GW --- INET
    MAC -- "Tailscale + RDP (NLA)" --> HOST
```

## Virtual machines

| VM | Role | OS | vCPU | RAM | Disk | IP |
|---|---|---|---|---|---|---|
| siem-01 | SIEM server | Ubuntu Server 24.04.5 LTS | 4 | 8 GB (static) | 100 GB | 10.0.50.10 |
| WS-FIN-01 | Monitored endpoint ("finance workstation") | Windows 11 Enterprise (Eval) 26H2 | 4 | 6 GB (static) | 80 GB | 10.0.50.20 |
| kali-01 | Attacker | Kali Linux 2026.3 | 2 | 4 GB (static) | pre-built image | 10.0.50.30 |

All VMs are Hyper-V Generation 2 (UEFI). The SIEM uses Secure Boot with the Microsoft UEFI CA template, the Windows endpoint uses Secure Boot plus a virtual TPM, and Kali runs with Secure Boot disabled because its kernel is not Microsoft-signed.

## Logging pipeline

```
Windows event logs + Sysmon + PowerShell (WS-FIN-01)
        │  Wazuh agent (eventchannel collection)
        ▼
Wazuh manager on siem-01: decoders + detection rules (MITRE ATT&CK mapped)
        ▼
Wazuh indexer (storage and search)
        ▼
Wazuh dashboard: Threat Hunting, alert triage
```

### Telemetry enabled on WS-FIN-01

| Source | Setting | Key Event IDs | Why it matters |
|---|---|---|---|
| Security log | Audit Process Creation + command-line logging | 4688 | Shows every program started and its exact command |
| Security log | Audit Logon / Special Logon | 4624, 4625, 4672 | Successful and failed logons, admin logons |
| Security log | Audit User Account / Security Group Management | 4720, 4732 | New accounts, accounts added to groups such as Administrators |
| PowerShell | Script Block Logging | 4104 | Records the actual PowerShell code that runs, even if obfuscated |
| Sysmon v15.22 | SwiftOnSecurity configuration | 1, 3, 11, 13 and more | Process trees, network connections, file creation, registry changes |

## Design decisions

### 1. Hyper-V instead of VirtualBox
**Problem:** Windows 11 keeps its own hypervisor running for Virtualization-Based Security (VBS). VirtualBox then runs in a slower compatibility mode, and the Ubuntu installer hung at "Loading essential drivers."
**Investigation:** I confirmed with PowerShell that VBS stayed active (`Win32_DeviceGuard` status 2, `HypervisorPresent: True`) even after disabling Memory Integrity and the hypervisor launch setting, because Windows Hello key protection still required it.
**Decision:** I rolled back the security changes (restoring full host protection) and switched to Hyper-V, which runs at full speed alongside VBS and is widely used in enterprises.

### 2. Isolated NAT network with static IPs
Lab traffic stays on an internal switch (SOCLAB). The host provides NAT so VMs can download updates, but nothing outside can initiate connections into the lab. Every VM uses a static IP so log sources and detections stay predictable.

### 3. Correctly sized SIEM disk
A previous version of this lab used a 29 GB SIEM disk that filled up and silently broke agent registration. The rebuilt SIEM has a 100 GB disk, and I expanded Ubuntu's LVM logical volume to use all of it (about 95 GiB usable).

### 4. Secure remote administration
Remote Desktop requires Network Level Authentication, and the Windows Firewall RDP rules only accept connections from Tailscale address ranges (`100.64.0.0/10`, `fd7a:115c:a1e0::/48`). RDP is never exposed to the internet or the local Wi-Fi.

### 5. Verify before you run
- Ubuntu and Kali images were verified against the publishers' SHA-256 hashes.
- The Sysmon binary was verified with `Get-AuthenticodeSignature` (Valid, Microsoft Corporation).
- The Wazuh installer and Kali's VM creation scripts were read before running. I did not use Kali's script because it attached the VM to the wrong network, and I built the VM with my own settings instead.
- Default credentials on Kali were changed immediately.

### 6. Snapshots as a "known good" baseline
Each VM has named checkpoints (for example `02-CLEAN-BASELINE`). Before each attack exercise, the endpoint is restored to a clean state, the same idea as comparing a suspicious host to a golden image in incident response.

## Troubleshooting log (selected)

| Symptom | Root cause | Fix |
|---|---|---|
| Ubuntu installer hung at "Loading essential drivers" | VirtualBox running on top of the Windows hypervisor | Switched to Hyper-V |
| `scp` failed with "remote open: Permission denied" | Installer file owned by root with mode 600 | Made a temporary analyst-owned copy, transferred it, deleted the copy |
| `scp` failed with "open local: Unknown error" | Destination folder no longer existed after a Windows reset | Recreated the folder |
| Sysmon config download returned 404 | Documented URL had moved ("link rot") | Used the SwiftOnSecurity configuration instead |
| Threat Hunting showed no results | Time range was set to a zero-length window | Set the range to "Last 1 hour" |
| WS-FIN-01 did not answer ping from Kali | Windows Firewall blocks ICMP echo by default | Confirmed the host was alive through its ARP entry (`ip neigh`) |
