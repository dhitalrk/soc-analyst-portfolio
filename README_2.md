# SOC Analyst Home Lab

A hands-on Security Operations Center (SOC) lab that I designed, built, and use to practice the daily work of a Tier 1/Tier 2 SOC analyst: collecting endpoint telemetry, triaging alerts in a SIEM, reading detection logic, and documenting investigations.

> This is a personal learning project, not professional employment. Everything runs on my own hardware in an isolated network.

---

## What's in this repository

| File | What it covers |
|---|---|
| [lab-architecture.md](lab-architecture.md) | Network design, virtual machines, logging pipeline, and the design decisions I made (and why) |
| [triage-notes.md](triage-notes.md) | Real alert investigations from my lab, written as SOC ticket notes (Tickets 001–008) |
| [detection-rules.md](detection-rules.md) | Custom Wazuh detection rules I wrote, how I tested them, and what I learned |
| [detections/local_rules.xml](detections/local_rules.xml) | The rule file itself |
| [glossary.md](glossary.md) | Security terms I use in this repo, in plain English |

---

## Lab at a glance

```
 kali-01 (10.0.50.30)  ──attacks──▶  WS-FIN-01 (10.0.50.20)  ──logs──▶  siem-01 (10.0.50.10)
   Kali Linux 2026.3              Windows 11 Enterprise            Ubuntu Server 24.04.5
   (attacker)                     + Sysmon + Wazuh agent           + Wazuh 4.14 (SIEM)

            All VMs on an isolated Hyper-V network "SOCLAB" (10.0.50.0/24, NAT)
```

| Component | Details |
|---|---|
| Host | Minisforum MS-A2 (Ryzen 9 9955HX, 16 cores / 32 threads, 64 GB RAM), Windows 11 Pro, Hyper-V |
| SIEM | Wazuh 4.14 all-in-one (manager, indexer, dashboard) on Ubuntu Server 24.04.5 |
| Endpoint | Windows 11 Enterprise ("WS-FIN-01", a simulated finance workstation) with Sysmon and the Wazuh agent |
| Attacker | Kali Linux 2026.3 for purple-team exercises (attack, then detect) |
| Remote access | Tailscale + RDP with Network Level Authentication, firewall-restricted to Tailscale addresses only |

---

## Skills demonstrated

**Security operations**
- Alert triage using a structured method (What / Who / When / Where / How / So what)
- Classifying alerts as True Positive, False Positive, or Benign True Positive
- Writing ticket-style investigation notes with evidence, verdict, and recommendations
- Reading Wazuh detection rules (conditions, parent/child exception rules, MITRE ATT&CK tags) to find the root cause of noisy alerts
- Full incident lifecycle on a simulated unauthorized admin account: detect, contain, collect evidence, eradicate, verify
- Investigating log gaps and converting UTC timestamps across days
- Network attack analysis: logon types (2/3/10), source IPs, and 4625 subStatus codes (unknown user vs. wrong password)

**Detection engineering**
- Writing custom Wazuh rules on Sysmon process events (parent/child process, masquerading via `OriginalFileName`)
- Writing narrow exception rules to reduce alert fatigue without hiding attacks
- Writing and tuning a correlation rule (failures followed by success from the same IP), with positive and negative tests
- Testing rules safely: syntax check, simulation, and verification at both the endpoint and the SIEM

**Endpoint visibility**
- Windows advanced audit policy: process creation with command lines (4688), logons (4624/4625/4672), account and group changes (4720/4732)
- PowerShell Script Block Logging (4104)
- Sysmon deployment and forwarding Sysmon / PowerShell event channels to the SIEM

**Infrastructure and hardening**
- Hyper-V virtualization built entirely with PowerShell (VMs, virtual switch, NAT, checkpoints)
- Static IP addressing, NAT, and network segmentation
- Verifying downloads with SHA-256 hashes and Authenticode signatures; reviewing installer scripts before running them
- Least-privilege thinking: firewall scoping, minimal device sharing with VMs, changing default credentials
- Change management: backups before changes, change log, measured rollback when a change did not help

---

## Roadmap

This lab supports a 12-week SOC analyst training plan.

- [x] **Week 0:** Build the lab (SIEM, monitored endpoint, attacker, isolated network)
- [x] Week 1: SOC fundamentals, ticketing, Windows Security log analysis, incident response basics
- [ ] Week 2: Network traffic analysis (Wireshark, Zeek, Suricata)
- [ ] Week 3: SIEM operations and custom detection rules
- [ ] Week 4: Endpoint visibility with Sysmon (Boss Fight #1)
- [ ] Weeks 5–8: Phishing analysis, threat intel, detection engineering, incident response
- [ ] Weeks 9–12: Vulnerability management, Active Directory and cloud, SOAR automation, capstone

---

## Note on security

No passwords, keys, or other secrets are stored in this repository. All IP addresses are private lab addresses (RFC 1918) that are not reachable from the internet.
