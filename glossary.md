# Glossary

Security and IT terms used in this repository, explained in plain English.

## SOC and alert triage

| Term | Meaning |
|---|---|
| **SOC** (Security Operations Center) | The team that monitors an organization's systems for attacks and responds to them. |
| **Tier 1 / Tier 2 / Tier 3** | SOC levels. Tier 1 triages alerts, Tier 2 investigates deeper, Tier 3 hunts threats and responds to major incidents. |
| **Triage** | Quickly deciding whether an alert is real, how serious it is, and what to do next. |
| **True Positive (TP)** | The alert caught what it was meant to catch, and it is malicious. |
| **False Positive (FP)** | The alert fired on something it was not meant to catch. The rule needs tuning. |
| **Benign True Positive** | The alert caught exactly what it was meant to catch, but the activity is normal or authorized. |
| **False Negative** | Something bad happened, and no alert fired. The most dangerous case. |
| **Escalation** | Handing an alert to a higher tier, with your evidence and reasoning. |
| **Ticket note** | The written record of an investigation: evidence, verdict, and action. |
| **Playbook / runbook** | A step-by-step procedure for handling a type of alert. |

## SIEM and detection

| Term | Meaning |
|---|---|
| **SIEM** (Security Information and Event Management) | A system that collects logs from many machines, runs detection rules on them, and lets analysts search them. Wazuh, Splunk, and Microsoft Sentinel are SIEMs. |
| **Agent** | A small program on an endpoint that sends its logs to the SIEM. |
| **Rule / detection** | Logic that turns a log event into an alert when certain conditions match. |
| **Rule level** | Wazuh's severity score from 0 to 15. Level 0 means "do not alert." |
| **Parent / child rule** | A child rule runs only after its parent matches. Child rules are often used as exceptions for known-good activity. |
| **Tuning** | Adjusting a rule so it stops firing on harmless activity without missing real attacks. |
| **Substring match** | Matching text anywhere inside a value. Too loose a match can catch the wrong thing (for example, "taskhost.exe" inside "backgroundTaskHost.exe"). |
| **MITRE ATT&CK** | A public catalog of real attacker techniques, each with an ID (for example T1055, Process Injection). Used to label what an alert might mean. |

## Windows and endpoint

| Term | Meaning |
|---|---|
| **Endpoint** | A computer that users work on, such as a laptop or workstation. |
| **Event ID** | The number Windows gives each type of log event (for example 4625 = failed logon). |
| **Sysmon** | A free Microsoft tool that records detailed activity: processes, network connections, file and registry changes. |
| **Process** | A running program. |
| **Parent process** | The program that started another program. Checking the parent shows how something ran. |
| **Process tree** | The chain of parent and child processes, for example Word → PowerShell → malware. |
| **Command line** | The exact command, including options, used to start a process. |
| **Service** | A background program that Windows runs, often starting automatically. Defined under `HKLM\System\CurrentControlSet\Services`. |
| **Registry** | Windows' central settings database. |
| **SYSTEM account** | The built-in Windows account that services run as. More powerful than an administrator. |
| **Masquerading** | Naming malware to look like a trusted program (for example `svch0st.exe`). |
| **Persistence** | Techniques attackers use to survive a reboot, such as creating a service. |
| **Digital signature** | A cryptographic stamp proving who published a file and that it has not been changed. |

## Networking and infrastructure

| Term | Meaning |
|---|---|
| **Static IP** | An IP address set by hand so it never changes. Servers use static IPs. |
| **DHCP** | A service that hands out IP addresses automatically. |
| **Gateway** | The "router" a machine sends traffic through to reach other networks. |
| **NAT** | Lets machines on a private network reach the internet while blocking connections coming in from outside. |
| **Subnet (/24)** | A group of IP addresses. `/24` means 256 addresses, for example 10.0.50.0–10.0.50.255. |
| **ICMP / ping** | A simple "are you there?" message. Windows blocks it by default, so no reply does not mean a machine is off. |
| **ARP / MAC address** | ARP finds the hardware (MAC) address that belongs to an IP on the local network. |
| **TTL** | A counter in each packet that drops by 1 at every router. Starting values (64 for Linux, 128 for Windows) can hint at the OS. |
| **SSH** | An encrypted way to log in to a Linux server from the command line. |
| **RDP** | Remote Desktop Protocol, for controlling a Windows computer remotely. |
| **NLA** (Network Level Authentication) | Makes RDP users prove who they are before a full session starts. |
| **Tailscale** | A private, encrypted network between your own devices, so nothing is exposed to the internet. |

## Security practices

| Term | Meaning |
|---|---|
| **Hash (SHA-256)** | A file's unique fingerprint. Comparing hashes proves a download was not changed. |
| **Least privilege** | Give systems and people only the access they need, nothing more. |
| **Attack surface** | Everything an attacker could try to use. Removing unneeded software and access reduces it. |
| **Change management** | Planning, documenting, and being able to roll back every change. |
| **Checkpoint / snapshot** | A saved copy of a VM's state that you can return to. |
| **Known good / baseline** | A clean, trusted state to compare against or restore to. |
| **Default credentials** | Factory usernames and passwords. Always change them, because attackers try them first. |
| **Supply-chain attack** | Poisoning trusted software or downloads so victims install malware themselves. |
| **Purple teaming** | Attacking your own environment (red) and then detecting it (blue) to improve defenses. |
