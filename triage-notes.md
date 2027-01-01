# Triage Notes

Alert investigations from my SOC lab, written the way I would document them in a ticketing system. Each one follows the same method:

1. **What** fired? Read the rule and what it is designed to catch.
2. **Who:** which user and host?
3. **When:** timestamp, and does it line up with other activity?
4. **Where:** file paths, registry keys, network addresses.
5. **How:** process, parent process, command line, signature.
6. **So what:** verdict (True Positive / False Positive / Benign True Positive) and next action.

**Verdict definitions I use**
- **True Positive:** the rule caught what it was meant to catch, and the activity is malicious.
- **Benign True Positive:** the rule caught what it was meant to catch, but the activity is authorized or normal.
- **False Positive:** the rule fired on activity it was not meant to catch, so the rule needs tuning.

---

## Ticket 001: PowerShell created an "executable" in a Windows folder

| Field | Value |
|---|---|
| Rule | 92205 – Powershell process created an executable file in Windows root folder |
| Level | 9 (medium) |
| Host | WS-FIN-01 (10.0.50.20) |
| Time | 2026-11-18 10:50:27 ET (15:50:27 UTC) |

**Evidence**
- Process: `powershell.exe`
- User: `NT AUTHORITY\SYSTEM`
- File created: `C:\Windows\SystemTemp\PSScriptPolicyTest_wka5ym0r.mcb.ps1`

**Analysis**
- The user was **SYSTEM**, not my interactive account, so this came from a Windows service, not from a person typing commands.
- The timestamp matches the moment I restarted the Wazuh agent service (`Restart-Service WazuhSvc`) during authorized configuration. The agent runs as SYSTEM.
- `PSScriptPolicyTest_*.ps1` files are created automatically when PowerShell starts, to test script-execution policy. This is well-known, harmless behavior.
- The rule treats any `.ps1` file as an executable, which makes it broader than its intent (catching malware dropped into Windows folders).

**Verdict:** False Positive
**Action:** Closed. Recommend tuning rule 92205 to exclude `PSScriptPolicyTest_*.ps1` files.
**Lesson:** Every field must fit the story. My first assumption ("I ran it") was contradicted by the user field (SYSTEM), and checking it led to the real cause.

---

## Ticket 002: 24 new services created in the registry

| Field | Value |
|---|---|
| Rule | 92307 – Evidence of new service creation found in registry |
| Level | 3 (low) |
| Count | 24 alerts |
| Host | WS-FIN-01 (10.0.50.20) |
| Time | 2026-11-19 11:04:42 ET |

**Evidence**
- Registry path: `HKLM\System\CurrentControlSet\Services\<name>_634424\ImagePath`
- Every service name ended with the same suffix, `_634424` (examples: `WpnUserService_634424`, `UnistoreSvc_634424`, `UserDataSvc_634424`).
- Every ImagePath pointed to the genuine `C:\Windows\System32\svchost.exe`.
- On the endpoint, `Get-Service -Name "*_634424"` returned exactly 24 services, all with standard Windows display names (Clipboard, Push Notifications, Contact Data, and others). 5 were running and 19 stopped.
- I confirmed I had logged on to WS-FIN-01 at about 11:04 AM.

**Analysis**
- These are Windows **per-user services**. Windows creates a copy of them for each logon session and adds a session suffix to the name.
- Creating services is a known persistence technique (MITRE ATT&CK T1543.003), so the rule is useful. In this case, the names, paths, and timing all match a normal logon.

**Verdict:** Benign True Positive (the rule worked as designed, and the activity is expected)
**Action:** Closed. No tuning needed.

---

## Ticket 003: "Suspicious Process – taskhost.exe" (high severity)

| Field | Value |
|---|---|
| Rule | 61634 – Sysmon - Suspicious Process - taskhost.exe |
| Level | 12 (high) |
| MITRE ATT&CK | T1055 – Process Injection |
| Host | WS-FIN-01 (10.0.50.20) |
| Time | 2026-11-19 11:04:44 ET (2 seconds after my logon) |

**Evidence**
- Image: `C:\Windows\System32\backgroundTaskHost.exe`
- Command line: `"C:\WINDOWS\system32\backgroundTaskHost.exe" -ServerName:App.AppX...` (a standard Windows Store-app background task)
- User: `WS-FIN-01\analyst`
- Parent image: `-` (not captured by Sysmon)
- Signature (`Get-AuthenticodeSignature`): **Valid**, signed by Microsoft Windows

**Rule analysis** (read from `/var/ossec/ruleset/rules/0595-win-sysmon_rules.xml`)
- Rule 61634 has a single condition: the process image **contains** the text `taskhost.exe`. It does not check the folder or the full file name.
- `backgroundTaskHost.exe` contains that text, so it matched even though it is a different program.
- Child rule 61635 (level 0) cancels the alert when the parent is `services.exe` or `svchost.exe`. Because Sysmon did not record a parent, the exception could not apply and the alert stayed at level 12.

**Rule intent**
The description, the MITRE tag (process injection), and the exception rule together show that the rule is meant to catch the real `taskhost.exe` launched by an unusual parent. That is not what happened here.

**Verdict:** False Positive
**Action:** Closed.
**Recommendation:** Change rule 61634 to match the exact file name at the end of the path, for example `\\System32\\taskhostw?\.exe$`, so `backgroundTaskHost.exe` no longer matches, while a real taskhost with a bad parent, or a fake taskhost in the wrong folder, is still detected.

---

## Practice scenario: masquerading (written exercise)

**Scenario:** Rule 92205 fires again, but this time the user is `WS-FIN-01\analyst`, the process is `powershell.exe`, and the file is `C:\Windows\svch0st.exe`.

**Red flags**
- `svch0st` uses a zero instead of the letter "o", imitating the real `svchost.exe` (MITRE ATT&CK T1036, Masquerading).
- The real `svchost.exe` lives only in `C:\Windows\System32\`, not in `C:\Windows\`.
- PowerShell dropping an `.exe` is a common malware delivery pattern.
- The user is a normal interactive account, not a Windows service.

**Likely verdict:** True Positive until proven otherwise.

**Next steps**
1. Check the process tree: what launched PowerShell (Sysmon Event 1 `ParentImage`) and with what command line? A parent of Word or Outlook suggests phishing.
2. Check whether `svch0st.exe` actually ran (its own Sysmon Event 1).
3. Check for network connections from it (Sysmon Event 3), which could indicate command-and-control.
4. Look up the file hash on VirusTotal.
5. Escalate to Tier 2 with the evidence and follow the playbook (host isolation is often next).
6. Do not delete the file. It is evidence.

---

## Ticket 004: High-severity alert cluster during a lab session

| Field | Value |
|---|---|
| Host | WS-FIN-01 (10.0.50.20) |
| Time | 2026-11-26, 09:06 to 09:36 ET |
| Alerts | 61632 (level 12), 92213 (level 15), 91823 (level 14), 60204 (level 10) |

**Context gathered first:** the user (me) confirmed they connected remotely to the host from a Mac, started the lab at about 09:06, and ran a brute-force simulation at about 09:36. Nothing else was run.

| Time | Rule | Alert | Evidence | Verdict |
|---|---|---|---|---|
| 09:06 | 61632 (12) | Suspicious process smss.exe | Matches a new logon session on WS-FIN-01 at the start of the lab. smss.exe (Session Manager) creates sessions. | Benign |
| 09:18 | 92213 (15) | Executable dropped in folder commonly used by malware | File `__PSScriptPolicyTest_*.ps1` in the analyst Temp folder, created by `C:\Windows\System32\sdiagnhost.exe` (Windows troubleshooter host) as `analyst`. PowerShell creates this test file every time it starts. | Benign True Positive |
| 09:18 | 91823 (14) | PowerShell "Invoke-Command" | No script path (code ran in memory), so I read `scriptBlockText`: Microsoft's troubleshooter wrapper that *restricts* Invoke-Expression, with a Microsoft help URL and no encoded commands or downloads. The rule matched the text `InvokeCommand` inside `$ExecutionContext.InvokeCommand`. | False Positive |
| 09:36 | 60204 (10) | Multiple Windows logon failures | 10 failed logons against `support01`, generated on purpose as a brute-force simulation. | True Positive (authorized test) |

**Action:** Closed. Recommend tuning rule 91823 so it does not fire on `$ExecutionContext.InvokeCommand`. Rule 92058 (Application Compatibility Database) was left open and resolved in Ticket 005.
**Lesson:** sdiagnhost.exe is normally harmless, but it has been abused before (the 2022 "Follina" attack), so the deciding evidence was the script content, not the process name.

---

## Ticket 005: Rule 92058 "Application Compatibility Database launched" firing every hour

| Field | Value |
|---|---|
| Rule | 92058 – Application Compatibility Database launched |
| Level | 12 (high) |
| Count | 14 alerts over 7 days, then 24 per day |
| Host | WS-FIN-01 (10.0.50.20) |
| Dates | 2026-11-25 to 2026-12-03 |

**Evidence**
- Alerts came exactly one hour apart, at the same second each time, so the activity was automated, not a person.
- Image `C:\Windows\System32\sdbinst.exe`, command line `sdbinst.exe -m -bg`, parent `C:\Windows\System32\svchost.exe`, user `NT AUTHORITY\SYSTEM`. No custom `.sdb` file in the command line.
- First theory: the scheduled task `\Microsoft\Windows\Application Experience\SdbinstMergeDbTask`. **Disproved:** `Get-ScheduledTaskInfo` showed it had never run (LastRunTime 1999, result 267011, no next run).
- Took the parent process ID (6084) from the alert. `tasklist /svc /fi "PID eq 6084"` showed the svchost hosts **PcaSvc** (Program Compatibility Assistant service). Confirmed source.

**Side finding: 12-hour log gap.** No events from WS-FIN-01 between 22:32:56 on Dec 2 and 10:15:38 on Dec 3. The first event afterwards was 4616 "System time changed" (previousTime 22:33:09 ET, newTime 10:15:37 ET, changed by svchost). The host had been put to sleep, which froze the VM. Benign, confirmed by the user and by the logs.

**Why the rule matters:** sdbinst can be abused to install a malicious compatibility database that loads malware (MITRE ATT&CK T1546.011, Application Shimming). The normal hourly run uses `-m -bg`; an attack would install a custom `.sdb` file.

**Verdict:** Benign True Positive
**Action:** Added exception rule 100103 (level 0, child of 92058) that matches image, command line, parent, and user together. The first version failed because Wazuh stores Windows paths with doubled backslashes; I fixed it with `\\+` (one or more). Verified: Sysmon showed sdbinst ran at 11:09:52 on Dec 3, and no 92058 alert was created. sdbinst with a `.sdb` file still alerts.
**Lesson:** Finding *a* matching cause is not the same as finding *the* cause. I corrected my first theory when the evidence disagreed.

---

## Ticket 006: Unauthorized local admin account (full incident lifecycle)

Simulated incident: I played the attacker, then investigated and responded.

**Attack (2026-11-25)**
| Time (ET) | Event | Wazuh alert | Level |
|---|---|---|---|
| 10:25:31 | 4720 – `analyst` created account `support01` | User account enabled or created | 8 |
| 10:25:31 | 4732 – `support01` added to Users (automatic, 65 ms later) | Users Group Changed | 5 |
| 10:29:59 | 4732 – `support01` added to Administrators (4.5 minutes later, so deliberate) | Administrators Group Changed | 12 |
| 10:40–10:44 | 4625 – failed logons against `support01` | Logon Failure | 5 |

**Detection (2026-11-26):** a 10-attempt brute-force simulation triggered correlation rule 60204 "Multiple Windows Logon Failures" (level 10), where single failures were only level 5.

**Response (2026-11-27)**
1. **Contain:** `net user support01 /active:no` (4725)
2. **Collect evidence:** `net user support01` showed Account active: No, Account expires: Never, blank full name, member of Administrators and Users, and **Last logon: Never**, so the account was never used successfully.
3. **Remove admin rights:** `net localgroup administrators support01 /delete` (4733, level 12)
4. **Eradicate:** `net user support01 /delete` (4726, plus an automatic 4733 for Users)
5. **Verify:** all four response events appeared in Wazuh, and `net user` no longer lists the account.

**Impact:** a back door admin account was created but there is no evidence it was ever used.
**Lessons:** subject vs. target fields; timing separates automatic from deliberate actions; disable before deleting to preserve evidence.

---

## Ticket 007: Network password attack from an internal host, ending in a compromised account

Simulated attack from `kali-01` (10.0.50.30) against `WS-FIN-01` (10.0.50.20) over SMB, run across four sessions.

**1. Reconnaissance (2026-12-04)**
- `nmap -Pn -p 135,139,445,3389 10.0.50.20` showed all four ports **filtered**: Windows Firewall silently dropped the scan.
- Wazuh recorded nothing about the scan. Blocked connections are not logged by default and Sysmon only sees connections that happen, so **port scans are a blind spot** for endpoint logging.
- To continue the exercise, I opened port 445 **only to Kali**: `New-NetFirewallRule ... -LocalPort 445 -RemoteAddress 10.0.50.30` (least privilege), and removed the rule at the end of each session.
- NetExec's first connection leaked the OS build (26100), host name, SMB signing enabled, and SMBv1 disabled.
- Login attempts first timed out. Windows 11 slows down failed SMB logins (about 2 seconds each, visible in the event timestamps), which is a defense against guessing. A longer client timeout (`--smb-timeout 10`) let the test complete.

**2. Guessing account names (2026-12-04)**
- 5 guesses against `finance01`, an account that does not exist.
- Event 4625, **logon type 3** (network), source IP **10.0.50.30**, subStatus **0xC0000064** (user name does not exist).
- The attacker saw the same `STATUS_LOGON_FAILURE` for every guess, but the defender can see the real reason.

**3. Guessing a real account (2026-12-06)**
| Time (ET) | Event | Detail |
|---|---|---|
| 10:21:09 | 4624, rule 92652 (level 6) | ANONYMOUS LOGON over NTLM, NetExec gathering host information |
| 10:21:13–17 | 4625, rule 60122 (level 5) x3 | `analyst`, subStatus **0xC000006A** (real user, wrong password) |

Same rule and level as the fake-user attempts, but much higher risk: the attacker had a valid admin username. No 4624 for `analyst` followed, so the attack failed.
Search lesson: a search by event ID returned nothing, but a search by source IP found all events. When data should exist, check the search (filters, time range, spelling) and try another angle.

**4. Compromise (2026-12-07)**
- Created test account `hrlee` with the weak password `Welcome1`, which is on the attacker's list.
- NetExec: 3 failures, then success (`[+]`, no `Pwn3d!` because hrlee is not an admin). The tool stopped at the first success.
- The moment of compromise: **10:14:41, rule 92652 (level 6), "Successful Remote Logon, User: hrlee"**. On its own it looked routine, and its "possible pass-the-hash" description was wrong (a password was used).

**5. Detection: correlation rule 100104 (2026-12-07, tuned 2026-12-10)**
- First version: successful network logon (92652) after a failed logon (60122) from the **same IP** within 120 seconds, level 12. Fired at 10:33:49 on Dec 7.
- Weakness: one typo followed by a correct password would trigger it.
- Tuned to **3 failures within 60 seconds** (`frequency="3" timeframe="60"`) from the same IP.

| Test | Activity | Result |
|---|---|---|
| Attack (Dec 10, 10:55) | 3 failures, then success | **100104, level 12**: "Logon success after failures: hrlee from 10.0.50.30" |
| Typo (Dec 10, 11:01) | 1 failure, then success | Stayed at 92652, level 6. No false alarm. |

**Verdict:** True Positive (authorized simulation).
**Response:** deleted `hrlee`, removed the firewall rule, confirmed no successful logon for `analyst`.
**Escalation note if real:** an internal host scanning and guessing passwords is likely already compromised, so identify and isolate 10.0.50.30 and look for activity from the compromised account.
**Known limit:** a slow attacker (for example one guess every 5 minutes) stays under the threshold. That needs a separate rule over a longer window.

---

## Ticket 008: Confirmed account compromise via network brute force, WS-FIN-01

**Alert:** Rule 100104 (level 12) "Logon success after failures: hrlee from 10.0.50.30", 09:48:12 ET.

**Evidence**
- Three failed logons (4625) at 09:48:06, :08, :10, then a success (4624, logon type 3, network) at 09:48:12, all from 10.0.50.30. The even two-second spacing indicates automated guessing, not a human.
- Source 10.0.50.30 is an internal host.
- Post-compromise check: searched all activity for hrlee after 09:48:12 (`data.win.eventdata.user:hrlee`, and the session's logon ID) and found no process creation, no new accounts, and no onward logons. The SMB logon authenticated but ran nothing.
- Ruled out log tampering: the agent stayed Active and other events kept arriving from WS-FIN-01, so the lack of activity is real, not the result of a disabled agent or cleared log (checked for 1102 / service-stop events; none present).

**Verdict:** True Positive. The hrlee account is compromised, but the attacker had not yet acted on the access.

**Action taken:** Disabled hrlee (`net user hrlee /active:no`), preserved rather than deleted so it remains as evidence. Verified running processes for the account with `Get-Process -IncludeUserName` (none).

**Recommendation**
- Investigate and isolate 10.0.50.30. An internal host running password attacks is likely itself compromised.
- Reset hrlee's password and require a strong one; confirm no successful logon from 10.0.50.30 to any other host.
- Review why port 445 was reachable between those two machines.

**Lessons**
- For a confirmed compromise, contain first (disabling is fast, reversible, and preserves evidence), then investigate.
- "No evidence of activity" is itself a finding, but only after confirming logging was intact.
- Always read the result line of a containment command. A mistyped username ("harlee") silently contains nothing.
- The 100104 alert fired at the exact moment of compromise because it correlates the failures with the success. On their own the four underlying events were only levels 5, 5, 5, and 6.


---

## Ticket 009: Phishing email reported by user (fake overdue invoice)

**Reported by:** rlee@acme-finance.com, forwarded to the SOC inbox ("is this real?").
**Subject:** "Overdue Invoice #INV-80422 — service suspension in 24 hours"

**Verdict:** Phishing (malicious). Confidence high.

**Evidence**
- **Sender is not the company.** From `accounts@acme-invoices.co` impersonates ACME but is not the real domain (`acme-finance.com`). Return-Path points to a Hostinger VPS (`vps-4471.hostinger-host.io`, 193.201.9.52), and Reply-To is a third domain (`secure-ap-review.info`). Three unrelated domains in one email.
- **Authentication failed:** spf=softfail, dkim=none, dmarc=fail. A genuine sender would pass.
- **Sent by a bulk script:** `X-Mailer: PHPMailer` from a VPS, not a corporate mail server.
- **Malicious link:** displayed as an ACME page, but the real domain is **billing-portal.info** (`acme-finance.com` is a fake subdomain glued in front).
- **Dangerous attachment:** `Invoice_80422.pdf.htm` uses a double extension. The real type is `.htm` (HTML), which can host a credential-stealing form or script, not a PDF.
- **Social engineering:** manufactured urgency ("suspension in 24 hours," late fee, 14 days overdue).

**Actions**
- Did not open the attachment or visit the link (inspected text only).
- Recommend blocking `acme-invoices.co`, `billing-portal.info`, `secure-ap-review.info`, and IP 193.201.9.52.
- Search mail logs for other recipients; confirm rlee did not click the link or open the attachment.
- Report the message to the email security platform and purge it from inboxes.

**Method (phishing triage, 4 checks)**
1. Headers: compare From / Return-Path / Reply-To domains, and read the SPF/DKIM/DMARC result.
2. Links: find the real domain (last two labels before the first single "/"); watch for a trusted name used as a fake subdomain.
3. Attachment: check the true file type (double extensions, HTML or script posing as a document); look up the hash on VirusTotal without uploading the file.
4. Verdict and action: block the indicators, check who else got it, confirm the user didn't interact, report and purge.

**Lesson:** a "not found" result on VirusTotal does not mean a file is safe; brand-new (zero-day) malware looks the same. Weigh it with the other evidence.

---

## Ticket 010: Registry Run Key persistence, and a custom detection rule to catch it

**Technique:** T1547.001 — Boot or Logon Autostart Execution: Registry Run Keys.

**Simulation (attacker):** On WS-FIN-01 I added a current-user Run key with `reg.exe`:
`reg add "HKCU\...\CurrentVersion\Run" /v SecurityUpdate /d "powershell.exe -WindowStyle Hidden -Command calc.exe" /f`
A Run key runs its program at every logon, so this is persistence. `calc.exe` is a harmless stand-in for malware.

**Detection (built-in):** Wazuh rule 92302 (level 6) fired: "Registry entry to be executed on next logon was modified using command line application reg.exe." Evidence from the alert:
- `data.win.eventdata.targetObject`: `HKU\<SID>\...\CurrentVersion\Run\SecurityUpdate`
- `data.win.eventdata.details`: `powershell.exe -WindowStyle Hidden -Command calc.exe`
- Event ID 13 (Sysmon registry value set), image `reg.exe`.

**Why level 6 is not enough:** legitimate software writes Run keys too, so the base rule stays moderate and is easy to miss in a busy queue. The content is what makes this one malicious:
- An innocent name ("SecurityUpdate") hiding a command.
- A Run key launching **PowerShell** at all (normal entries point to an application's own .exe).
- `-WindowStyle Hidden` (runs invisibly).

**Custom rule 100105 (level 12):** raises severity only when a Run-key value contains a suspicious command (PowerShell/cmd/hidden/encoded/script engines). A normal Run key pointing to a real .exe does not match.

**Debugging it (the real lesson):** my first three versions did not fire. I was guessing the field group name (`sysmon_event_13`) and chaining options. Instead of iterating blindly, I pulled the raw event from `/var/ossec/logs/alerts/alerts.json` and read its actual fields:
- `groups`: `['sysmon', 'sysmon_eid13_detections', 'windows']` — the real group was `sysmon_eid13_detections`.
- Event ID 13, `targetObject`/`details` present, paths stored with doubled backslashes (so the path regex needs `\\+`).

After setting `if_group` to the real group name, 100105 fired at level 12: "Suspicious Run key persistence: powershell.exe -WindowStyle Hidden -Command calc.exe."

**Verdict:** True positive for the technique (benign true positive on the payload — calc.exe in the lab). A detection rule flags the suspicious behavior; the analyst judges the payload.

**Response:** removed the Run key (`reg delete ... /v SecurityUpdate /f`).

**Lessons:**
- Rules detect behavior (hidden PowerShell in a Run key), not whether the payload is malware.
- When a rule will not fire, read the raw event (alerts.json) for its true groups and fields instead of guessing.
- Wazuh stores Windows registry paths with doubled backslashes; full-path matches need `\\+`.

---

## Ticket 011: SSH brute-force attack against the Linux SIEM server

**Technique:** T1110.001 — Brute Force: Password Guessing (over SSH).

**Target:** siem-01 (10.0.50.10), Ubuntu. SSH is the most-attacked service on the internet, so it is a realistic target. Wazuh monitors siem-01's own logs through the local agent (000), reading `/var/log/auth.log`.

**Simulation (attacker, from kali-01 10.0.50.30):**
- First run: `hydra -l analyst -P sshpw.txt ssh://10.0.50.10 -t 4` — 6 wrong passwords against the valid user `analyst`.
- Second run: 14 wrong passwords, to cross the correlation threshold.

**Detection:**
| Rule | Level | Meaning |
|---|---|---|
| 5760 | 5 | sshd: authentication failed (one failure, from the SSH service) |
| 5503 | 5 | PAM: user login failed (the same failure, seen by the PAM auth layer) |
| 5763 | 10 | sshd: brute force trying to get access to the system |
| 2502 | 10 | syslog: user missed the password more than one time |

Key observations:
- Each failed login produced two level-5 alerts (sshd rule 5760 and PAM rule 5503) — two layers logging the same event.
- The first run (6 failures) produced only level-5 alerts. The brute-force correlation rule did not fire because the burst was below the threshold (about 8 failures in a short window from one source).
- The second run (14 failures) crossed the threshold, and Wazuh's built-in correlation raised level-10 alerts 5763 and 2502. These ship with Wazuh; no custom rule was needed.

**Was it successful?** Searched `data.srcip:10.0.50.30 AND rule.id:5715` (5715 = sshd authentication success). **No results**, so no login succeeded. This was an attempted brute force, not a compromise. (A successful login would have appeared as rule 5715 from the same IP.)

**Verdict:** True positive, attempted SSH brute force, failed.

**Response / hardening (if real and external):** block the source IP at the firewall; disable SSH password authentication and require SSH keys (which makes password guessing pointless); deploy fail2ban to auto-block repeat offenders; ensure root login over SSH is disabled.

**Lessons:**
- Linux detection mirrors Windows: auth.log ≈ Security log, `data.srcip` ≈ `data.win.eventdata.ipAddress`, 5760 ≈ 4625, 5763 ≈ 60204, 5715 ≈ 4624. The skills transfer; only the field and rule names change.
- Correlation thresholds matter: a small burst stays as low individual alerts; the attack only stands out once it crosses the threshold.
- Always check for a success event after a burst of failures — that is what separates an attempt from a compromise.
