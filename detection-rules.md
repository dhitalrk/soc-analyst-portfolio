# Custom Detection Rules

Rules I wrote for Wazuh on top of Sysmon process-creation events (Sysmon Event 1). The full XML is in [detections/local_rules.xml](detections/local_rules.xml).

| Rule | Level | Detects | MITRE ATT&CK | How I tested it |
|---|---|---|---|---|
| 100100 | 5 | Notepad starting (practice rule) | – | Opened Notepad. Two alerts showed the full chain: PowerShell → notepad.exe launcher → the real Notepad app |
| 100101 | 12 | Word, Excel, PowerPoint, or Outlook starting PowerShell or cmd (malicious document pattern) | T1204.002 User Execution: Malicious File | No Office in the lab, so I copied `cmd.exe` to `winword.exe` and started PowerShell from it |
| 100102 | 12 | A program named like an Office app whose built-in name (`OriginalFileName`) is not an Office app (renamed tool) | T1036.003 Masquerading: Rename System Utilities | Ran the fake `winword.exe`. Alert: "winword.exe is really Cmd.Exe" |
| 100103 | 0 | Exception that silences the normal hourly `sdbinst.exe -m -bg` run, while still alerting on sdbinst with a custom `.sdb` file | Tuning for T1546.011 | Confirmed in Sysmon that sdbinst ran, and that no 92058 alert was created |

## How I build a rule

1. **Start from a question**, for example: "Should Word ever start PowerShell?"
2. **Match the end of the path exactly** (`\\name\.exe$`), not any text that contains the name, to avoid false matches.
3. **Test the syntax before restarting:** `sudo /var/ossec/bin/wazuh-analysisd -t`
4. **Restart and simulate** the behavior safely.
5. **Verify at both ends:** the event in Sysmon on the endpoint, and the alert (or its absence) in Wazuh.

## Things I learned the hard way

- **Wazuh stores Windows paths with doubled backslashes.** Rules that match the end of a path work either way, but full-path rules need `\\+`.
- **A rule that trusts file names can be fooled by renaming.** Rule 100101 misses a renamed `winword.exe`, which is why rule 100102 checks `OriginalFileName`.
- **`OriginalFileName` is reliable for renamed Microsoft tools, but attacker-built malware can set its own.** Also check the folder, signature, and hash.
- **Exceptions should be as narrow as possible.** Rule 100103 requires all four fields to match, so an attacker running the real sdbinst with their own file is still caught.
