# Incident Report — MITRE ATT&CK T1082 (System Information Discovery)

| Field | Value |
| :--- | :--- |
| **Incident ID** | `INC-LAB-20261211-T1082` |
| **Technique** | `T1082` — System Information Discovery |
| **Tactic** | Discovery (`TA0007`) |
| **Severity / Priority** | **MEDIUM** (P3 — Triage & Correlate) |
| **Detection Rule** | [T1082_system_discovery.spl](../detections/T1082_system_discovery.spl) / Saved Search `T1082 - System Discovery Enumeration Commands` |
| **Telemetry Source** | `index=sysmon` — Sysmon Event ID `1` (`ProcessCreate`, `XmlWinEventLog:Microsoft-Windows-Sysmon/Operational`) |
| **Target Host** | `win10-target` (`192.168.56.101`, Windows 10 Pro x64) |
| **Affected Account** | `WIN10-TARGET\ikaris88` (LogonId `0x340ae`, `IntegrityLevel=High`) |
| **Detection Status** | **True Positive (Controlled Purple Team Simulation)** |

---

## 1. Executive Summary

Between `2026-12-10 22:25:59 UTC` and `2026-12-10 22:27:42 UTC` (`2026-12-11 05:25:59`–`05:27:42 +0700`), `WIN10-TARGET\ikaris88` executed a rapid burst of system, network, and user-context discovery commands (`systeminfo`, `ipconfig /all`, `whoami`, and `reg query HKLM\SYSTEM\CurrentControlSet\Services\Disk\Enum`) within a single 5-minute aggregation window (`2026-12-11 05:25:00 +0700`), triggering `T1082` with `15` total discovery events across `6` unique command lines.

---

## 2. Verified Telemetry & Forensic Timeline

| Timestamp (UTC) | EventRecordID | PID / Parent PID | Image | CommandLine | ParentCommandLine |
| :--- | :---: | :--- | :--- | :--- | :--- |
| `2026-12-10 22:25:59.757` | `1818` | `3352` / `2668` | `C:\Windows\System32\cmd.exe` | `"cmd.exe" /c systeminfo & reg query HKLM\SYSTEM\CurrentControlSet\Services\Disk\Enum` | `"powershell.exe" -ExecutionPolicy Bypass -WindowStyle Maximized -NoExit -File C:\Temp\run-phase2-visible.ps1` |
| `2026-12-10 22:25:59.891` | `1819` | `2264` / `3352` | `C:\Windows\System32\systeminfo.exe` | `systeminfo` | `"cmd.exe" /c systeminfo & reg query ...` |
| `2026-12-10 22:26:04.427` | `1838` | `4292` / `2668` | `C:\Windows\System32\cmd.exe` | `"C:\Windows\system32\cmd.exe" /c "whoami & ipconfig /all & systeminfo \| findstr /B /C:"OS Name" /C:"OS Version""` | `"powershell.exe" ... -File C:\Temp\run-phase2-visible.ps1` |
| `2026-12-10 22:26:04.489` | `1839` | `6376` / `4292` | `C:\Windows\System32\whoami.exe` | `whoami` | `"C:\Windows\system32\cmd.exe" /c "whoami & ipconfig /all & ..."` |
| `2026-12-10 22:26:04.593` | `1840` | `5784` / `4292` | `C:\Windows\System32\ipconfig.exe` | `ipconfig /all` | `"C:\Windows\system32\cmd.exe" /c "whoami & ipconfig /all & ..."` |
| `2026-12-10 22:26:05.988` | `1841` | `1456` / `4292` | `C:\Windows\System32\systeminfo.exe` | `systeminfo` | `"C:\Windows\system32\cmd.exe" /c "whoami & ipconfig /all & ..."` |
| `2026-12-10 22:26:23`–`22:27:42` | `1875`, `1896`, `1922`, `1951`, `1999`, `2004` | `2800`, `6768`, `1484`, `5056`, `888`, `4736` / `2668` | `C:\Windows\System32\whoami.exe` | `"C:\Windows\system32\whoami.exe"` | `"powershell.exe" ... -File C:\Temp\run-phase2-visible.ps1` |

---

## 3. Splunk Detection Rule & Live Output

**Detection Engineering Refinement**: The initial `T1082` query grouped by `CommandLine` (`stats count by _time, Computer, User, CommandLine | where count >= 3`), which only alerted when an identical command repeated 3+ times and missed a multi-command enumeration burst (`whoami` + `ipconfig` + `systeminfo` occurring once each). Updating the aggregation to group by `_time, Computer, User` with `values(CommandLine)` and `dc(CommandLine) as UniqueCommands` reliably catches multi-utility reconnaissance bursts.

**SPL Query (`detections/T1082_system_discovery.spl`):**
```spl
index=sysmon EventCode=1 (CommandLine="*whoami*" OR CommandLine="*net user*" OR CommandLine="*systeminfo*" OR CommandLine="*ipconfig*" OR CommandLine="*net group*" OR CommandLine="*nltest*")
| bin _time span=5m
| stats count values(CommandLine) as CommandLines dc(CommandLine) as UniqueCommands by _time, Computer, User
| where count >= 3
| eval risk="MEDIUM", technique="T1082"
```

**Verified Splunk Query Result (`3` rows returned):**

![T1082 Splunk Detection](../screenshots/T1082_detection.png)

| _time (+0700) | Computer | User | count | UniqueCommands | CommandLines | risk | technique |
| :--- | :--- | :--- | :---: | :---: | :--- | :---: | :--- |
| `2026-12-11T05:15:00` | `win10-target` | `WIN10-TARGET\Administrator` | `10` | `1` | `"C:\Windows\system32\whoami.exe"` *(lab setup verification)* | `MEDIUM` | `T1082` |
| `2026-12-11T05:20:00` | `win10-target` | `WIN10-TARGET\Administrator` | `5` | `1` | `"C:\Windows\system32\whoami.exe"` *(lab setup verification)* | `MEDIUM` | `T1082` |
| `2026-12-11T05:25:00` | `win10-target` | `WIN10-TARGET\ikaris88` | `15` | `6` | `whoami`, `ipconfig /all`, `systeminfo`, `cmd.exe /c "whoami & ipconfig /all & systeminfo ..."`, `cmd.exe /c systeminfo & reg query ...`, `"C:\Windows\system32\whoami.exe"` | `MEDIUM` | `T1082` |

---

## 4. False-Positive & Detection Tuning Notes

1. **Single-Command Repetition vs. Multi-Tool Discovery**: The `05:15` and `05:20` windows show `UniqueCommands=1` from repeated `whoami.exe` privilege checks during administrative setup. Adding `| where UniqueCommands >= 2 AND count >= 3` reduces single-command administrative script noise while preserving multi-command reconnaissance bursts (`UniqueCommands=6` at `05:25`).
2. **Risk Correlation**: Elevate priority to `HIGH` if a `T1082` burst occurs within ±10 minutes of `T1059.001` or `T1003.001` on the same `Computer` and `User`.

---

## 5. Containment, Eradication & Hardening

- **Triage & Containment**: Correlate discovery bursts with preceding process creation (`ParentImage`) and subsequent lateral movement or credential access (`T1003.001`).
- **Hardening**:
  - Restrict non-administrative interactive shell discovery where feasible and monitor `cmd.exe` / `powershell.exe` spawning chained reconnaissance binaries (`whoami.exe`, `systeminfo.exe`, `nltest.exe`).
  - Baseline IT helpdesk/RMM discovery scripts by `ParentImage` and signed script paths.
