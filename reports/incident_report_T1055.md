# Incident Report — MITRE ATT&CK T1055.001 (Process Injection: DLL Injection via CreateRemoteThread)

| Field | Value |
| :--- | :--- |
| **Incident ID** | `INC-LAB-20261211-T1055` |
| **Technique** | `T1055.001` — Process Injection: Dynamic-link Library Injection |
| **Tactic** | Defense Evasion (`TA0005`), Privilege Escalation (`TA0004`) |
| **Severity / Priority** | **CRITICAL** (P1 — Immediate Response) |
| **Detection Rule** | [T1055.001_process_injection.spl](../detections/T1055.001_process_injection.spl) / Saved Search `T1055.001 - Process Injection via CreateRemoteThread` |
| **Telemetry Source** | `index=sysmon` — Sysmon Event ID `8` (`CreateRemoteThread`) & Event ID `1` (`ProcessCreate`) |
| **Target Host** | `win10-target` (`192.168.56.101`, Windows 10 Pro x64) |
| **Affected Account** | `WIN10-TARGET\ikaris88` (LogonId `0x340ae`, `IntegrityLevel=High`) |
| **Detection Status** | **True Positive (Controlled Purple Team Simulation)** |

---

## 1. Executive Summary

At `2026-12-10 22:25:14.218 UTC` (`2026-12-11 05:25:14 +0700`), Sysmon Event ID `8` (`CreateRemoteThread`) detected cross-process thread injection on `win10-target`. A PowerShell parent process (`PID 5708`) spawned `notepad.exe` (`PID 6336`) and subsequently invoked the Microsoft-signed LOLBin `mavinject.exe` (`PID 1484`) with `/INJECTRUNNING` to inject `C:\AtomicRedTeam\atomics\T1055.001\src\x64\T1055.001.dll` into `notepad.exe` (`NewThreadId=4408`, `StartFunction=LoadLibraryW` in `KERNEL32.DLL`).

---

## 2. Verified Telemetry & Forensic Chain

| Timestamp (UTC) | Event ID | EventRecordID | Process / Source -> Target | Details / Indicators |
| :--- | :---: | :---: | :--- | :--- |
| `2026-12-10 22:25:06.047` | `1` | `1702` | `powershell.exe` (`2668`) -> `powershell.exe` (`5708`) | `CommandLine`: `"powershell.exe" & {$mypid = (Start-Process notepad -PassThru).id; mavinject $mypid /INJECTRUNNING ...}` |
| `2026-12-10 22:25:13.476` | `1` | `1735` | `powershell.exe` (`5708`) -> `notepad.exe` (`6336`) | `ProcessGuid={3dd38326-26c9-6b1b-ea03-000000000300}`, SHA256 `BAEFAFD4C558E8EC66A5772B8AC8DC18D51789CCAF97BE5FC66CD63A71CAF75C` |
| `2026-12-10 22:25:14.150` | `1` | `1736` | `powershell.exe` (`5708`) -> `mavinject.exe` (`1484`) | `CommandLine`: `"C:\Windows\system32\mavinject.exe" 6336 /INJECTRUNNING C:\AtomicRedTeam\atomics\T1055.001\src\x64\T1055.001.dll`<br>SHA256 `46A9C5234B3CC5352B5CC562B240AED83040CF993A4625C69174CF746CB1FA8D` |
| `2026-12-10 22:25:14.218` | `8` | `1737` | `mavinject.exe` (`1484`) -> `notepad.exe` (`6336`) | `NewThreadId=4408`, `StartAddress=0x00007FFA38D001F0`, `StartModule=C:\Windows\System32\KERNEL32.DLL`, `StartFunction=LoadLibraryW`, `SourceUser=WIN10-TARGET\ikaris88` |

---

## 3. Splunk Detection Rule & Live Output

**SPL Query (`detections/T1055.001_process_injection.spl`):**
```spl
index=sysmon EventCode=8
| eval injector=replace(SourceImage,".*\\\\",""), target=replace(TargetImage,".*\\\\","")
| where injector != target
| stats count by Computer, SourceImage, TargetImage, StartAddress, StartModule
| eval risk="CRITICAL", technique="T1055.001"
```

**Verified Splunk Query Result (`2` rows returned):**

![T1055.001 Splunk Detection](../screenshots/T1055.001_detection.png)

| Computer | SourceImage | TargetImage | StartAddress | StartModule | count | risk | technique |
| :--- | :--- | :--- | :--- | :--- | :---: | :---: | :--- |
| `win10-target` | `C:\Windows\System32\mavinject.exe` | `C:\Windows\System32\notepad.exe` | `0x00007FFA38D001F0` | `C:\Windows\System32\KERNEL32.DLL` | `1` | `CRITICAL` | `T1055.001` |
| `win10-target` | `C:\Windows\System32\VBoxTray.exe` | `C:\Windows\System32\csrss.exe` | `0xFFFFF74F9A6720D0` | `-` | `1` | `CRITICAL` | `T1055.001` |

---

## 4. False-Positive & Detection Tuning Notes

1. **VirtualBox Guest Additions (`VBoxTray.exe` -> `csrss.exe`)**: EventRecordID `1114` (`2026-12-10 22:18:37.161 UTC`) recorded `C:\Windows\System32\VBoxTray.exe` creating a remote thread into `csrss.exe`. This is normal VirtualBox Guest Additions display/clipboard integration behavior in virtualized environments.
   - **Recommended Tuning**: Maintain a narrowly scoped exclusion (`NOT (SourceImage="C:\\Windows\\System32\\VBoxTray.exe" AND TargetImage="C:\\Windows\\System32\\csrss.exe")`) only after verifying Authenticode signature integrity on `VBoxTray.exe`.
2. **LOLBin `mavinject.exe` Monitoring**: Pair Event ID `8` (`StartFunction=LoadLibraryW`) with a companion Event ID `1` alert on `mavinject.exe` invoked with `/INJECTRUNNING` from non-App-V parent processes.

---

## 5. Containment, Eradication & Hardening

- **Containment**: Terminate the injected target process (`notepad.exe`, `PID 6336`) and inspect `T1055.001.dll` disk artifacts and Sysmon Event ID `7` (`ImageLoad`) if enabled. (In the simulation, `Stop-Process -processname notepad` terminated the target immediately after injection.)
- **Hardening**:
  - Block unauthorized execution of `mavinject.exe` via **AppLocker / WDAC** where Microsoft App-V is not deployed.
  - Enable Attack Surface Reduction (ASR) rules and EDR behavioral blocking on cross-process `WriteProcessMemory` + `CreateRemoteThread` into system/GUI binaries (`notepad.exe`, `svchost.exe`, `explorer.exe`).
