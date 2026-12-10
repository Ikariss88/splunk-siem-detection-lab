# Incident Report — MITRE ATT&CK T1003.001 (OS Credential Dumping: LSASS Memory)

| Field | Value |
| :--- | :--- |
| **Incident ID** | `INC-LAB-20261211-T1003` |
| **Technique** | `T1003.001` — OS Credential Dumping: LSASS Memory |
| **Tactic** | Credential Access (`TA0006`) |
| **Severity / Priority** | **CRITICAL** (P1 — Immediate Containment) |
| **Detection Rule** | [T1003.001_lsass_credential_dump.spl](../detections/T1003.001_lsass_credential_dump.spl) / Saved Search `T1003.001 - LSASS Memory Access / Credential Dumping` |
| **Telemetry Source** | `index=sysmon` — Sysmon Event ID `10` (`ProcessAccess`) & Event ID `1` (`ProcessCreate`) |
| **Target Host** | `win10-target` (`192.168.56.101`, Windows 10 Pro x64) |
| **Affected Account** | `WIN10-TARGET\ikaris88` accessing `NT AUTHORITY\SYSTEM` (`lsass.exe`, `PID 656`) |
| **Detection Status** | **True Positive (Controlled Purple Team Simulation)** |

---

## 1. Executive Summary

Between `2026-12-10 22:25:31 UTC` and `2026-12-10 22:25:42 UTC` (`2026-12-11 05:25:31`–`05:25:42 +0700`), two distinct LSASS credential-dumping methods executed under `WIN10-TARGET\ikaris88` against `C:\Windows\system32\lsass.exe` (`PID 656`, `TargetProcessGUID={3dd38326-1e42-6b1b-0c00-000000000300}`):
1. **Sysinternals ProcDump (`procdump.exe` -> `ProcDump64.exe`)**: Executed `-accepteula -ma lsass.exe C:\Windows\Temp\lsass_dump.dmp` with `GrantedAccess=0x1fffff` (`PROCESS_ALL_ACCESS`).
2. **LOLBin `rundll32.exe` + `comsvcs.dll MiniDump`**: Executed `C:\Windows\System32\rundll32.exe C:\windows\System32\comsvcs.dll MiniDump 656 C:\Users\ikaris88\AppData\Local\Temp\lsass-comsvcs.dmp full`, requesting `GrantedAccess=0x1410` and `0x1fffff` with `comsvcs.dll` and `dbgcore.DLL` observed directly in the Sysmon `CallTrace`.

---

## 2. Verified Telemetry & Forensic Evidence

### 2.1 Process Creation & LSASS ProcessAccess Timeline

| Timestamp (UTC) | Event ID | EventRecordID | Source Process (PID) | Target / Action | GrantedAccess / Key Indicators |
| :--- | :---: | :---: | :--- | :--- | :--- |
| `2026-12-10 22:25:31.350` | `1` | `1765` | `cmd.exe` (`960`) -> `procdump.exe` (`5096`) | `C:\AtomicRedTeam\ExternalPayloads\procdump.exe -accepteula -ma lsass.exe C:\Windows\Temp\lsass_dump.dmp` | SHA256 `099FD0CD771B583D283814A225A8FBBDB3FAA47CC8A644568D6201893AD76BD9` |
| `2026-12-10 22:25:31.540` | `10` | `1767` | `procdump.exe` (`5096`) -> `lsass.exe` (`656`) | `SourceUser=WIN10-TARGET\ikaris88`, `TargetUser=NT AUTHORITY\SYSTEM` | **`0x1fffff`**, `CallTrace`: `...\|procdump.exe+c233\|procdump.exe+2bb19\|...` |
| `2026-12-10 22:25:31.559` | `1` | `1769` | `procdump.exe` (`5096`) -> `ProcDump64.exe` (`4712`) | Dropped & executed `C:\Users\ikaris88\AppData\Local\Temp\PDMD0FB.tmp\ProcDump64.exe` | SHA256 `22C2A2B09ADE73A342A18DAB838354385F73FC98E324B9903FD61FFF949C5124` |
| `2026-12-10 22:25:31.665` & `.697` | `10` | `1771`, `1773` | `ProcDump64.exe` (`4712`) -> `lsass.exe` (`656`) | 2 LSASS access events from extracted 64-bit ProcDump | **`0x1fffff`**, `CallTrace`: `...\|dbgcore.DLL+e5b1\|...\|ProcDump64.exe+17689\|...` |
| `2026-12-10 22:25:42.349` | `1` | `1793` | `powershell.exe` (`6900`) -> `rundll32.exe` (`3772`) | `"C:\Windows\System32\rundll32.exe" C:\windows\System32\comsvcs.dll MiniDump 656 C:\Users\ikaris88\AppData\Local\Temp\lsass-comsvcs.dmp full` | SHA256 `00BE065F405E93233CC2F0012DEFDCBB1D6817B58969D5FFD9FD72FC4783C6F4` |
| `2026-12-10 22:25:42.484` & `.500` | `10` | `1794`, `1796` | `rundll32.exe` (`3772`) -> `lsass.exe` (`656`) | `comsvcs.dll` `MiniDump` handle acquisition + full memory read | **`0x1410`** (`1794`) and **`0x1fffff`** (`1796`); `CallTrace`: `...\|dbgcore.DLL+6e9b\|comsvcs.dll+22782\|rundll32.exe+42eb\|...` |

---

## 3. Splunk Detection Rule & Live Output

**Detection Engineering Refinement**: During Phase 3 validation, the baseline query used `stats count by Computer, User, SourceImage, GrantedAccess`, which returned `0` rows because Sysmon Event ID `10` emits `SourceUser` and `TargetUser` instead of `User`. Updating the aggregation to `SourceUser`, expanding `GrantedAccess` masks (`0x1438`, `0x143a`, `0x1f3fff`), and excluding Windows Defender (`MsMpEng.exe`) produced clean, high-fidelity hits.

**SPL Query (`detections/T1003.001_lsass_credential_dump.spl`):**
```spl
index=sysmon EventCode=10 TargetImage="*lsass.exe" (GrantedAccess="0x1010" OR GrantedAccess="0x1410" OR GrantedAccess="0x1438" OR GrantedAccess="0x143a" OR GrantedAccess="0x1fffff" OR GrantedAccess="0x1f1fff" OR GrantedAccess="0x1f3fff") NOT SourceImage="C:\\Program Files\\Windows Defender\\MsMpEng.exe"
| stats count by Computer, SourceUser, SourceImage, GrantedAccess
| eval risk="CRITICAL", technique="T1003.001"
```

**Verified Splunk Query Result (`4` rows returned):**

![T1003.001 Splunk Detection](../screenshots/T1003.001_detection.png)

| Computer | SourceUser | SourceImage | GrantedAccess | count | risk | technique |
| :--- | :--- | :--- | :--- | :---: | :---: | :--- |
| `win10-target` | `WIN10-TARGET\ikaris88` | `C:\AtomicRedTeam\ExternalPayloads\procdump.exe` | `0x1fffff` | `1` | `CRITICAL` | `T1003.001` |
| `win10-target` | `WIN10-TARGET\ikaris88` | `C:\Users\ikaris88\AppData\Local\Temp\PDMD0FB.tmp\ProcDump64.exe` | `0x1fffff` | `2` | `CRITICAL` | `T1003.001` |
| `win10-target` | `WIN10-TARGET\ikaris88` | `C:\Windows\System32\rundll32.exe` | `0x1410` | `1` | `CRITICAL` | `T1003.001` |
| `win10-target` | `WIN10-TARGET\ikaris88` | `C:\Windows\System32\rundll32.exe` | `0x1fffff` | `1` | `CRITICAL` | `T1003.001` |

---

## 4. False-Positive & Detection Tuning Notes

1. **Sysmon EID 10 Schema (`SourceUser` vs `User`)**: Always group Event ID `10` rules by `SourceUser` (not `User`), as Splunk's `stats ... by` drops rows where any grouping field is null.
2. **Windows Defender (`MsMpEng.exe`)**: Before tuning, `MsMpEng.exe` (`NT AUTHORITY\SYSTEM`) generated `12` events with `0x1410` and `3` events with `0x1fffff` against `lsass.exe` (in addition to `914` `0x1000` and `7` `0x101000` routine scans). Excluding `C:\Program Files\Windows Defender\MsMpEng.exe` eliminated AV noise while preserving all malicious dumpers.
3. **Sysmon Config (`sysmon-config.xml`)**: SwiftOnSecurity's default config leaves `<ProcessAccess onmatch="include"/>` empty for some versions; explicitly including `<TargetImage condition="image">lsass.exe</TargetImage>` is mandatory to capture Event ID `10` credential-dump telemetry.

---

## 5. Containment, Eradication & Hardening

- **Containment & Credential Reset**: Immediately isolate the endpoint, delete any `.dmp` files (`C:\Windows\Temp\lsass_dump.dmp`, `%TEMP%\lsass-comsvcs.dmp`), and rotate credentials (including NTLM hashes and Kerberos TGTs if domain-joined) for accounts active on the host.
- **Hardening**:
  - Enable **LSA Protection (`RunAsPPL = 1`)** under `HKLM\SYSTEM\CurrentControlSet\Control\Lsa` to block non-protected processes (`procdump.exe`, `rundll32.exe`) from obtaining `PROCESS_VM_READ` / `PROCESS_ALL_ACCESS` handles to `lsass.exe`.
  - Enable **Credential Guard** (VBS) on supported Windows 10/11 Enterprise/Pro systems.
  - Enable Microsoft Defender **ASR Rule** *Block credential stealing from the Windows local security authority subsystem (`9e6c4e1f-7d60-472f-ba1a-a39ef669e4b2`)*.
