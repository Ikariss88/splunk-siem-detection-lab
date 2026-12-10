# Incident Report — MITRE ATT&CK T1547.001 (Boot or Logon Autostart Execution: Registry Run Keys)

| Field | Value |
| :--- | :--- |
| **Incident ID** | `INC-LAB-20261211-T1547` |
| **Technique** | `T1547.001` — Boot or Logon Autostart Execution: Registry Run Keys / Startup Folder |
| **Tactic** | Persistence (`TA0003`), Privilege Escalation (`TA0004`) |
| **Severity / Priority** | **HIGH** (P2 — Investigate & Remediate Persistence) |
| **Detection Rule** | [T1547.001_registry_persistence.spl](../detections/T1547.001_registry_persistence.spl) / Saved Search `T1547.001 - Registry Run / RunOnce Key Persistence` |
| **Telemetry Source** | `index=sysmon` — Sysmon Event ID `13` (`RegistryEvent (Value Set)`) & Event ID `1` (`ProcessCreate`) |
| **Target Host** | `win10-target` (`192.168.56.101`, Windows 10 Pro x64) |
| **Affected Account** | `WIN10-TARGET\ikaris88` (SID `S-1-5-21-2226974713-3516528776-2865614524-1000`, LogonId `0x340ae`) |
| **Detection Status** | **True Positive (Controlled Purple Team Simulation — Cleaned Up)** |

---

## 1. Executive Summary

At `2026-12-10 22:26:24.345 UTC` (`2026-12-11 05:26:24 +0700`), Sysmon Event ID `13` (`RuleName=T1060,RunKey`, `EventType=SetValue`) alerted on `win10-target` when `reg.exe` (`PID 6272`) created a user-level autostart persistence value under `HKU\S-1-5-21-2226974713-3516528776-2865614524-1000\SOFTWARE\Microsoft\Windows\CurrentVersion\Run\Atomic Red Team` pointing to `C:\Path\AtomicRedTeam.exe`. Automated simulation cleanup removed the key at `2026-12-10 22:27:44.967 UTC`.

---

## 2. Verified Telemetry & Forensic Timeline

| Timestamp (UTC) | Event ID | EventRecordID | Process (PID) | Action / Target | Key Telemetry |
| :--- | :---: | :---: | :--- | :--- | :--- |
| `2026-12-10 22:26:24.209` | `1` | `1876` | `cmd.exe` (`4896`) | Spawned from `powershell.exe` (`2668`) | `"cmd.exe" /c REG ADD "HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Run" /V "Atomic Red Team" /t REG_SZ /F /D "C:\Path\AtomicRedTeam.exe"` (SHA256 `265B69033CEA7A9F8214A34CD9B17912909AF46C7A47395DD7BB893A24507E59`) |
| `2026-12-10 22:26:24.314` | `1` | `1877` | `reg.exe` (`6272`) | Spawned from `cmd.exe` (`4896`) | `REG ADD "HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Run" /V "Atomic Red Team" /t REG_SZ /F /D "C:\Path\AtomicRedTeam.exe"` (SHA256 `C0E25B1F9B22DE445298C1E96DDFCEAD265CA030FA6626F61A4A4786CC4A3B7D`) |
| `2026-12-10 22:26:24.345` | `13` | `1878` | `reg.exe` (`6272`) | `EventType=SetValue`, `RuleName=T1060,RunKey` | `TargetObject`: `HKU\S-1-5-21-2226974713-3516528776-2865614524-1000\SOFTWARE\Microsoft\Windows\CurrentVersion\Run\Atomic Red Team`<br>`Details`: `C:\Path\AtomicRedTeam.exe` |
| `2026-12-10 22:27:44.967` | `1` | `2007` | `reg.exe` (`980`) | Cleanup deletion (`cmd.exe` `6272`) | `REG DELETE "HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Run" /V "Atomic Red Team" /f` |

---

## 3. Splunk Detection Rule & Live Output

**SPL Query (`detections/T1547.001_registry_persistence.spl`):**
```spl
index=sysmon EventCode=13 (TargetObject="*\\CurrentVersion\\Run*" OR TargetObject="*\\CurrentVersion\\RunOnce*") NOT (Image="*\\regedit.exe" OR Image="*\\msiexec.exe")
| stats count by Computer, User, Image, TargetObject, Details
| eval risk="HIGH", technique="T1547.001"
```

**Verified Splunk Query Result (`2` rows returned):**

![T1547.001 Splunk Detection](../screenshots/T1547.001_detection.png)

| Computer | User | Image | TargetObject | Details | count | risk | technique |
| :--- | :--- | :--- | :--- | :--- | :---: | :---: | :--- |
| `win10-target` | `WIN10-TARGET\ikaris88` | `C:\Windows\system32\reg.exe` | `HKU\S-1-5-21-2226974713-3516528776-2865614524-1000\SOFTWARE\Microsoft\Windows\CurrentVersion\Run\Atomic Red Team` | `C:\Path\AtomicRedTeam.exe` | `1` | `HIGH` | `T1547.001` |
| `win10-target` | `NT AUTHORITY\SYSTEM` | `C:\Windows\system32\rundll32.exe` | `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce\GrpConv` | `grpconv -o` | `3` | `HIGH` | `T1547.001` |

---

## 4. False-Positive & Detection Tuning Notes

1. **Windows OS First-Logon Group Conversion (`RunOnce\GrpConv`)**: During initial Windows 10 setup, `NT AUTHORITY\SYSTEM` executed `rundll32.exe` (`Details=grpconv -o`) modifying `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce\GrpConv` (`3` times).
   - **Recommended Tuning**: Baseline and suppress `Image="C:\\Windows\\system32\\rundll32.exe" TargetObject="*\\CurrentVersion\\RunOnce\\GrpConv" Details="grpconv -o"` when `User="NT AUTHORITY\\SYSTEM"`, while continuing to alert on any unexpected `reg.exe`, `powershell.exe`, or unsigned binary writing to `Run` / `RunOnce`.
2. **HKCU -> HKU Mapping**: Notice `REG ADD "HKCU\..."` resolves in Sysmon Event ID `13` to the explicit user SID hive `HKU\S-1-5-21-...\SOFTWARE\Microsoft\Windows\CurrentVersion\Run\...`; wildcarding `*\\CurrentVersion\\Run*` correctly catches both `HKLM` and `HKU` hives.

---

## 5. Containment, Eradication & Hardening

- **Eradication**: Remove unauthorized `Run` / `RunOnce` values (`reg delete ... /f`) and quarantine the referenced binary payload (`Details` path). Verified clean on `win10-target` post-cleanup.
- **Hardening**:
  - Audit and restrict registry write permissions on `HKLM\...\Run*` and monitor `reg.exe` / PowerShell `Set-ItemProperty` writes to `Run` / `RunOnce` keys.
  - Enable **Sysmon Event ID 12/13/14** rules covering `Run`, `RunOnce`, `RunServices`, and `Winlogon\Shell` / `Userinit`.
