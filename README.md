# Splunk SIEM Detection Engineering Lab (Sysmon + Atomic Red Team)

> **Status:** Complete — Phases 1, 2 & 3 Verified on Live VirtualBox Lab

A hands-on Detection Engineering & Purple Team lab built on **Splunk Enterprise 9.2.1**, **Sysmon64 (SwiftOnSecurity config)**, **Splunk Universal Forwarder 9.2.1**, and **Atomic Red Team**, simulating and detecting 5 core **MITRE ATT&CK** techniques on Windows 10 with custom XML field extractions, scheduled SPL detection rules, and telemetry-backed incident reports.

---

## Architecture

| VM Role | OS | Specs | Host-Only IP | Components |
| :--- | :--- | :--- | :--- | :--- |
| **Windows Endpoint (`windows10-target`)** | Windows 10 Pro x64 | 4 GB RAM, 2 vCPUs, 60 GB VDI | `192.168.56.101` | Sysmon64 (`SysmonDrv`), Splunk Universal Forwarder 9.2.1, Atomic Red Team |
| **Splunk SIEM Server (`splunk-server`)** | Ubuntu Linux | 4 GB RAM, 2 vCPUs | `192.168.56.102` | Splunk Enterprise 9.2.1 (Web `:8000`, Mgmt `:8089`, Receiver `:9997`) |

### Telemetry Flow

```text
windows10-target (192.168.56.101)
 ├── Microsoft-Windows-Sysmon/Operational (renderXml=true) ──┐
 ├── Security Event Log ─────────────────────────────────────┼──▶ Splunk UF 9.2.1 (:9997) ──▶ splunk-server (192.168.56.102)
 └── System Event Log ───────────────────────────────────────┘                                 ├── index=sysmon (props/transforms XML KV)
                                                                                               ├── index=wineventlog
                                                                                               └── 5 Scheduled Alerts (savedsearches.conf)
```

---

## Lab Phase Walkthrough

1. **Phase 1 — Infrastructure & Telemetry Pipeline**
   - Provisioned `windows10-target` on VirtualBox Host-Only (`192.168.56.101/24`) + NAT (`10.0.3.15/24`) and configured `splunk-server` (`192.168.56.102:9997` receiver, `sysmon` and `wineventlog` indexes, XML `REPORT-` extractions in [props.conf](./configs/props.conf) and [transforms.conf](./configs/transforms.conf)).
   - Automated endpoint deployment via [setup-windows-endpoint.ps1](./scripts/setup-windows-endpoint.ps1): installed Sysmon64 with [sysmon-config.xml](./configs/sysmon-config.xml) (including `<ProcessAccess onmatch="include">` for `lsass.exe`), installed Splunk Universal Forwarder 9.2.1 with [inputs.conf](./configs/inputs.conf), granted `NT SERVICE\SplunkForwarder` membership in `Event Log Readers`, and installed `Invoke-AtomicRedTeam`.
2. **Phase 2 — Controlled Adversary Emulation**
   - Executed all 5 MITRE ATT&CK techniques via [run-atomic-simulations.ps1](./scripts/run-atomic-simulations.ps1) (`T1059.001`, `T1055.001`, `T1003.001`, `T1082`, `T1547.001`) and verified persistence cleanup (`HKCU\...\Run\Atomic Red Team` removed).
3. **Phase 3 — Detection Engineering, Tuning & Incident Reporting**
   - Deployed all 5 scheduled alerts in [savedsearches.conf](./configs/savedsearches.conf) to `/opt/splunk/etc/apps/search/local/savedsearches.conf` (`*/5 * * * *`, all passing `/services/search/parser` HTTP 200).
   - Tuned `T1003.001` (`User` -> `SourceUser` for Sysmon Event ID 10 schema + `MsMpEng.exe` exclusion) and `T1082` (multi-command 5-minute aggregation with `UniqueCommands`) against live ingested events, and authored 5 forensic incident reports in [reports/](./reports/).

---

## Live Telemetry & Detection Summary

- **Verified Telemetry Volume (`splunk-server`)**: `2,437` events in `index=sysmon` (Event IDs `1`: 668, `2`: 20, `3`: 44, `4`: 1, `5`: 2, `8`: 7, `10`: 1,019, `11`: 525, `12`: 4, `13`: 110, `16`: 2, `22`: 35) and `1,128` events in `index=wineventlog` (`WinEventLog:Security`: 979, `WinEventLog:System`: 149).

| # | Technique | MITRE ID | Sysmon EID | Risk | Live SPL Rows | Key Observed Evidence | Detection Rule | Incident Report |
| :-: | :--- | :---: | :---: | :---: | :---: | :--- | :--- | :--- |
| 1 | PowerShell Execution | `T1059.001` | `1` | `HIGH` | `18` | `MsXml2.ServerXmlHttp` + `IEX` cradle & `-EncodedCommand` | [T1059.001_powershell_execution.spl](./detections/T1059.001_powershell_execution.spl) | [incident_report_T1059.md](./reports/incident_report_T1059.md) |
| 2 | Process Injection (DLL / Remote Thread) | `T1055.001` | `8` | `CRITICAL` | `2` | `mavinject.exe` -> `notepad.exe` (`LoadLibraryW`) | [T1055.001_process_injection.spl](./detections/T1055.001_process_injection.spl) | [incident_report_T1055.md](./reports/incident_report_T1055.md) |
| 3 | OS Credential Dumping: LSASS Memory | `T1003.001` | `10` | `CRITICAL` | `4` | `procdump.exe`/`ProcDump64.exe` (`0x1fffff`), `rundll32.exe` `comsvcs.dll` (`0x1410`, `0x1fffff`) | [T1003.001_lsass_credential_dump.spl](./detections/T1003.001_lsass_credential_dump.spl) | [incident_report_T1003.md](./reports/incident_report_T1003.md) |
| 4 | System Information Discovery | `T1082` | `1` | `MEDIUM` | `3` | 5m burst (`count=15`, `UniqueCommands=6`: `whoami`, `ipconfig /all`, `systeminfo`) | [T1082_system_discovery.spl](./detections/T1082_system_discovery.spl) | [incident_report_T1082.md](./reports/incident_report_T1082.md) |
| 5 | Boot or Logon Autostart: Registry Run Keys | `T1547.001` | `13` | `HIGH` | `2` | `reg.exe` -> `HKU\...\CurrentVersion\Run\Atomic Red Team` (`C:\Path\AtomicRedTeam.exe`) | [T1547.001_registry_persistence.spl](./detections/T1547.001_registry_persistence.spl) | [incident_report_T1547.md](./reports/incident_report_T1547.md) |

---

## Splunk Web Captures

### Sysmon Telemetry Ingestion (`index=sysmon`)
![Sysmon Telemetry Ingestion](./screenshots/01_sysmon_ingestion.png)

### T1059.001 — Suspicious PowerShell Execution
![T1059.001 Detection](./screenshots/T1059.001_detection.png)

### T1055.001 — Process Injection via CreateRemoteThread
![T1055.001 Detection](./screenshots/T1055.001_detection.png)

### T1003.001 — LSASS Memory Access / Credential Dumping
![T1003.001 Detection](./screenshots/T1003.001_detection.png)

### T1082 — System Discovery Enumeration Commands
![T1082 Detection](./screenshots/T1082_detection.png)

### T1547.001 — Registry Run / RunOnce Key Persistence
![T1547.001 Detection](./screenshots/T1547.001_detection.png)

---

## Repository Structure

```text
splunk-siem-detection-lab/
├── README.md
├── configs/
│   ├── inputs.conf
│   ├── props.conf
│   ├── savedsearches.conf
│   ├── sysmon-config.xml
│   └── transforms.conf
├── detections/
│   ├── T1003.001_lsass_credential_dump.spl
│   ├── T1055.001_process_injection.spl
│   ├── T1059.001_powershell_execution.spl
│   ├── T1082_system_discovery.spl
│   └── T1547.001_registry_persistence.spl
├── reports/
│   ├── incident_report_T1003.md
│   ├── incident_report_T1055.md
│   ├── incident_report_T1059.md
│   ├── incident_report_T1082.md
│   └── incident_report_T1547.md
├── screenshots/
└── scripts/
    ├── run-atomic-simulations.ps1
    └── setup-windows-endpoint.ps1
```

> **Disclaimer:** All adversary emulation tests (`Atomic Red Team`) were executed strictly inside an isolated local virtual lab network for defensive security engineering and educational purposes.
