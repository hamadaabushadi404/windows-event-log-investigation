# Windows Event Log Investigation

**Author:** Mohamed Abushadi  
**Role Target:** Junior SOC Analyst / Blue Team  
**Project Type:** Windows Security Event Log + Sysmon Investigation  
**Status:** Complete portfolio-ready lab project

---

## 1. Executive Summary

This project demonstrates a structured Windows log investigation using **Windows Security Logs**, **Sysmon-style telemetry**, and basic SOC analysis methodology.

The investigation focuses on a simulated endpoint compromise where suspicious PowerShell activity, network connection attempts, Defender tampering behavior, local account creation, and local administrator group modification were observed.

This repository is designed as a practical Blue Team portfolio project for entry-level SOC roles. It includes:

- Investigation scenario
- Sample Windows/Sysmon event logs
- Detection logic
- Timeline
- IOCs
- MITRE ATT&CK mapping
- Sigma rules
- Python helper script for log summarization
- Simulated evidence screenshots

> Note: The logs and screenshots in this project are **synthetic and safe**. They are created for training and portfolio demonstration only.

---

## 2. Scenario

A Windows workstation named **WIN-HR-07** generated multiple security events within a short period of time.

The SOC team noticed:

- Suspicious PowerShell execution
- Outbound connection to an unusual external IP
- Windows Defender configuration tampering
- Suspicious file creation under a user profile
- Creation of a new local user
- Addition of that user to the local Administrators group

The goal of the investigation is to determine whether the activity is suspicious, identify the affected host, build a timeline, extract indicators, and map the behavior to MITRE ATT&CK.

---

## 3. Key Findings

The investigation identified multiple suspicious activities on host **WIN-HR-07**:

1. PowerShell was executed with suspicious parameters.
2. A network connection was attempted from PowerShell to an external IP.
3. Defender-related settings were modified.
4. A suspicious file was created under the user profile.
5. A new local account was created.
6. The new account was added to the local Administrators group.

Based on these findings, the incident is classified as:

**Severity:** High  
**Verdict:** Suspicious / Likely Compromise  
**Primary Affected Host:** WIN-HR-07  
**Primary User Context:** HRUser  

---

## 4. Tools Used

- Windows Event Viewer
- Sysmon-style event analysis
- Python 3
- Sigma rule format
- MITRE ATT&CK Framework
- Manual SOC investigation methodology

---

## 5. Repository Structure

```text
windows-event-log-investigation/
├── README.md
├── LICENSE
├── .gitignore
├── data/
│   └── sample-windows-events.csv
├── docs/
│   ├── investigation-report.md
│   ├── attack-timeline.md
│   ├── iocs.md
│   ├── mitre-attack-mapping.md
│   ├── event-id-cheatsheet.md
│   ├── detection-logic.md
│   └── lessons-learned.md
├── sigma/
│   ├── suspicious_powershell_execution.yml
│   ├── defender_tampering_behavior.yml
│   ├── new_local_admin_user.yml
│   └── suspicious_network_connection_from_powershell.yml
├── scripts/
│   └── parse_events.py
└── screenshots/
    ├── README.md
    ├── event_viewer_summary.svg
    └── sysmon_process_event.svg
```

---

## 6. Main Event IDs Reviewed

| Event ID | Source | Meaning |
|---|---|---|
| 4624 | Windows Security | Successful logon |
| 4625 | Windows Security | Failed logon attempt |
| 4688 | Windows Security | Process creation |
| 4720 | Windows Security | User account created |
| 4732 | Windows Security | User added to local group |
| 7045 | System | Service installed |
| 1 | Sysmon | Process creation |
| 3 | Sysmon | Network connection |
| 11 | Sysmon | File created |
| 13 | Sysmon | Registry value set |

---

## 7. MITRE ATT&CK Summary

| Tactic | Technique |
|---|---|
| Execution | T1059.001 - PowerShell |
| Defense Evasion | T1562.001 - Impair Defenses |
| Persistence | T1136.001 - Local Account |
| Privilege Escalation | T1098 - Account Manipulation |
| Command and Control | T1071 - Application Layer Protocol |

Full mapping is available in [`docs/mitre-attack-mapping.md`](docs/mitre-attack-mapping.md).

---

## 8. How to Run the Python Log Summary Script

From the project root:

```bash
python scripts/parse_events.py
```

Expected output:

```text
Windows Event Log Investigation Summary
...
Top Event IDs:
...
Suspicious Events:
...
```

The script reads:

```text
data/sample-windows-events.csv
```

and prints a simple summary of the investigation data.

---

## 9. Investigation Methodology

The investigation followed this SOC workflow:

1. Identify suspicious event patterns.
2. Confirm the affected host and user.
3. Build a chronological timeline.
4. Extract IOCs.
5. Map observed behavior to MITRE ATT&CK.
6. Write detection logic.
7. Document the conclusion and recommended actions.

---

## 10. Recommended Response Actions

Recommended containment and remediation steps:

- Isolate the affected workstation.
- Disable the suspicious local account.
- Reset the affected user's credentials.
- Review PowerShell execution history.
- Review Defender configuration.
- Hunt for similar events across other endpoints.
- Block suspicious external indicators.
- Collect forensic image if required.
- Improve detections for suspicious PowerShell and account manipulation.

---

## 11. Interview Talking Point

This project shows my ability to perform a structured SOC investigation using Windows event logs and Sysmon-style telemetry. I analyzed suspicious PowerShell execution, network activity, Defender tampering, and local account changes. I documented the timeline, IOCs, MITRE ATT&CK mapping, detection logic, and response recommendations in a clear investigation report.

---

## 12. Disclaimer

This project is for defensive security training and portfolio demonstration.  
All logs, IOCs, and screenshots are synthetic and do not represent a real organization or real incident.
