# Investigation Report: Windows Event Log Investigation

## Analyst

Mohamed Abushadi

## Case Name

Suspicious PowerShell and Local Account Activity on Windows Workstation

## Affected Host

WIN-HR-07

## Affected User

HRUser

## Severity

High

## Investigation Status

Completed

---

## 1. Case Overview

During routine monitoring, suspicious Windows and Sysmon-style events were identified on workstation **WIN-HR-07**.

The activity included PowerShell execution with suspicious parameters, outbound network communication, Defender tampering behavior, suspicious file creation, local account creation, and privilege escalation through local Administrators group membership.

The combination of these events indicates a likely endpoint compromise or unauthorized activity.

---

## 2. Initial Alert

The investigation started after suspicious PowerShell execution was observed.

Important details:

- Host: WIN-HR-07
- User: HRUser
- Process: powershell.exe
- Event ID: 4688 / Sysmon Event ID 1
- Command line included suspicious PowerShell parameters and redacted encoded content.
- Follow-up activity included network connection and local account modification.

---

## 3. Evidence Reviewed

The following event sources were reviewed:

- Windows Security Logs
- Windows System Logs
- Sysmon-style telemetry
- Process creation events
- Network connection events
- Registry modification events
- Account management events

The sample event data is available here:

```text
data/sample-windows-events.csv
```

---

## 4. Findings

### Finding 1: Suspicious PowerShell Execution

PowerShell was executed by user **HRUser** with suspicious parameters.

Relevant events:

- Windows Security Event ID 4688
- Sysmon Event ID 1

Why this is suspicious:

- PowerShell was launched with execution-policy bypass behavior.
- Encoded command content was observed and redacted in the project dataset.
- This behavior is commonly reviewed during SOC investigations because it may be used to hide command intent.

MITRE ATT&CK:

- T1059.001 - Command and Scripting Interpreter: PowerShell

---

### Finding 2: Network Connection from PowerShell

PowerShell initiated an outbound connection to an external IP address.

Relevant event:

- Sysmon Event ID 3

Observed destination:

```text
203.0.113.45:443
```

Why this is suspicious:

- PowerShell is not normally expected to make direct external connections in many enterprise environments.
- The activity occurred shortly after suspicious process execution.
- The destination should be blocked and reviewed in proxy, firewall, and DNS logs.

MITRE ATT&CK:

- T1071 - Application Layer Protocol

---

### Finding 3: Defender Tampering Behavior

A Defender-related registry value was modified.

Relevant event:

- Sysmon Event ID 13

Observed behavior:

```text
HKLM\SOFTWARE\Microsoft\Windows Defender\Real-Time Protection\DisableRealtimeMonitoring = 1
```

Why this is suspicious:

- Security tool tampering is a common defense evasion behavior.
- The event occurred after suspicious PowerShell execution.
- This activity increases incident severity.

MITRE ATT&CK:

- T1562.001 - Impair Defenses: Disable or Modify Tools

---

### Finding 4: Suspicious File Creation

A suspicious file was created inside the user's roaming profile path.

Relevant event:

- Sysmon Event ID 11

Observed file:

```text
C:\Users\HRUser\AppData\Roaming\updater.tmp
```

Why this is suspicious:

- User profile paths are commonly abused for persistence or staging.
- The file was created after suspicious PowerShell activity.
- The filename appears generic and potentially deceptive.

MITRE ATT&CK:

- T1105 - Ingress Tool Transfer
- T1059.001 - PowerShell

---

### Finding 5: New Local Account Created

A new local account named **svc_backup** was created.

Relevant event:

- Windows Security Event ID 4720

Why this is suspicious:

- The account name looks service-like.
- The account was created shortly after suspicious activity.
- Unauthorized local accounts can be used for persistence.

MITRE ATT&CK:

- T1136.001 - Create Account: Local Account

---

### Finding 6: New Account Added to Local Administrators Group

The newly created account was added to the local Administrators group.

Relevant event:

- Windows Security Event ID 4732

Why this is suspicious:

- Local Administrators membership gives privileged access.
- The account was created and elevated within minutes.
- This is consistent with persistence and privilege escalation behavior.

MITRE ATT&CK:

- T1098 - Account Manipulation

---

## 5. Timeline Summary

The suspicious activity happened within a short window:

1. Successful logon by HRUser.
2. Suspicious PowerShell execution.
3. Network connection from PowerShell.
4. Defender-related registry modification.
5. Suspicious file creation.
6. Local user account creation.
7. Local admin group modification.
8. Suspicious service installation.
9. Failed logon attempt using the new account.

Full timeline:

```text
docs/attack-timeline.md
```

---

## 6. IOCs

Key indicators:

- Host: WIN-HR-07
- User: HRUser
- Suspicious account: svc_backup
- Suspicious file: C:\Users\HRUser\AppData\Roaming\updater.tmp
- Destination IP: 203.0.113.45
- Suspicious process: powershell.exe

Full IOC list:

```text
docs/iocs.md
```

---

## 7. Detection Opportunities

Recommended detection use cases:

- PowerShell with encoded or bypass-like parameters.
- PowerShell making external network connections.
- Defender-related registry tampering.
- Local user account creation followed by admin group addition.
- Suspicious service installation from user-writable directories.

Sigma rules are included in:

```text
sigma/
```

---

## 8. Recommended Response Actions

Immediate actions:

1. Isolate WIN-HR-07 from the network.
2. Disable the suspicious local account `svc_backup`.
3. Reset credentials for HRUser.
4. Collect full endpoint triage data.
5. Review PowerShell history and command-line logging.
6. Review Defender status and policy settings.
7. Search for similar activity across all endpoints.
8. Block suspicious external indicators.
9. Review authentication logs for lateral movement.
10. Preserve evidence for deeper forensic review.

---

## 9. Final Verdict

The observed behavior is suspicious and consistent with endpoint compromise activity.

The combination of suspicious PowerShell execution, outbound network activity, Defender tampering, suspicious file creation, local account creation, privilege escalation, and service installation supports a **High Severity** classification.

Final classification:

```text
Likely Compromise / High Severity
```
