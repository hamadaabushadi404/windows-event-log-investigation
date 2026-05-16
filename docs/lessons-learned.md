# Lessons Learned

## What This Investigation Demonstrates

This project demonstrates the ability to:

- Review Windows Security events.
- Review Sysmon-style endpoint telemetry.
- Identify suspicious PowerShell execution.
- Correlate process creation with network activity.
- Recognize security tool tampering.
- Investigate local account creation and privilege changes.
- Build a clear timeline.
- Extract IOCs.
- Map activity to MITRE ATT&CK.
- Write basic detection logic and Sigma rules.

---

## Key SOC Lessons

### 1. One Event Alone Is Not Always Enough

PowerShell execution alone may be legitimate.  
The investigation becomes stronger when it is correlated with:

- External network connection
- Defender tampering
- Suspicious file creation
- Account creation
- Admin group modification

---

### 2. Timeline Building Is Critical

A clear timeline helps answer:

- What happened first?
- Which user was involved?
- Which host was affected?
- Did the activity escalate?
- Did the activity show persistence?

---

### 3. Context Changes Severity

A local account creation event may be normal in some cases.  
But account creation shortly after suspicious PowerShell and Defender tampering is much more serious.

---

### 4. Defender Tampering Is High Signal

Attempts to disable or weaken security controls should be reviewed quickly.

---

### 5. Documentation Matters

A good SOC investigation should include:

- Summary
- Evidence
- Timeline
- IOCs
- MITRE mapping
- Detection logic
- Recommended response actions

---

## What I Would Improve in a Real Environment

In a real SOC environment, I would also review:

- EDR telemetry
- PowerShell script block logs
- DNS logs
- Proxy logs
- Firewall logs
- Authentication logs from domain controllers
- Related activity on other hosts
- File reputation and sandbox results
- Memory and disk forensic artifacts if required

---

## Portfolio Value

This project is useful for a Junior SOC Analyst portfolio because it shows practical skills in:

- Windows log analysis
- Detection engineering basics
- Incident investigation
- MITRE ATT&CK understanding
- Clear security documentation
