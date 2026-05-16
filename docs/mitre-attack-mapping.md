# MITRE ATT&CK Mapping

## Summary

This document maps the observed suspicious behaviors to MITRE ATT&CK techniques.

| Observed Behavior | Tactic | Technique ID | Technique Name |
|---|---|---|---|
| Suspicious PowerShell execution | Execution | T1059.001 | Command and Scripting Interpreter: PowerShell |
| Encoded or obfuscated command behavior | Defense Evasion | T1027 | Obfuscated Files or Information |
| PowerShell network connection | Command and Control | T1071 | Application Layer Protocol |
| Defender-related setting modification | Defense Evasion | T1562.001 | Impair Defenses: Disable or Modify Tools |
| File created in user profile path | Persistence | T1105 | Ingress Tool Transfer |
| Local account created | Persistence | T1136.001 | Create Account: Local Account |
| Account added to local Administrators group | Privilege Escalation | T1098 | Account Manipulation |
| Suspicious service installed | Persistence | T1543.003 | Create or Modify System Process: Windows Service |

---

## Technique Details

### T1059.001 - PowerShell

PowerShell was used to execute suspicious command-line activity.

SOC relevance:

- Review command line.
- Check parent process.
- Check user context.
- Check network behavior after execution.

---

### T1027 - Obfuscated Files or Information

Encoded PowerShell content was observed in the command-line field, with the actual content redacted in this safe lab project.

SOC relevance:

- Encoded commands can hide intent.
- This should be correlated with process creation and network events.

---

### T1071 - Application Layer Protocol

PowerShell initiated an outbound connection to port 443.

SOC relevance:

- PowerShell should not normally make direct outbound connections in many business environments.
- Correlate with proxy, DNS, and firewall logs.

---

### T1562.001 - Impair Defenses

Defender-related registry settings were modified.

SOC relevance:

- Security control tampering increases incident severity.
- Hunt for similar events across endpoints.

---

### T1136.001 - Local Account

A new local account was created.

SOC relevance:

- New local accounts can be used for persistence.
- Review who created the account and when.

---

### T1098 - Account Manipulation

The new account was added to the local Administrators group.

SOC relevance:

- Privileged group changes should generate alerts.
- Review group membership changes across the environment.

---

### T1543.003 - Windows Service

A service was installed using a file path under a user profile.

SOC relevance:

- Services running from user-writable directories are suspicious.
- Review service name, path, hash, and creator account.

---

## Mapping Conclusion

The activity maps across multiple ATT&CK tactics:

- Execution
- Defense Evasion
- Persistence
- Privilege Escalation
- Command and Control

This multi-stage behavior supports a high-severity investigation classification.
