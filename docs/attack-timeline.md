# Attack Timeline

| Time UTC | Host | Event ID | Source | User | Activity | SOC Interpretation |
|---|---|---:|---|---|---|---|
| 2026-05-16 09:11:03 | WIN-HR-07 | 4624 | Windows Security | HRUser | Successful logon | Initial user session observed |
| 2026-05-16 09:14:22 | WIN-HR-07 | 4688 | Windows Security | HRUser | Suspicious PowerShell execution | Possible script-based execution |
| 2026-05-16 09:14:24 | WIN-HR-07 | 1 | Sysmon | HRUser | PowerShell process creation | Confirms process execution details |
| 2026-05-16 09:14:31 | WIN-HR-07 | 3 | Sysmon | HRUser | PowerShell outbound connection | Possible C2 or download behavior |
| 2026-05-16 09:15:09 | WIN-HR-07 | 13 | Sysmon | HRUser | Defender-related registry modification | Possible defense evasion |
| 2026-05-16 09:16:42 | WIN-HR-07 | 11 | Sysmon | HRUser | File created in Roaming profile | Possible payload staging or persistence |
| 2026-05-16 09:18:57 | WIN-HR-07 | 4720 | Windows Security | HRUser | New local user created | Possible persistence |
| 2026-05-16 09:19:16 | WIN-HR-07 | 4732 | Windows Security | HRUser | User added to Administrators group | Privilege escalation / persistence |
| 2026-05-16 09:20:10 | WIN-HR-07 | 7045 | System | SYSTEM | Suspicious service installed | Persistence mechanism |
| 2026-05-16 09:26:40 | WIN-HR-07 | 4625 | Windows Security | svc_backup | Failed logon attempt | Suspicious authentication activity |

## Timeline Conclusion

The activity shows a clear sequence:

1. User session begins.
2. Suspicious PowerShell execution occurs.
3. PowerShell connects externally.
4. Defensive settings are modified.
5. A suspicious file is created.
6. A local account is created and elevated.
7. A service is installed for persistence.
8. The new account is later used in a failed logon attempt.

This sequence supports a high-confidence suspicious incident classification.
