# Microsoft Defender / Sentinel KQL Hunt Queries

## Suspicious PowerShell Process

```kql
DeviceProcessEvents
| where FileName in~ ("powershell.exe", "pwsh.exe")
| where ProcessCommandLine has_any ("EncodedCommand", "-enc", "ExecutionPolicy Bypass", "-NoProfile")
| project Timestamp, DeviceName, AccountName, FileName, ProcessCommandLine, InitiatingProcessFileName
```

## PowerShell Network Connection

```kql
DeviceNetworkEvents
| where InitiatingProcessFileName in~ ("powershell.exe", "pwsh.exe")
| project Timestamp, DeviceName, InitiatingProcessAccountName, RemoteIP, RemotePort, InitiatingProcessCommandLine
```

## Defender Tampering Review

```kql
DeviceRegistryEvents
| where RegistryKey has "Microsoft\\Windows Defender"
| project Timestamp, DeviceName, InitiatingProcessAccountName, RegistryKey, RegistryValueName, RegistryValueData
```

## Local Account Creation or Group Modification

```kql
DeviceEvents
| where ActionType has_any ("UserAccountCreated", "UserAccountAddedToLocalGroup")
| project Timestamp, DeviceName, AccountName, ActionType, AdditionalFields
```
