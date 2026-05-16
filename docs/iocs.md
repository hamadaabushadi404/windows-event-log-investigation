# Indicators of Compromise

## Host Indicators

```text
WIN-HR-07
```

## User Indicators

```text
HRUser
svc_backup
```

## IP Indicators

| Indicator | Type | Context |
|---|---|---|
| 192.168.56.24 | Internal lab IP | Source IP associated with logon activity |
| 203.0.113.45 | Documentation-range external IP | Destination contacted by PowerShell |

## File Indicators

| Indicator | Type | Context |
|---|---|---|
| C:\Users\HRUser\AppData\Roaming\updater.tmp | File path | Suspicious file created under roaming profile |

## Hash Indicators

| Hash | Type | Context |
|---|---|---|
| 0d4a2d8cf7a4ef2d193fcfbe2285a0fe99d3a8d648a7b0fe3ac9c4f42e1bd435 | SHA256 | Simulated PowerShell-related indicator |
| f2d2e3e98a2b52cc9f0b07e534f3a9e1d098e9bbdf203a8a65c048774b6ab9ac | SHA256 | Simulated suspicious file indicator |

## Process Indicators

```text
powershell.exe
net.exe
services.exe
```

## Registry Indicator

```text
HKLM\SOFTWARE\Microsoft\Windows Defender\Real-Time Protection\DisableRealtimeMonitoring
```

## Account Indicator

```text
svc_backup
```

## IOC Notes

All indicators in this project are synthetic and used for portfolio demonstration only.
