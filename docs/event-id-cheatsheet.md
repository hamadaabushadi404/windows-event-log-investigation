# Windows and Sysmon Event ID Cheat Sheet

## Windows Security Event IDs

### Event ID 4624 - Successful Logon

Used to identify successful authentication.

Important fields:

- Account Name
- Logon Type
- Source Network Address
- Workstation Name

SOC use:

- Confirm user activity.
- Identify suspicious source IPs.
- Correlate logon time with later suspicious activity.

---

### Event ID 4625 - Failed Logon

Used to identify failed authentication attempts.

Important fields:

- Account Name
- Failure Reason
- Source Network Address
- Logon Type

SOC use:

- Detect brute force attempts.
- Detect attempts against newly created accounts.
- Review unusual source systems.

---

### Event ID 4688 - Process Creation

Used to identify new process execution.

Important fields:

- New Process Name
- Parent Process Name
- Command Line
- Subject User
- Process ID

SOC use:

- Detect suspicious PowerShell.
- Detect execution from unusual paths.
- Correlate parent-child process behavior.

---

### Event ID 4720 - User Account Created

Used to identify new user account creation.

Important fields:

- New Account Name
- Creator Account
- Domain
- Timestamp

SOC use:

- Detect unauthorized account creation.
- Correlate with admin group changes.
- Review suspicious account names.

---

### Event ID 4732 - Member Added to Local Group

Used to identify local group membership changes.

Important fields:

- Group Name
- Added Member
- Subject User
- Timestamp

SOC use:

- Detect privilege escalation.
- Monitor local Administrators group changes.
- Correlate with account creation events.

---

## Windows System Event IDs

### Event ID 7045 - Service Installed

Used to identify new service installation.

Important fields:

- Service Name
- Service File Name
- Account Name
- Service Type

SOC use:

- Detect suspicious persistence.
- Identify services running from user-writable paths.
- Review service binary hash and path.

---

## Sysmon Event IDs

### Sysmon Event ID 1 - Process Creation

Provides detailed process creation telemetry.

Important fields:

- Image
- CommandLine
- ParentImage
- User
- Hashes

SOC use:

- Hunt suspicious process execution.
- Review encoded or suspicious command-line behavior.
- Correlate with network events.

---

### Sysmon Event ID 3 - Network Connection

Shows network connections initiated by processes.

Important fields:

- Image
- DestinationIp
- DestinationPort
- User
- Protocol

SOC use:

- Detect suspicious outbound connections.
- Identify PowerShell, rundll32, or unusual binaries making network connections.
- Correlate with DNS and proxy logs.

---

### Sysmon Event ID 11 - FileCreate

Shows file creation events.

Important fields:

- TargetFilename
- Image
- User
- UtcTime

SOC use:

- Detect suspicious files in AppData, Temp, or Startup paths.
- Correlate file creation with process execution.

---

### Sysmon Event ID 13 - Registry Value Set

Shows registry modification events.

Important fields:

- TargetObject
- Details
- Image
- User

SOC use:

- Detect persistence.
- Detect Defender tampering.
- Detect suspicious autorun registry changes.
