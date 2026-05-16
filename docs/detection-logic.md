# Detection Logic

## Detection Goal

Detect suspicious Windows endpoint behavior related to:

- PowerShell execution
- External network connections from scripting engines
- Defender tampering
- Local account creation
- Local administrator group modification
- Suspicious service installation

---

## Detection 1: Suspicious PowerShell Execution

### Logic

Alert when PowerShell executes with suspicious command-line indicators such as:

- Encoded command content
- Execution policy bypass behavior
- Hidden or non-interactive behavior
- No profile behavior

### Data Sources

- Windows Security Event ID 4688
- Sysmon Event ID 1

### Why It Matters

PowerShell is commonly used by administrators, but suspicious command-line options can indicate abuse.

### False Positives

- IT administration scripts
- Software deployment tools
- Endpoint management tools

### Tuning Ideas

- Allow known admin scripts.
- Allow known management servers.
- Alert only when combined with external network connection or suspicious parent process.

---

## Detection 2: PowerShell Network Connection

### Logic

Alert when PowerShell initiates an outbound connection to an external IP address.

### Data Sources

- Sysmon Event ID 3
- Firewall logs
- Proxy logs
- EDR network telemetry

### Why It Matters

PowerShell directly communicating externally may indicate download, command-and-control, or data transfer behavior.

### False Positives

- Legitimate automation scripts
- Cloud management scripts
- Internal IT tools

### Tuning Ideas

- Allow approved destinations.
- Increase severity when PowerShell execution and external connection occur within the same short time window.

---

## Detection 3: Defender Tampering Behavior

### Logic

Alert on registry or process behavior that modifies Defender-related settings.

### Data Sources

- Sysmon Event ID 13
- Windows Defender Operational logs
- EDR telemetry

### Why It Matters

Disabling or weakening security tools is a strong defense evasion signal.

### False Positives

- Security team testing
- GPO changes
- Endpoint management changes

### Tuning Ideas

- Exclude known management servers.
- Alert when change is performed by a normal user account.

---

## Detection 4: Local User Creation Followed by Admin Group Addition

### Logic

Alert when:

1. Event ID 4720 occurs.
2. Event ID 4732 occurs shortly after.
3. The same or related account is added to the local Administrators group.

### Data Sources

- Windows Security Event ID 4720
- Windows Security Event ID 4732

### Why It Matters

Creating and elevating a local account can be used for persistence.

### False Positives

- Helpdesk activity
- Local admin provisioning
- Build process automation

### Tuning Ideas

- Allow known helpdesk accounts.
- Alert on service-like account names created outside approved process.

---

## Detection 5: Suspicious Service Installation

### Logic

Alert when a service is installed from a user-writable directory such as:

- AppData
- Temp
- Downloads
- Desktop

### Data Sources

- Windows System Event ID 7045
- Sysmon Event ID 1
- EDR process telemetry

### Why It Matters

Services are often abused for persistence.

### False Positives

- Some user-installed software
- Developer tools
- Internal scripts

### Tuning Ideas

- Alert only when service path is under a user profile.
- Increase severity if service installation follows suspicious PowerShell activity.

---

## Detection Priority

Recommended priority order:

1. Defender tampering
2. Local account creation + admin group addition
3. Suspicious PowerShell execution
4. PowerShell external network connection
5. Service installation from user path

---

## SOC Escalation Criteria

Escalate to Tier 2 if any of the following are true:

- Defender tampering is confirmed.
- A new admin account is created.
- PowerShell connects to an external destination.
- Suspicious service installation is observed.
- Multiple suspicious events occur on the same host within a short period.
