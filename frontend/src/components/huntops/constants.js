// HuntOps shared constants

export const STATUS_COLORS = {
  draft: 'bg-gray-500/20 text-gray-600 dark:text-gray-400',
  active: 'bg-blue-500/20 text-blue-600 dark:text-blue-400',
  in_progress: 'bg-yellow-500/20 text-yellow-600 dark:text-yellow-400',
  under_review: 'bg-purple-500/20 text-purple-600 dark:text-purple-400',
  completed: 'bg-green-500/20 text-green-600 dark:text-green-400',
  cancelled: 'bg-red-500/20 text-red-600 dark:text-red-400',
}

export const PRIORITY_COLORS = {
  low: 'bg-blue-500/20 text-blue-600 dark:text-blue-400',
  medium: 'bg-yellow-500/20 text-yellow-600 dark:text-yellow-400',
  high: 'bg-orange-500/20 text-orange-600 dark:text-orange-400',
  critical: 'bg-red-500/20 text-red-600 dark:text-red-400',
}

export const HYPOTHESIS_STATUS_COLORS = {
  pending: 'bg-gray-500/20 text-gray-600 dark:text-gray-400',
  under_test: 'bg-blue-500/20 text-blue-600 dark:text-blue-400',
  confirmed: 'bg-green-500/20 text-green-600 dark:text-green-400',
  denied: 'bg-red-500/20 text-red-600 dark:text-red-400',
  inconclusive: 'bg-yellow-500/20 text-yellow-600 dark:text-yellow-400',
}

export const MITRE_TACTICS = [
  'Reconnaissance', 'Resource Development', 'Initial Access', 'Execution',
  'Persistence', 'Privilege Escalation', 'Defense Evasion', 'Credential Access',
  'Discovery', 'Lateral Movement', 'Collection', 'Command and Control',
  'Exfiltration', 'Impact',
]

export const TEAM_ROLES = [
  { value: 'hunt_lead', label: 'Hunt Lead' },
  { value: 'data_engineer', label: 'Data Engineer' },
  { value: 'log_sme', label: 'Log SME' },
  { value: 'incident_responder', label: 'Incident Responder' },
  { value: 'analyst', label: 'Analyst' },
  { value: 'observer', label: 'Observer' },
]

// F8: Curated hypothesis library
export const HYPOTHESIS_LIBRARY = [
  // Initial Access
  { id: 'h-ia-001', tactic: 'Initial Access', title: 'Phishing via Malicious Attachment', statement: 'A threat actor gained initial access through a malicious email attachment executed by an end user.', data_sources: 'Email gateway logs, endpoint telemetry, EDR', expected_indicators: 'Suspicious Office macro execution, unusual child processes from email client', adversary_technique: 'T1566.001', priority: 'primary' },
  { id: 'h-ia-002', tactic: 'Initial Access', title: 'Credential Stuffing Against External Services', statement: 'An attacker is using compromised credentials to authenticate to externally facing services.', data_sources: 'VPN logs, authentication logs, WAF', expected_indicators: 'Multiple failed logins from foreign IPs, successful auth after failures, unusual geolocation', adversary_technique: 'T1078', priority: 'primary' },
  { id: 'h-ia-003', tactic: 'Initial Access', title: 'Exploitation of Public-Facing Application', statement: 'An attacker exploited a vulnerability in an internet-facing application to gain initial access.', data_sources: 'Web server logs, WAF alerts, SIEM', expected_indicators: 'Unusual HTTP requests with exploit payloads, web shell creation, outbound connections from web server', adversary_technique: 'T1190', priority: 'secondary' },
  // Execution
  { id: 'h-exec-001', tactic: 'Execution', title: 'PowerShell Used for Malicious Execution', statement: 'Attackers are using PowerShell to execute malicious commands or download payloads.', data_sources: 'PowerShell logs, EDR, SIEM', expected_indicators: 'Encoded commands, download cradles (IEX, DownloadString), unusual parent processes', adversary_technique: 'T1059.001', priority: 'primary' },
  { id: 'h-exec-002', tactic: 'Execution', title: 'Scheduled Task Created for Persistence/Execution', statement: 'Malware or an attacker created a scheduled task to execute code persistently or on demand.', data_sources: 'Windows Event Logs (4698, 4702), Sysmon', expected_indicators: 'Task creation events with suspicious binaries or scripts in the task action', adversary_technique: 'T1053.005', priority: 'primary' },
  // Persistence
  { id: 'h-pers-001', tactic: 'Persistence', title: 'Registry Run Key Persistence', statement: 'Malware established persistence by adding a Run key entry in the Windows registry.', data_sources: 'Sysmon (RegKey events), Windows Registry logs', expected_indicators: 'Modifications to HKCU/HKLM Run keys pointing to unusual paths', adversary_technique: 'T1547.001', priority: 'secondary' },
  { id: 'h-pers-002', tactic: 'Persistence', title: 'Web Shell Deployed on Internet-Facing Server', statement: 'An attacker deployed a web shell on a web server to maintain persistent access.', data_sources: 'Web server logs, file integrity monitoring, EDR', expected_indicators: 'New .php/.aspx files in web roots, unusual child processes from web server process', adversary_technique: 'T1505.003', priority: 'primary' },
  // Privilege Escalation
  { id: 'h-pe-001', tactic: 'Privilege Escalation', title: 'Local Privilege Escalation via Exploit', statement: 'An attacker used a local privilege escalation vulnerability to gain SYSTEM or root access.', data_sources: 'EDR, process creation logs, Windows Event Logs', expected_indicators: 'User-level process spawning with elevated privileges, known exploit tool signatures', adversary_technique: 'T1068', priority: 'primary' },
  // Defense Evasion
  { id: 'h-de-001', tactic: 'Defense Evasion', title: 'Disabling of Security Tools', statement: 'An attacker disabled, uninstalled, or tampered with endpoint security software.', data_sources: 'EDR, Windows Event Logs, AV logs', expected_indicators: 'AV service stopped, tamper protection disabled, AV exclusions added', adversary_technique: 'T1562.001', priority: 'primary' },
  { id: 'h-de-002', tactic: 'Defense Evasion', title: 'Log Clearing to Cover Tracks', statement: 'An attacker cleared Windows event logs to destroy evidence of their activity.', data_sources: 'Windows Event Logs (1102, 104), SIEM', expected_indicators: 'Event ID 1102 (Security log cleared), 104 (System log cleared)', adversary_technique: 'T1070.001', priority: 'secondary' },
  // Credential Access
  { id: 'h-ca-001', tactic: 'Credential Access', title: 'LSASS Memory Dumping for Credential Theft', statement: 'An attacker accessed LSASS memory to extract credentials from the system.', data_sources: 'EDR, Sysmon (process access events)', expected_indicators: 'Unusual processes accessing LSASS, Mimikatz signatures, ProcDump usage against LSASS', adversary_technique: 'T1003.001', priority: 'primary' },
  { id: 'h-ca-002', tactic: 'Credential Access', title: 'Kerberoasting Attack', statement: 'An attacker requested service tickets for accounts with SPNs to crack offline.', data_sources: 'Windows Security Event Logs (4769), SIEM', expected_indicators: 'Multiple 4769 events requesting RC4-encrypted tickets for service accounts', adversary_technique: 'T1558.003', priority: 'primary' },
  // Lateral Movement
  { id: 'h-lm-001', tactic: 'Lateral Movement', title: 'Pass-the-Hash for Lateral Movement', statement: 'An attacker used captured NTLM hashes to authenticate to other systems without the cleartext password.', data_sources: 'Windows Security logs (4624 Type 3), network authentication logs', expected_indicators: 'Logon type 3 from unusual source IPs, admin share connections, anomalous workstation-to-workstation auth', adversary_technique: 'T1550.002', priority: 'primary' },
  { id: 'h-lm-002', tactic: 'Lateral Movement', title: 'RDP Lateral Movement', statement: 'An attacker used RDP (Remote Desktop) to move laterally across the environment.', data_sources: 'Windows Event Logs (4624 Type 10), network flow logs', expected_indicators: 'Logon type 10 events, RDP connections between workstations, connections from unusual accounts', adversary_technique: 'T1021.001', priority: 'secondary' },
  // Collection
  { id: 'h-col-001', tactic: 'Collection', title: 'Sensitive Data Enumeration via Script', statement: 'An attacker used scripts or built-in tools to enumerate and collect sensitive files.', data_sources: 'File access auditing, EDR, PowerShell logs', expected_indicators: 'Bulk file access events, PowerShell searching for keywords in file contents, archiving utilities', adversary_technique: 'T1119', priority: 'secondary' },
  // Command and Control
  { id: 'h-cnc-001', tactic: 'Command and Control', title: 'Beaconing via HTTP/HTTPS to C2 Infrastructure', statement: 'Malware is communicating with C2 infrastructure using periodic HTTP/HTTPS requests.', data_sources: 'Proxy logs, firewall logs, DNS logs, network flow', expected_indicators: 'Regular interval connections to low-reputation domains, JA3 hash matches, domain generation algorithm activity', adversary_technique: 'T1071.001', priority: 'primary' },
  { id: 'h-cnc-002', tactic: 'Command and Control', title: 'DNS Tunneling for C2 Communication', statement: 'An attacker is using DNS queries to exfiltrate data or receive C2 commands.', data_sources: 'DNS logs, network flow logs', expected_indicators: 'High-entropy DNS subdomains, unusually large DNS queries, uncommon DNS record types (TXT, NULL)', adversary_technique: 'T1071.004', priority: 'secondary' },
  // Exfiltration
  { id: 'h-exfil-001', tactic: 'Exfiltration', title: 'Data Exfiltration via Cloud Storage', statement: 'An attacker exfiltrated stolen data by uploading it to a cloud storage service.', data_sources: 'Proxy logs, DLP, firewall logs', expected_indicators: 'Large file uploads to Dropbox/OneDrive/Mega, unusual outbound traffic spikes, DLP alerts', adversary_technique: 'T1567.002', priority: 'secondary' },
  // Impact
  { id: 'h-imp-001', tactic: 'Impact', title: 'Ransomware Deployment', statement: 'Ransomware was deployed across the environment to encrypt files and extort the organization.', data_sources: 'EDR, file integrity monitoring, Windows Event Logs', expected_indicators: 'Mass file renaming/modification, shadow copy deletion, ransom note creation, vssadmin usage', adversary_technique: 'T1486', priority: 'primary' },
]
