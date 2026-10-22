# METIS seed data script
import base64, datetime
from database import DatabaseHandler

db = DatabaseHandler()
ADMIN_ID = 1
ADMIN_NAME = "System Administrator"

def png(color):
    # 1x1 solid-color PNG builders would be complex; use tiny valid PNGs via base64 templates.
    templates = {
        "red": "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mP8z8BQDwAEhQGAhKmMIQAAAABJRU5ErkJggg==",
        "blue": "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNkYPhfDwAChwGA60e6kgAAAABJRU5ErkJggg==",
        "green": "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNk+M9QDwAEhAGAWvQ9pQAAAABJRU5ErkJggg==",
    }
    return base64.b64decode(templates.get(color, templates["blue"]))

def days_ago(n):
    return (datetime.datetime.utcnow() - datetime.timedelta(days=n)).isoformat()

created = {"investigations": [], "attachments": [], "rules": [], "hunts": [], "intel_requests": [], "intel_reports": []}
import base64, datetime
from database import DatabaseHandler

db = DatabaseHandler()
ADMIN_ID = 1
ADMIN_NAME = "System Administrator"

def png(color):
    templates = {
        "red": "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mP8z8BQDwAEhQGAhKmMIQAAAABJRU5ErkJggg==",
        "blue": "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNkYPhfDwAChwGA60e6kgAAAABJRU5ErkJggg==",
        "green": "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNk+M9QDwAEhAGAWvQ9pQAAAABJRU5ErkJggg==",
    }
    return base64.b64decode(templates.get(color, templates["blue"]))

def days_ago(n):
    return (datetime.datetime.utcnow() - datetime.timedelta(days=n)).isoformat()

created = {"investigations": [], "attachments": [], "rules": [], "hunts": [], "intel_requests": [], "intel_reports": []}

# ---------------- INVESTIGATIONS ----------------
investigations = [
    {
        "title": "Spearphishing Campaign Targeting Finance Dept",
        "incident_type": "Phishing", "severity": "High", "status": "In Progress",
        "analyst": ADMIN_NAME, "analyst_id": ADMIN_ID,
        "description": "Multiple finance employees received spearphishing emails with malicious Excel attachments purporting to be invoices. At least one macro executed a PowerShell downloader.",
        "affected_systems": "FIN-WS-014, FIN-WS-022, mail-gw-01",
        "initial_findings": "Emails originated from spoofed vendor domain invoic3s-acme[.]com. Attachment SHA256 recorded. Outbound C2 beacon observed to 185.220.101.45:443.",
        "actions_taken": "Isolated FIN-WS-014, blocked sender domain at gateway, reset affected user credentials.",
        "recommendations": "Deploy attachment sandboxing; enable ASR rules blocking Office child processes.",
        "iocs": {"domains": ["invoic3s-acme[.]com"], "ip_addresses": ["185.220.101.45"], "file_hashes": ["3f8b1c2d9e4a5b6c7d8e9f0a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0c"]},
        "tags": ["phishing", "finance", "campaign-orion"],
        "mitre_techniques": ["T1566.001", "T1059.001", "T1204"],
    },
    {
        "title": "Ransomware Precursor Activity on File Server",
        "incident_type": "Malware", "severity": "Critical", "status": "Open",
        "analyst": ADMIN_NAME, "analyst_id": ADMIN_ID,
        "description": "EDR flagged mass file renames and shadow copy deletion attempts on FS-01. Suspected ransomware staging prior to encryption.",
        "affected_systems": "FS-01, DC-02",
        "initial_findings": "vssadmin delete shadows executed; suspicious scheduled task 'SysUpdate' created. Process injection into explorer.exe detected.",
        "actions_taken": "Network-isolated FS-01, captured memory image, disabled scheduled task.",
        "recommendations": "Restore from offline backups; hunt for lateral movement via T1021.",
        "iocs": {"ip_addresses": ["45.83.193.12"], "file_hashes": ["a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90"]},
        "tags": ["ransomware", "critical", "encryption"],
        "mitre_techniques": ["T1486", "T1055", "T1053", "T1021"],
    },
    {
        "title": "Suspicious Valid Account Logins from Foreign Geo",
        "incident_type": "Unauthorized Access", "severity": "Medium", "status": "In Progress",
        "analyst": ADMIN_NAME, "analyst_id": ADMIN_ID,
        "description": "Impossible-travel alerts for user jdoe: login from US then from RU within 20 minutes. Possible credential compromise.",
        "affected_systems": "vpn-gw-01, o365",
        "initial_findings": "Successful VPN auth from 91.219.236.10 (RU). MFA prompt approved - possible MFA fatigue.",
        "actions_taken": "Revoked sessions, forced password reset, enabled number-matching MFA.",
        "recommendations": "Review conditional access policies; block anonymizing proxies.",
        "iocs": {"ip_addresses": ["91.219.236.10"]},
        "tags": ["identity", "impossible-travel"],
        "mitre_techniques": ["T1078", "T1090"],
    },
]

for inv in investigations:
    iid = db.create_investigation(inv)
    created["investigations"].append((iid, inv["title"]))
    print("investigation", iid, inv["title"])

# ---------------- IMAGE ATTACHMENTS ----------------
attachment_specs = [
    (0, "phishing_email_screenshot.png", "red", "Screenshot of the malicious spearphishing email with spoofed vendor branding."),
    (0, "malicious_macro_analysis.png", "blue", "Static analysis view of the extracted VBA macro downloader."),
    (1, "edr_process_tree.png", "red", "EDR process tree showing vssadmin and injection into explorer.exe."),
    (1, "shadow_copy_deletion_log.png", "green", "Event log capture of shadow copy deletion attempts."),
    (2, "impossible_travel_map.png", "blue", "Geo-map visualization of impossible-travel login events."),
]

for inv_idx, fname, color, desc in attachment_specs:
    iid = created["investigations"][inv_idx][0]
    if not iid:
        continue
    data = png(color)
    aid = db.add_attachment(iid, fname, data, "image/png", ADMIN_NAME, file_size=len(data), description=desc, uploaded_by_id=ADMIN_ID)
    created["attachments"].append((aid, fname))
    print("attachment", aid, fname)

# ---------------- DETECTION RULES ----------------
rules = [
    {
        "name": "Office Application Spawning PowerShell",
        "rule_type": "Sigma", "severity": "high", "status": "active",
        "description": "Detects Office apps spawning PowerShell - common macro phishing execution.",
        "rule_content": '''title: Office Spawning PowerShell
description: Detects Microsoft Office applications spawning PowerShell, common in macro-based phishing.
logsource:
  category: process_creation
  product: windows
detection:
  selection:
    ParentImage|endswith:
      - '\WINWORD.EXE'
      - '\EXCEL.EXE'
    Image|endswith: '\powershell.exe'
  condition: selection
level: high''',
        "mitre_techniques": ["T1059.001", "T1204"], "mitre_tactics": ["execution"],
        "tags": ["phishing", "macro", "powershell"], "author": ADMIN_NAME, "author_id": ADMIN_ID,
        "data_sources": ["process_creation"], "platforms": ["windows"], "false_positive_rate": "low",
    },
    {
        "name": "Ransomware Shadow Copy Deletion",
        "rule_type": "YARA", "severity": "critical", "status": "active",
        "description": "Detects shadow copy / recovery deletion strings used by ransomware.",
        "rule_content": '''rule Ransomware_ShadowDelete {
  meta:
    description = "Detects shadow copy deletion strings used by ransomware"
  strings:
    $a = "vssadmin delete shadows" nocase
    $b = "bcdedit /set {default} recoveryenabled no" nocase
  condition:
    any of them
}''',
        "mitre_techniques": ["T1486"], "mitre_tactics": ["impact"],
        "tags": ["ransomware", "impact"], "author": ADMIN_NAME, "author_id": ADMIN_ID,
        "data_sources": ["file", "process"], "platforms": ["windows"], "false_positive_rate": "low",
    },
    {
        "name": "C2 Beacon to Known Malicious IP",
        "rule_type": "Suricata", "severity": "high", "status": "testing",
        "description": "Network alert for outbound TLS to a known C2 IP observed in phishing campaign.",
        "rule_content": '''alert tls any any -> any any (msg:"Suspicious C2 Beacon to Known Bad IP"; flow:established,to_server; content:"185.220.101.45"; sid:1000001; rev:1;)''',
        "mitre_techniques": ["T1071"], "mitre_tactics": ["command-and-control"],
        "tags": ["c2", "network", "campaign-orion"], "author": ADMIN_NAME, "author_id": ADMIN_ID,
        "data_sources": ["network"], "platforms": ["network"], "false_positive_rate": "medium",
    },
]

for r in rules:
    rid = db.create_security_rule(
        name=r["name"], rule_type=r["rule_type"], rule_content=r["rule_content"],
        severity=r["severity"], status=r["status"], description=r["description"],
        mitre_tactics=r["mitre_tactics"], mitre_techniques=r["mitre_techniques"],
        tags=r["tags"], author=r["author"], author_id=r["author_id"],
        false_positive_rate=r["false_positive_rate"], data_sources=r["data_sources"],
        platforms=r["platforms"],
    )
    created["rules"].append((rid, r["name"]))
    print("rule", rid, r["name"])

# ---------------- HUNT OPERATIONS ----------------
hunts = [
    {
        "hunt": {
            "title": "Hunt for Persistence via Scheduled Tasks",
            "hypothesis": "An adversary has established persistence using malicious scheduled tasks masquerading as system updates.",
            "objective": "Identify unauthorized scheduled tasks across the estate created in the last 30 days.",
            "status": "active", "priority": "high", "hunt_type": "threat_focused",
            "mission": "Detect and remediate scheduled-task persistence following the ransomware precursor incident.",
            "mitre_techniques": ["T1053"], "mitre_tactics": ["persistence"],
            "tags": ["persistence", "scheduled-task"], "tlp": "TLP:AMBER",
            "lead_analyst_id": ADMIN_ID,
            "success_criteria": ["All scheduled tasks inventoried", "Anomalous tasks triaged"],
            "data_sources": ["Windows Event Logs (4698)", "EDR telemetry"],
            "known_gaps": ["Legacy servers without EDR coverage"],
        },
        "phases": [
            {"name": "Scoping & Baseline", "description": "Establish a baseline of known-good scheduled tasks.", "status": "completed", "sort_order": 0, "data_sources": ["CMDB", "EDR"]},
            {"name": "Data Collection", "description": "Pull scheduled task creation events (EID 4698).", "status": "in_progress", "sort_order": 1, "data_sources": ["Windows Event Logs"]},
            {"name": "Analysis & Triage", "description": "Compare against baseline, triage anomalies.", "status": "not_started", "sort_order": 2},
        ],
        "hyps": [
            {"title": "Update-masquerade tasks", "statement": "Tasks named like 'SysUpdate'/'WindowsUpdate' were created outside patch windows.", "rationale": "Observed 'SysUpdate' task in FS-01 incident.", "adversary_technique": "T1053", "priority": "primary"},
        ],
    },
    {
        "hunt": {
            "title": "Hunt for Malicious Macro Execution Chains",
            "hypothesis": "Office documents are spawning script interpreters to download second-stage payloads.",
            "objective": "Surface Office->PowerShell/cmd process chains org-wide.",
            "status": "in_progress", "priority": "medium", "hunt_type": "threat_focused",
            "mission": "Proactively detect phishing-driven macro execution after the finance campaign.",
            "mitre_techniques": ["T1566.001", "T1059.001"], "mitre_tactics": ["initial-access", "execution"],
            "tags": ["phishing", "macro"], "tlp": "TLP:GREEN",
            "lead_analyst_id": ADMIN_ID,
            "success_criteria": ["Process-chain query validated", "Detection rule proposed"],
            "data_sources": ["EDR process telemetry", "Email gateway logs"],
            "known_gaps": ["macOS Office telemetry limited"],
        },
        "phases": [
            {"name": "Hypothesis & Query Design", "description": "Draft process-lineage queries.", "status": "completed", "sort_order": 0},
            {"name": "Hunt Execution", "description": "Run queries across EDR data.", "status": "in_progress", "sort_order": 1, "data_sources": ["EDR"]},
        ],
        "hyps": [
            {"title": "Office child-process spawns", "statement": "WINWORD/EXCEL spawn powershell.exe with encoded commands.", "rationale": "Macro downloader confirmed in phishing case.", "adversary_technique": "T1059.001", "priority": "primary"},
        ],
    },
]

for h in hunts:
    hid = db.create_hunt_operation(h["hunt"], analyst_id=ADMIN_ID)
    created["hunts"].append((hid, h["hunt"]["title"]))
    print("hunt", hid, h["hunt"]["title"])
    if not hid:
        continue
    phase_ids = []
    for p in h["phases"]:
        pid = db.create_hunt_phase(hid, p)
        phase_ids.append(pid)
        print("  phase", pid, p["name"])
    for hy in h["hyps"]:
        if phase_ids:
            hy["phase_id"] = phase_ids[0]
        hyid = db.create_hunt_hypothesis(hid, hy, analyst_id=ADMIN_ID)
        print("  hypothesis", hyid, hy["title"])

# ---------------- INTEL REPORTS ----------------
intel_reports = [
    {
        "title": "Campaign Orion: Spearphishing Infrastructure Analysis",
        "report_type": "finished_intel", "source_type": "internal", "source_name": "METIS Threat Team",
        "tlp": "TLP:AMBER", "confidence": "high", "relevance": "direct",
        "summary": "Analysis of the spoofed vendor domain and C2 infrastructure used against the finance department.",
        "full_content": "The domain invoic3s-acme[.]com was registered 6 days prior to the campaign via a privacy registrar. It resolves to 185.220.101.45, an IP with prior associations to commodity loader activity. TTPs align with T1566.001 followed by T1059.001.",
        "tags": ["campaign-orion", "phishing", "infrastructure"],
    },
    {
        "title": "Ransomware Precursor TTPs Advisory",
        "report_type": "advisory", "source_type": "osint", "source_name": "Community Feed",
        "tlp": "TLP:GREEN", "confidence": "medium", "relevance": "contextual",
        "summary": "Overview of common ransomware staging behaviors including shadow copy deletion and scheduled task persistence.",
        "full_content": "Actors increasingly delete volume shadow copies (T1486 precursor) and establish scheduled tasks (T1053) before encryption. Recommend monitoring vssadmin usage and EID 4698.",
        "tags": ["ransomware", "advisory"],
    },
]

for r in intel_reports:
    rid = db.create_intel_report(r, analyst_id=ADMIN_ID)
    created["intel_reports"].append((rid, r["title"]))
    print("intel_report", rid, r["title"])

# ---------------- INTEL REQUESTS (RFIs) ----------------
intel_requests = [
    {
        "investigation_idx": 0,
        "title": "Enrich C2 IP 185.220.101.45 and spoofed domain",
        "request_type": "ioc_enrichment", "priority": "high",
        "description": "Requesting enrichment (passive DNS, WHOIS, reputation) for the C2 IP and phishing domain observed in Campaign Orion.",
    },
    {
        "investigation_idx": 1,
        "title": "Attribution assessment for ransomware precursor activity",
        "request_type": "attribution", "priority": "critical",
        "description": "Requesting attribution analysis linking the observed TTPs (shadow deletion, scheduled task) to a known ransomware affiliate.",
    },
    {
        "investigation_idx": 2,
        "title": "TTP analysis for MFA-fatigue valid-account abuse",
        "request_type": "ttp_analysis", "priority": "medium",
        "description": "Requesting analysis of MFA fatigue and proxy-based valid account abuse (T1078, T1090).",
    },
]

for req in intel_requests:
    idx = req.pop("investigation_idx")
    iid = created["investigations"][idx][0]
    if not iid:
        continue
    req["investigation_id"] = iid
    req["requested_by"] = ADMIN_NAME
    req["requested_by_id"] = ADMIN_ID
    ok, result = db.create_intel_request(req)
    created["intel_requests"].append((ok, req["title"]))
    print("intel_request", ok, req["title"], result if not ok else "")

# ---------------- SUMMARY ----------------
print("\n===== SEED SUMMARY =====")
for k, v in created.items():
    print(f"{k}: {len(v)} -> {v}")
