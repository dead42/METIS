# rules only
from database import DatabaseHandler
db = DatabaseHandler()
ADMIN_ID = 1
ADMIN_NAME = "System Administrator"

sigma = "title: Office Spawning PowerShell\nlogsource:\n  category: process_creation\n  product: windows\ndetection:\n  selection:\n    ParentImage|endswith: ['\\WINWORD.EXE','\\EXCEL.EXE']\n    Image|endswith: '\\powershell.exe'\n  condition: selection\nlevel: high"
yara = 'rule Ransomware_ShadowDelete { strings: $a = "vssadmin delete shadows" nocase condition: $a }'
suricata = 'alert tls any any -> any any (msg:"Suspicious C2 Beacon"; content:"185.220.101.45"; sid:1000001; rev:1;)'

rules = [
    dict(name="Office Application Spawning PowerShell", rule_type="sigma", rule_content=sigma, severity="high", status="active", description="Detects Office apps spawning PowerShell - common macro phishing execution.", mitre_tactics=["execution"], mitre_techniques=["T1059.001","T1204"], tags=["phishing","macro","powershell"], author=ADMIN_NAME, author_id=ADMIN_ID, false_positive_rate="low", data_sources=["process_creation"], platforms=["windows"]),
    dict(name="Ransomware Shadow Copy Deletion", rule_type="yara", rule_content=yara, severity="critical", status="active", description="Detects shadow copy / recovery deletion strings used by ransomware.", mitre_tactics=["impact"], mitre_techniques=["T1486"], tags=["ransomware","impact"], author=ADMIN_NAME, author_id=ADMIN_ID, false_positive_rate="low", data_sources=["file","process"], platforms=["windows"]),
    dict(name="C2 Beacon to Known Malicious IP", rule_type="suricata", rule_content=suricata, severity="high", status="testing", description="Network alert for outbound TLS to a known C2 IP observed in phishing campaign.", mitre_tactics=["command-and-control"], mitre_techniques=["T1071"], tags=["c2","network","campaign-orion"], author=ADMIN_NAME, author_id=ADMIN_ID, false_positive_rate="medium", data_sources=["network"], platforms=["network"]),
]
for r in rules:
    rid = db.create_security_rule(**r)
    print("rule", rid, r["name"])

