"""
Pydantic models for API request/response validation
"""

from pydantic import BaseModel, ConfigDict, Field, StrictInt, field_validator, model_validator
from typing import Optional, Dict, List, Any, Literal
from datetime import datetime
import re

# Constants
VALID_INCIDENT_TYPES = [
    'Malware',
    'Phishing',
    'Data Breach',
    'Data Exfiltration',
    'Denial of Service',
    'DDoS',
    'Man-in-the-Middle (MitM)',
    'SQL Injection',
    'Application Exploit',
    'Exploit',
    'Insider Threat',
    'Unauthorized Access',
    'Vulnerability',
    'Password Attack',
    'Ransomware',
    'Command and Control',
    'Command & Control (C2)',
    'Lateral Movement',
    'Privilege Escalation',
    'Reconnaissance',
    'Weaponization',
    'Delivery',
    'Exploitation',
    'Installation',
    'Actions on Objectives',
    'Supply Chain',
    'Social Engineering',
    'Cryptojacking',
    'Intel',
    'Threat Intelligence',
    'Threat Actor',
    'Threat Hunt',
    'Detection Tuning',
    'Suspicious Activity',
    'Network Anomaly',
    'Template',
    'General Note',
    'OTHER'
]

VALID_STATUSES = ['Open', 'In Progress', 'Closed', 'False Positive', 'Confirmed Detection', 'Requires Additional Support']
VALID_SEVERITIES = ['Low', 'Medium', 'High', 'Critical']

# Intel Support Request validation
VALID_INTEL_REQUEST_TYPES = ['threat_intel', 'attribution', 'ttp_analysis', 'malware_analysis', 'ioc_enrichment']
VALID_INTEL_REQUEST_STATUSES = ['submitted', 'assigned', 'in_progress', 'completed', 'rejected', 'cancelled']
VALID_INTEL_REQUEST_PRIORITIES = ['low', 'medium', 'high', 'critical']

# Email validation regex - allows standard emails and internal domains (.local, etc.)
EMAIL_REGEX = re.compile(r'^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$')

def validate_email_format(email: Optional[str]) -> Optional[str]:
    """Validate email format, allowing internal domains like .local"""
    if email is None or email == '':
        return email
    email = email.strip().lower()
    if not EMAIL_REGEX.match(email):
        raise ValueError(f'Invalid email format: {email}')
    return email


# ============================================================================
# TIMELINE MODELS
# ============================================================================

class TimelineEventOrder(BaseModel):
    id: str
    type: str
    timeline_order: int

class TimelineReorder(BaseModel):
    events: List[TimelineEventOrder]


# ============================================================================
# ANALYST PROFILE MODELS
# ============================================================================

class AnalystProfileBase(BaseModel):
    first_name: str = Field(..., min_length=1, max_length=100)
    last_name: str = Field(..., min_length=1, max_length=100)
    team_name: str = Field(..., min_length=1, max_length=200)
    location: str = Field(..., min_length=1, max_length=200)
    # Use str instead of EmailStr to allow .local and other test domains
    email: Optional[str] = None

    @field_validator('email')
    @classmethod
    def validate_email(cls, v):
        return validate_email_format(v)


class AnalystProfileCreate(AnalystProfileBase):
    can_manage_ipam_discovery: bool = False


class AnalystProfileUpdate(BaseModel):
    first_name: Optional[str] = None
    last_name: Optional[str] = None
    team_name: Optional[str] = None
    location: Optional[str] = None
    email: Optional[str] = None
    is_active: Optional[bool] = None
    is_admin: Optional[bool] = None
    can_manage_ipam_discovery: Optional[bool] = None
    inactivity_timeout: Optional[int] = None  # Timeout in milliseconds (default: 30 min = 1800000)
    deactivation_reason: Optional[str] = None  # Reason for account deactivation (cleared on reactivate)


class AnalystProfile(BaseModel):
    """Response model for analyst profiles — no input validation on output fields
    to prevent one bad row from breaking the entire list response."""
    id: int
    first_name: str = ''
    last_name: str = ''
    team_name: str = ''
    location: str = ''
    email: Optional[str] = None
    is_active: bool = True
    is_admin: bool = False
    can_manage_ipam_discovery: bool = False
    registration_status: Optional[str] = None
    must_change_password: bool = False
    inactivity_timeout: int = 1800000  # Default 30 minutes in milliseconds
    last_login_at: Optional[datetime] = None
    created_at: Optional[datetime] = None
    updated_at: Optional[datetime] = None

    model_config = ConfigDict(from_attributes=True)


class CreateAnalystWithPassword(BaseModel):
    first_name: str = Field(..., min_length=1, max_length=100)
    last_name: str = Field(..., min_length=1, max_length=100)
    email: str = Field(..., min_length=1)
    password: str = Field(..., min_length=8)
    team_name: str = Field(default="Default Team", max_length=200)
    location: str = Field(default="Remote", max_length=200)
    is_admin: bool = False
    can_manage_ipam_discovery: bool = False


class ResetPasswordRequest(BaseModel):
    new_password: str = Field(..., min_length=8)


# ============================================================================
# INVESTIGATION MODELS
# ============================================================================

class InvestigationBase(BaseModel):
    title: str = Field(..., min_length=1, max_length=500)
    description: str
    incident_type: str
    severity: str
    status: str
    analyst: str
    analyst_id: Optional[int] = None
    affected_systems: Optional[str] = None
    initial_findings: Optional[str] = None
    actions_taken: Optional[str] = None
    recommendations: Optional[str] = None
    iocs: Optional[Dict[str, List[str]]] = None
    tags: Optional[List[str]] = None
    mitre_techniques: Optional[List[str]] = None
    investigation_datetime: Optional[datetime] = None
    detection_datetime: Optional[datetime] = None
    locked_for_editing: bool = False
    locked_for_deletion: bool = False
    assignment_status: Optional[str] = None

    @field_validator('incident_type')
    def validate_incident_type(cls, v):
        if v is None:
            raise ValueError('incident_type is required')
        v = str(v).strip()
        if v not in VALID_INCIDENT_TYPES:
            raise ValueError(f'incident_type must be one of {VALID_INCIDENT_TYPES}')
        return v

    @field_validator('status')
    def validate_status(cls, v):
        if v is None:
            raise ValueError('status is required')
        v = str(v).strip()
        if v not in VALID_STATUSES:
            raise ValueError(f'status must be one of {VALID_STATUSES}')
        return v

    @field_validator('severity')
    def validate_severity(cls, v):
        if v is None:
            raise ValueError('severity is required')
        v = str(v).strip()
        if v not in VALID_SEVERITIES:
            raise ValueError(f'severity must be one of {VALID_SEVERITIES}')
        return v

    @field_validator('iocs')
    def validate_iocs(cls, v):
        if v is None:
            return v
        if not isinstance(v, dict):
            raise ValueError('iocs must be a dict mapping types to list of values')
        for k, arr in v.items():
            if not isinstance(arr, list):
                raise ValueError('each iocs value must be a list of strings')
            for item in arr:
                if not isinstance(item, str):
                    raise ValueError('each IOC must be a string')
        return v


class InvestigationCreate(InvestigationBase):
    origin_mission_id: Optional[int] = Field(default=None, gt=0)


class InvestigationUpdate(BaseModel):
    title: Optional[str] = None
    description: Optional[str] = None
    incident_type: Optional[str] = None
    severity: Optional[str] = None
    status: Optional[str] = None
    analyst: Optional[str] = None
    analyst_id: Optional[int] = None
    affected_systems: Optional[str] = None
    initial_findings: Optional[str] = None
    actions_taken: Optional[str] = None
    recommendations: Optional[str] = None
    iocs: Optional[Dict[str, List[str]]] = None
    tags: Optional[List[str]] = None
    mitre_techniques: Optional[List[str]] = None
    investigation_datetime: Optional[datetime] = None
    detection_datetime: Optional[datetime] = None
    locked_for_editing: Optional[bool] = None
    locked_for_deletion: Optional[bool] = None
    updated_by: Optional[str] = None
    updated_by_id: Optional[int] = None
    assignment_status: Optional[str] = None
    handoff_note: Optional[str] = None
    closure_note: Optional[str] = None

    @field_validator('status')
    def validate_status(cls, v):
        if v is not None and v not in VALID_STATUSES:
            raise ValueError(f'status must be one of {VALID_STATUSES}')
        return v

    @model_validator(mode='after')
    def check_detection_before_investigation(cls, model):
        # If both detection and investigation datetimes provided in update, ensure detection <= investigation
        det = getattr(model, 'detection_datetime', None)
        inv_dt = getattr(model, 'investigation_datetime', None)
        if det and inv_dt and det > inv_dt:
            raise ValueError('detection_datetime must be earlier than or equal to investigation_datetime')
        return model


class Investigation(InvestigationBase):
    origin_mission_id: Optional[int] = None
    id: int
    created_at: datetime
    updated_at: Optional[datetime] = None
    status_changed_at: Optional[datetime] = None
    status_changed_by: Optional[str] = None
    status_changed_by_id: Optional[int] = None

    model_config = ConfigDict(from_attributes=True)


# ============================================================================
# STATUS HISTORY MODELS
# ============================================================================

class StatusHistoryEntry(BaseModel):
    id: int
    investigation_id: int
    old_status: Optional[str] = None
    new_status: str
    changed_by: str
    changed_by_id: Optional[int] = None
    changed_at: datetime

    model_config = ConfigDict(from_attributes=True)


# ============================================================================
# COMMENT MODELS
# ============================================================================

class CommentBase(BaseModel):
    analyst: str
    analyst_id: Optional[int] = None
    comment_type: str
    comment: str


class CommentCreate(CommentBase):
    pass


class CommentUpdate(BaseModel):
    comment: Optional[str] = None
    comment_type: Optional[str] = None


class Comment(CommentBase):
    id: int
    investigation_id: int
    analyst_id: Optional[int] = None
    created_at: datetime
    timeline_order: int = 0

    model_config = ConfigDict(from_attributes=True)


# ============================================================================
# ATTACHMENT MODELS
# ============================================================================

class AttachmentBase(BaseModel):
    filename: str
    file_type: str
    file_size: int
    uploaded_by: str
    uploaded_by_id: Optional[int] = None
    description: Optional[str] = None
    comment_id: Optional[int] = None


class AttachmentCreate(AttachmentBase):
    pass


class AttachmentUpdate(BaseModel):
    description: Optional[str] = None


class Attachment(AttachmentBase):
    id: int
    investigation_id: int
    uploaded_by_id: Optional[int] = None
    created_at: datetime
    timeline_order: int = 0

    model_config = ConfigDict(from_attributes=True)


# ============================================================================
# ATTACHMENT COMMENT MODELS
# ============================================================================

class AttachmentCommentBase(BaseModel):
    analyst: str
    analyst_id: Optional[int] = None
    comment: str


class AttachmentCommentCreate(AttachmentCommentBase):
    pass


class AttachmentComment(AttachmentCommentBase):
    id: int
    attachment_id: int
    analyst_id: Optional[int] = None
    created_at: datetime

    model_config = ConfigDict(from_attributes=True)


# ============================================================================
# TIMELINE MODELS
# ============================================================================

class TimelineEvent(BaseModel):
    id: str
    type: str
    timestamp: datetime
    analyst: str
    title: str
    content: str
    timeline_order: int
    locked: bool
    comment_id: Optional[int] = None
    attachment_id: Optional[int] = None
    comment_type: Optional[str] = None
    filename: Optional[str] = None
    file_type: Optional[str] = None
    description: Optional[str] = None


# ============================================================================
# IPAM MODELS
# ============================================================================

VALID_DEVICE_TYPES = {'Server', 'Client', 'Router', 'Switch', 'Firewall', 'Access Point', 'Printer', 'Mobile Device'}
VALID_OS_TYPES = {'Windows', 'Linux', 'MacOS', 'Palo Alto', 'Cisco', 'Cisco IOS', 'Cisco IOS-XE', 'Cisco NX-OS', 'Junos', 'FortiOS', 'Arista EOS', 'Vsphere', 'Other'}

# Case-insensitive lookup maps so that values like "CISCO", "cisco", "WINDOWS",
# "router" canonicalize to the official "Cisco" / "Windows" / "Router" form
# instead of being stored verbatim and fragmenting analytics. (T1.3)
_DEVICE_TYPE_CI_MAP = {v.lower(): v for v in VALID_DEVICE_TYPES}
_OS_TYPE_CI_MAP = {v.lower(): v for v in VALID_OS_TYPES}

# Sentinel values commonly emitted by discovery/import sources that should be
# treated as "Other" rather than rejected. (T1.3 follow-up)
_UNKNOWN_SENTINELS = {'unknown', 'n/a', 'na', '-', '?', 'none', 'null'}


def canonicalize_device_type(value):
    """Return the canonical device-type spelling for a case-variant input.
    Returns the original value unchanged if no canonical match exists.
    Returns None for None/empty input.
    """
    if value is None or value == '':
        return value
    if not isinstance(value, str):
        return value
    stripped = value.strip().lower()
    if stripped in _UNKNOWN_SENTINELS:
        return None
    return _DEVICE_TYPE_CI_MAP.get(stripped, value)


def canonicalize_os(value):
    """Return the canonical OS spelling for a case-variant input.
    Returns the original value unchanged if no canonical match exists.
    Returns None for None/empty input.
    """
    if value is None or value == '':
        return value
    if not isinstance(value, str):
        return value
    stripped = value.strip().lower()
    if stripped in _UNKNOWN_SENTINELS:
        return 'Other'
    return _OS_TYPE_CI_MAP.get(stripped, value)

class IPAMEntryBase(BaseModel):
    network: str = Field(..., min_length=1, max_length=100)
    network_location: str = Field(..., min_length=1, max_length=200)
    owner_analyst_id: Optional[int] = Field(None, strict=True, gt=0)
    system_name: Optional[str] = Field(None, max_length=200)
    vlan: Optional[int] = Field(None, ge=1, le=4094)
    interface: Optional[str] = Field(None, max_length=100)
    device_type: Optional[str] = Field(None, max_length=50)
    os: Optional[str] = Field(None, max_length=100)
    description: Optional[str] = Field(None, max_length=1000)
    has_elastic: Optional[bool] = False
    has_hx: Optional[bool] = False
    has_sysmon: Optional[bool] = False
    has_vuln_scan: Optional[bool] = False
    has_ktc: Optional[bool] = False
    mac_address: Optional[str] = Field(None, max_length=17, pattern='^([0-9A-Fa-f]{2}[:\-]){5}[0-9A-Fa-f]{2}$')
    criticality: Optional[str] = Field('medium', pattern='^(critical|high|medium|low)$')
    security_zone: Optional[str] = Field('internal', pattern='^(dmz|internal|management|guest|external|restricted)$')
    # Subnet metadata (only meaningful for CIDR entries)
    gateway: Optional[str] = Field(None, max_length=45)
    dhcp_enabled: Optional[bool] = False
    dhcp_range_start: Optional[str] = Field(None, max_length=45)
    dhcp_range_end: Optional[str] = Field(None, max_length=45)
    dns_primary: Optional[str] = Field(None, max_length=45)
    dns_secondary: Optional[str] = Field(None, max_length=45)
    # Optional firmware/IOS hash for network devices (Router/Switch/Firewall)
    os_hash: Optional[str] = Field(None, max_length=256)
    # Approved baseline hash for drift detection (set by admin)
    baseline_os_hash: Optional[str] = Field(None, max_length=256)
    comments: Optional[List[Dict[str, Any]]] = None

    @field_validator('device_type')
    def validate_device_type(cls, v):
        if v is None or v == '':
            return v
        canonical = canonicalize_device_type(v)
        if canonical not in VALID_DEVICE_TYPES:
            raise ValueError(f'Invalid device type: {v}. Must be one of: {", ".join(sorted(VALID_DEVICE_TYPES))}')
        return canonical

    @field_validator('os')
    def validate_os(cls, v):
        if v is None or v == '':
            return v
        canonical = canonicalize_os(v)
        if canonical not in VALID_OS_TYPES:
            raise ValueError(f'Invalid OS: {v}. Must be one of: {", ".join(sorted(VALID_OS_TYPES))}')
        return canonical

    @field_validator('gateway', 'dhcp_range_start', 'dhcp_range_end', 'dns_primary', 'dns_secondary')
    def validate_ip_fields(cls, v):
        # Normalize empty strings to None so DB stores NULL
        if v is None or (isinstance(v, str) and not v.strip()):
            return None
        import ipaddress as _ipaddress
        try:
            _ipaddress.ip_address(v.strip())
        except ValueError:
            raise ValueError(f'Must be a valid IP address: {v}')
        return v.strip()

    @field_validator('network')
    def validate_network(cls, v):
        """Validate IPv4, IPv6, or CIDR notation using Python's ipaddress module"""
        import ipaddress as _ipaddress
        if v is None or not v.strip():
            raise ValueError('network is required')
        
        v_str = str(v).strip()
        
        try:
            if '/' in v_str:
                # CIDR notation
                _ipaddress.ip_network(v_str, strict=False)
            else:
                # Plain IP address
                _ipaddress.ip_address(v_str)
            return v_str
        except ValueError:
            raise ValueError('network must be a valid IPv4, IPv6, or CIDR notation')

    @model_validator(mode='after')
    def validate_reachability(self):
        """Ensure gateway / DHCP range / DNS-when-internal fall inside the declared CIDR.
        Only enforced when the network is a CIDR block; for /32-style host entries this is skipped.
        Failures raise ValueError so the API returns 422 with a clear message instead of saving
        an unreachable gateway.
        """
        import ipaddress as _ipaddress
        net = (self.network or '').strip()
        if not net or '/' not in net:
            return self
        try:
            cidr = _ipaddress.ip_network(net, strict=False)
        except ValueError:
            return self
        # /32 IPv4 or /128 IPv6 host entries — skip reachability checks
        if cidr.num_addresses <= 1:
            return self
        for field_name in ('gateway', 'dhcp_range_start', 'dhcp_range_end'):
            val = getattr(self, field_name, None)
            if not val:
                continue
            try:
                ip = _ipaddress.ip_address(val)
            except ValueError:
                continue  # already validated by field_validator; skip
            if ip not in cidr:
                raise ValueError(f"{field_name} {val} is not inside network {net}")
        return self


class IPAMEntryCreate(IPAMEntryBase):
    origin_mission_id: Optional[int] = Field(default=None, strict=True, gt=0)


# ── IPAM Location models ───────────────────────────────────────

class IPAMLocationCreate(BaseModel):
    name: str = Field(..., min_length=1, max_length=200)
    description: Optional[str] = Field(None, max_length=1000)
    site_type: Optional[str] = Field('office', pattern='^(office|datacenter|remote|lab|field|other)$')
    contact: Optional[str] = Field(None, max_length=200)

class IPAMLocationUpdate(BaseModel):
    name: Optional[str] = Field(None, min_length=1, max_length=200)
    description: Optional[str] = Field(None, max_length=1000)
    site_type: Optional[str] = Field(None, pattern='^(office|datacenter|remote|lab|field|other)$')
    contact: Optional[str] = Field(None, max_length=200)


class IPAMEntryUpdate(BaseModel):
    network: Optional[str] = Field(None, min_length=1, max_length=100)
    owner_analyst_id: Optional[int] = Field(None, strict=True, gt=0)
    # network_location is intentionally excluded - cannot be updated after creation
    system_name: Optional[str] = Field(None, max_length=200)
    vlan: Optional[int] = Field(None, ge=1, le=4094)
    interface: Optional[str] = Field(None, max_length=100)
    device_type: Optional[str] = Field(None, max_length=50)
    os: Optional[str] = Field(None, max_length=100)
    description: Optional[str] = Field(None, max_length=1000)
    has_elastic: Optional[bool] = None
    has_hx: Optional[bool] = None
    has_sysmon: Optional[bool] = None
    has_vuln_scan: Optional[bool] = None
    has_ktc: Optional[bool] = None
    mac_address: Optional[str] = Field(None, max_length=17, pattern='^([0-9A-Fa-f]{2}[:\-]){5}[0-9A-Fa-f]{2}$')
    criticality: Optional[str] = Field(None, pattern='^(critical|high|medium|low)$')
    security_zone: Optional[str] = Field(None, pattern='^(dmz|internal|management|guest|external|restricted)$')
    gateway: Optional[str] = Field(None, max_length=45)
    dhcp_enabled: Optional[bool] = None
    dhcp_range_start: Optional[str] = Field(None, max_length=45)
    dhcp_range_end: Optional[str] = Field(None, max_length=45)
    dns_primary: Optional[str] = Field(None, max_length=45)
    dns_secondary: Optional[str] = Field(None, max_length=45)
    os_hash: Optional[str] = Field(None, max_length=256)
    baseline_os_hash: Optional[str] = Field(None, max_length=256)
    do_not_scan: Optional[bool] = None
    comments: Optional[List[Dict[str, Any]]] = None

    @field_validator('device_type')
    def validate_device_type(cls, v):
        if v is None or v == '':
            return v
        canonical = canonicalize_device_type(v)
        if canonical not in VALID_DEVICE_TYPES:
            raise ValueError(f'Invalid device type: {v}. Must be one of: {", ".join(sorted(VALID_DEVICE_TYPES))}')
        return canonical

    @field_validator('os')
    def validate_os(cls, v):
        if v is None or v == '':
            return v
        canonical = canonicalize_os(v)
        if canonical not in VALID_OS_TYPES:
            raise ValueError(f'Invalid OS: {v}. Must be one of: {", ".join(sorted(VALID_OS_TYPES))}')
        return canonical

    @field_validator('gateway', 'dhcp_range_start', 'dhcp_range_end', 'dns_primary', 'dns_secondary')
    def validate_ip_fields(cls, v):
        # Normalize empty strings to None so DB stores NULL
        if v is None or (isinstance(v, str) and not v.strip()):
            return None
        import ipaddress as _ipaddress
        try:
            _ipaddress.ip_address(v.strip())
        except ValueError:
            raise ValueError(f'Must be a valid IP address: {v}')
        return v.strip()

    @field_validator('network')
    def validate_network(cls, v):
        """Validate network field using ipaddress module (same as IPAMEntryBase)"""
        import ipaddress as _ipaddress
        if v is None:
            return v  # None means "don't update"
        v_str = str(v).strip()
        if not v_str:
            raise ValueError('network cannot be empty')
        try:
            if '/' in v_str:
                _ipaddress.ip_network(v_str, strict=False)
            else:
                _ipaddress.ip_address(v_str)
            return v_str
        except ValueError:
            raise ValueError('network must be a valid IPv4, IPv6, or CIDR notation')


class IPAMEntry(IPAMEntryBase):
    id: int
    created_at: datetime
    updated_at: Optional[datetime] = None
    first_observed_at: Optional[datetime] = None
    last_observed_at: Optional[datetime] = None
    freshness_status: Literal['unknown', 'fresh', 'stale'] = 'unknown'
    entry_origin: str = 'legacy'
    origin_metadata: Dict[str, Any] = Field(default_factory=dict)

    model_config = ConfigDict(from_attributes=True)


class IPAMBulkUpdateItem(BaseModel):
    """Single item in a bulk update request"""
    id: int
    changes: Dict[str, Any]


class IPAMBulkUpdateRequest(BaseModel):
    """Bulk update request with multiple entries"""
    updates: List[IPAMBulkUpdateItem]
    fill_empty_only: bool = False

    @field_validator('updates')
    def validate_updates(cls, v):
        if not v:
            raise ValueError('At least one update is required')
        if len(v) > 500:
            raise ValueError('Cannot update more than 500 entries at once')
        
        allowed_fields = {'system_name', 'vlan', 'interface', 'device_type', 'os', 'description', 'has_elastic', 'has_hx', 'has_sysmon', 'has_vuln_scan', 'has_ktc', 'mac_address', 'criticality', 'security_zone', 'gateway', 'dhcp_enabled', 'dhcp_range_start', 'dhcp_range_end', 'dns_primary', 'dns_secondary', 'os_hash', 'baseline_os_hash', 'network_location'}
        for item in v:
            invalid_fields = set(item.changes.keys()) - allowed_fields
            if invalid_fields:
                raise ValueError(f'Invalid fields for bulk update: {", ".join(invalid_fields)}')
        return v


class IPAMBulkDeleteRequest(BaseModel):
    """Request model for bulk deleting IPAM entries"""
    ids: List[int]

    @field_validator('ids')
    def validate_ids(cls, v):
        if not v:
            raise ValueError('At least one ID is required')
        if len(v) > 10000:
            raise ValueError('Cannot delete more than 10000 entries at once')
        return v


class IPAMSubnetDeleteRequest(BaseModel):
    """Request model for deleting a subnet and all its IPs"""
    entry_id: Optional[int] = Field(None, gt=0)
    network: str = Field(..., min_length=1, max_length=100)
    network_location: str = Field(..., min_length=1, max_length=200)

    @field_validator('network')
    def validate_cidr(cls, v):
        import ipaddress as _ipaddress
        if not v or not v.strip():
            raise ValueError('network is required')
        v_str = v.strip()
        if '/' not in v_str:
            raise ValueError('network must be in CIDR notation')
        try:
            _ipaddress.ip_network(v_str, strict=False)
            return v_str
        except ValueError:
            raise ValueError('Invalid CIDR notation')


class IPAMSubnetExpandRequest(BaseModel):
    """Request model for expanding a CIDR subnet into individual IP entries"""
    network: str = Field(..., min_length=1, max_length=100)
    network_location: str = Field(..., min_length=1, max_length=200)
    system_name: Optional[str] = Field(None, max_length=200)
    vlan: Optional[int] = Field(None, ge=1, le=4094)
    interface: Optional[str] = Field(None, max_length=100)
    device_type: Optional[str] = Field(None, max_length=50)
    os: Optional[str] = Field(None, max_length=100)
    description: Optional[str] = None
    has_elastic: Optional[bool] = False
    has_hx: Optional[bool] = False
    has_sysmon: Optional[bool] = False
    has_vuln_scan: Optional[bool] = False
    has_ktc: Optional[bool] = False
    criticality: Optional[str] = Field('medium', pattern='^(critical|high|medium|low)$')
    security_zone: Optional[str] = Field('internal', pattern='^(dmz|internal|management|guest|external|restricted)$')
    gateway: Optional[str] = Field(None, max_length=45)
    dhcp_enabled: Optional[bool] = False
    dhcp_range_start: Optional[str] = Field(None, max_length=45)
    dhcp_range_end: Optional[str] = Field(None, max_length=45)
    dns_primary: Optional[str] = Field(None, max_length=45)
    dns_secondary: Optional[str] = Field(None, max_length=45)

    @field_validator('gateway', 'dhcp_range_start', 'dhcp_range_end', 'dns_primary', 'dns_secondary')
    def validate_ip_fields(cls, v):
        if v is not None and v != '':
            import ipaddress as _ipaddress
            try:
                _ipaddress.ip_address(v.strip())
            except ValueError:
                raise ValueError(f'Must be a valid IP address: {v}')
            return v.strip()
        return v

    @field_validator('network')
    def validate_cidr(cls, v):
        """Validate that network is a valid CIDR notation"""
        import ipaddress as _ipaddress
        if not v or not v.strip():
            raise ValueError('network is required')
        v_str = v.strip()
        if '/' not in v_str:
            raise ValueError('network must be in CIDR notation (e.g., 10.0.0.0/24)')
        try:
            net = _ipaddress.ip_network(v_str, strict=False)
            prefix = net.prefixlen
            if net.version == 4 and prefix < 16:
                raise ValueError('Subnet too large. Minimum prefix length is /16 (65,534 hosts)')
            if net.version == 6 and prefix < 112:
                raise ValueError('IPv6 subnet too large. Minimum prefix length is /112')
            return v_str
        except ValueError as e:
            if 'Subnet too large' in str(e) or 'IPv6 subnet too large' in str(e):
                raise
            raise ValueError('network must be valid CIDR notation')


class IPAMLookupRequest(BaseModel):
    """Request model for batch IP lookup"""
    ips: List[str] = Field(default_factory=list)

    @field_validator('ips')
    def validate_ips(cls, v):
        if len(v) > 50:
            v = v[:50]  # Limit to 50
        # Ensure all items are strings
        return [str(ip).strip() for ip in v if ip]


# ============================================================================
# IPAM Device Interface Models
# ============================================================================

NETWORK_DEVICE_TYPES = {'Router', 'Switch', 'Firewall'}

class DeviceInterfaceCreate(BaseModel):
    """Create a device interface (for routers/switches)"""
    interface_name: str = Field(..., min_length=1, max_length=100)
    sub_interface: Optional[str] = Field(None, max_length=50)
    ip_address: Optional[str] = Field(None, max_length=50)
    subnet_mask: Optional[str] = Field(None, max_length=20)
    vlan: Optional[int] = Field(None, ge=1, le=4094)
    description: Optional[str] = Field(None, max_length=200)
    admin_status: Optional[str] = Field('up', pattern='^(up|down|shutdown)$')


class DeviceInterfaceUpdate(BaseModel):
    """Update a device interface"""
    interface_name: Optional[str] = Field(None, min_length=1, max_length=100)
    sub_interface: Optional[str] = Field(None, max_length=50)
    ip_address: Optional[str] = Field(None, max_length=50)
    subnet_mask: Optional[str] = Field(None, max_length=20)
    vlan: Optional[int] = Field(None, ge=1, le=4094)
    description: Optional[str] = Field(None, max_length=200)
    admin_status: Optional[str] = Field(None, pattern='^(up|down|shutdown)$')


class DiscoveryAcceptRequest(BaseModel):
    """Override fields when accepting a discovered device into IPAM"""
    review_version: StrictInt = Field(..., ge=1)
    network: Optional[str] = Field(None, max_length=50)
    network_location: Optional[str] = Field(None, max_length=200)
    system_name: Optional[str] = Field(None, max_length=200)
    device_type: Optional[str] = None
    description: Optional[str] = Field(None, max_length=1000)
    vlan: Optional[int] = Field(None, ge=1, le=4094)
    interface: Optional[str] = Field(None, max_length=100)
    os: Optional[str] = Field(None, max_length=100)
    has_elastic: Optional[bool] = None
    has_hx: Optional[bool] = None
    has_sysmon: Optional[bool] = None
    has_vuln_scan: Optional[bool] = None
    has_ktc: Optional[bool] = None
    criticality: Optional[str] = Field(None, pattern='^(critical|high|medium|low)$')
    security_zone: Optional[str] = Field(None, pattern='^(dmz|internal|management|guest|external|restricted)$')
    mac_address: Optional[str] = Field(None, max_length=17, pattern=r'^([0-9A-Fa-f]{2}[:\-]){5}[0-9A-Fa-f]{2}$')

    @field_validator('vlan', 'mac_address', mode='before')
    @classmethod
    def blank_optional_values_are_none(cls, value):
        """Treat empty form controls as omitted optional values."""
        if isinstance(value, str) and not value.strip():
            return None
        return value


class IPAMConfigUploadMeta(BaseModel):
    ipam_entry_id: int
    vendor: Optional[str] = Field(None, max_length=100)
    model: Optional[str] = Field(None, max_length=100)
    os_version: Optional[str] = Field(None, max_length=100)
    notes: Optional[str] = Field(None, max_length=1000)


class IPAMConfigUploadRequest(IPAMConfigUploadMeta):
    config_text: str = Field(..., min_length=1)


class IPAMConfigPullRequest(BaseModel):
    ipam_entry_id: Optional[int] = None
    subnet_cidr: Optional[str] = None
    network_location: Optional[str] = Field(None, max_length=200)
    include_device_ids: Optional[List[int]] = None
    exclude_device_ids: Optional[List[int]] = None
    timeout_seconds: int = Field(default=30, ge=5, le=300)

    @model_validator(mode='after')
    def validate_scope(self):
        if not self.ipam_entry_id and not self.subnet_cidr and not self.include_device_ids:
            raise ValueError('Provide ipam_entry_id, subnet_cidr, or include_device_ids')
        return self


class IPAMDeviceConfigSnapshot(BaseModel):
    id: int
    ipam_entry_id: int
    source_type: str = Field(..., pattern='^(upload|pull)$')
    vendor: Optional[str] = None
    model: Optional[str] = None
    os_version: Optional[str] = None
    config_hash: Optional[str] = None
    parse_status: str = Field(default='pending', pattern='^(pending|parsed|failed)$')
    parse_errors: Any = []
    size_bytes: Optional[int] = None
    captured_at: datetime
    captured_by: Optional[str] = None


class IPAMConfigDiffResponse(BaseModel):
    snapshot_id: int
    compare_to_snapshot_id: int
    added_lines: int = 0
    removed_lines: int = 0
    changed_sections: List[str] = []
    unified_diff: str = ''


class IPAMEnrichedInterface(BaseModel):
    id: int
    ipam_entry_id: int
    interface_name: str
    ifindex: Optional[int] = None
    description: Optional[str] = None
    admin_status: Optional[str] = None
    oper_status: Optional[str] = None
    speed_mbps: Optional[int] = None
    duplex: Optional[str] = None
    mode: Optional[str] = Field(None, pattern='^(access|trunk|routed)?$')
    native_vlan: Optional[int] = Field(None, ge=1, le=4094)
    allowed_vlans: Any = []
    port_channel: Optional[str] = None
    vrf: Optional[str] = None
    mac_count: Optional[int] = 0
    last_seen: Optional[datetime] = None


class IPAMPhysicalLink(BaseModel):
    id: int
    src_ipam_entry_id: int
    src_interface: str
    dst_ipam_entry_id: int
    dst_interface: str
    evidence_type: str = Field(..., pattern='^(lldp|cdp|config|fdb_inferred|manual|traffic)$')
    confidence: float = Field(default=0.5, ge=0.0, le=1.0)
    first_seen: Optional[datetime] = None
    last_seen: Optional[datetime] = None
    active: bool = True


class IPAMScanProfileCreate(BaseModel):
    name: str = Field(..., min_length=1, max_length=200)
    enabled: bool = True
    scope_type: str = Field(..., pattern='^(subnet|device|device_type|device_set)$')
    scope: Dict[str, Any] = Field(default_factory=dict)
    methods: Dict[str, Any] = Field(default_factory=dict)
    rate_limit_per_second: int = Field(default=25, ge=1, le=5000)
    concurrency: int = Field(default=10, ge=1, le=200)
    timeout_seconds: int = Field(default=30, ge=5, le=300)
    schedule: Optional[Dict[str, Any]] = None


class IPAMScanProfileUpdate(BaseModel):
    name: Optional[str] = Field(None, min_length=1, max_length=200)
    enabled: Optional[bool] = None
    scope_type: Optional[str] = Field(None, pattern='^(subnet|device|device_type|device_set)$')
    scope: Optional[Dict[str, Any]] = None
    methods: Optional[Dict[str, Any]] = None
    rate_limit_per_second: Optional[int] = Field(None, ge=1, le=5000)
    concurrency: Optional[int] = Field(None, ge=1, le=200)
    timeout_seconds: Optional[int] = Field(None, ge=5, le=300)
    schedule: Optional[Dict[str, Any]] = None


class IPAMScanRunRequest(BaseModel):
    profile_id: Optional[int] = None
    ipam_entry_id: Optional[int] = None
    subnet_cidr: Optional[str] = None
    include_device_ids: Optional[List[int]] = None
    timeout_seconds: int = Field(default=30, ge=5, le=300)

    @model_validator(mode='after')
    def validate_target(self):
        if not self.profile_id and not self.ipam_entry_id and not self.subnet_cidr and not self.include_device_ids:
            raise ValueError('Provide profile_id, ipam_entry_id, subnet_cidr, or include_device_ids')
        return self


class IPAMScanProfile(BaseModel):
    id: int
    name: str
    enabled: bool = True
    scope_type: str
    scope: Any = {}
    methods: Any = {}
    rate_limit_per_second: int
    concurrency: int
    timeout_seconds: int
    schedule: Any = None
    next_run_at: Optional[datetime] = None
    created_by: Optional[str] = None
    created_at: Optional[datetime] = None
    updated_at: Optional[datetime] = None


class IPAMScanJob(BaseModel):
    id: int
    profile_id: Optional[int] = None
    trigger_type: str = Field(..., pattern='^(manual|scheduled)$')
    status: str = Field(..., pattern='^(queued|running|completed|failed|cancelled)$')
    summary: Any = {}
    error: Any = {}
    started_at: Optional[datetime] = None
    finished_at: Optional[datetime] = None
    created_at: Optional[datetime] = None


class IPAMScanResult(BaseModel):
    id: int
    job_id: int
    ipam_entry_id: Optional[int] = None
    ip: Optional[str] = None
    method: str
    result: Any = {}
    raw: Any = {}
    confidence: float = 0.0
    evidence: Any = {}
    review_status: str = 'pending_review'
    applied_at: Optional[datetime] = None
    reviewed_by: Optional[str] = None
    profile_id: Optional[int] = None
    trigger_type: Optional[str] = None
    captured_at: Optional[datetime] = None
    current_fields: Optional[Dict[str, Any]] = None


class IPAMScanResultPromoteRequest(BaseModel):
    network_location: str = Field(..., min_length=1, max_length=200)
    system_name: Optional[str] = None
    device_type: Optional[str] = None
    os: Optional[str] = None
    description: Optional[str] = None
    criticality: Optional[str] = None
    security_zone: Optional[str] = None


class IPAMScanResultBatchReviewRequest(BaseModel):
    """Approve or reject many pending scan results in a single request."""
    result_ids: List[int] = Field(..., min_length=1, max_length=500)
    action: str = Field(..., pattern='^(approve|reject)$')


class IPAMCredentialCreate(BaseModel):
    """Create a reusable device credential. Secret fields are write-only."""
    name: str = Field(..., min_length=1, max_length=200)
    cred_type: str = Field(..., pattern='^(ssh_password|ssh_key|snmpv3|winrm|api_token)$')
    username: Optional[str] = Field(None, max_length=200)
    secret: Optional[str] = Field(None, max_length=20000)
    extra_secret: Optional[str] = Field(None, max_length=20000)
    description: Optional[str] = Field(None, max_length=1000)
    metadata: Dict[str, Any] = Field(default_factory=dict)


class IPAMCredentialUpdate(BaseModel):
    name: Optional[str] = Field(None, min_length=1, max_length=200)
    username: Optional[str] = Field(None, max_length=200)
    secret: Optional[str] = Field(None, max_length=20000)
    extra_secret: Optional[str] = Field(None, max_length=20000)
    description: Optional[str] = Field(None, max_length=1000)
    metadata: Optional[Dict[str, Any]] = None


class IPAMCredentialAssign(BaseModel):
    credential_id: int
    purpose: str = Field(default='config_pull', pattern='^(config_pull|snmp|winrm|api)$')


class IPAMManagedDeviceCreate(BaseModel):
    """Register a device the system will connect to and pull configuration from."""
    name: str = Field(..., min_length=1, max_length=200)
    host: str = Field(..., min_length=1, max_length=255)
    platform: str = Field(..., pattern='^(cisco_ios|cisco_nxos|glinet|pfsense|esxi|panos|generic_ssh)$')
    transport: str = Field(default='ssh', pattern='^(ssh|https_api)$')
    port: Optional[int] = Field(None, ge=1, le=65535)
    credential_id: Optional[int] = None
    ipam_entry_id: Optional[int] = None
    verify_tls: bool = False
    pull_interval_minutes: int = Field(default=60, ge=5, le=10080)
    notes: Optional[str] = Field(None, max_length=1000)


class IPAMManagedDeviceUpdate(BaseModel):
    name: Optional[str] = Field(None, min_length=1, max_length=200)
    host: Optional[str] = Field(None, min_length=1, max_length=255)
    platform: Optional[str] = Field(None, pattern='^(cisco_ios|cisco_nxos|glinet|pfsense|esxi|panos|generic_ssh)$')
    transport: Optional[str] = Field(None, pattern='^(ssh|https_api)$')
    port: Optional[int] = Field(None, ge=1, le=65535)
    credential_id: Optional[int] = None
    ipam_entry_id: Optional[int] = None
    enabled: Optional[bool] = None
    verify_tls: Optional[bool] = None
    pull_interval_minutes: Optional[int] = Field(None, ge=5, le=10080)
    notes: Optional[str] = Field(None, max_length=1000)


class IPAMTopologyModeRequest(BaseModel):
    mode: str = Field(default='device', pattern='^(device|interface)$')


# ============================================================================
# MESSAGE BOARD MODELS
# ============================================================================

class BoardChannelCreate(BaseModel):
    name: str = Field(..., min_length=1, max_length=100)
    description: Optional[str] = None
    icon: str = 'general'
    color: str = Field(default='#14B8A6', pattern=r'^#[0-9A-Fa-f]{6}$')
    mission_id: Optional[int] = Field(default=None, gt=0)

class BoardChannelUpdate(BaseModel):
    name: Optional[str] = Field(default=None, min_length=1, max_length=100)
    description: Optional[str] = None
    icon: Optional[str] = None
    color: Optional[str] = Field(default=None, pattern=r'^#[0-9A-Fa-f]{6}$')
    sort_order: Optional[int] = None

class BoardThreadCreate(BaseModel):
    channel_id: int
    title: str = Field(..., min_length=1, max_length=300)
    content: str = Field(..., min_length=1)
    tags: List[str] = Field(default_factory=list)
    mission_id: Optional[int] = Field(default=None, gt=0)

class BoardThreadUpdate(BaseModel):
    title: Optional[str] = Field(default=None, min_length=1, max_length=300)
    content: Optional[str] = None
    is_pinned: Optional[bool] = None
    is_resolved: Optional[bool] = None

class BoardReplyCreate(BaseModel):
    thread_id: int
    content: str = Field(..., min_length=1)
    parent_reply_id: Optional[int] = None

class BoardReplyUpdate(BaseModel):
    content: str = Field(..., min_length=1)


# ============================================================================
# SECURITY RULES MODELS
# ============================================================================

VALID_RULE_TYPES = ['elastic', 'suricata', 'sigma', 'yara', 'splunk']
VALID_RULE_STATUSES = ['active', 'testing', 'deprecated', 'disabled']
VALID_RULE_SOURCES = ['internal', 'community', 'vendor']
VALID_FP_RATES = ['low', 'medium', 'high', 'unknown']
VALID_RULE_SEVERITIES = ['low', 'medium', 'high', 'critical']  # Lowercase for DB constraint
VALID_NOTE_TYPES = ['tuning', 'false_positive', 'enhancement', 'general', 'deployment']
VALID_LINK_TYPES = ['detected_by', 'created_from', 'related', 'tuned_for']
VALID_CORRELATION_TYPES = ['similar', 'supersedes', 'complements', 'conflicts', 'related']


class SecurityRuleBase(BaseModel):
    name: str = Field(..., min_length=1, max_length=500)
    rule_type: str
    rule_content: str = Field(..., min_length=1)
    severity: Optional[str] = None
    status: str = 'active'
    description: Optional[str] = None
    mitre_tactics: Optional[List[str]] = None
    mitre_techniques: Optional[List[str]] = None
    tags: Optional[List[str]] = None
    author: Optional[str] = None
    author_id: Optional[int] = None
    version: str = '1.0'
    source: str = 'internal'
    false_positive_rate: Optional[str] = None
    data_sources: Optional[List[str]] = None
    platforms: Optional[List[str]] = None
    references: Optional[List[str]] = None

    @field_validator('rule_type')
    def validate_rule_type(cls, v):
        if v not in VALID_RULE_TYPES:
            raise ValueError(f'rule_type must be one of {VALID_RULE_TYPES}')
        return v

    @field_validator('status')
    def validate_status(cls, v):
        if v not in VALID_RULE_STATUSES:
            raise ValueError(f'status must be one of {VALID_RULE_STATUSES}')
        return v

    @field_validator('severity')
    def validate_severity(cls, v):
        if v is not None:
            # Normalize to lowercase for DB constraint
            v_normalized = v.lower()
            if v_normalized not in VALID_RULE_SEVERITIES:
                raise ValueError(f'severity must be one of {VALID_RULE_SEVERITIES}')
            return v_normalized
        return v

    @field_validator('source')
    def validate_source(cls, v):
        if v not in VALID_RULE_SOURCES:
            raise ValueError(f'source must be one of {VALID_RULE_SOURCES}')
        return v

    @field_validator('false_positive_rate')
    def validate_fp_rate(cls, v):
        if v is not None and v not in VALID_FP_RATES:
            raise ValueError(f'false_positive_rate must be one of {VALID_FP_RATES}')
        return v


class SecurityRuleCreate(SecurityRuleBase):
    pass


class SecurityRuleUpdate(BaseModel):
    name: Optional[str] = Field(default=None, min_length=1, max_length=500)
    rule_type: Optional[str] = None
    rule_content: Optional[str] = None
    severity: Optional[str] = None
    status: Optional[str] = None
    description: Optional[str] = None
    mitre_tactics: Optional[List[str]] = None
    mitre_techniques: Optional[List[str]] = None
    tags: Optional[List[str]] = None
    author: Optional[str] = None
    author_id: Optional[int] = None
    version: Optional[str] = None
    source: Optional[str] = None
    false_positive_rate: Optional[str] = None
    data_sources: Optional[List[str]] = None
    platforms: Optional[List[str]] = None
    references: Optional[List[str]] = None
    change_summary: Optional[str] = None

    @field_validator('rule_type')
    def validate_rule_type(cls, v):
        if v is not None and v not in VALID_RULE_TYPES:
            raise ValueError(f'rule_type must be one of {VALID_RULE_TYPES}')
        return v

    @field_validator('status')
    def validate_status(cls, v):
        if v is not None and v not in VALID_RULE_STATUSES:
            raise ValueError(f'status must be one of {VALID_RULE_STATUSES}')
        return v

    @field_validator('severity')
    def validate_severity(cls, v):
        if v is not None:
            v_normalized = v.lower()
            if v_normalized not in VALID_RULE_SEVERITIES:
                raise ValueError(f'severity must be one of {VALID_RULE_SEVERITIES}')
            return v_normalized
        return v


class SecurityRule(SecurityRuleBase):
    id: int
    created_at: datetime
    updated_at: Optional[datetime] = None
    note_count: Optional[int] = 0
    investigation_count: Optional[int] = 0
    correlation_count: Optional[int] = 0
    author_name: Optional[str] = None

    model_config = ConfigDict(from_attributes=True)


class RuleNoteBase(BaseModel):
    note: str = Field(..., min_length=1)
    note_type: str = 'general'

    @field_validator('note_type')
    def validate_note_type(cls, v):
        if v not in VALID_NOTE_TYPES:
            raise ValueError(f'note_type must be one of {VALID_NOTE_TYPES}')
        return v


class RuleNoteCreate(RuleNoteBase):
    analyst: str
    analyst_id: Optional[int] = None


class RuleNote(RuleNoteBase):
    id: int
    rule_id: int
    analyst: str
    analyst_id: Optional[int] = None
    analyst_name: Optional[str] = None
    created_at: datetime

    model_config = ConfigDict(from_attributes=True)


VALID_FEEDBACK_EVENT_TYPES = ['true_positive', 'false_positive', 'benign_true_positive']


class RuleFeedbackEventCreate(BaseModel):
    event_type: str
    investigation_id: Optional[int] = None
    analyst: Optional[str] = None
    notes: Optional[str] = None

    @field_validator('event_type')
    def validate_event_type(cls, v):
        if v not in VALID_FEEDBACK_EVENT_TYPES:
            raise ValueError(f'event_type must be one of {VALID_FEEDBACK_EVENT_TYPES}')
        return v


class RuleInvestigationLinkBase(BaseModel):
    link_type: str = 'related'
    notes: Optional[str] = None

    @field_validator('link_type')
    def validate_link_type(cls, v):
        if v not in VALID_LINK_TYPES:
            raise ValueError(f'link_type must be one of {VALID_LINK_TYPES}')
        return v


class RuleInvestigationLinkCreate(RuleInvestigationLinkBase):
    investigation_id: int


class RuleInvestigationLink(RuleInvestigationLinkBase):
    id: int
    rule_id: int
    investigation_id: int
    linked_by: Optional[int] = None
    linked_by_name: Optional[str] = None
    investigation_title: Optional[str] = None
    investigation_status: Optional[str] = None
    investigation_severity: Optional[str] = None
    created_at: datetime

    model_config = ConfigDict(from_attributes=True)


class RuleCorrelationBase(BaseModel):
    correlation_type: str = 'related'
    similarity_score: Optional[float] = None
    notes: Optional[str] = None

    @field_validator('correlation_type')
    def validate_correlation_type(cls, v):
        if v not in VALID_CORRELATION_TYPES:
            raise ValueError(f'correlation_type must be one of {VALID_CORRELATION_TYPES}')
        return v


class RuleCorrelationCreate(RuleCorrelationBase):
    target_rule_id: int


class RuleCorrelation(RuleCorrelationBase):
    id: int
    source_rule_id: int
    target_rule_id: int
    source_rule_name: Optional[str] = None
    source_rule_type: Optional[str] = None
    target_rule_name: Optional[str] = None
    target_rule_type: Optional[str] = None
    created_by: Optional[int] = None
    created_at: datetime

    model_config = ConfigDict(from_attributes=True)


class RuleAttachment(BaseModel):
    id: int
    rule_id: int
    filename: str
    file_type: Optional[str] = None
    file_size: Optional[int] = None
    description: Optional[str] = None
    uploaded_by: Optional[int] = None
    uploaded_by_name: Optional[str] = None
    created_at: datetime

    model_config = ConfigDict(from_attributes=True)


class RuleVersionHistory(BaseModel):
    id: int
    rule_id: int
    version: str
    rule_content: str
    change_summary: Optional[str] = None
    changed_by: Optional[int] = None
    changed_by_name: Optional[str] = None
    changed_by_full_name: Optional[str] = None
    created_at: datetime

    model_config = ConfigDict(from_attributes=True)


class BulkImportResult(BaseModel):
    imported: int
    failed: int
    errors: List[str]


# Rule Repository Types
VALID_REPO_TYPES = ['github', 'url']


class RuleRepositoryBase(BaseModel):
    name: str = Field(..., min_length=1, max_length=200)
    url: str = Field(..., min_length=1)
    repo_type: str = 'github'
    branch: str = 'main'
    rule_type: Optional[str] = None
    path_filter: Optional[str] = None
    auto_sync: bool = False
    sync_interval_hours: int = Field(default=24, ge=1, le=720)
    enabled: bool = True
    auth_token: Optional[str] = None

    @field_validator('repo_type')
    def validate_repo_type(cls, v):
        if v not in VALID_REPO_TYPES:
            raise ValueError(f'repo_type must be one of {VALID_REPO_TYPES}')
        return v

    @field_validator('rule_type')
    def validate_rule_type(cls, v):
        if v is not None and v not in VALID_RULE_TYPES:
            raise ValueError(f'rule_type must be one of {VALID_RULE_TYPES}')
        return v


class RuleRepositoryCreate(RuleRepositoryBase):
    pass


class RuleRepositoryUpdate(BaseModel):
    name: Optional[str] = None
    url: Optional[str] = None
    repo_type: Optional[str] = None
    branch: Optional[str] = None
    rule_type: Optional[str] = None
    path_filter: Optional[str] = None
    auto_sync: Optional[bool] = None
    sync_interval_hours: Optional[int] = Field(default=None, ge=1, le=720)
    enabled: Optional[bool] = None
    auth_token: Optional[str] = None

    @field_validator('repo_type')
    def validate_repo_type(cls, v):
        if v is not None and v not in VALID_REPO_TYPES:
            raise ValueError(f'repo_type must be one of {VALID_REPO_TYPES}')
        return v

    @field_validator('rule_type')
    def validate_rule_type(cls, v):
        if v is not None and v not in VALID_RULE_TYPES:
            raise ValueError(f'rule_type must be one of {VALID_RULE_TYPES}')
        return v


class RuleRepository(RuleRepositoryBase):
    id: int
    last_sync_at: Optional[datetime] = None
    last_sync_status: Optional[str] = None
    last_sync_rules_count: int = 0
    created_by: Optional[int] = None
    created_by_name: Optional[str] = None
    created_at: datetime
    updated_at: Optional[datetime] = None

    model_config = ConfigDict(from_attributes=True)


class RepositoryPreviewRequest(BaseModel):
    """Request body for previewing repository rules (keeps auth_token out of URL)"""
    url: str
    branch: str = 'main'
    path_filter: str = ''
    rule_type: Optional[str] = None
    auth_token: Optional[str] = None
    repo_type: str = 'github'


class RepositorySyncResult(BaseModel):
    repository_id: int
    repository_name: str
    rules_found: int
    rules_imported: int
    rules_new: int = 0
    rules_updated: int = 0
    rules_skipped: int
    errors: List[str]
    sync_status: str


# ============================================================================
# EXPORT MODELS
# ============================================================================

class ExportSections(BaseModel):
    """Sections to include in export"""
    # Report Structure
    executiveSummary: bool = True  # High-level summary for leadership
    tableOfContents: bool = True  # Report navigation
    analytics: bool = True
    timeline: bool = True
    reportContext: bool = False  # Selection-scoped coverage, provenance, and progress
    
    # Investigation Details
    metadata: bool = True
    description: bool = True
    iocs: bool = True
    affectedSystems: bool = True
    findings: bool = True
    actions: bool = True
    recommendations: bool = True
    
    # Analyst & Activity
    analystActivity: bool = True  # Analyst work summary and metrics
    comments: bool = True
    attachments: bool = True
    linkedRules: bool = True
    statusHistory: bool = True
    
    # Security Context
    mitreAttack: bool = True  # MITRE ATT&CK mapping
    attackMap: bool = True  # Attack map / network topology diagram
    riskAssessment: bool = True  # Assessment limitations when no executive summary is included
    complianceMapping: bool = False  # Compliance assessment status, not a control attestation
    
    # Action & Review
    actionItems: bool = True  # Suggested follow-up, not assigned tasks
    lessonsLearned: bool = False  # Post-incident review status
    
    # Hunt Operations
    huntOperationsSummary: bool = True  # Linked hunt ops overview
    huntHypotheses: bool = True  # Hunt hypotheses and verdicts
    huntEvidence: bool = True  # Evidence collected during hunts
    
    # Intelligence
    threatIntelSummary: bool = True  # Related intel reports
    threatActorProfiles: bool = True  # Attributed threat actors
    iocCorrelation: bool = True  # Cross-referenced IOCs
    
    # Infrastructure & Telemetry
    ipamCoverage: bool = True  # Exact inventory matches for selected-case IP addresses
    dataSourceMetrics: bool = False  # Explicitly opt in to global data source health
    
    # Comparative Analytics
    comparativeAnalytics: bool = True  # Multi-investigation comparison


class ExportBranding(BaseModel):
    """Organization branding for reports"""
    organizationName: Optional[str] = None
    logoBase64: Optional[str] = None  # Base64 encoded logo image
    primaryColor: str = "#14B8A6"  # Theme color for headers
    footerText: Optional[str] = None  # Custom footer text
    includeContactInfo: bool = False
    contactEmail: Optional[str] = None
    contactPhone: Optional[str] = None


class ExportOptions(BaseModel):
    """Options for exporting investigations"""
    investigation_ids: List[int]
    sections: Optional[ExportSections] = None
    classification: Optional[str] = None  # TLP level
    branding: Optional[ExportBranding] = None  # Organization branding
    reportTitle: Optional[str] = None  # Custom report title
    reportVersion: str = "1.0"  # Report version number
    reviewedAiBrief: Optional[str] = Field(default=None, min_length=1, max_length=4000)
    
    @field_validator('classification')
    def validate_classification(cls, v):
        valid_classifications = [None, 'TLP:WHITE', 'TLP:GREEN', 'TLP:AMBER', 'TLP:AMBER+STRICT', 'TLP:RED']
        if v is not None and v not in valid_classifications:
            raise ValueError(f'classification must be one of {valid_classifications}')
        return v


class ReportAiDraftRequest(BaseModel):
    investigation_ids: List[int] = Field(min_length=1, max_length=100)


# ============================================================================
# SECURITY RESOURCE MODELS
# ============================================================================

class SecurityResourceCreate(BaseModel):
    name: str
    origin_mission_id: Optional[int] = Field(default=None, gt=0)
    category: str = 'Other'
    description: Optional[str] = None
    ip_address: Optional[str] = None
    port: Optional[int] = None
    protocol: str = 'https'
    username: Optional[str] = None
    password: Optional[str] = None
    notes: Optional[str] = None
    url: Optional[str] = None
    tags: List[str] = []
    icon: Optional[str] = None
    environment: str = 'production'
    is_active: bool = True
    # Contact information
    contact_name: Optional[str] = None
    contact_role: Optional[str] = None
    contact_title: Optional[str] = None
    contact_email: Optional[str] = None
    contact_phone: Optional[str] = None
    contact_responsibility: Optional[str] = None


class SecurityResourceUpdate(BaseModel):
    name: Optional[str] = None
    category: Optional[str] = None
    description: Optional[str] = None
    ip_address: Optional[str] = None
    port: Optional[int] = None
    protocol: Optional[str] = None
    username: Optional[str] = None
    password: Optional[str] = None
    notes: Optional[str] = None
    url: Optional[str] = None
    tags: Optional[List[str]] = None
    icon: Optional[str] = None
    environment: Optional[str] = None
    is_active: Optional[bool] = None
    # Contact information
    contact_name: Optional[str] = None
    contact_role: Optional[str] = None
    contact_title: Optional[str] = None
    contact_email: Optional[str] = None
    contact_phone: Optional[str] = None
    contact_responsibility: Optional[str] = None


# ============================================================================
# HUNT OPS — THREAT ACTOR MODELS
# ============================================================================

VALID_ACTOR_TYPES = ['apt', 'cybercrime', 'hacktivist', 'insider', 'nation_state', 'unknown']
VALID_ATTRIBUTION_CONFIDENCE = ['low', 'medium', 'high', 'confirmed']
VALID_ACTOR_MOTIVATIONS = ['espionage', 'financial', 'destruction', 'ideological', 'unknown']
VALID_ACTOR_STATUSES = ['active', 'dormant', 'disbanded', 'unknown']
VALID_IOC_TYPES = ['ip', 'domain', 'hash', 'url', 'email', 'certificate', 'mutex', 'registry', 'other']
VALID_INFRA_TYPES = ['c2', 'staging', 'exfil', 'phishing', 'distribution', 'proxy', 'other']
VALID_INFRA_STATUSES = ['active', 'sinkholed', 'offline', 'unknown']
VALID_ACTOR_RELATIONSHIP_TYPES = ['affiliated_with', 'subset_of', 'evolved_from', 'collaborates_with', 'shares_infrastructure', 'shares_tooling']
VALID_ACTOR_EVENT_TYPES = ['campaign', 'tool_release', 'infrastructure_change', 'public_report', 'attribution_update', 'other']


class ThreatActorCreate(BaseModel):
    name: str = Field(..., min_length=1, max_length=255)
    aliases: List[str] = []
    description: Optional[str] = None
    actor_type: str = 'unknown'
    attribution_confidence: str = 'low'
    origin_country: Optional[str] = None
    motivation: str = 'unknown'
    status: str = 'active'
    active_since: Optional[str] = None
    last_seen: Optional[str] = None
    targeting_sectors: List[str] = []
    targeting_regions: List[str] = []
    mitre_tactics: List[str] = []
    mitre_techniques: List[str] = []
    tools_used: List[str] = []
    external_references: List[Dict[str, Any]] = []
    tags: List[str] = []

    @field_validator('actor_type')
    @classmethod
    def validate_actor_type(cls, v):
        if v not in VALID_ACTOR_TYPES:
            raise ValueError(f'Invalid actor type: {v}')
        return v

    @field_validator('attribution_confidence')
    @classmethod
    def validate_confidence(cls, v):
        if v not in VALID_ATTRIBUTION_CONFIDENCE:
            raise ValueError(f'Invalid confidence: {v}')
        return v


class ThreatActorUpdate(BaseModel):
    name: Optional[str] = None
    aliases: Optional[List[str]] = None
    description: Optional[str] = None
    actor_type: Optional[str] = None
    attribution_confidence: Optional[str] = None
    origin_country: Optional[str] = None
    motivation: Optional[str] = None
    status: Optional[str] = None
    active_since: Optional[str] = None
    last_seen: Optional[str] = None
    targeting_sectors: Optional[List[str]] = None
    targeting_regions: Optional[List[str]] = None
    mitre_tactics: Optional[List[str]] = None
    mitre_techniques: Optional[List[str]] = None
    tools_used: Optional[List[str]] = None
    external_references: Optional[List[Dict[str, Any]]] = None
    tags: Optional[List[str]] = None


class ThreatActorIOCCreate(BaseModel):
    ioc_type: str
    value: str = Field(..., min_length=1)
    context: Optional[str] = None
    confidence: str = 'medium'
    source: Optional[str] = None
    first_seen: Optional[str] = None
    last_seen: Optional[str] = None

    @field_validator('ioc_type')
    @classmethod
    def validate_ioc_type(cls, v):
        if v not in VALID_IOC_TYPES:
            raise ValueError(f'Invalid IOC type: {v}')
        return v


class ThreatActorInfraCreate(BaseModel):
    value: str = Field(..., min_length=1)
    infra_type: str = 'c2'
    hosting_provider: Optional[str] = None
    asn: Optional[str] = None
    status: str = 'active'
    first_seen: Optional[str] = None
    last_seen: Optional[str] = None
    notes: Optional[str] = None


class ThreatActorTTPCreate(BaseModel):
    tactic: Optional[str] = None
    technique_id: Optional[str] = None
    technique_name: Optional[str] = None
    procedure_description: Optional[str] = None
    tools_used: List[str] = []
    data_sources: Optional[str] = None
    example_commands: Optional[str] = None
    first_observed: Optional[str] = None
    references: List[Dict[str, Any]] = []


class ThreatActorRelationshipCreate(BaseModel):
    target_actor_id: int
    relationship_type: str
    description: Optional[str] = None
    confidence: str = 'medium'

    @field_validator('relationship_type')
    @classmethod
    def validate_rel_type(cls, v):
        if v not in VALID_ACTOR_RELATIONSHIP_TYPES:
            raise ValueError(f'Invalid relationship type: {v}')
        return v


class ThreatActorTimelineCreate(BaseModel):
    event_date: Optional[str] = None
    event_type: str = 'campaign'
    description: str = Field(..., min_length=1)
    source: Optional[str] = None
    confidence: str = 'medium'


# ============================================================================
# HUNT OPS — INTEL REPORT MODELS
# ============================================================================

VALID_REPORT_TYPES = ['finished_intel', 'raw_report', 'indicator_feed', 'sitrep', 'advisory', 'flash_alert']
VALID_SOURCE_TYPES = ['osint', 'humint', 'sigint', 'vendor', 'government', 'internal', 'partner']
VALID_TLP = ['TLP:WHITE', 'TLP:GREEN', 'TLP:AMBER', 'TLP:AMBER+STRICT', 'TLP:RED']
VALID_CONFIDENCE = ['low', 'medium', 'high', 'confirmed']
VALID_RELEVANCE = ['direct', 'contextual', 'background']


class IntelReportCreate(BaseModel):
    title: str = Field(..., min_length=1, max_length=500)
    report_type: str = 'raw_report'
    source_type: str = 'osint'
    source_name: Optional[str] = None
    tlp: str = 'TLP:AMBER'
    summary: Optional[str] = None
    full_content: Optional[str] = None
    confidence: str = 'medium'
    relevance: str = 'contextual'
    publish_date: Optional[str] = None
    expiration_date: Optional[str] = None
    tags: List[str] = []

    @field_validator('report_type')
    @classmethod
    def validate_report_type(cls, v):
        if v not in VALID_REPORT_TYPES:
            raise ValueError(f'Invalid report type: {v}')
        return v

    @field_validator('tlp')
    @classmethod
    def validate_tlp(cls, v):
        if v not in VALID_TLP:
            raise ValueError(f'Invalid TLP: {v}')
        return v


class IntelReportUpdate(BaseModel):
    title: Optional[str] = None
    report_type: Optional[str] = None
    source_type: Optional[str] = None
    source_name: Optional[str] = None
    tlp: Optional[str] = None
    summary: Optional[str] = None
    full_content: Optional[str] = None
    confidence: Optional[str] = None
    relevance: Optional[str] = None
    publish_date: Optional[str] = None
    expiration_date: Optional[str] = None
    tags: Optional[List[str]] = None


class IntelReportIOCCreate(BaseModel):
    ioc_type: str
    value: str = Field(..., min_length=1)
    context: Optional[str] = None
    extracted_by: str = 'manual'

    @field_validator('ioc_type')
    @classmethod
    def validate_ioc_type(cls, v):
        if v not in VALID_IOC_TYPES:
            raise ValueError(f'Invalid IOC type: {v}')
        return v


class IntelReportCommentCreate(BaseModel):
    content: str = Field(..., min_length=1, max_length=5000)


# ============================================================================
# HUNT OPS — HUNT OPERATION MODELS
# ============================================================================

VALID_HUNT_STATUSES = ['draft', 'active', 'in_progress', 'under_review', 'completed', 'cancelled']
VALID_HUNT_PRIORITIES = ['low', 'medium', 'high', 'critical']
VALID_HUNT_TYPES = ['baseline', 'threat_focused', 'detection_gap', 'intel_driven']
VALID_TEAM_ROLES = ['hunt_lead', 'data_engineer', 'log_sme', 'incident_responder', 'analyst', 'observer']
VALID_PHASE_STATUSES = ['not_started', 'in_progress', 'completed', 'skipped']
VALID_HYPOTHESIS_PRIORITIES = ['primary', 'secondary', 'supporting']
VALID_HYPOTHESIS_STATUSES = ['pending', 'under_test', 'confirmed', 'denied', 'inconclusive']
VALID_DETECTION_ROLES = ['supporting', 'disproving', 'gap']
VALID_RESULT_TYPES = ['hits_found', 'no_hits', 'not_deployed', 'error', 'inconclusive']
VALID_EVIDENCE_TYPES = ['observation', 'ioc', 'file', 'ipam_ref', 'investigation_ref', 'rule_ref', 'screenshot']
VALID_HUNT_INV_LINK_TYPES = ['spawned_from', 'generated', 'related']
VALID_HUNT_RULE_LINK_TYPES = ['detection_gap', 'validated_by', 'created_from_hunt', 'related']


class HuntOperationCreate(BaseModel):
    origin_mission_id: Optional[int] = Field(default=None, gt=0)
    title: str = Field(..., min_length=1, max_length=500)
    hypothesis: Optional[str] = None
    objective: Optional[str] = None
    status: str = 'draft'
    priority: str = 'medium'
    hunt_type: str = 'threat_focused'
    mission: Optional[str] = None
    mitre_tactics: List[str] = []
    mitre_techniques: List[str] = []
    tags: List[str] = []
    tlp: str = 'TLP:AMBER'
    lead_analyst_id: Optional[int] = None
    start_date: Optional[str] = None
    end_date: Optional[str] = None
    success_criteria: List[str] = []
    data_sources: List[str] = []
    known_gaps: List[str] = []

    @field_validator('status')
    @classmethod
    def validate_status(cls, v):
        if v not in VALID_HUNT_STATUSES:
            raise ValueError(f'Invalid hunt status: {v}')
        return v

    @field_validator('priority')
    @classmethod
    def validate_priority(cls, v):
        if v not in VALID_HUNT_PRIORITIES:
            raise ValueError(f'Invalid priority: {v}')
        return v

    @field_validator('hunt_type')
    @classmethod
    def validate_hunt_type(cls, v):
        if v not in VALID_HUNT_TYPES:
            raise ValueError(f'Invalid hunt type: {v}')
        return v


class HuntOperationUpdate(BaseModel):
    title: Optional[str] = None
    hypothesis: Optional[str] = None
    objective: Optional[str] = None
    status: Optional[str] = None
    priority: Optional[str] = None
    hunt_type: Optional[str] = None
    mission: Optional[str] = None
    mitre_tactics: Optional[List[str]] = None
    mitre_techniques: Optional[List[str]] = None
    tags: Optional[List[str]] = None
    tlp: Optional[str] = None
    lead_analyst_id: Optional[int] = None
    start_date: Optional[str] = None
    end_date: Optional[str] = None
    completion_summary: Optional[str] = None
    recommendations: Optional[str] = None
    success_criteria: Optional[List[str]] = None
    timeframe_start: Optional[str] = None
    timeframe_end: Optional[str] = None
    data_sources: Optional[List[str]] = None
    known_gaps: Optional[List[str]] = None
    analytic_methods: Optional[str] = None
    starter_queries: Optional[List[dict]] = None
    triage_criteria: Optional[str] = None
    investigation_procedures: Optional[str] = None
    escalation_criteria: Optional[str] = None
    containment_playbooks: Optional[str] = None
    outcomes: Optional[str] = None
    metrics: Optional[dict] = None
    follow_up_actions: Optional[List[dict]] = None
    recurring_schedule: Optional[str] = None
    maturity_assessment: Optional[str] = None
    scope_description: Optional[str] = None
    scope_constraints: Optional[str] = None
    scope_rules_of_engagement: Optional[str] = None
    scope_networks: Optional[List[str]] = None
    scope_systems: Optional[List[str]] = None
    customer_poc_name: Optional[str] = None
    customer_poc_email: Optional[str] = None
    customer_poc_phone: Optional[str] = None
    customer_poc_org: Optional[str] = None
    system_owner_name: Optional[str] = None
    system_owner_email: Optional[str] = None
    system_owner_phone: Optional[str] = None
    system_owner_org: Optional[str] = None

    @field_validator('status')
    @classmethod
    def validate_status(cls, v):
        if v is not None and v not in VALID_HUNT_STATUSES:
            raise ValueError(f'Invalid hunt status: {v}')
        return v

    @field_validator('priority')
    @classmethod
    def validate_priority(cls, v):
        if v is not None and v not in VALID_HUNT_PRIORITIES:
            raise ValueError(f'Invalid priority: {v}')
        return v

    @field_validator('hunt_type')
    @classmethod
    def validate_hunt_type(cls, v):
        if v is not None and v not in VALID_HUNT_TYPES:
            raise ValueError(f'Invalid hunt type: {v}')
        return v

    @field_validator('tlp')
    @classmethod
    def validate_tlp(cls, v):
        valid_tlps = ['TLP:WHITE', 'TLP:GREEN', 'TLP:AMBER', 'TLP:AMBER+STRICT', 'TLP:RED']
        if v is not None and v not in valid_tlps:
            raise ValueError(f'Invalid TLP: {v}')
        return v


class HuntTeamMemberCreate(BaseModel):
    analyst_id: int
    role: str = 'analyst'
    time_budget_hours: Optional[float] = None
    notes: Optional[str] = None

    @field_validator('role')
    @classmethod
    def validate_role(cls, v):
        if v not in VALID_TEAM_ROLES:
            raise ValueError(f'Invalid team role: {v}')
        return v


class HuntTeamMemberUpdate(BaseModel):
    role: Optional[str] = None
    time_budget_hours: Optional[float] = None
    notes: Optional[str] = None


class HuntPhaseCreate(BaseModel):
    name: str = Field(..., min_length=1, max_length=255)
    description: Optional[str] = None
    instructions: Optional[str] = None
    acceptance_criteria: Optional[str] = None
    status: str = 'not_started'
    sort_order: int = 0
    assigned_analysts: Any = []
    data_sources: Any = []

    @field_validator('status')
    @classmethod
    def validate_status(cls, v):
        if v not in VALID_PHASE_STATUSES:
            raise ValueError(f'Invalid phase status: {v}')
        return v


class HuntPhaseUpdate(BaseModel):
    name: Optional[str] = None
    description: Optional[str] = None
    instructions: Optional[str] = None
    acceptance_criteria: Optional[str] = None
    status: Optional[str] = None
    sort_order: Optional[int] = None
    assigned_analysts: Any = None
    data_sources: Any = None

    @field_validator('status')
    @classmethod
    def validate_status(cls, v):
        if v is not None and v not in VALID_PHASE_STATUSES:
            raise ValueError(f'Invalid phase status: {v}')
        return v


class HuntHypothesisCreate(BaseModel):
    title: str = Field(..., min_length=1, max_length=500)
    statement: Optional[str] = None
    rationale: Optional[str] = None
    adversary_technique: Optional[str] = None
    target_scope: Optional[str] = None
    data_sources: Optional[str] = None
    expected_indicators: Optional[str] = None
    success_criteria: Optional[str] = None
    priority: str = 'primary'
    sort_order: int = 0
    phase_id: Optional[int] = None

    @field_validator('priority')
    @classmethod
    def validate_priority(cls, v):
        if v not in VALID_HYPOTHESIS_PRIORITIES:
            raise ValueError(f'Invalid hypothesis priority: {v}')
        return v


class HuntHypothesisUpdate(BaseModel):
    title: Optional[str] = None
    statement: Optional[str] = None
    rationale: Optional[str] = None
    adversary_technique: Optional[str] = None
    target_scope: Optional[str] = None
    data_sources: Optional[str] = None
    expected_indicators: Optional[str] = None
    success_criteria: Optional[str] = None
    priority: Optional[str] = None
    status: Optional[str] = None
    verdict_rationale: Optional[str] = None
    verdict_by: Optional[int] = None
    sort_order: Optional[int] = None
    phase_id: Optional[int] = None  # 0 or null to unlink

    @field_validator('priority')
    @classmethod
    def validate_priority(cls, v):
        if v is not None and v not in VALID_HYPOTHESIS_PRIORITIES:
            raise ValueError(f'Invalid hypothesis priority: {v}')
        return v

    @field_validator('status')
    @classmethod
    def validate_status(cls, v):
        if v is not None and v not in VALID_HYPOTHESIS_STATUSES:
            raise ValueError(f'Invalid hypothesis status: {v}')
        return v


class HuntPhaseSubtaskCreate(BaseModel):
    title: str = Field(..., min_length=1, max_length=500)
    assignee: Optional[str] = None
    priority: str = 'med'
    due_date: Optional[str] = None  # ISO date 'YYYY-MM-DD'
    parent_subtask_id: Optional[int] = None
    sort_order: int = 0

    @field_validator('priority')
    @classmethod
    def validate_priority(cls, v):
        if v not in ('high', 'med', 'low'):
            raise ValueError("priority must be one of: high, med, low")
        return v


class HuntPhaseSubtaskUpdate(BaseModel):
    title: Optional[str] = None
    assignee: Optional[str] = None
    priority: Optional[str] = None
    due_date: Optional[str] = None
    done: Optional[bool] = None
    sort_order: Optional[int] = None

    @field_validator('priority')
    @classmethod
    def validate_priority(cls, v):
        if v is not None and v not in ('high', 'med', 'low'):
            raise ValueError("priority must be one of: high, med, low")
        return v


class HuntHypothesisDetectionCreate(BaseModel):
    rule_id: Optional[int] = None
    role: str
    description: Optional[str] = None
    expected_outcome: Optional[str] = None

    @field_validator('role')
    @classmethod
    def validate_role(cls, v):
        if v not in VALID_DETECTION_ROLES:
            raise ValueError(f'Invalid detection role: {v}')
        return v


class HuntDetectionResultCreate(BaseModel):
    result_type: str
    hit_count: Optional[int] = None
    time_range_start: Optional[str] = None
    time_range_end: Optional[str] = None
    affected_systems: List[str] = []
    notes: Optional[str] = None
    evidence_ids: List[int] = []

    @field_validator('result_type')
    @classmethod
    def validate_result_type(cls, v):
        if v not in VALID_RESULT_TYPES:
            raise ValueError(f'Invalid result type: {v}')
        return v


class HuntEvidenceCreate(BaseModel):
    phase_id: Optional[int] = None
    evidence_type: str = 'observation'
    title: Optional[str] = None
    content: Optional[str] = None
    ioc_type: Optional[str] = None
    ioc_value: Optional[str] = None
    reference_id: Optional[int] = None
    reference_type: Optional[str] = None
    actor_attribution: Optional[int] = None
    tags: List[str] = []


class HuntEvidenceUpdate(BaseModel):
    title: Optional[str] = None
    content: Optional[str] = None
    tags: Optional[List[str]] = None


class HuntCommentCreate(BaseModel):
    content: str = Field(..., min_length=1)


class HuntLinkCreate(BaseModel):
    link_type: str = 'related'


VALID_IPAM_LINK_DISPOSITIONS = ['supports', 'refutes', 'inconclusive']


class HuntIPAMLinkCreate(BaseModel):
    ipam_entry_id: int
    phase_id: Optional[int] = None
    relevance: Optional[str] = None
    notes: Optional[str] = None


class HuntHypothesisInvestigationCreate(BaseModel):
    investigation_id: int
    disposition: str = 'inconclusive'
    notes: Optional[str] = None

    @field_validator('disposition')
    @classmethod
    def validate_disposition(cls, v):
        if v not in VALID_IPAM_LINK_DISPOSITIONS:
            raise ValueError(f'Invalid disposition. Must be one of: {VALID_IPAM_LINK_DISPOSITIONS}')
        return v


class HuntHypothesisInvestigationUpdate(BaseModel):
    disposition: Optional[str] = None
    notes: Optional[str] = None

    @field_validator('disposition')
    @classmethod
    def validate_disposition(cls, v):
        if v is not None and v not in VALID_IPAM_LINK_DISPOSITIONS:
            raise ValueError(f'Invalid disposition. Must be one of: {VALID_IPAM_LINK_DISPOSITIONS}')
        return v


# ================================================================
# MITRE ATT&CK Models
# ================================================================

class MitreTechniqueResponse(BaseModel):
    id: Optional[int] = None
    attack_id: str
    stix_id: Optional[str] = None
    name: str
    description: Optional[str] = None
    detection: Optional[str] = None
    url: Optional[str] = None
    platforms: List[str] = []
    tactic_ids: List[str] = []
    is_subtechnique: bool = False
    parent_id: Optional[str] = None
    domain: str = 'enterprise-attack'
    deprecated: bool = False
    revoked: bool = False

class MitreTacticResponse(BaseModel):
    id: Optional[int] = None
    attack_id: str
    stix_id: Optional[str] = None
    name: str
    shortname: Optional[str] = None
    description: Optional[str] = None
    url: Optional[str] = None
    domain: str = 'enterprise-attack'

class MitreGroupResponse(BaseModel):
    id: Optional[int] = None
    attack_id: str
    stix_id: Optional[str] = None
    name: str
    aliases: List[str] = []
    description: Optional[str] = None
    url: Optional[str] = None
    domain: str = 'enterprise-attack'
    deprecated: bool = False
    revoked: bool = False

class MitreSoftwareResponse(BaseModel):
    id: Optional[int] = None
    attack_id: str
    stix_id: Optional[str] = None
    name: str
    software_type: str = 'malware'
    aliases: List[str] = []
    description: Optional[str] = None
    url: Optional[str] = None
    platforms: List[str] = []
    domain: str = 'enterprise-attack'
    deprecated: bool = False
    revoked: bool = False

class MitreMitigationResponse(BaseModel):
    id: Optional[int] = None
    attack_id: str
    stix_id: Optional[str] = None
    name: str
    description: Optional[str] = None
    url: Optional[str] = None
    domain: str = 'enterprise-attack'

class MitreCampaignResponse(BaseModel):
    id: Optional[int] = None
    attack_id: str
    stix_id: Optional[str] = None
    name: str
    aliases: List[str] = []
    description: Optional[str] = None
    first_seen: Optional[str] = None
    last_seen: Optional[str] = None
    url: Optional[str] = None
    domain: str = 'enterprise-attack'

class MitreRelationshipResponse(BaseModel):
    id: Optional[int] = None
    source_type: str
    source_attack_id: str
    target_type: str
    target_attack_id: str
    relationship_type: str
    description: Optional[str] = None
    domain: str = 'enterprise-attack'

class MitreGroupProfile(BaseModel):
    """Full group profile with techniques, software, and campaigns."""
    group: MitreGroupResponse
    techniques: List[MitreTechniqueResponse] = []
    software: List[MitreSoftwareResponse] = []
    campaigns: List[MitreCampaignResponse] = []
    technique_count: int = 0
    software_count: int = 0

class MitreSyncRequest(BaseModel):
    domains: List[str] = ['enterprise-attack']
    
    @field_validator('domains')
    @classmethod
    def validate_domains(cls, v):
        valid = {'enterprise-attack', 'ics-attack', 'mobile-attack'}
        for d in v:
            if d not in valid:
                raise ValueError(f'Invalid domain: {d}. Must be one of: {valid}')
        return v


class MitreDirectoryImportRequest(BaseModel):
    path: str
    domains: Optional[List[str]] = None

    @field_validator('domains')
    @classmethod
    def validate_domains(cls, v):
        if v is None:
            return v
        valid = {'enterprise-attack', 'ics-attack', 'mobile-attack'}
        for d in v:
            if d not in valid:
                raise ValueError(f'Invalid domain: {d}. Must be one of: {valid}')
        return v

class MitreSyncLogResponse(BaseModel):
    id: Optional[int] = None
    synced_at: Optional[str] = None
    version: Optional[str] = None
    domain: str
    tactics_count: int = 0
    techniques_count: int = 0
    groups_count: int = 0
    software_count: int = 0
    mitigations_count: int = 0
    campaigns_count: int = 0
    relationships_count: int = 0
    status: str = 'success'
    error: Optional[str] = None


# ============================================================================
# INTEL SUPPORT REQUESTS
# ============================================================================

class IntelRequestCreate(BaseModel):
    investigation_id: int
    origin_mission_id: Optional[int] = Field(default=None, gt=0)
    title: str = Field(..., min_length=1, max_length=500)
    request_type: str = 'threat_intel'
    priority: str = 'medium'
    description: Optional[str] = Field(None, max_length=50000)
    context_snapshot: Optional[Dict] = None
    requested_by: Optional[str] = None
    requested_by_id: Optional[int] = None
    due_date: Optional[str] = None

    @field_validator('due_date')
    @classmethod
    def validate_due_date(cls, v):
        if v is None:
            return v
        from datetime import datetime, date
        try:
            parsed = datetime.strptime(v, '%Y-%m-%d').date()
        except ValueError:
            try:
                parsed = datetime.fromisoformat(v).date()
            except ValueError:
                raise ValueError('due_date must be a valid date (YYYY-MM-DD)')
        if parsed < date.today():
            raise ValueError('due_date cannot be in the past')
        return v

class IntelRequestUpdate(BaseModel):
    title: Optional[str] = Field(None, min_length=1, max_length=500)
    description: Optional[str] = Field(None, max_length=50000)
    priority: Optional[str] = None
    status: Optional[str] = None
    request_type: Optional[str] = None
    assigned_to_id: Optional[int] = None
    assigned_to: Optional[str] = None
    assigned_by_id: Optional[int] = None
    assigned_by: Optional[str] = None
    response_summary: Optional[str] = Field(None, max_length=50000)
    due_date: Optional[str] = None

class IntelRequestCommentCreate(BaseModel):
    content: str = Field(..., min_length=1, max_length=10000)
    author: Optional[str] = None
    author_id: Optional[int] = None
    comment_type: str = 'update'

    @field_validator('comment_type')
    @classmethod
    def validate_comment_type(cls, v):
        valid = {'update', 'response', 'question', 'note'}
        if v not in valid:
            raise ValueError(f'comment_type must be one of: {valid}')
        return v


# ================================================================
# INSTANT MESSAGING / CHAT MODELS
# ================================================================

def _chat_sanitize_content(v: str) -> str:
    """Strip control characters (keep \n, \t, \r) and trim. Prevents SSE/JSON
    injection and odd display artifacts. Does NOT html-escape (frontend uses
    `whitespace-pre-wrap` which renders as text)."""
    if v is None:
        return v
    cleaned = ''.join(c for c in v if ord(c) >= 32 or c in '\n\t\r')
    return cleaned.strip()

class ChatChannelCreate(BaseModel):
    name: str = Field(..., min_length=1, max_length=100)
    icon: str = Field(default='hash', max_length=50)

    @field_validator('name')
    @classmethod
    def _v_name(cls, v):
        v = _chat_sanitize_content(v)
        if not v:
            raise ValueError('Channel name cannot be empty')
        return v

class ChatMessageCreate(BaseModel):
    content: str = Field(..., min_length=1, max_length=10000)

    @field_validator('content')
    @classmethod
    def _v_content(cls, v):
        v = _chat_sanitize_content(v)
        if not v:
            raise ValueError('Message content cannot be empty')
        return v

class ChatMessageEdit(BaseModel):
    content: str = Field(..., min_length=1, max_length=10000)

    @field_validator('content')
    @classmethod
    def _v_content(cls, v):
        v = _chat_sanitize_content(v)
        if not v:
            raise ValueError('Message content cannot be empty')
        return v

class ChatDMCreate(BaseModel):
    other_user_id: int

class ChatReactionToggle(BaseModel):
    emoji: str = Field(..., min_length=1, max_length=16)

    @field_validator('emoji')
    @classmethod
    def _v_emoji(cls, v):
        # Allow emoji chars and common shortcodes; strip control chars
        v = ''.join(c for c in v if ord(c) >= 32).strip()
        if not v:
            raise ValueError('Emoji required')
        return v