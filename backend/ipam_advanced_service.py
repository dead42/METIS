"""
IPAM advanced workflows service.

This module provides thin orchestration for:
- config upload/pull snapshots
- active scan job lifecycle
- interface-level physical topology views

Implementation is intentionally minimal for initial scaffolding so endpoints
can be exercised while deeper collectors/parsers are added incrementally.
"""

from __future__ import annotations

from datetime import datetime
from typing import Any, Dict, List, Optional


class IPAMAdvancedService:
    def __init__(self, db_handler):
        self.db = db_handler

    def upload_config_snapshot(
        self,
        ipam_entry_id: int,
        config_text: str,
        captured_by: Optional[str] = None,
        vendor: Optional[str] = None,
        model: Optional[str] = None,
        os_version: Optional[str] = None,
        notes: Optional[str] = None,
    ) -> Optional[int]:
        return self.db.create_ipam_config_snapshot(
            ipam_entry_id=ipam_entry_id,
            source_type="upload",
            config_text=config_text,
            captured_by=captured_by,
            vendor=vendor,
            model=model,
            os_version=os_version,
            notes=notes,
            parse_status="pending",
            parse_errors=[],
            parsed_data={},
        )

    def pull_config_snapshot(
        self,
        ipam_entry_id: int,
        captured_by: Optional[str] = None,
        notes: Optional[str] = None,
    ) -> Optional[int]:
        # Placeholder pull result so workflows and auditing are functional before
        # transport collectors (SSH/API/SNMP) are implemented.
        placeholder = (
            f"! pull-placeholder\n"
            f"! ipam_entry_id={ipam_entry_id}\n"
            f"! captured_at={datetime.utcnow().isoformat()}Z\n"
        )
        return self.db.create_ipam_config_snapshot(
            ipam_entry_id=ipam_entry_id,
            source_type="pull",
            config_text=placeholder,
            captured_by=captured_by,
            notes=notes,
            parse_status="pending",
            parse_errors=[],
            parsed_data={},
        )

    def start_scan_job(self, profile_id: Optional[int] = None, trigger_type: str = "manual") -> Optional[int]:
        return self.db.create_scan_job(
            profile_id=profile_id,
            trigger_type=trigger_type,
            status="queued",
            summary_json={"targets": 0, "methods": []},
            error_json={},
        )

    def complete_scan_job(self, job_id: int, summary: Optional[Dict[str, Any]] = None) -> bool:
        return self.db.update_scan_job(
            job_id,
            status="completed",
            finished_at=datetime.utcnow(),
            summary_json=summary or {"targets": 0, "methods": []},
        )

    def list_interface_links(self, ipam_entry_id: Optional[int] = None, active_only: bool = True) -> List[Dict[str, Any]]:
        return self.db.get_physical_links(ipam_entry_id=ipam_entry_id, active_only=active_only)
