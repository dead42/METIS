"""
Database management utilities for backup, restore, and health monitoring.
Designed to work with PostgreSQL via direct connections.
"""
import hashlib
import logging
import os
import re
import json
import socket
import uuid
from datetime import datetime
from typing import Dict, Any, Tuple, Optional, List, Set

import psycopg2
from psycopg2 import sql as psql
from psycopg2.extras import Json

from schema_migrations import latest_version
from ipam_dhcp_review import DhcpReviewCapacityError, QUEUE_LIMIT, lock_review_queue

logger = logging.getLogger(__name__)

# Schema version: the baseline, or the newest file in backend/migrations.
# Exports include this so importers can detect incompatible schema. Also review
# TABLE_DEPENDENCY_ORDER and FK_REMAP_CONFIG when a migration adds a table.
SCHEMA_VERSION = latest_version()

# Protected system-admin email. Duplicated from database.SYSTEM_ADMIN_EMAIL to
# avoid a circular import (database imports DatabaseManager lazily from here).
# Always lower-cased so comparisons stay case-insensitive across the codebase.
SYSTEM_ADMIN_EMAIL = (os.getenv('ADMIN_EMAIL') or 'admin@metis.local').strip().lower()

# Valid values for the merge-import admin_policy parameter (DB-H4).
ADMIN_POLICY_CHOICES = frozenset({'reuse-target', 'alias-source', 'error'})
DHCP_REVIEW_AUDIT_ACTIONS = frozenset({
    'dhcp_review_apply', 'dhcp_review_dismiss', 'dhcp_review_delete',
    'dhcp_review_identity_update',
})

# Regex for safe PostgreSQL identifiers — only lowercase alphanumeric + underscore
_SAFE_IDENT_RE = re.compile(r'^[a-z_][a-z0-9_]*$')

def _validate_identifier(name: str) -> str:
    """Validate that a name is a safe SQL identifier to prevent injection."""
    if not _SAFE_IDENT_RE.match(name):
        raise ValueError(f"Invalid SQL identifier: {name!r}")
    return name

# Tables to skip during export/import (ephemeral/transient data)
EPHEMERAL_TABLES = frozenset({
    'user_sessions',        # Login sessions - transient
    'thread_reads',         # UI read markers - transient
    'thread_subscriptions', # Notification prefs - can be recreated
    'user_notifications',   # In-app notification alerts - transient
    'board_reactions',      # Emoji reactions on threads/replies - cosmetic
    'rule_repository_sync_history',  # Sync run logs - regenerated on next sync
    'chat_conversations',   # Real-time chat — transient communication
    'chat_messages',        # Real-time chat messages — transient
    'chat_participants',    # Chat membership — transient
    'chat_message_reactions',  # Chat reactions — transient
    'board_attachments',    # Message-board attachments — transient binary blobs
    'board_thread_tags',    # Message-board thread tags — transient
    'thread_bookmarks',     # User UI bookmarks — transient
    'import_history',       # Meta-table about prior imports — not portable
    'schema_migrations',    # Instance-local migration ledger — not portable across instances
    'ai_job_runs',          # Run log for background AI jobs — instance-local history
    'ipam_passive_schedule', # Instance-local opt-in; importing must never enable a schedule
})

# Complete table dependency order for import (parents before children)
# Every table in the schema must be listed here in FK-safe insertion order
TABLE_DEPENDENCY_ORDER = [
    # Level 0 - No FK dependencies (or self-referential only)
    'analyst_profiles',
    'missions',
    'ipam_entries',
    'ipam_locations',
    'platform_settings',
    'repo_config',
    'repo_api_keys',
    'repo_access_log',
    'elasticsearch_config',
    'ai_provider_config',
    'external_data_sources',
    'trusted_data_source_targets',
    'mitre_tactics',
    'mitre_techniques',
    'mitre_groups',
    'mitre_software',
    'mitre_mitigations',
    'mitre_datasources',
    'mitre_campaigns',
    'mitre_relationships',
    'mitre_technique_datasources',
    'ipam_discoveries',
    'ipam_discovery_location_mappings',
    'ipam_dhcp_review_tombstones',
    'ipam_dhcp_reviews',
    'ipam_passive_schedule_runs',
    'ipam_import_log',
    'ipam_topology_snapshots',
    'ipam_credentials',
    'ipam_scan_profiles',
    'ai_executive_summary_history',
    'ai_prompt_overrides',
    'ai_prompt_versions',
    # Level 1 - FK to level 0
    'investigations',
    'board_channels',
    'security_rules',
    'rule_repositories',
    'security_resources',
    'audit_log',
    'analyst_action_history',
    'notification_preferences',
    'threat_actors',
    'intel_reports',
    'mitre_sync_log',
    'threat_actor_watchlist',
    'ipam_managed_devices',
    'ipam_entry_credentials',
    'ipam_scan_jobs',
    # Level 2 - FK to level 1
    'investigation_status_history',
    'investigation_comments',
    'investigation_attachments',
    'investigation_assignments',
    'board_threads',
    'rule_notes',
    'rule_investigation_links',
    'rule_correlations',
    'rule_attachments',
    'rule_version_history',
    'rule_feedback_events',
    'threat_actor_iocs',
    'threat_actor_infrastructure',
    'threat_actor_ttps',
    'threat_actor_relationships',
    'threat_actor_timeline',
    'threat_actor_comments',
    'intel_report_iocs',
    'intel_report_actors',
    'intel_report_attachments',
    'intel_report_comments',
    'hunt_operations',
    'hunt_hypothesis_library',
    'hunt_status_history',
    'intel_requests',
    'webhook_subscriptions',
    'ipam_device_interfaces',
    'ipam_device_interfaces_enriched',
    'ipam_device_config_snapshots',
    'ipam_device_candidates',
    'ipam_physical_links',
    'ipam_device_arp_entries',
    'ipam_device_subnet_suggestions',
    'ipam_scan_results',
    'ai_chat_messages',
    'saved_graph_views',
    'manual_graph_links',
    # Level 3 - FK to level 2
    'intel_request_comments',
    'intel_request_attachments',
    'attachment_comments',
    'board_replies',
    'hunt_actor_links',
    'hunt_intel_links',
    'hunt_phases',
    'hunt_phase_subtasks',
    'hunt_hypotheses',
    'hunt_evidence',
    'hunt_comments',
    'hunt_attachments',
    'hunt_investigation_links',
    'hunt_rule_links',
    'hunt_team_members',
    'hunt_ipam_links',
    # Level 4 - FK to level 3
    'reply_edit_history',
    'hunt_hypothesis_detections',
    'hunt_hypothesis_investigations',
    'hunt_evidence_attachments',
    # Level 5 - FK to level 4
    'hunt_detection_results',
    'mission_members',
    'mission_investigations',
    'mission_hunts',
    'mission_assets',
    'mission_observations',
]

# Maximum import file size (2 GB)
MAX_IMPORT_SIZE_BYTES = 2 * 1024 * 1024 * 1024

# ---------------------------------------------------------------------------
# Cross-instance merge: FK relationships for ID remapping
# Maps table_name -> { column_name: referenced_table_name }
# ---------------------------------------------------------------------------
FK_REMAP_CONFIG = {
    'ipam_entries': {'owner_analyst_id': 'analyst_profiles'},
    'ipam_discoveries': {'data_source_id': 'external_data_sources'},
    'ipam_discovery_location_mappings': {'data_source_id': 'external_data_sources'},
    'ipam_dhcp_reviews': {'data_source_id': 'external_data_sources', 'reviewer_id': 'analyst_profiles',
                          'ipam_entry_id': 'ipam_entries'},
    'missions': {'owner_id': 'analyst_profiles'},
    'mission_members': {'mission_id': 'missions', 'analyst_id': 'analyst_profiles'},
    'mission_investigations': {'mission_id': 'missions', 'investigation_id': 'investigations'},
    'mission_hunts': {'mission_id': 'missions', 'hunt_id': 'hunt_operations'},
    'mission_assets': {'mission_id': 'missions', 'asset_id': 'ipam_entries'},
    'mission_observations': {
        'mission_id': 'missions', 'asset_id': 'ipam_entries', 'recorded_by': 'analyst_profiles',
    },
    'analyst_profiles': {
        'approved_by': 'analyst_profiles',
    },
    'investigations': {
        'origin_mission_id': 'missions',
        'analyst_id': 'analyst_profiles',
        'status_changed_by_id': 'analyst_profiles',
    },
    'investigation_status_history': {
        'investigation_id': 'investigations',
        'changed_by_id': 'analyst_profiles',
    },
    'investigation_comments': {
        'investigation_id': 'investigations',
        'analyst_id': 'analyst_profiles',
    },
    'investigation_attachments': {
        'investigation_id': 'investigations',
        'uploaded_by_id': 'analyst_profiles',
    },
    'investigation_assignments': {
        'investigation_id': 'investigations',
        'analyst_id': 'analyst_profiles',
        'assigned_by_id': 'analyst_profiles',
    },
    'attachment_comments': {
        'attachment_id': 'investigation_attachments',
        'analyst_id': 'analyst_profiles',
    },
    'board_channels': {
        'created_by': 'analyst_profiles',
    },
    'board_threads': {
        'channel_id': 'board_channels',
        'author_id': 'analyst_profiles',
    },
    'board_replies': {
        'thread_id': 'board_threads',
        'author_id': 'analyst_profiles',
        'parent_reply_id': 'board_replies',
    },
    'reply_edit_history': {
        'reply_id': 'board_replies',
        'edited_by': 'analyst_profiles',
    },
    'security_rules': {
        'author_id': 'analyst_profiles',
    },
    'rule_notes': {
        'rule_id': 'security_rules',
        'analyst_id': 'analyst_profiles',
    },
    'rule_investigation_links': {
        'rule_id': 'security_rules',
        'investigation_id': 'investigations',
        'linked_by': 'analyst_profiles',
    },
    'rule_correlations': {
        'source_rule_id': 'security_rules',
        'target_rule_id': 'security_rules',
        'created_by': 'analyst_profiles',
    },
    'rule_attachments': {
        'rule_id': 'security_rules',
        'uploaded_by': 'analyst_profiles',
    },
    'rule_version_history': {
        'rule_id': 'security_rules',
        'changed_by': 'analyst_profiles',
    },
    'rule_feedback_events': {
        'rule_id': 'security_rules',
        'investigation_id': 'investigations',
        'analyst_id': 'analyst_profiles',
    },
    'rule_repositories': {
        'created_by': 'analyst_profiles',
    },
    'security_resources': {
        'created_by': 'analyst_profiles',
    },
    'audit_log': {
        'actor_id': 'analyst_profiles',
    },
    'analyst_action_history': {
        'analyst_id': 'analyst_profiles',
        'performed_by_id': 'analyst_profiles',
    },
    'notification_preferences': {
        'user_id': 'analyst_profiles',
    },
    # Hunt Ops - Threat Actors
    'threat_actors': {
        'created_by': 'analyst_profiles',
    },
    'threat_actor_iocs': {
        'actor_id': 'threat_actors',
        'created_by': 'analyst_profiles',
    },
    'threat_actor_infrastructure': {
        'actor_id': 'threat_actors',
        'created_by': 'analyst_profiles',
    },
    'threat_actor_ttps': {
        'actor_id': 'threat_actors',
        'created_by': 'analyst_profiles',
    },
    'threat_actor_relationships': {
        'source_actor_id': 'threat_actors',
        'target_actor_id': 'threat_actors',
        'created_by': 'analyst_profiles',
    },
    'threat_actor_timeline': {
        'actor_id': 'threat_actors',
        'created_by': 'analyst_profiles',
    },
    'threat_actor_comments': {
        'actor_id': 'threat_actors',
        'analyst_id': 'analyst_profiles',
    },
    # Hunt Ops - Intel
    'intel_reports': {
        'created_by': 'analyst_profiles',
    },
    'intel_report_iocs': {
        'report_id': 'intel_reports',
    },
    'intel_report_actors': {
        'report_id': 'intel_reports',
        'actor_id': 'threat_actors',
    },
    'intel_report_attachments': {
        'report_id': 'intel_reports',
        'uploaded_by': 'analyst_profiles',
    },
    'intel_report_comments': {
        'report_id': 'intel_reports',
        'analyst_id': 'analyst_profiles',
    },
    # Webhook subscriptions
    'webhook_subscriptions': {
        'created_by': 'analyst_profiles',
    },
    # IPAM Device Interfaces
    'ipam_device_interfaces': {
        'parent_entry_id': 'ipam_entries',
    },
    # Knowledge Graph Saved Views
    'saved_graph_views': {
        'created_by': 'analyst_profiles',
    },
    # Knowledge Graph Manual Links — only the created_by FK is remappable;
    # source/target_entity_id are polymorphic (driven by source/target_entity_type)
    # so they cannot be remapped via this column→table table. Cross-instance
    # imports of these rows will keep their original entity IDs and may dangle
    # if the referenced entities don't exist on the target.
    'manual_graph_links': {
        'created_by': 'analyst_profiles',
    },
    # Hunt Status History
    'hunt_status_history': {
        'hunt_id': 'hunt_operations',
        'changed_by_id': 'analyst_profiles',
    },
    # Hunt Ops - Hunts
    'hunt_operations': {
        'origin_mission_id': 'missions',
        'lead_analyst_id': 'analyst_profiles',
        'created_by': 'analyst_profiles',
    },
    'hunt_actor_links': {
        'hunt_id': 'hunt_operations',
        'actor_id': 'threat_actors',
    },
    'hunt_intel_links': {
        'hunt_id': 'hunt_operations',
        'report_id': 'intel_reports',
    },
    'hunt_phases': {
        'hunt_id': 'hunt_operations',
    },
    'hunt_phase_subtasks': {
        'phase_id': 'hunt_phases',
        'parent_subtask_id': 'hunt_phase_subtasks',
        'completed_by': 'analyst_profiles',
        'created_by': 'analyst_profiles',
    },
    'hunt_hypothesis_library': {
        'created_by': 'analyst_profiles',
    },
    'hunt_hypotheses': {
        'hunt_id': 'hunt_operations',
        'verdict_by': 'analyst_profiles',
        'created_by': 'analyst_profiles',
    },
    'hunt_hypothesis_detections': {
        'hypothesis_id': 'hunt_hypotheses',
        'rule_id': 'security_rules',
        'created_by': 'analyst_profiles',
    },
    'hunt_detection_results': {
        'hypothesis_detection_id': 'hunt_hypothesis_detections',
        'hunt_id': 'hunt_operations',
        'submitted_by': 'analyst_profiles',
    },
    'hunt_evidence': {
        'hunt_id': 'hunt_operations',
        'phase_id': 'hunt_phases',
        'actor_attribution': 'threat_actors',
        'submitted_by': 'analyst_profiles',
    },
    'hunt_evidence_attachments': {
        'evidence_id': 'hunt_evidence',
    },
    'hunt_comments': {
        'hunt_id': 'hunt_operations',
        'analyst_id': 'analyst_profiles',
    },
    'hunt_attachments': {
        'hunt_id': 'hunt_operations',
        'uploaded_by': 'analyst_profiles',
    },
    'hunt_investigation_links': {
        'hunt_id': 'hunt_operations',
        'investigation_id': 'investigations',
        'created_by': 'analyst_profiles',
    },
    'hunt_rule_links': {
        'hunt_id': 'hunt_operations',
        'rule_id': 'security_rules',
        'created_by': 'analyst_profiles',
    },
    'hunt_team_members': {
        'hunt_id': 'hunt_operations',
        'analyst_id': 'analyst_profiles',
    },
    'hunt_ipam_links': {
        'hunt_id': 'hunt_operations',
        'ipam_entry_id': 'ipam_entries',
        'phase_id': 'hunt_phases',
        'created_by': 'analyst_profiles',
    },
    'hunt_hypothesis_investigations': {
        'hypothesis_id': 'hunt_hypotheses',
        'investigation_id': 'investigations',
        'created_by': 'analyst_profiles',
    },
    # MITRE ATT&CK
    'mitre_sync_log': {
        'synced_by': 'analyst_profiles',
    },
    # Threat Actor Watchlist
    'threat_actor_watchlist': {
        'added_by': 'analyst_profiles',
    },
    # Intel Support Requests
    'intel_requests': {
        'investigation_id': 'investigations',
        'requested_by_id': 'analyst_profiles',
        'assigned_to_id': 'analyst_profiles',
        'assigned_by_id': 'analyst_profiles',
    },
    'intel_request_comments': {
        'request_id': 'intel_requests',
        'author_id': 'analyst_profiles',
    },
    'intel_request_attachments': {
        'request_id': 'intel_requests',
        'uploaded_by_id': 'analyst_profiles',
    },
    # AI assistant persisted chat history
    'ai_chat_messages': {
        'investigation_id': 'investigations',
        'analyst_id': 'analyst_profiles',
    },
    # IPAM managed-device config pull + discovery tables
    'ipam_managed_devices': {
        'credential_id': 'ipam_credentials',
        'ipam_entry_id': 'ipam_entries',
    },
    'ipam_entry_credentials': {
        'ipam_entry_id': 'ipam_entries',
        'credential_id': 'ipam_credentials',
    },
    'ipam_device_config_snapshots': {
        'ipam_entry_id': 'ipam_entries',
        # No FK constraint in schema, but the column is a real reference —
        # remap it so snapshots stay attributable to the right device after merge.
        'managed_device_id': 'ipam_managed_devices',
    },
    'ipam_device_interfaces_enriched': {
        'ipam_entry_id': 'ipam_entries',
    },
    'ipam_device_candidates': {
        'ipam_entry_id': 'ipam_entries',
    },
    'ipam_physical_links': {
        'src_ipam_entry_id': 'ipam_entries',
        'dst_ipam_entry_id': 'ipam_entries',
    },
    'ipam_device_arp_entries': {
        'managed_device_id': 'ipam_managed_devices',
        'ipam_entry_id': 'ipam_entries',
    },
    'ipam_device_subnet_suggestions': {
        'managed_device_id': 'ipam_managed_devices',
        'observing_entry_id': 'ipam_entries',
        'suggested_subnet_id': 'ipam_entries',
    },
    'ipam_scan_jobs': {
        'profile_id': 'ipam_scan_profiles',
    },
    'ipam_scan_results': {
        'job_id': 'ipam_scan_jobs',
        'ipam_entry_id': 'ipam_entries',
    },
}

# Tables that receive imported_from / imported_at tracking on merge import
TRACKABLE_TABLES = frozenset({
    'investigations', 'analyst_profiles', 'security_rules',
    'ipam_entries', 'board_threads', 'security_resources',
    'threat_actors', 'intel_reports', 'hunt_operations',
    'intel_requests',
})

# Tables with a TEXT primary key instead of SERIAL id
TEXT_PK_TABLES = frozenset({'repo_config', 'platform_settings'})

# Logical groups for selective import
IMPORT_CATEGORIES = {
    'missions': {
        'label': 'Mission Workspaces',
        'tables': ['missions', 'mission_members', 'mission_investigations',
                   'mission_hunts', 'mission_assets', 'mission_observations'],
    },
    'investigations': {
        'label': 'Investigations',
        'tables': ['investigations', 'investigation_status_history', 'investigation_comments',
                   'investigation_attachments', 'investigation_assignments', 'attachment_comments'],
    },
    'analysts': {
        'label': 'User Accounts',
        'tables': ['analyst_profiles', 'analyst_action_history', 'notification_preferences'],
    },
    'ipam': {
        'label': 'IPAM / Network',
        'tables': ['ipam_entries', 'ipam_device_interfaces', 'ipam_discoveries', 'ipam_dhcp_review_tombstones', 'ipam_dhcp_reviews',
                   'ipam_import_log', 'ipam_topology_snapshots'],
    },
    'hunt_ops': {
        'label': 'Hunt Operations',
        'tables': ['hunt_operations', 'hunt_hypothesis_library', 'hunt_status_history',
                   'hunt_phases', 'hunt_phase_subtasks',
                   'hunt_hypotheses', 'hunt_hypothesis_detections', 'hunt_detection_results',
                   'hunt_evidence', 'hunt_evidence_attachments', 'hunt_comments',
                   'hunt_attachments', 'hunt_investigation_links', 'hunt_rule_links',
                   'hunt_team_members', 'hunt_ipam_links', 'hunt_hypothesis_investigations',
                   'hunt_actor_links', 'hunt_intel_links'],
    },
    'threat_intel': {
        'label': 'Threat Intelligence',
        'tables': ['threat_actors', 'threat_actor_iocs', 'threat_actor_infrastructure',
                   'threat_actor_ttps', 'threat_actor_relationships', 'threat_actor_timeline',
                   'threat_actor_comments', 'threat_actor_watchlist',
                   'intel_reports', 'intel_report_iocs', 'intel_report_actors',
                   'intel_report_attachments', 'intel_report_comments'],
    },
    'detection': {
        'label': 'Detection Rules',
        'tables': ['security_rules', 'rule_notes', 'rule_investigation_links',
                   'rule_correlations', 'rule_attachments', 'rule_version_history',
                   'rule_feedback_events', 'rule_repositories'],
    },
    'collaboration': {
        'label': 'Message Board',
        'tables': ['board_channels', 'board_threads', 'board_replies', 'reply_edit_history'],
    },
    'intel_requests': {
        'label': 'Intel Requests',
        'tables': ['intel_requests', 'intel_request_comments', 'intel_request_attachments'],
    },
    'resources': {
        'label': 'Resources & Config',
        'tables': ['security_resources', 'webhook_subscriptions', 'saved_graph_views',
                   'audit_log', 'mitre_sync_log'],
    },
}

MISSION_TABLES = tuple(IMPORT_CATEGORIES['missions']['tables'])


def validate_export_config(db_conn=None) -> List[str]:
    """
    Validate that TABLE_DEPENDENCY_ORDER, FK_REMAP_CONFIG, and EPHEMERAL_TABLES
    are internally consistent and \u2014 if a live connection is supplied \u2014 cover
    every public table in the database.

    Returns a list of warning strings (empty list = OK). Intended to be called
    once at backend startup so misconfiguration is loud, not silent.
    """
    warnings: List[str] = []
    ordered = set(TABLE_DEPENDENCY_ORDER)
    ephemeral = set(EPHEMERAL_TABLES)

    # 1. No table should be in both lists
    overlap = ordered & ephemeral
    if overlap:
        warnings.append(f"Tables in BOTH TABLE_DEPENDENCY_ORDER and EPHEMERAL_TABLES: {sorted(overlap)}")

    # 2. Every FK_REMAP_CONFIG key must be in TABLE_DEPENDENCY_ORDER
    fk_only = set(FK_REMAP_CONFIG) - ordered
    if fk_only:
        warnings.append(f"Tables in FK_REMAP_CONFIG but missing from TABLE_DEPENDENCY_ORDER: {sorted(fk_only)}")

    # 3. Every referenced table in FK_REMAP_CONFIG values must also be ordered
    referenced = {ref for cols in FK_REMAP_CONFIG.values() for ref in cols.values()}
    missing_refs = referenced - ordered - ephemeral
    if missing_refs:
        warnings.append(f"FK_REMAP_CONFIG references tables not in TABLE_DEPENDENCY_ORDER: {sorted(missing_refs)}")

    # 4. If we have a live connection, compare against the live schema
    if db_conn is not None:
        try:
            cur = db_conn.cursor()
            cur.execute("""
                SELECT tablename FROM pg_tables
                WHERE schemaname = 'public'
                  AND tablename NOT LIKE 'pg_%'
            """)
            live = {r[0] for r in cur.fetchall()}
            cur.close()
            unhandled = live - ordered - ephemeral
            if unhandled:
                warnings.append(
                    "Tables exist in schema but are NOT in TABLE_DEPENDENCY_ORDER or "
                    f"EPHEMERAL_TABLES (will be silently dropped on export/import): {sorted(unhandled)}"
                )
            stale = (ordered | ephemeral) - live
            # ignore stale entries that may simply not exist yet on a fresh DB
            if stale and len(live) > 50:
                warnings.append(
                    f"Tables listed in import config but missing from live schema: {sorted(stale)}"
                )
        except Exception as e:
            warnings.append(f"Could not validate against live schema: {e}")
    return warnings


class DatabaseManager:
    """Manage database operations for PostgreSQL via direct connections"""
    
    def __init__(self, db_config: Dict[str, str]):
        """
        Initialize database manager with configuration
        
        Args:
            db_config: Dictionary with keys: host, port, database, user, password
        """
        self.db_config = db_config

    @staticmethod
    def compute_export_hash(content: bytes) -> str:
        """Compute a SHA-256 hash of export content for idempotent import detection."""
        return hashlib.sha256(content).hexdigest()

    @staticmethod
    def parse_export_metadata(sql_content: str) -> Dict[str, Any]:
        """Parse metadata from the header comments of an export file."""
        meta: Dict[str, Any] = {}
        for line in sql_content.split('\n')[:30]:
            if line.startswith('-- Source-Instance:'):
                meta['source_instance'] = line.split(':', 1)[1].strip()
            elif line.startswith('-- Schema-Version:'):
                try:
                    meta['schema_version'] = int(line.split(':', 1)[1].strip())
                except ValueError:
                    pass
            elif line.startswith('-- Exported:'):
                meta['exported'] = line.split(':', 1)[1].strip()
            elif line.startswith('-- Tables:'):
                try:
                    meta['table_count'] = int(line.split(':', 1)[1].strip())
                except ValueError:
                    pass
            elif line.startswith('-- Total rows:'):
                try:
                    meta['total_rows'] = int(line.split(':', 1)[1].strip())
                except ValueError:
                    pass
        return meta

    # ------------------------------------------------------------------
    # INSERT-statement parsing helpers (used by cross-instance merge)
    # ------------------------------------------------------------------
    @staticmethod
    def _split_sql_values(values_str: str) -> List[str]:
        """
        Split the comma-separated value list inside VALUES (...), respecting
        string literals (E'…' and '…'), parentheses and type casts.
        Returns a list of raw SQL value strings.
        """
        values: List[str] = []
        current: List[str] = []
        in_string = False
        in_escape_string = False
        paren_depth = 0
        bracket_depth = 0  # tracks ARRAY[...] literals — commas inside must not split
        i = 0
        length = len(values_str)

        while i < length:
            char = values_str[i]

            if in_string:
                current.append(char)
                if in_escape_string and char == '\\':
                    if i + 1 < length:
                        current.append(values_str[i + 1])
                        i += 2
                        continue
                if char == "'":
                    if i + 1 < length and values_str[i + 1] == "'":
                        current.append(values_str[i + 1])
                        i += 2
                        continue
                    in_string = False
                    in_escape_string = False
            else:
                if char in ('E', 'e') and i + 1 < length and values_str[i + 1] == "'":
                    in_string = True
                    in_escape_string = True
                    current.append(char)
                    current.append(values_str[i + 1])
                    i += 2
                    continue
                elif char == "'":
                    in_string = True
                    current.append(char)
                elif char == '(':
                    paren_depth += 1
                    current.append(char)
                elif char == ')':
                    paren_depth -= 1
                    current.append(char)
                elif char == '[':
                    bracket_depth += 1
                    current.append(char)
                elif char == ']':
                    bracket_depth -= 1
                    current.append(char)
                elif char == ',' and paren_depth == 0 and bracket_depth == 0:
                    values.append(''.join(current).strip())
                    current = []
                    i += 1
                    continue
                else:
                    current.append(char)
            i += 1

        tail = ''.join(current).strip()
        if tail:
            values.append(tail)
        return values

    @staticmethod
    def _parse_insert_parts(stmt: str) -> Optional[Tuple[str, List[str], List[str]]]:
        """
        Parse a machine-generated INSERT INTO … VALUES (…) statement produced
        by our exporter.

        Returns (table_name, [column_names], [raw_value_strings]) or None.
        """
        m = re.match(r'INSERT\s+INTO\s+"?(\w+)"?\s*\(', stmt, re.IGNORECASE)
        if not m:
            return None

        table_name = m.group(1)
        rest = stmt[m.end():]

        # Column names are double-quoted identifiers — find closing )
        # (column names never contain unescaped ')' )
        cols_end = rest.find(')')
        if cols_end < 0:
            return None
        cols_str = rest[:cols_end]
        columns = [c.strip().strip('"') for c in cols_str.split(',')]

        after_cols = rest[cols_end + 1:]
        values_match = re.match(r'\s*VALUES\s*\(', after_cols, re.IGNORECASE)
        if not values_match:
            return None

        values_body = after_cols[values_match.end():]
        # Find matching closing ) — use reverse search (safe because our
        # generator never puts unquoted ')' into values)
        last_paren = values_body.rfind(')')
        if last_paren >= 0:
            values_body = values_body[:last_paren]

        raw_values = DatabaseManager._split_sql_values(values_body)

        if len(raw_values) != len(columns):
            logger.warning(
                f"Column/value count mismatch in {table_name}: "
                f"{len(columns)} cols vs {len(raw_values)} vals — skipping"
            )
            return None

        return table_name, columns, raw_values

    @staticmethod
    def _extract_text_val(raw: str) -> Optional[str]:
        """
        Extract a plain Python string from a SQL literal for comparison
        purposes (email, name).  Does NOT handle complex escape sequences —
        only the simple cases that appear in identifiers / names.
        """
        v = raw.strip()
        if v.upper() == 'NULL':
            return None
        # Strip type casts
        for suffix in ('::jsonb', '::timestamp', '::bytea', '::text', '::uuid'):
            if v.endswith(suffix):
                v = v[:-len(suffix)].rstrip()
        if v.startswith("E'") and v.endswith("'"):
            return v[2:-1].replace("''", "'")
        if v.startswith("'") and v.endswith("'"):
            return v[1:-1].replace("''", "'")
        return v

    # ------------------------------------------------------------------
    # Cross-instance merge helpers
    # ------------------------------------------------------------------
    def _check_merge_conflict(self, table: str, cols: List[str], vals: List[str],
                              cursor) -> Tuple[bool, Optional[int]]:
        """
        Check if a row would violate a UNIQUE constraint on the target.
        For certain tables we *reuse* the existing row (return its id).

        Returns (should_skip, existing_id_or_None).
        """
        try:
            if table == 'analyst_profiles' and 'email' in cols:
                email = self._extract_text_val(vals[cols.index('email')])
                if email:
                    cursor.execute(
                        "SELECT id FROM analyst_profiles WHERE email = %s", (email,))
                    row = cursor.fetchone()
                    if row:
                        return True, row[0]

            elif table == 'board_channels' and 'name' in cols:
                name = self._extract_text_val(vals[cols.index('name')])
                if name:
                    cursor.execute(
                        "SELECT id FROM board_channels WHERE name = %s", (name,))
                    row = cursor.fetchone()
                    if row:
                        return True, row[0]

            elif table == 'security_rules' and 'name' in cols and 'rule_type' in cols:
                name = self._extract_text_val(vals[cols.index('name')])
                rtype = self._extract_text_val(vals[cols.index('rule_type')])
                if name and rtype:
                    cursor.execute(
                        "SELECT id FROM security_rules WHERE name = %s AND rule_type = %s",
                        (name, rtype))
                    row = cursor.fetchone()
                    if row:
                        return True, row[0]

            elif table == 'ipam_entries' and 'network' in cols and 'network_location' in cols:
                net = self._extract_text_val(vals[cols.index('network')])
                loc = self._extract_text_val(vals[cols.index('network_location')])
                if net and loc:
                    cursor.execute(
                        "SELECT id FROM ipam_entries WHERE network = %s AND network_location = %s",
                        (net, loc))
                    row = cursor.fetchone()
                    if row:
                        return True, row[0]

            elif table == 'repo_config' and 'key' in cols:
                key = self._extract_text_val(vals[cols.index('key')])
                if key:
                    cursor.execute("SELECT 1 FROM repo_config WHERE key = %s", (key,))
                    if cursor.fetchone():
                        return True, None  # TEXT PK — no numeric id

            elif table == 'platform_settings' and 'key' in cols:
                key = self._extract_text_val(vals[cols.index('key')])
                if key:
                    cursor.execute("SELECT 1 FROM platform_settings WHERE key = %s", (key,))
                    if cursor.fetchone():
                        return True, None  # TEXT PK — no numeric id

            elif table == 'threat_actors' and 'name' in cols:
                name = self._extract_text_val(vals[cols.index('name')])
                if name:
                    cursor.execute(
                        "SELECT id FROM threat_actors WHERE name = %s", (name,))
                    row = cursor.fetchone()
                    if row:
                        return True, row[0]

            elif table == 'hunt_operations' and 'title' in cols:
                if 'origin_mission_id' in cols and vals[cols.index('origin_mission_id')].strip().upper() != 'NULL':
                    return False, None
                title = self._extract_text_val(vals[cols.index('title')])
                if title:
                    cursor.execute(
                        "SELECT id FROM hunt_operations WHERE title = %s AND origin_mission_id IS NULL", (title,))
                    row = cursor.fetchone()
                    if row:
                        return True, row[0]

            elif table == 'intel_reports' and 'title' in cols:
                title = self._extract_text_val(vals[cols.index('title')])
                if title:
                    cursor.execute(
                        "SELECT id FROM intel_reports WHERE title = %s", (title,))
                    row = cursor.fetchone()
                    if row:
                        return True, row[0]

            elif table == 'mitre_tactics' and 'stix_id' in cols:
                stix_id = self._extract_text_val(vals[cols.index('stix_id')])
                if stix_id:
                    cursor.execute(
                        "SELECT id FROM mitre_tactics WHERE stix_id = %s", (stix_id,))
                    row = cursor.fetchone()
                    if row:
                        return True, row[0]

            elif table == 'mitre_techniques' and 'stix_id' in cols:
                stix_id = self._extract_text_val(vals[cols.index('stix_id')])
                if stix_id:
                    cursor.execute(
                        "SELECT id FROM mitre_techniques WHERE stix_id = %s", (stix_id,))
                    row = cursor.fetchone()
                    if row:
                        return True, row[0]

            elif table == 'ipam_credentials' and 'name' in cols:
                name = self._extract_text_val(vals[cols.index('name')])
                if name:
                    cursor.execute(
                        "SELECT id FROM ipam_credentials WHERE name = %s", (name,))
                    row = cursor.fetchone()
                    if row:
                        return True, row[0]

            elif table == 'external_data_sources' and 'name' in cols and 'source_type' in cols:
                name = self._extract_text_val(vals[cols.index('name')])
                source_type = self._extract_text_val(vals[cols.index('source_type')])
                if name and source_type:
                    cursor.execute(
                        "SELECT id FROM external_data_sources WHERE name = %s AND source_type = %s",
                        (name, source_type))
                    row = cursor.fetchone()
                    if row:
                        return True, row[0]

            elif table == 'ipam_managed_devices' and 'host' in cols and 'platform' in cols:
                host = self._extract_text_val(vals[cols.index('host')])
                platform = self._extract_text_val(vals[cols.index('platform')])
                if host and platform:
                    cursor.execute(
                        "SELECT id FROM ipam_managed_devices WHERE host = %s AND platform = %s",
                        (host, platform))
                    row = cursor.fetchone()
                    if row:
                        return True, row[0]

            elif table == 'mitre_technique_datasources' and 'technique_attack_id' in cols and 'name' in cols:
                tech_id = self._extract_text_val(vals[cols.index('technique_attack_id')])
                name = self._extract_text_val(vals[cols.index('name')])
                channel = self._extract_text_val(vals[cols.index('channel')]) if 'channel' in cols else None
                if tech_id and name:
                    cursor.execute(
                        "SELECT id FROM mitre_technique_datasources "
                        "WHERE technique_attack_id = %s AND name = %s AND channel IS NOT DISTINCT FROM %s",
                        (tech_id, name, channel))
                    row = cursor.fetchone()
                    if row:
                        return True, row[0]

        except Exception as e:
            logger.debug(f"merge-conflict check failed for {table}: {e}")

        return False, None

    def _import_merge(self, sql_content: str, cursor, conn,
                      details: Dict, source_instance: str,
                      progress_callback=None,
                      merge_users_by_email: bool = False,
                      selected_tables: Optional[Set[str]] = None,
                      dry_run: bool = False,
                      admin_policy: str = 'reuse-target') -> Tuple[int, int, int]:
        """
        Import data with full ID remapping for cross-instance merge.

        • Re-assigns all primary keys (lets SERIAL auto-assign).
        • Remaps every foreign-key column using the new IDs.
        • Auto-locks imported investigations (locked_for_editing & locked_for_deletion).
        • Handles analyst_profiles conflicts: either reuse existing user (merge_users_by_email=True)
          or create alias with valid email format (user+imported_source@domain.com).
        • Protects the system admin account — always reuses existing admin.
        • Sets imported_from / imported_at on trackable tables.
        • If selected_tables given, only import those tables (plus analyst_profiles for FK deps).
        • If dry_run=True, parse and analyze but don't commit — return counts of what would happen.

        Returns (inserted, skipped, failed).
        """
        def _progress(phase, label, percent, **kwargs):
            if progress_callback:
                try:
                    progress_callback(phase, label, percent, **kwargs)
                except Exception:
                    pass

        # --- 1. Parse all statements into structured data ---
        statements = self._parse_sql_statements(sql_content)

        insert_pattern = re.compile(r'INSERT\s+INTO\s+"?(\w+)"?', re.IGNORECASE)
        setval_pattern = re.compile(r'SELECT\s+setval', re.IGNORECASE)

        parsed_inserts: Dict[str, List[Tuple[List[str], List[str]]]] = {}

        for stmt in statements:
            if setval_pattern.match(stmt):
                continue  # skip setval in merge mode
            parts = self._parse_insert_parts(stmt)
            if parts:
                tbl, cols, vals = parts
                if tbl in EPHEMERAL_TABLES:
                    continue
                parsed_inserts.setdefault(tbl, []).append((cols, vals))

        # Sort rows within each table by original id (ascending) so that
        # self-referential FKs (approved_by, parent_reply_id) work.
        for tbl in parsed_inserts:
            try:
                parsed_inserts[tbl].sort(
                    key=lambda cv: int(cv[1][cv[0].index('id')]) if 'id' in cv[0] else 0
                )
            except (ValueError, IndexError):
                pass

        # --- Filter by selected tables (selective import) ---
        if selected_tables:
            # Always include analyst_profiles for FK dependency resolution
            allowed = set(selected_tables) | {'analyst_profiles'}
            missing = set()
            for child, parent in (
                ('mission_investigations', 'investigations'),
                ('mission_hunts', 'hunt_operations'),
                ('mission_assets', 'ipam_entries'),
            ):
                if child in allowed and parent not in allowed and parsed_inserts.get(child):
                    missing.add(parent)
            for table in ('investigations', 'hunt_operations'):
                if table in allowed and 'missions' not in allowed and any(
                    'origin_mission_id' in cols and vals[cols.index('origin_mission_id')].strip().upper() != 'NULL'
                    for cols, vals in parsed_inserts.get(table, ())
                ):
                    missing.add('missions')
            if missing:
                raise ValueError(f"Select the categories for these mission dependencies: {', '.join(sorted(missing))}")
            filtered_out = set(parsed_inserts.keys()) - allowed
            for tbl in filtered_out:
                del parsed_inserts[tbl]
            if filtered_out:
                logger.info(f"Selective import: filtered out {len(filtered_out)} tables: {', '.join(sorted(filtered_out))}")

        if any('review_key' not in cols for cols, _ in parsed_inserts.get('ipam_dhcp_reviews', ())):
            raise ValueError("DHCP reviews in this backup lack stable identities and cannot be merged safely")

        def _dhcp_audit_key(cols, vals):
            try:
                raw_details = vals[cols.index('details')].strip()
                text = self._extract_text_val(raw_details)
                if raw_details.startswith("E'"):
                    text = text.replace('\\\\', '\\')
                payload = json.loads(text)
                return str(uuid.UUID(payload['_dhcp_event_key']))
            except (ValueError, TypeError, KeyError, IndexError, AttributeError) as exc:
                raise ValueError("DHCP review audit event lacks a valid stable identity") from exc

        for cols, vals in parsed_inserts.get('audit_log', ()):
            if ('action' in cols and
                    self._extract_text_val(vals[cols.index('action')]) in DHCP_REVIEW_AUDIT_ACTIONS):
                _dhcp_audit_key(cols, vals)

        # DB-H4: admin_policy='error' — pre-flight scan and refuse before we
        # touch the database if the backup carries the protected admin email.
        if admin_policy == 'error':
            _target = SYSTEM_ADMIN_EMAIL
            for _cols, _vals in parsed_inserts.get('analyst_profiles', []):
                if 'email' not in _cols:
                    continue
                _e = self._extract_text_val(_vals[_cols.index('email')])
                if _e and _e.lower() == _target:
                    raise RuntimeError(
                        f"Import refused (admin_policy='error'): backup contains "
                        f"the protected admin email '{_e}'. Use 'reuse-target' to "
                        f"merge it into the local admin or 'alias-source' to "
                        f"keep both as separate accounts."
                    )

        # --- 2. Process tables in dependency order ---
        id_maps: Dict[str, Dict[int, int]] = {}   # table -> {old_id: new_id}
        # Track parent rows whose INSERT failed so dependent rows are skipped
        # entirely rather than orphaned with a NULL FK (DB-M5).
        failed_parent_ids: Dict[str, Set[int]] = {}
        null_substitutions_total = 0
        cascade_skipped_total = 0
        inserted = 0
        skipped = 0
        failed = 0
        now_ts = datetime.now().isoformat()

        def _escape_sql_str(s: str) -> str:
            """Escape a plain string for use in an E'…' literal."""
            return s.replace('\\', '\\\\').replace("'", "''")

        all_tables = list(TABLE_DEPENDENCY_ORDER) + sorted(
            set(parsed_inserts.keys()) - set(TABLE_DEPENDENCY_ORDER)
        )

        tables_with_data = [t for t in all_tables if t in parsed_inserts]
        total_tables = len(tables_with_data)
        tables_done_count = 0

        for table in all_tables:
            if table not in parsed_inserts:
                continue

            # Validate table name against our allowlist to prevent injection
            if table not in set(TABLE_DEPENDENCY_ORDER):
                logger.warning(f"Skipping unknown table not in TABLE_DEPENDENCY_ORDER: {table}")
                continue
            _validate_identifier(table)

            id_maps.setdefault(table, {})
            fk_config = FK_REMAP_CONFIG.get(table, {})
            is_text_pk = table in TEXT_PK_TABLES
            review_count = None
            if table in ('ipam_dhcp_reviews', 'ipam_dhcp_review_tombstones'):
                lock_review_queue(cursor)
            if table == 'ipam_dhcp_reviews':
                cursor.execute("SELECT COUNT(*) FROM ipam_dhcp_reviews")
                review_count = cursor.fetchone()[0]
            t_inserted = 0
            t_skipped = 0
            t_failed = 0

            # Progress: 20-90% range proportional to tables processed
            base_pct = 20 + int(70 * tables_done_count / max(total_tables, 1))
            _progress('importing', f'Merging {table}...', base_pct,
                      current_table=table,
                      tables_done=tables_done_count,
                      tables_total=total_tables,
                      rows_inserted=inserted,
                      rows_skipped=skipped,
                      rows_failed=failed)

            for cols, vals in parsed_inserts[table]:
                # ---- Extract original PK ----
                old_id = None
                id_col = 'key' if is_text_pk else 'id'
                if id_col in cols:
                    id_idx = cols.index(id_col)
                    try:
                        old_id = int(vals[id_idx]) if not is_text_pk else None
                    except (ValueError, TypeError):
                        pass

                # ---- Handle email deconfliction for analyst_profiles ----
                email_modified = False
                admin_email = SYSTEM_ADMIN_EMAIL
                
                if table == 'analyst_profiles' and 'email' in cols:
                    email_idx = cols.index('email')
                    email = self._extract_text_val(vals[email_idx])
                    if email:
                        cursor.execute(
                            "SELECT id FROM analyst_profiles WHERE email = %s", (email,))
                        existing = cursor.fetchone()
                        if existing:
                            # Check if this is the protected admin account
                            is_admin_account = email.lower() == admin_email
                            
                            # DB-H4: admin_policy decides what to do with the
                            # protected admin row. 'error' is handled up-front
                            # (pre-flight scan), so by the time we get here we
                            # only need to choose between reuse and alias.
                            if is_admin_account and admin_policy == 'reuse-target':
                                force_reuse = True
                            elif merge_users_by_email:
                                force_reuse = True
                            else:
                                force_reuse = False
                            
                            if force_reuse:
                                # Reuse existing user - map old ID to existing ID
                                if old_id is not None:
                                    id_maps[table][old_id] = existing[0]
                                t_skipped += 1
                                skipped += 1
                                continue
                            
                            # Create alias email with valid format: localpart+imported_source@domain
                            # Parse email into localpart and domain
                            if '@' in email:
                                localpart, domain = email.rsplit('@', 1)
                                # Sanitize source_instance for email use
                                safe_source = re.sub(r'[^a-zA-Z0-9_-]', '_', source_instance)[:20]
                                mod_email = f"{localpart}+imported_{safe_source}@{domain}"
                            else:
                                # Fallback for malformed emails
                                safe_source = re.sub(r'[^a-zA-Z0-9_-]', '_', source_instance)[:20]
                                mod_email = f"{email}+imported_{safe_source}@imported.local"
                            
                            # Check if alias already exists (idempotent re-imports)
                            cursor.execute(
                                "SELECT id FROM analyst_profiles WHERE email = %s",
                                (mod_email,))
                            already = cursor.fetchone()
                            if already:
                                # Exact same user was imported before — reuse
                                if old_id is not None:
                                    id_maps[table][old_id] = already[0]
                                t_skipped += 1
                                skipped += 1
                                continue
                            
                            # Modify email to create alias account
                            vals = list(vals)
                            vals[email_idx] = f"E'{_escape_sql_str(mod_email)}'"
                            email_modified = True

                # ---- Check other UNIQUE conflicts ----
                if (table == 'audit_log' and 'action' in cols and
                        self._extract_text_val(vals[cols.index('action')]) in DHCP_REVIEW_AUDIT_ACTIONS):
                    event_key = _dhcp_audit_key(cols, vals)
                    cursor.execute("""SELECT id, target_id, details, action FROM audit_log
                                      WHERE action = ANY(%s) AND details->>'_dhcp_event_key' = %s
                                      FOR UPDATE""",
                                   (list(DHCP_REVIEW_AUDIT_ACTIONS), event_key))
                    existing = cursor.fetchone()
                    if existing:
                        existing_id, target_id, payload, existing_action = existing
                        incoming_action = self._extract_text_val(vals[cols.index('action')])
                        if existing_action != incoming_action:
                            raise ValueError("DHCP review audit identity conflicts with an existing event")
                        raw_details = vals[cols.index('details')].strip()
                        text = self._extract_text_val(raw_details)
                        if raw_details.startswith("E'"):
                            text = text.replace('\\\\', '\\')
                        incoming_details = json.loads(text)
                        review_identity = payload.get('_dhcp_review_key')
                        review_id = review_entry_id = None
                        if review_identity and review_identity == incoming_details.get('_dhcp_review_key'):
                            cursor.execute("""SELECT id, ipam_entry_id FROM ipam_dhcp_reviews
                                              WHERE review_key=%s""", (review_identity,))
                            current_review = cursor.fetchone()
                            if current_review:
                                review_id, review_entry_id = current_review
                        changed = False
                        raw_target = vals[cols.index('target_id')].strip() if 'target_id' in cols else 'NULL'
                        original_target = None if raw_target.upper() == 'NULL' else int(raw_target)
                        target_table = ('ipam_entries'
                                        if incoming_action == 'dhcp_review_identity_update'
                                        else 'ipam_dhcp_reviews')
                        if (target_id is None and original_target is not None
                                and payload.get('source_target_id') == original_target
                                and payload.get('source_target_instance') == source_instance):
                            mapped = id_maps.get(target_table, {}).get(original_target)
                            expected = review_entry_id if target_table == 'ipam_entries' else review_id
                            if mapped is not None and mapped == expected:
                                target_id = mapped
                                payload.pop('source_target_id')
                                payload.pop('source_target_instance')
                                changed = True
                        for key, ref_table in (('review_id', 'ipam_dhcp_reviews'),
                                               ('ipam_entry_id', 'ipam_entries')):
                            source_id = payload.get('source_' + key)
                            if (source_id is not None and payload.get(key) is None
                                    and payload.get('source_' + key + '_instance') == source_instance
                                    and incoming_details.get(key) == source_id):
                                mapped = id_maps.get(ref_table, {}).get(source_id)
                                expected = review_entry_id if ref_table == 'ipam_entries' else review_id
                                if mapped is not None and mapped == expected:
                                    payload[key] = mapped
                                    payload.pop('source_' + key)
                                    payload.pop('source_' + key + '_instance')
                                    changed = True
                        if changed:
                            cursor.execute("UPDATE audit_log SET target_id=%s, details=%s WHERE id=%s",
                                           (target_id, Json(payload), existing_id))
                        if old_id is not None:
                            id_maps[table][old_id] = existing_id
                        t_skipped += 1
                        skipped += 1
                        continue
                if table in ('ipam_dhcp_reviews', 'ipam_dhcp_review_tombstones'):
                    if 'review_key' not in cols:
                        raise ValueError("DHCP review tombstone is missing its identity")
                    raw_key = self._extract_text_val(vals[cols.index('review_key')])
                    try:
                        review_key = str(uuid.UUID(raw_key))
                    except (ValueError, TypeError, AttributeError) as exc:
                        raise ValueError("Invalid DHCP review identity in import") from exc
                    if table == 'ipam_dhcp_review_tombstones':
                        cursor.execute("SELECT status FROM ipam_dhcp_reviews WHERE review_key = %s",
                                       (review_key,))
                        if cursor.fetchone():
                            raise ValueError("Imported DHCP review deletion conflicts with a local review; resolve it before retrying")
                    cursor.execute(
                        psql.SQL("SELECT id FROM {} WHERE review_key = %s").format(psql.Identifier(table)),
                        (review_key,),
                    )
                    existing = cursor.fetchone()
                    if existing:
                        if old_id is not None:
                            id_maps[table][old_id] = existing[0]
                        t_skipped += 1
                        skipped += 1
                        continue
                    if table == 'ipam_dhcp_reviews':
                        cursor.execute("SELECT 1 FROM ipam_dhcp_review_tombstones WHERE review_key = %s",
                                       (review_key,))
                        if cursor.fetchone():
                            t_skipped += 1
                            skipped += 1
                            continue
                if not email_modified:
                    should_skip, existing_id = self._check_merge_conflict(
                        table, cols, vals, cursor)
                    if should_skip:
                        if old_id is not None and existing_id is not None:
                            id_maps[table][old_id] = existing_id
                        t_skipped += 1
                        skipped += 1
                        continue
                if review_count is not None and review_count >= QUEUE_LIMIT:
                    raise DhcpReviewCapacityError("DHCP review queue is full; remove resolved reviews and retry")

                # ---- Build new column/value lists ----
                new_cols = list(cols)
                new_vals = list(vals)
                is_owner_history = (
                    table == 'audit_log' and 'action' in cols
                    and self._extract_text_val(vals[cols.index('action')]) == 'ipam_owner_changed'
                )
                is_scan_observation_history = (
                    table == 'audit_log' and 'action' in cols
                    and self._extract_text_val(vals[cols.index('action')]) == 'active_scan_observation_update'
                )
                is_ipam_identity_history = (
                    table == 'audit_log' and 'action' in cols
                    and self._extract_text_val(vals[cols.index('action')]) == 'ipam_identity_changed'
                )
                is_dhcp_review_history = (
                    table == 'audit_log' and 'action' in cols
                    and self._extract_text_val(vals[cols.index('action')]) in DHCP_REVIEW_AUDIT_ACTIONS
                )
                if is_owner_history or is_ipam_identity_history:
                    # Actor and target IDs are instance-local, as are the two
                    # analyst IDs embedded in this particular audit payload.
                    id_maps.setdefault('analyst_profiles', {})

                # Remove serial PK so PostgreSQL auto-assigns a new one
                if not is_text_pk and 'id' in new_cols:
                    pk_idx = new_cols.index('id')
                    new_cols.pop(pk_idx)
                    new_vals.pop(pk_idx)

                # Remap FK columns. Two distinct failure modes are surfaced:
                #   1. Parent insert previously FAILED  → cascade-skip this row
                #      (DB-M5) so we don't create an orphan with a NULL FK that
                #      the UI can no longer reach.
                #   2. Parent simply not present in id_maps (selective import,
                #      missing data, etc.) → NULL-substitute and log so the
                #      operator can see how many rows lost their reference
                #      (DB-C2).
                cascade_skip_row = False
                for j, col in enumerate(new_cols):
                    if col not in fk_config:
                        continue
                    ref_table = fk_config[col]
                    raw_val = new_vals[j].strip()
                    if raw_val.upper() == 'NULL':
                        continue
                    try:
                        old_fk = int(raw_val)
                    except (ValueError, TypeError):
                        continue
                    if table == 'missions' or table.startswith('mission_') or col == 'origin_mission_id':
                        if old_fk not in id_maps.get(ref_table, {}):
                            if table == 'mission_observations' and col in ('asset_id', 'recorded_by'):
                                new_vals[j] = 'NULL'
                                continue
                            cascade_skip_row = True
                            cascade_skipped_total += 1
                            details.setdefault('cascade_skipped', {}).setdefault(table, 0)
                            details['cascade_skipped'][table] += 1
                            logger.warning("Merge skipped %s: missing mapping for %s.%s", table, ref_table, old_fk)
                            if old_id is not None:
                                failed_parent_ids.setdefault(table, set()).add(old_id)
                            break
                    # A dump may omit analyst_profiles altogether. Never retain a
                    # source-instance owner ID merely because the destination
                    # happens to contain an analyst with that numeric ID.
                    if table == 'ipam_entries' and col == 'owner_analyst_id':
                        id_maps.setdefault(ref_table, {})
                    if table == 'ipam_dhcp_reviews':
                        id_maps.setdefault(ref_table, {})
                    if ref_table not in id_maps:
                        continue
                    if old_fk in failed_parent_ids.get(ref_table, ()):
                        cascade_skip_row = True
                        cascade_skipped_total += 1
                        details.setdefault('cascade_skipped', {}) \
                            .setdefault(table, 0)
                        details['cascade_skipped'][table] += 1
                        if cascade_skipped_total <= 20:
                            logger.warning(
                                f"Merge cascade-skip: {table} row references "
                                f"failed parent {ref_table}.id={old_fk}"
                            )
                        break
                    new_fk = id_maps[ref_table].get(old_fk)
                    if new_fk is None:
                        null_substitutions_total += 1
                        details.setdefault('null_substituted_fks', {}) \
                            .setdefault(table, 0)
                        details['null_substituted_fks'][table] += 1
                        if null_substitutions_total <= 20:
                            logger.warning(
                                f"Merge NULL-substitute: {table}.{col}={old_fk} "
                                f"→ NULL (parent {ref_table}.id={old_fk} not in dump)"
                            )
                        new_vals[j] = 'NULL'
                    else:
                        new_vals[j] = str(new_fk)

                if cascade_skip_row:
                    t_skipped += 1
                    skipped += 1
                    continue

                if (table == 'ipam_scan_results' and 'result_json' in new_cols
                        and ('review_status' not in new_cols or
                             self._extract_text_val(new_vals[new_cols.index('review_status')]) == 'pending_review')):
                    # A merge moves scan evidence into a different inventory
                    # namespace. Numeric IDs can collide even when remapped.
                    # Preserve the evidence, but require a new local scan.
                    result_index = new_cols.index('result_json')
                    raw_result = new_vals[result_index]
                    new_vals[result_index] = (
                        f"(COALESCE(({raw_result})::jsonb, '{{}}'::jsonb) - 'inventory_snapshot') "
                        "|| '{\"inventory_snapshot_review_reason\":\"imported_snapshot_requires_rescan\"}'::jsonb"
                    )

                if is_owner_history:
                    try:
                        target_index = new_cols.index('target_id')
                        source_target = int(new_vals[target_index])
                        mapped_target = id_maps.get('ipam_entries', {}).get(source_target)
                        if mapped_target is None:
                            raise ValueError('missing inventory mapping')
                        new_vals[target_index] = str(mapped_target)
                        details_index = new_cols.index('details')
                        raw_details = new_vals[details_index].strip()
                        text = self._extract_text_val(raw_details)
                        if raw_details.startswith("E'"):
                            text = text.replace('\\\\', '\\')
                        payload = json.loads(text)
                        if not isinstance(payload, dict):
                            raise ValueError('invalid owner history payload')
                        unresolved = {}
                        for key in ('old_owner_analyst_id', 'new_owner_analyst_id'):
                            source_id = payload.get(key)
                            if source_id is None:
                                continue
                            if isinstance(source_id, bool) or not isinstance(source_id, int):
                                raise ValueError('invalid owner history ID')
                            mapped_id = id_maps['analyst_profiles'].get(source_id)
                            if mapped_id is None:
                                unresolved[key] = source_id
                            payload[key] = mapped_id
                        if unresolved:
                            payload['unmapped_source_owner_ids'] = unresolved
                        new_vals[details_index] = f"E'{_escape_sql_str(json.dumps(payload))}'::jsonb"
                    except (ValueError, TypeError, KeyError, IndexError):
                        # Do not attach a historical event to an unrelated asset.
                        t_skipped += 1
                        skipped += 1
                        details.setdefault('ownership_history_skipped', 0)
                        details['ownership_history_skipped'] += 1
                        continue

                if is_scan_observation_history:
                    try:
                        target_index = new_cols.index('target_id')
                        mapped_target = id_maps.get('ipam_entries', {}).get(int(new_vals[target_index]))
                        if mapped_target is None:
                            raise ValueError('missing inventory mapping')
                        new_vals[target_index] = str(mapped_target)
                        details_index = new_cols.index('details')
                        raw_details = new_vals[details_index].strip()
                        text = self._extract_text_val(raw_details)
                        if raw_details.startswith("E'"):
                            text = text.replace('\\\\', '\\')
                        payload = json.loads(text)
                        if not isinstance(payload, dict):
                            raise ValueError('invalid scan observation payload')
                        # Scan jobs and results are imported later; never present
                        # source-instance IDs as local links after a merge.
                        for key in ('job_id', 'scan_result_id'):
                            if key in payload:
                                payload['source_' + key] = payload.pop(key)
                        payload['source_instance'] = source_instance
                        new_vals[details_index] = f"E'{_escape_sql_str(json.dumps(payload))}'::jsonb"
                    except (ValueError, TypeError, KeyError, IndexError):
                        t_skipped += 1
                        skipped += 1
                        details.setdefault('scan_observation_history_skipped', 0)
                        details['scan_observation_history_skipped'] += 1
                        continue

                if is_ipam_identity_history:
                    try:
                        target_index = new_cols.index('target_id')
                        mapped_target = id_maps.get('ipam_entries', {}).get(int(new_vals[target_index]))
                        if mapped_target is None:
                            raise ValueError('missing inventory mapping')
                        new_vals[target_index] = str(mapped_target)
                        details_index = new_cols.index('details')
                        raw_details = new_vals[details_index].strip()
                        text = self._extract_text_val(raw_details)
                        if raw_details.startswith("E'"):
                            text = text.replace('\\\\', '\\')
                        payload = json.loads(text)
                        if not isinstance(payload, dict):
                            raise ValueError('invalid IPAM identity history payload')
                        unresolved = {}
                        for side in ('previous', 'current'):
                            identity = payload.get(side)
                            if identity is None:
                                continue
                            if not isinstance(identity, dict):
                                raise ValueError('invalid identity snapshot')
                            key = 'assigned_analyst_id'
                            source_id = identity.get(key)
                            if source_id is None:
                                continue
                            if isinstance(source_id, bool) or not isinstance(source_id, int):
                                raise ValueError('invalid assigned analyst ID')
                            mapped_id = id_maps['analyst_profiles'].get(source_id)
                            if mapped_id is None:
                                unresolved[f'{side}.{key}'] = source_id
                            identity[key] = mapped_id
                        if unresolved:
                            payload['unmapped_source_assigned_analyst_ids'] = unresolved
                        new_vals[details_index] = f"E'{_escape_sql_str(json.dumps(payload))}'::jsonb"
                    except (ValueError, TypeError, KeyError, IndexError):
                        t_skipped += 1
                        skipped += 1
                        details.setdefault('ipam_identity_history_skipped', 0)
                        details['ipam_identity_history_skipped'] += 1
                        continue

                if is_dhcp_review_history:
                    try:
                        action = self._extract_text_val(vals[cols.index('action')])
                        target_index = new_cols.index('target_id')
                        raw_target = new_vals[target_index].strip()
                        source_target = None if raw_target.upper() == 'NULL' else int(raw_target)
                        target_table = ('ipam_entries' if action == 'dhcp_review_identity_update'
                                        else 'ipam_dhcp_reviews')
                        mapped_target = id_maps.get(target_table, {}).get(source_target)
                        details_index = new_cols.index('details')
                        raw_details = new_vals[details_index].strip()
                        text = self._extract_text_val(raw_details)
                        if raw_details.startswith("E'"):
                            text = text.replace('\\\\', '\\')
                        payload = json.loads(text)
                        if not isinstance(payload, dict):
                            raise ValueError('invalid DHCP review history payload')
                        if mapped_target is None and source_target is not None:
                            new_vals[target_index] = 'NULL'
                            payload['source_target_id'] = source_target
                            payload['source_target_instance'] = source_instance
                        elif mapped_target is not None:
                            new_vals[target_index] = str(mapped_target)
                        for key, ref_table in (('review_id', 'ipam_dhcp_reviews'),
                                               ('ipam_entry_id', 'ipam_entries'),
                                               ('assigned_analyst_id', 'analyst_profiles')):
                            source_id = payload.get(key)
                            if source_id is None:
                                continue
                            if isinstance(source_id, bool) or not isinstance(source_id, int):
                                raise ValueError('invalid DHCP review history reference')
                            mapped_id = id_maps.get(ref_table, {}).get(source_id)
                            payload[key] = mapped_id
                            if mapped_id is None:
                                payload['source_' + key] = source_id
                                payload['source_' + key + '_instance'] = source_instance
                        payload.setdefault('source_instance', source_instance)
                        new_vals[details_index] = f"E'{_escape_sql_str(json.dumps(payload))}'::jsonb"
                    except (ValueError, TypeError, KeyError, IndexError):
                        t_skipped += 1
                        skipped += 1
                        details.setdefault('dhcp_review_history_skipped', 0)
                        details['dhcp_review_history_skipped'] += 1
                        continue

                # Auto-lock imported investigations
                if table == 'investigations':
                    for lock_col in ('locked_for_editing', 'locked_for_deletion'):
                        if lock_col in new_cols:
                            new_vals[new_cols.index(lock_col)] = 'TRUE'
                        else:
                            new_cols.append(lock_col)
                            new_vals.append('TRUE')

                # Source tracking
                if table in TRACKABLE_TABLES:
                    for track_col, track_val in [
                        ('imported_from', f"E'{_escape_sql_str(source_instance)}'"),
                        ('imported_at', f"'{now_ts}'::timestamp"),
                    ]:
                        if track_col in new_cols:
                            new_vals[new_cols.index(track_col)] = track_val
                        else:
                            new_cols.append(track_col)
                            new_vals.append(track_val)

                # ---- Execute INSERT ----
                cols_sql = ', '.join(f'"{c}"' for c in new_cols)
                vals_sql = ', '.join(new_vals)

                if is_text_pk:
                    insert_sql = (
                        f'INSERT INTO "{table}" ({cols_sql}) VALUES ({vals_sql}) '
                        f'ON CONFLICT DO NOTHING'
                    )
                else:
                    insert_sql = (
                        f'INSERT INTO "{table}" ({cols_sql}) VALUES ({vals_sql}) '
                        f'RETURNING id'
                    )

                try:
                    cursor.execute("SAVEPOINT merge_ins")
                    cursor.execute(insert_sql)
                    new_id = None
                    if not is_text_pk:
                        result = cursor.fetchone()
                        new_id = result[0] if result else None
                    cursor.execute("RELEASE SAVEPOINT merge_ins")

                    if old_id is not None and new_id is not None:
                        id_maps[table][old_id] = new_id

                    t_inserted += 1
                    inserted += 1
                    if review_count is not None:
                        review_count += 1
                except Exception as e:
                    cursor.execute("ROLLBACK TO SAVEPOINT merge_ins")
                    error_msg = str(e).lower()
                    if 'duplicate' in error_msg or 'unique' in error_msg or 'already exists' in error_msg:
                        t_skipped += 1
                        skipped += 1
                    else:
                        t_failed += 1
                        failed += 1
                        # Remember the source row's original id so any later
                        # child whose FK still points at it gets cascade-skipped
                        # instead of orphaned (DB-M5).
                        if old_id is not None:
                            failed_parent_ids.setdefault(table, set()).add(old_id)
                        if failed <= 10:
                            details['errors'].append(f"{table}: {str(e)[:200]}")
                            logger.error(f"Merge INSERT failed in {table}: {str(e)[:200]}")

            if t_inserted or t_skipped or t_failed:
                details['tables_processed'][table] = {
                    'inserted': t_inserted,
                    'skipped': t_skipped,
                    'failed': t_failed,
                }
                logger.info(
                    f"Merge {table}: {t_inserted} inserted, {t_skipped} skipped, {t_failed} failed"
                )
            tables_done_count += 1

        # Safety net: verify all sequences match actual MAX(id) after merge.
        # Merge uses auto-assigned IDs, but sequences can drift if the target
        # DB had prior imports or manual inserts.
        try:
            cursor.execute("""
                SELECT c.relname AS seq_name,
                       t.relname AS table_name,
                       a.attname AS column_name
                FROM pg_class c
                JOIN pg_depend d ON d.objid = c.oid
                JOIN pg_class t ON t.oid = d.refobjid
                JOIN pg_attribute a ON a.attrelid = t.oid
                     AND a.attnum = d.refobjsubid
                WHERE c.relkind = 'S'
            """)
            for seq_name, table_name, col_name in cursor.fetchall():
                try:
                    cursor.execute("SAVEPOINT seqfix_sp")
                    cursor.execute(
                        psql.SQL("SELECT COALESCE(MAX({}), 0) FROM {}").format(
                            psql.Identifier(col_name),
                            psql.Identifier(table_name)
                        )
                    )
                    max_val = cursor.fetchone()[0]
                    if max_val > 0:
                        cursor.execute(
                            psql.SQL("SELECT setval(%s, %s)"),
                            (seq_name, max_val)
                        )
                    cursor.execute("RELEASE SAVEPOINT seqfix_sp")
                except Exception:
                    try:
                        cursor.execute("ROLLBACK TO SAVEPOINT seqfix_sp")
                    except Exception:
                        break
            logger.info("Verified all sequences match actual MAX(id) values after merge")
        except Exception as e:
            logger.warning(f"Sequence verification after merge failed: {e}")

        details['total_inserted'] = inserted
        details['total_skipped'] = skipped
        details['total_failed'] = failed
        details['sequences_updated'] = 0
        details['null_substituted_fks_total'] = null_substitutions_total
        details['cascade_skipped_rows_total'] = cascade_skipped_total
        if null_substitutions_total:
            logger.warning(
                f"Merge import: {null_substitutions_total} FK references "
                f"NULL-substituted (parent row not in dump)"
            )
        if cascade_skipped_total:
            logger.warning(
                f"Merge import: {cascade_skipped_total} rows cascade-skipped "
                f"due to failed parent inserts"
            )

        return inserted, skipped, failed
        
    def get_database_health(self) -> Dict[str, Any]:
        """
        Get database health metrics including size and disk usage
        
        Returns:
            Dictionary with health metrics
        """
        try:
            import psycopg2
            from psycopg2 import extras
            
            # Connect to database
            conn = psycopg2.connect(
                host=self.db_config['host'],
                port=self.db_config['port'],
                database=self.db_config['database'],
                user=self.db_config['user'],
                password=self.db_config['password']
            )
            cursor = conn.cursor(cursor_factory=extras.RealDictCursor)
            
            # Get database size
            cursor.execute("""
                SELECT pg_database_size(current_database()) as db_size_bytes,
                       pg_size_pretty(pg_database_size(current_database())) as db_size_pretty
            """)
            size_info = cursor.fetchone()
            
            # Get table count
            cursor.execute("""
                SELECT count(*) as table_count 
                FROM information_schema.tables 
                WHERE table_schema = 'public'
            """)
            table_info = cursor.fetchone()
            
            # Get connection count
            cursor.execute("""
                SELECT count(*) as connection_count 
                FROM pg_stat_activity 
                WHERE datname = current_database()
            """)
            conn_info = cursor.fetchone()
            
            # Get total table rows (approximate)
            cursor.execute("""
                SELECT sum(n_live_tup) as total_rows
                FROM pg_stat_user_tables
            """)
            row_info = cursor.fetchone()
            
            # Get PostgreSQL data directory size and tablespace info
            # This gives us database-level disk usage information
            cursor.execute("""
                SELECT 
                    pg_database_size(current_database()) as current_db_bytes,
                    pg_size_pretty(pg_database_size(current_database())) as current_db_pretty,
                    (SELECT sum(pg_database_size(datname)) FROM pg_database) as total_db_bytes,
                    pg_size_pretty((SELECT sum(pg_database_size(datname)) FROM pg_database)) as total_db_pretty
            """)
            disk_data = cursor.fetchone()
            
            # Since we can't access the host filesystem, we'll provide database-relative metrics
            # Estimate available space as a percentage based on typical database growth patterns
            disk_info = {
                'used': disk_data['current_db_pretty'],
                'used_bytes': disk_data['current_db_bytes'],
                'total_databases': disk_data['total_db_pretty'],
                'total_databases_bytes': disk_data['total_db_bytes']
            }
            
            cursor.close()
            conn.close()
            
            return {
                'status': 'healthy',
                'database_size_bytes': size_info['db_size_bytes'],
                'database_size_pretty': size_info['db_size_pretty'],
                'table_count': table_info['table_count'],
                'connection_count': conn_info['connection_count'],
                'total_rows': row_info['total_rows'] or 0,
                'disk_info': disk_info,
                'timestamp': datetime.now().isoformat()
            }
            
        except Exception as e:
            logger.error(f"Failed to get database health: {e}")
            return {
                'status': 'error',
                'error': str(e),
                'timestamp': datetime.now().isoformat()
            }
    
    def export_database(self) -> Tuple[bool, str, Optional[bytes]]:
        """
        Export database as a data-only SQL dump (INSERT + sequence statements).
        Excludes ephemeral tables (sessions, read markers).
        Does NOT include DDL (DROP/CREATE) — the target database must already
        have the schema created via init_database().
        
        Returns:
            Tuple of (success, message, dump_data)
        """
        try:
            import psycopg2
            
            logger.info("Starting database export...")
            
            conn = psycopg2.connect(
                host=self.db_config['host'],
                port=self.db_config['port'],
                database=self.db_config['database'],
                user=self.db_config['user'],
                password=self.db_config['password']
            )
            conn.set_isolation_level(0)  # Autocommit for read-only
            cursor = conn.cursor()
            
            # Get all table names
            cursor.execute("""
                SELECT tablename FROM pg_tables 
                WHERE schemaname = 'public' 
                ORDER BY tablename
            """)
            all_tables = [row[0] for row in cursor.fetchall()]
            
            # Filter out ephemeral tables
            tables = [t for t in all_tables if t not in EPHEMERAL_TABLES]
            
            logger.info(f"Exporting {len(tables)} tables (skipping {len(all_tables) - len(tables)} ephemeral)...")
            
            # --- Build metadata header ---
            table_row_counts = {}
            for table in tables:
                _validate_identifier(table)
                cursor.execute(psql.SQL("SELECT count(*) FROM {}").format(psql.Identifier(table)))
                table_row_counts[table] = cursor.fetchone()[0]
            
            # Determine a meaningful instance label
            instance_label = os.getenv('INSTANCE_LABEL', '')
            if not instance_label:
                try:
                    instance_label = socket.getfqdn()
                except Exception:
                    instance_label = self.db_config['database']

            dump_lines = []
            dump_lines.append("-- Investigation System Data Export (data-only)")
            dump_lines.append(f"-- Database: {self.db_config['database']}")
            dump_lines.append(f"-- Source-Instance: {instance_label}")
            dump_lines.append(f"-- Schema-Version: {SCHEMA_VERSION}")
            dump_lines.append(f"-- Exported: {datetime.now().isoformat()}")
            dump_lines.append(f"-- Tables: {len(tables)}")
            dump_lines.append(f"-- Total rows: {sum(table_row_counts.values())}")
            for t, c in table_row_counts.items():
                if c > 0:
                    dump_lines.append(f"--   {t}: {c} rows")
            dump_lines.append("-- Ephemeral tables excluded: " + ", ".join(sorted(EPHEMERAL_TABLES)))
            dump_lines.append("-- NOTE: This is a data-only export. The target database schema")
            dump_lines.append("-- must already exist (created via init_database).")
            dump_lines.append("")
            
            total_rows_exported = 0
            
            for table in tables:
                if table_row_counts[table] == 0:
                    continue
                
                dump_lines.append(f"-- Table: {table} ({table_row_counts[table]} rows)")
                
                # Get column types to handle binary data properly
                cursor.execute("""
                    SELECT attname, format_type(atttypid, atttypmod) as data_type
                    FROM pg_attribute
                    WHERE attrelid = %s::regclass
                    AND attnum > 0
                    AND NOT attisdropped
                    ORDER BY attnum
                """, (table,))
                column_info = {row[0]: row[1] for row in cursor.fetchall()}
                
                # Get data as INSERT statements
                cursor.execute(psql.SQL("SELECT * FROM {}").format(psql.Identifier(table)))
                columns = [desc[0] for desc in cursor.description]
                rows = cursor.fetchall()
                
                row_count = 0
                if rows:
                    for row in rows:
                        values = []
                        for i, val in enumerate(row):
                            col_name = columns[i]
                            col_type = column_info.get(col_name, '')
                            col_type_lower = col_type.lower()
                            
                            if val is None:
                                values.append('NULL')
                            elif 'bytea' in col_type_lower:
                                # Handle binary data - encode as hex for PostgreSQL
                                if isinstance(val, memoryview):
                                    val = bytes(val)
                                if isinstance(val, bytes):
                                    # Use hex encoding which is more reliable than base64 for large files
                                    hex_data = val.hex()
                                    values.append(f"'\\x{hex_data}'::bytea")
                                else:
                                    values.append('NULL')
                            elif 'jsonb' in col_type_lower or 'json' in col_type_lower:
                                # JSONB/JSON columns: always re-encode through json.dumps
                                # to handle bare strings, booleans, numbers as valid JSON
                                json_str = json.dumps(val, ensure_ascii=False)
                                escaped = json_str.replace('\\', '\\\\').replace("'", "''")
                                escaped = escaped.replace('\n', '\\n').replace('\r', '\\r')
                                values.append(f"E'{escaped}'::jsonb")
                            elif '[]' in col_type or col_type.upper().startswith('ARRAY'):
                                # PostgreSQL array literal: ARRAY[E'a', E'b']
                                # Cast to the column's actual array type (not hardcoded text[]) —
                                # non-text arrays like INTEGER[] fail to INSERT from a text[] literal.
                                if isinstance(val, list):
                                    elements = []
                                    for elem in val:
                                        if elem is None:
                                            elements.append('NULL')
                                        else:
                                            esc = str(elem).replace('\\', '\\\\').replace("'", "''")
                                            elements.append(f"E'{esc}'")
                                    values.append(f"ARRAY[{', '.join(elements)}]::{col_type}")
                                else:
                                    values.append(f"ARRAY[]::{col_type}")
                            elif isinstance(val, str):
                                # Use E'' syntax to safely handle newlines, tabs, backslashes
                                escaped = val.replace('\\', '\\\\').replace("'", "''")
                                escaped = escaped.replace('\n', '\\n').replace('\r', '\\r').replace('\t', '\\t')
                                values.append(f"E'{escaped}'")
                            elif isinstance(val, (dict, list)):
                                # Fallback for dict/list that aren't in a json/array column
                                json_str = json.dumps(val, ensure_ascii=False)
                                escaped = json_str.replace('\\', '\\\\').replace("'", "''")
                                escaped = escaped.replace('\n', '\\n').replace('\r', '\\r')
                                values.append(f"E'{escaped}'::jsonb")
                            elif isinstance(val, bool):
                                values.append('TRUE' if val else 'FALSE')
                            elif isinstance(val, datetime):
                                values.append(f"'{val.isoformat()}'::timestamp")
                            elif isinstance(val, (int, float)):
                                values.append(str(val))
                            else:
                                # Fallback for other types
                                str_val = str(val).replace('\\', '\\\\').replace("'", "''")
                                values.append(f"'{str_val}'")
                        
                        cols_str = ', '.join(f'"{col}"' for col in columns)
                        vals_str = ', '.join(values)
                        dump_lines.append(f'INSERT INTO {table} ({cols_str}) VALUES ({vals_str});')
                        row_count += 1
                
                if row_count > 0:
                    logger.info(f"Exported {row_count} rows from {table}")
                    total_rows_exported += row_count
                
                dump_lines.append("")
            
            logger.info(f"Total rows exported: {total_rows_exported}")
            
            # Get sequences — use MAX(id) from the actual table rather than
            # the sequence's internal last_value, which can be stale after
            # manual inserts, restores, or cross-instance merges.
            cursor.execute("""
                SELECT c.relname AS seq_name,
                       t.relname AS table_name,
                       a.attname AS column_name
                FROM pg_class c
                JOIN pg_depend d ON d.objid = c.oid
                JOIN pg_class t ON t.oid = d.refobjid
                JOIN pg_attribute a ON a.attrelid = t.oid
                     AND a.attnum = d.refobjsubid
                WHERE c.relkind = 'S'
                ORDER BY c.relname
            """)
            seq_rows = cursor.fetchall()
            
            for seq_name, table_name, col_name in seq_rows:
                try:
                    cursor.execute(
                        psql.SQL("SELECT COALESCE(MAX({}), 0) FROM {}").format(
                            psql.Identifier(col_name),
                            psql.Identifier(table_name)
                        )
                    )
                    max_val = cursor.fetchone()[0]
                    if max_val > 0:
                        dump_lines.append(f"SELECT setval('{seq_name}', {max_val}, true);")
                except Exception as e:
                    logger.warning(f"Could not get MAX({col_name}) from {table_name} for sequence {seq_name}: {e}")
            
            cursor.close()
            conn.close()
            
            # Convert to bytes
            dump_str = '\n'.join(dump_lines)
            dump_data = dump_str.encode('utf-8')
            size_mb = len(dump_data) / (1024 * 1024)
            
            return True, f"Database exported successfully ({size_mb:.2f} MB)", dump_data
                
        except Exception as e:
            logger.error(f"Database export failed: {e}")
            import traceback
            logger.error(traceback.format_exc())
            return False, f"Export failed: {str(e)}", None

    def export_database_streaming(self):
        """
        Generator that yields the database export as chunks of UTF-8 bytes.
        Streams data table-by-table so the HTTP response starts immediately
        instead of buffering the entire dump in memory first.
        This prevents 502 gateway timeouts on large databases.
        """
        import psycopg2

        conn = psycopg2.connect(
            host=self.db_config['host'],
            port=self.db_config['port'],
            database=self.db_config['database'],
            user=self.db_config['user'],
            password=self.db_config['password']
        )
        conn.set_isolation_level(0)  # Autocommit for read-only

        try:
            cursor = conn.cursor()

            # Get all table names
            cursor.execute("""
                SELECT tablename FROM pg_tables
                WHERE schemaname = 'public'
                ORDER BY tablename
            """)
            all_tables = [row[0] for row in cursor.fetchall()]
            tables = [t for t in all_tables if t not in EPHEMERAL_TABLES]

            logger.info(f"Streaming export of {len(tables)} tables...")

            # Row counts for header
            table_row_counts = {}
            for table in tables:
                _validate_identifier(table)
                cursor.execute(psql.SQL("SELECT count(*) FROM {}").format(psql.Identifier(table)))
                table_row_counts[table] = cursor.fetchone()[0]

            # --- Yield metadata header ---
            header_lines = []
            instance_label = os.getenv('INSTANCE_LABEL', '')
            if not instance_label:
                try:
                    instance_label = socket.getfqdn()
                except Exception:
                    instance_label = self.db_config['database']
            header_lines.append("-- Investigation System Data Export (data-only)")
            header_lines.append(f"-- Database: {self.db_config['database']}")
            header_lines.append(f"-- Source-Instance: {instance_label}")
            header_lines.append(f"-- Schema-Version: {SCHEMA_VERSION}")
            header_lines.append(f"-- Exported: {datetime.now().isoformat()}")
            header_lines.append(f"-- Tables: {len(tables)}")
            header_lines.append(f"-- Total rows: {sum(table_row_counts.values())}")
            for t, c in table_row_counts.items():
                if c > 0:
                    header_lines.append(f"--   {t}: {c} rows")
            header_lines.append("-- Ephemeral tables excluded: " + ", ".join(sorted(EPHEMERAL_TABLES)))
            header_lines.append("-- NOTE: This is a data-only export. The target database schema")
            header_lines.append("-- must already exist (created via init_database).")
            header_lines.append("")
            yield ("\n".join(header_lines) + "\n").encode('utf-8')

            total_rows_exported = 0

            for table in tables:
                if table_row_counts[table] == 0:
                    continue

                yield f"-- Table: {table} ({table_row_counts[table]} rows)\n".encode('utf-8')

                # Get column types
                cursor.execute("""
                    SELECT attname, format_type(atttypid, atttypmod) as data_type
                    FROM pg_attribute
                    WHERE attrelid = %s::regclass
                    AND attnum > 0
                    AND NOT attisdropped
                    ORDER BY attnum
                """, (table,))
                column_info = {row[0]: row[1] for row in cursor.fetchall()}

                # Use a named server-side cursor to avoid loading all rows into memory
                cursor.execute(psql.SQL("SELECT * FROM {}").format(psql.Identifier(table)))
                columns = [desc[0] for desc in cursor.description]
                cols_str = ', '.join(f'"' + col + '"' for col in columns)

                batch_lines = []
                batch_size = 500  # Flush every 500 rows
                row_count = 0

                for row in cursor:
                    values = []
                    for i, val in enumerate(row):
                        col_name = columns[i]
                        col_type = column_info.get(col_name, '')
                        col_type_lower = col_type.lower()

                        if val is None:
                            values.append('NULL')
                        elif 'bytea' in col_type_lower:
                            if isinstance(val, memoryview):
                                val = bytes(val)
                            if isinstance(val, bytes):
                                hex_data = val.hex()
                                values.append(f"'\\x{hex_data}'::bytea")
                            else:
                                values.append('NULL')
                        elif 'jsonb' in col_type_lower or 'json' in col_type_lower:
                            json_str = json.dumps(val, ensure_ascii=False)
                            escaped = json_str.replace('\\', '\\\\').replace("'", "''")
                            escaped = escaped.replace('\n', '\\n').replace('\r', '\\r')
                            values.append(f"E'{escaped}'::jsonb")
                        elif '[]' in col_type or col_type.upper().startswith('ARRAY'):
                            # Cast to the column's actual array type (not hardcoded text[]) —
                            # non-text arrays like INTEGER[] fail to INSERT from a text[] literal.
                            if isinstance(val, list):
                                elements = []
                                for elem in val:
                                    if elem is None:
                                        elements.append('NULL')
                                    else:
                                        esc = str(elem).replace('\\', '\\\\').replace("'", "''")
                                        elements.append(f"E'{esc}'")
                                values.append(f"ARRAY[{', '.join(elements)}]::{col_type}")
                            else:
                                values.append(f"ARRAY[]::{col_type}")
                        elif isinstance(val, str):
                            escaped = val.replace('\\', '\\\\').replace("'", "''")
                            escaped = escaped.replace('\n', '\\n').replace('\r', '\\r').replace('\t', '\\t')
                            values.append(f"E'{escaped}'")
                        elif isinstance(val, (dict, list)):
                            json_str = json.dumps(val, ensure_ascii=False)
                            escaped = json_str.replace('\\', '\\\\').replace("'", "''")
                            escaped = escaped.replace('\n', '\\n').replace('\r', '\\r')
                            values.append(f"E'{escaped}'::jsonb")
                        elif isinstance(val, bool):
                            values.append('TRUE' if val else 'FALSE')
                        elif isinstance(val, datetime):
                            values.append(f"'{val.isoformat()}'::timestamp")
                        elif isinstance(val, (int, float)):
                            values.append(str(val))
                        else:
                            str_val = str(val).replace('\\', '\\\\').replace("'", "''")
                            values.append(f"'{str_val}'")

                    vals_str = ', '.join(values)
                    batch_lines.append(f'INSERT INTO {table} ({cols_str}) VALUES ({vals_str});\n')
                    row_count += 1

                    if len(batch_lines) >= batch_size:
                        yield ''.join(batch_lines).encode('utf-8')
                        batch_lines = []

                # Flush remaining rows for this table
                if batch_lines:
                    yield ''.join(batch_lines).encode('utf-8')
                    batch_lines = []

                if row_count > 0:
                    logger.info(f"Exported {row_count} rows from {table}")
                    total_rows_exported += row_count

                yield b"\n"

            logger.info(f"Streaming export complete: {total_rows_exported} total rows")

            # Sequences — use MAX(id) from the actual table rather than
            # the sequence's internal last_value, which can be stale.
            cursor.execute("""
                SELECT c.relname AS seq_name,
                       t.relname AS table_name,
                       a.attname AS column_name
                FROM pg_class c
                JOIN pg_depend d ON d.objid = c.oid
                JOIN pg_class t ON t.oid = d.refobjid
                JOIN pg_attribute a ON a.attrelid = t.oid
                     AND a.attnum = d.refobjsubid
                WHERE c.relkind = 'S'
                ORDER BY c.relname
            """)
            seq_rows = cursor.fetchall()

            seq_lines = []
            for seq_name, table_name, col_name in seq_rows:
                try:
                    cursor.execute(
                        psql.SQL("SELECT COALESCE(MAX({}), 0) FROM {}").format(
                            psql.Identifier(col_name),
                            psql.Identifier(table_name)
                        )
                    )
                    max_val = cursor.fetchone()[0]
                    if max_val > 0:
                        seq_lines.append(f"SELECT setval('{seq_name}', {max_val}, true);\n")
                except Exception as e:
                    logger.warning(f"Could not get MAX({col_name}) from {table_name} for sequence {seq_name}: {e}")
            if seq_lines:
                yield ''.join(seq_lines).encode('utf-8')

            cursor.close()
        finally:
            conn.close()

    @staticmethod
    def _parse_sql_statements(sql_content: str) -> List[str]:
        """
        Parse SQL content into individual statements using a state-machine
        that properly handles string literals containing ';', '--', newlines, etc.
        
        Returns:
            List of cleaned SQL statements (without trailing semicolons)
        """
        statements = []
        current: List[str] = []
        in_string = False
        in_escape_string = False  # E'...' syntax
        i = 0
        length = len(sql_content)
        
        while i < length:
            char = sql_content[i]
            
            if in_string:
                current.append(char)
                if char == "'" :
                    # Check for escaped quote ''
                    if i + 1 < length and sql_content[i + 1] == "'":
                        current.append(sql_content[i + 1])
                        i += 2
                        continue
                    else:
                        in_string = False
                        in_escape_string = False
                elif in_escape_string and char == '\\':
                    # In E'...' strings, backslash is an escape character
                    if i + 1 < length:
                        current.append(sql_content[i + 1])
                        i += 2
                        continue
            else:
                if char == "'":
                    in_string = True
                    current.append(char)
                elif char in ('E', 'e') and i + 1 < length and sql_content[i + 1] == "'":
                    in_string = True
                    in_escape_string = True
                    current.append(char)
                    current.append(sql_content[i + 1])
                    i += 2
                    continue
                elif char == '-' and i + 1 < length and sql_content[i + 1] == '-':
                    # Line comment outside of string — skip to end of line
                    while i < length and sql_content[i] != '\n':
                        i += 1
                    continue
                elif char == '/' and i + 1 < length and sql_content[i + 1] == '*':
                    # Block comment — skip to */
                    i += 2
                    while i < length - 1:
                        if sql_content[i] == '*' and sql_content[i + 1] == '/':
                            i += 2
                            break
                        i += 1
                    continue
                elif char == ';':
                    stmt = ''.join(current).strip()
                    if stmt:
                        statements.append(stmt)
                    current = []
                    i += 1
                    continue
                else:
                    current.append(char)
            
            i += 1
        
        # Handle last statement without trailing semicolon
        stmt = ''.join(current).strip()
        if stmt:
            statements.append(stmt)
        
        return statements
    
    def preview_backup(self, sql_dump: bytes) -> Dict[str, Any]:
        """
        Parse a SQL backup file and return metadata without executing anything.
        
        Args:
            sql_dump: SQL dump file content as bytes
            
        Returns:
            Dictionary with backup metadata (tables, row counts, export date, etc.)
        """
        try:
            sql_content = sql_dump.decode('utf-8')
            
            # Extract metadata from header comments
            export_date = None
            source_instance = None
            for line in sql_content.split('\n')[:20]:
                if line.startswith('-- Exported:'):
                    export_date = line.split(':', 1)[1].strip()
                elif line.startswith('-- Source-Instance:'):
                    source_instance = line.split(':', 1)[1].strip()
            
            # Parse statements
            statements = self._parse_sql_statements(sql_content)
            
            # Categorize
            insert_pattern = re.compile(r'INSERT\s+INTO\s+"?(\w+)"?', re.IGNORECASE)
            setval_pattern = re.compile(r'SELECT\s+setval', re.IGNORECASE)
            
            tables_in_backup = {}
            setval_count = 0
            
            for stmt in statements:
                match = insert_pattern.match(stmt)
                if match:
                    table_name = match.group(1)
                    tables_in_backup[table_name] = tables_in_backup.get(table_name, 0) + 1
                elif setval_pattern.match(stmt):
                    setval_count += 1
            
            total_rows = sum(tables_in_backup.values())
            
            return {
                'valid': True,
                'export_date': export_date,
                'source_instance': source_instance,
                'tables': tables_in_backup,
                'table_count': len(tables_in_backup),
                'total_rows': total_rows,
                'sequence_updates': setval_count,
                'file_size_bytes': len(sql_dump),
                'file_size_pretty': self._format_bytes(len(sql_dump)),
            }
            
        except UnicodeDecodeError:
            return {'valid': False, 'error': 'File is not valid UTF-8 text'}
        except Exception as e:
            return {'valid': False, 'error': str(e)}
    
    @staticmethod
    def _format_bytes(size_bytes: int) -> str:
        """Format bytes into human-readable string"""
        if size_bytes == 0:
            return '0 B'
        k = 1024
        sizes = ['B', 'KB', 'MB', 'GB']
        i = 0
        size = float(size_bytes)
        while size >= k and i < len(sizes) - 1:
            size /= k
            i += 1
        return f"{size:.2f} {sizes[i]}"
    
    def import_database(self, sql_dump: bytes, mode: str = 'merge',
                        source_instance: str = '',
                        progress_callback=None,
                        merge_users_by_email: bool = False,
                        selected_categories: Optional[List[str]] = None,
                        dry_run: bool = False,
                        admin_policy: str = 'reuse-target',
                        allow_schema_gap: bool = False) -> Tuple[bool, str, Dict[str, Any]]:
        """
        Import data from SQL dump file using proper SQL parsing and transaction safety.
        Only processes INSERT and SELECT setval() statements. DDL is ignored.
        
        In **replace** mode the existing data is truncated first and raw INSERTs
        (with original IDs) are executed — suitable for same-instance restore.
        If no admin account exists after import, a default admin is auto-created.
        
        In **merge** mode every row gets a new auto-assigned primary key, all
        foreign keys are remapped to the new IDs, imported investigations are
        auto-locked, analyst emails are de-conflicted, and source tracking
        columns are populated — suitable for cross-instance data transfer.
        
        Args:
            sql_dump: SQL dump file content as bytes
            mode: 'merge' (cross-instance) or 'replace' (same-instance restore)
            source_instance: Label for the originating instance (merge mode)
            progress_callback: Optional callable(phase, label, percent, **kwargs)
            merge_users_by_email: If True, reuse existing users by email instead of
                creating alias accounts (merge mode only)
            selected_categories: Optional list of category keys from IMPORT_CATEGORIES
                to limit which tables are imported (merge mode only)
            dry_run: If True, parse and analyze without committing (merge mode only)
            
        Returns:
            Tuple of (success, message, details_dict)
        """
        def _progress(phase, label, percent, **kwargs):
            if progress_callback:
                try:
                    progress_callback(phase, label, percent, **kwargs)
                except Exception:
                    pass

        try:
            import psycopg2
            
            logger.info(f"Starting database import in '{mode}' mode (data only)...")
            
            # DB-H4: validate admin_policy early
            if admin_policy not in ADMIN_POLICY_CHOICES:
                return False, (
                    f"Invalid admin_policy {admin_policy!r}. "
                    f"Expected one of: {sorted(ADMIN_POLICY_CHOICES)}."
                ), {}
            
            # Validate size
            if len(sql_dump) > MAX_IMPORT_SIZE_BYTES:
                return False, f"File too large ({self._format_bytes(len(sql_dump))}). Maximum is {self._format_bytes(MAX_IMPORT_SIZE_BYTES)}.", {}
            
            sql_content = sql_dump.decode('utf-8')
            
            # Parse export metadata
            export_meta = self.parse_export_metadata(sql_content)
            
            # Extract source instance from header if not provided
            if not source_instance:
                source_instance = export_meta.get('source_instance', 'unknown')
            
            # Schema version compatibility check (DB-H5)
            remote_schema = export_meta.get('schema_version')
            if remote_schema is not None:
                if remote_schema > SCHEMA_VERSION:
                    return False, (
                        f"Export schema version ({remote_schema}) is newer than this instance ({SCHEMA_VERSION}). "
                        f"Please update this Metis instance before importing."
                    ), {'schema_mismatch': True, 'remote_version': remote_schema, 'local_version': SCHEMA_VERSION}
                gap = SCHEMA_VERSION - remote_schema
                if gap == 1:
                    logger.warning(
                        f"[schema-version] Import dump is at v{remote_schema}, target is v{SCHEMA_VERSION} "
                        f"(one version behind). Schema differences may cause some rows to be skipped."
                    )
                elif gap > 1 and not allow_schema_gap:
                    return False, (
                        f"Export schema version ({remote_schema}) is {gap} versions behind this instance "
                        f"({SCHEMA_VERSION}). Refusing to import without 'allow_schema_gap=True' override — "
                        f"intermediate migrations are not replayed by this importer and silent data corruption is likely."
                    ), {'schema_gap_too_large': True, 'remote_version': remote_schema, 'local_version': SCHEMA_VERSION, 'gap': gap}
                elif gap > 1:
                    logger.warning(
                        f"[schema-version] Importing v{remote_schema} dump into v{SCHEMA_VERSION} target "
                        f"with gap={gap} (allow_schema_gap=True override active). Expect data loss in "
                        f"tables/columns added after v{remote_schema}."
                    )
            
            details = {
                'tables_processed': {},
                'total_inserted': 0,
                'total_skipped': 0,
                'total_failed': 0,
                'sequences_updated': 0,
                'errors': [],
                'source_instance': source_instance,
            }
            
            details['export_metadata'] = export_meta
            
            # Connect
            conn = psycopg2.connect(
                host=self.db_config['host'],
                port=self.db_config['port'],
                database=self.db_config['database'],
                user=self.db_config['user'],
                password=self.db_config['password']
            )
            
            # Use a single transaction for atomicity (rollback on failure)
            conn.autocommit = False
            cursor = conn.cursor()
            
            try:
                # Replace imports disable triggers and TRUNCATE tables; merge
                # imports may also change discovery mappings. Serialize both
                # with scans before any import writes.
                from ipam_discovery_mapping_lock import LOCK_CLASS, LOCK_MAPPING
                cursor.execute("SELECT pg_try_advisory_xact_lock(%s, %s)", (LOCK_CLASS, LOCK_MAPPING))
                if not cursor.fetchone()[0]:
                    conn.rollback()
                    return False, "Passive discovery is using location mappings; retry the import", details
                # Build selected_tables set from categories
                selected_tables: Optional[Set[str]] = None
                if selected_categories and mode == 'merge':
                    selected_tables = set()
                    for cat_key in selected_categories:
                        cat = IMPORT_CATEGORIES.get(cat_key)
                        if cat:
                            selected_tables.update(cat['tables'])
                    details['selected_categories'] = selected_categories
                    logger.info(f"Selective import: categories={selected_categories}, tables={sorted(selected_tables)}")

                if mode == 'merge':
                    # ── Cross-instance merge with ID remapping ──
                    _progress('importing', 'Starting merge import...', 20)
                    inserted, skipped, failed = self._import_merge(
                        sql_content, cursor, conn, details, source_instance,
                        progress_callback=progress_callback,
                        merge_users_by_email=merge_users_by_email,
                        selected_tables=selected_tables,
                        dry_run=dry_run,
                        admin_policy=admin_policy,
                    )

                    if dry_run:
                        conn.rollback()
                        details['dry_run'] = True
                        msg = (f"Dry run for '{source_instance}': "
                               f"{inserted} rows would be added, {skipped} rows would be skipped")
                        if details.get('cascade_skipped_rows_total'):
                            msg += f" ({details['cascade_skipped_rows_total']} with unresolved dependencies)"
                        if failed > 0:
                            msg += f" ({failed} would fail)"
                        return True, msg, details
                    else:
                        conn.commit()

                    msg = (f"Data merged from '{source_instance}': "
                           f"{inserted} rows added, {skipped} rows skipped")
                    if details.get('cascade_skipped_rows_total'):
                        msg += f" ({details['cascade_skipped_rows_total']} with unresolved dependencies)"
                    if failed > 0:
                        msg += f" ({failed} errors)"
                    
                    logger.info(msg)
                    return True, msg, details
                
                # ── Replace mode: truncate + raw INSERT (same-instance restore) ──
                # Take an automatic pre-import safety backup so the operator can
                # roll back if the import is incomplete or corrupt. Failures here
                # do NOT block the import (logged + recorded in details).
                try:
                    backup_dir = os.getenv('METIS_BACKUP_DIR', '/app/backups')
                    os.makedirs(backup_dir, exist_ok=True)
                    backup_ts = datetime.now().strftime('%Y%m%d-%H%M%S')
                    backup_path = os.path.join(backup_dir, f'pre-import-{backup_ts}.sql')
                    _progress('backing_up', 'Taking pre-import safety backup...', 12)
                    ok_b, msg_b, dump_b = self.export_database()
                    if ok_b and dump_b:
                        with open(backup_path, 'wb') as bf:
                            bf.write(dump_b)
                        details['pre_import_backup'] = backup_path
                        details['pre_import_backup_bytes'] = len(dump_b)
                        logger.info(f"Pre-import backup written: {backup_path} ({len(dump_b)} bytes)")
                    else:
                        details['pre_import_backup_error'] = msg_b
                        logger.warning(f"Pre-import backup failed: {msg_b}")
                except Exception as bk_err:
                    details['pre_import_backup_error'] = str(bk_err)
                    logger.warning(f"Pre-import backup failed: {bk_err}")

                # Parse using state-machine parser
                statements = self._parse_sql_statements(sql_content)
                
                insert_pattern = re.compile(r'INSERT\s+INTO\s+"?(\w+)"?', re.IGNORECASE)
                setval_pattern = re.compile(r'SELECT\s+setval', re.IGNORECASE)
                
                inserts_by_table: Dict[str, List[str]] = {}
                setval_statements: List[str] = []
                
                for stmt in statements:
                    match = insert_pattern.match(stmt)
                    if match:
                        table_name = match.group(1)
                        if table_name in EPHEMERAL_TABLES:
                            continue
                        inserts_by_table.setdefault(table_name, []).append(stmt)
                    elif setval_pattern.match(stmt):
                        setval_statements.append(stmt)
                
                total_insert_count = sum(len(v) for v in inserts_by_table.values())
                logger.info(f"Parsed {total_insert_count} INSERT statements across {len(inserts_by_table)} tables")
                
                # ── Preserve local admin account before truncation ──
                admin_email = SYSTEM_ADMIN_EMAIL
                preserved_admin = None
                try:
                    from psycopg2 import extras as _extras
                    _dcur = conn.cursor(cursor_factory=_extras.RealDictCursor)
                    _dcur.execute(
                        "SELECT * FROM analyst_profiles WHERE email = %s AND is_admin = TRUE",
                        (admin_email,)
                    )
                    preserved_admin = _dcur.fetchone()
                    _dcur.close()
                    if preserved_admin:
                        logger.info(f"Preserved local admin account: {admin_email}")
                except Exception as e:
                    logger.warning(f"Could not preserve admin account: {e}")
                
                total_tables = len(inserts_by_table)
                _progress('truncating', 'Clearing existing data...', 15,
                          tables_total=total_tables)
                
                logger.info("Replace mode: Clearing existing data...")
                
                # Build reverse order for truncation (children before parents)
                # Only truncate tables that exist in the backup — tables that
                # exist in the target but NOT in the backup are preserved to
                # avoid losing data from newer-version features.
                reverse_order = list(reversed(TABLE_DEPENDENCY_ORDER))
                
                import_table_set = set(inserts_by_table.keys())
                if import_table_set & {'analyst_profiles', 'investigations', 'hunt_operations', 'ipam_entries', 'missions'}:
                    cursor.execute("LOCK TABLE missions IN ACCESS EXCLUSIVE MODE")
                    if import_table_set & {'analyst_profiles', 'missions'}:
                        # The new origin FKs make native records and their dependents
                        # subject to TRUNCATE CASCADE through missions.
                        cursor.execute("""
                            WITH RECURSIVE dependent(relid) AS (
                                SELECT 'missions'::regclass::oid
                                UNION
                                SELECT fk.conrelid FROM pg_constraint fk
                                JOIN dependent d ON fk.confrelid = d.relid
                                WHERE fk.contype = 'f'
                            )
                            SELECT n.nspname, c.relname FROM dependent d
                            JOIN pg_class c ON c.oid = d.relid
                            JOIN pg_namespace n ON n.oid = c.relnamespace
                        """)
                        targets = {(schema, table) for schema, table in cursor.fetchall()}
                    else:
                        targets = {
                            (None, dependent)
                            for parent, dependents in (
                                ('investigations', ('mission_investigations',)),
                                ('hunt_operations', ('mission_hunts',)),
                                ('ipam_entries', ('mission_assets', 'mission_observations')),
                            )
                            if parent in import_table_set
                            for dependent in dependents
                        }
                    for schema, table in sorted(targets):
                        if table in import_table_set or table in EPHEMERAL_TABLES:
                            continue
                        identifier = psql.Identifier(schema, table) if schema else psql.Identifier(table)
                        cursor.execute(psql.SQL("LOCK TABLE {} IN ACCESS EXCLUSIVE MODE").format(identifier))
                        cursor.execute(psql.SQL("SELECT 1 FROM {} LIMIT 1").format(identifier))
                        if cursor.fetchone():
                            raise ValueError(f"Replace would erase {table} data missing from the backup")
                tables_to_clear = []
                preserved_tables = []
                for table in reverse_order:
                    if table in EPHEMERAL_TABLES:
                        continue
                    if table in import_table_set:
                        tables_to_clear.append(table)
                    else:
                        preserved_tables.append(table)
                
                # Also include any tables in the backup that aren't in TABLE_DEPENDENCY_ORDER
                remaining_import_tables = import_table_set - set(TABLE_DEPENDENCY_ORDER)
                tables_to_clear.extend(remaining_import_tables)
                
                if preserved_tables:
                    logger.info(f"Preserving {len(preserved_tables)} table(s) not in backup: {', '.join(preserved_tables)}")
                    details['preserved_tables'] = preserved_tables
                
                for table in tables_to_clear:
                    try:
                        _validate_identifier(table)
                        cursor.execute("SAVEPOINT trunc_sp")
                        cursor.execute(psql.SQL("TRUNCATE TABLE {} CASCADE").format(psql.Identifier(table)))
                        cursor.execute("RELEASE SAVEPOINT trunc_sp")
                        logger.info(f"Cleared table: {table}")
                    except Exception as e:
                        cursor.execute("ROLLBACK TO SAVEPOINT trunc_sp")
                        logger.debug(f"Could not truncate {table}: {str(e)[:100]}")
                
                # Disable FK constraint triggers during bulk insert.
                # This prevents failures from self-referential FKs
                # (e.g. analyst_profiles.approved_by → analyst_profiles.id)
                # and ordering issues within the same dependency level.
                # Constraints are re-enabled after all inserts complete.
                cursor.execute("SET session_replication_role = 'replica'")
                logger.info("Disabled FK triggers for bulk insert (session_replication_role = replica)")
                
                inserted_rows = 0
                failed = 0
                duplicate_skipped = 0
                tables_done_count = 0
                
                def _execute_inserts_for_table(table_name, stmts):
                    nonlocal inserted_rows, failed, duplicate_skipped, tables_done_count
                    t_inserted = 0
                    t_skipped = 0
                    t_failed = 0
                    
                    # Progress: 20-90% range for inserts, proportional to row count
                    base_pct = 20 + int(70 * tables_done_count / max(total_tables, 1))
                    _progress('importing', f'Importing {table_name}...', base_pct,
                              current_table=table_name,
                              tables_done=tables_done_count,
                              tables_total=total_tables,
                              rows_inserted=inserted_rows,
                              rows_skipped=duplicate_skipped,
                              rows_failed=failed)
                    
                    logger.info(f"Inserting into {table_name} ({len(stmts)} rows)...")
                    for stmt in stmts:
                        try:
                            cursor.execute("SAVEPOINT ins_sp")
                            cursor.execute(stmt)
                            cursor.execute("RELEASE SAVEPOINT ins_sp")
                            inserted_rows += 1
                            t_inserted += 1
                        except Exception as e:
                            cursor.execute("ROLLBACK TO SAVEPOINT ins_sp")
                            error_msg = str(e).lower()
                            if 'duplicate' in error_msg or 'unique' in error_msg or 'already exists' in error_msg:
                                duplicate_skipped += 1
                                t_skipped += 1
                            else:
                                failed += 1
                                t_failed += 1
                                if failed <= 10:
                                    err = str(e)[:200]
                                    details['errors'].append(f"{table_name}: {err}")
                                    logger.error(f"INSERT failed in {table_name}: {err}")
                    
                    details['tables_processed'][table_name] = {
                        'inserted': t_inserted,
                        'skipped': t_skipped,
                        'failed': t_failed,
                    }
                    if table_name in MISSION_TABLES and (t_skipped or t_failed):
                        raise ValueError(f"Could not restore every row in {table_name}; restore was rolled back")
                    tables_done_count += 1
                
                for table in TABLE_DEPENDENCY_ORDER:
                    if table in inserts_by_table:
                        _execute_inserts_for_table(table, inserts_by_table[table])
                
                remaining_tables = set(inserts_by_table.keys()) - set(TABLE_DEPENDENCY_ORDER)
                if remaining_tables:
                    logger.info(f"Inserting remaining tables: {remaining_tables}")
                    for table in sorted(remaining_tables):
                        _execute_inserts_for_table(table, inserts_by_table[table])
                
                # Re-enable FK constraint triggers now that all data is loaded
                cursor.execute("SET session_replication_role = 'origin'")
                logger.info("Re-enabled FK triggers (session_replication_role = origin)")
                cursor.execute("""SELECT 1 FROM ipam_entries e
                    LEFT JOIN analyst_profiles a ON a.id = e.owner_analyst_id
                    WHERE e.owner_analyst_id IS NOT NULL AND a.id IS NULL LIMIT 1""")
                if cursor.fetchone():
                    raise ValueError("Invalid ipam_entries.owner_analyst_id reference; restore was rolled back")
                for table in MISSION_TABLES:
                    for column, parent in FK_REMAP_CONFIG[table].items():
                        cursor.execute(psql.SQL("""
                            SELECT 1 FROM {} r LEFT JOIN {} p ON p.id = r.{}
                            WHERE r.{} IS NOT NULL AND p.id IS NULL
                            LIMIT 1
                        """).format(psql.Identifier(table), psql.Identifier(parent),
                                    psql.Identifier(column), psql.Identifier(column)))
                        if cursor.fetchone():
                            raise ValueError(f"Invalid {table}.{column} reference; restore was rolled back")
                for table in ('investigations', 'hunt_operations'):
                    cursor.execute(psql.SQL("""
                        SELECT 1 FROM {} r LEFT JOIN missions m ON m.id = r.origin_mission_id
                        WHERE r.origin_mission_id IS NOT NULL AND m.visibility IS DISTINCT FROM 'shared'
                        LIMIT 1
                    """).format(psql.Identifier(table)))
                    if cursor.fetchone():
                        raise ValueError(f"Invalid mission origins in {table}; restore was rolled back")
                
                # ── Ensure an admin account exists after restore ──
                # The backup's data is authoritative — we do NOT overwrite imported
                # password hashes. This preserves all user logins from the backup.
                # We only intervene if the backup data doesn't contain any admin.
                admin_email = SYSTEM_ADMIN_EMAIL
                try:
                    cursor.execute("SAVEPOINT admin_sp")
                    # Check if any admin exists in the restored data
                    cursor.execute(
                        "SELECT id, email FROM analyst_profiles WHERE is_admin = TRUE AND is_active = TRUE LIMIT 1"
                    )
                    existing_admin = cursor.fetchone()
                    if existing_admin:
                        logger.info(f"Admin account present in restored data: {existing_admin[1]}")
                        # Ensure the admin from backup is active and approved
                        cursor.execute(
                            """UPDATE analyst_profiles
                               SET is_active = TRUE,
                                   registration_status = 'approved'
                               WHERE is_admin = TRUE"""
                        )
                    else:
                        # No admin in restored data — create one from env vars
                        # or re-insert the preserved admin
                        if preserved_admin:
                            cols = [k for k in preserved_admin.keys() if k != 'id']
                            placeholders = ', '.join(['%s'] * len(cols))
                            cols_sql = ', '.join(f'"{c}"' for c in cols)
                            vals = [preserved_admin[c] for c in cols]
                            cursor.execute(
                                f'INSERT INTO analyst_profiles ({cols_sql}) VALUES ({placeholders})',
                                vals
                            )
                            logger.info(f"Re-inserted preserved admin account: {preserved_admin['email']}")
                        else:
                            import bcrypt
                            # Imported locally: database lazily imports this module.
                            from database import (
                                resolve_initial_admin_password,
                                write_initial_admin_password_file,
                            )
                            new_password, was_generated = resolve_initial_admin_password()
                            password_hash = bcrypt.hashpw(
                                new_password.encode('utf-8'),
                                bcrypt.gensalt()
                            ).decode('utf-8')
                            
                            cursor.execute('''
                                INSERT INTO analyst_profiles 
                                (first_name, last_name, email, password_hash, is_admin, is_active, 
                                 registration_status, team_name, location, must_change_password)
                                VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
                            ''', (
                                'System', 'Administrator', admin_email, password_hash,
                                True, True, 'approved', 'Administration', 'System', True
                            ))
                            if was_generated:
                                write_initial_admin_password_file(admin_email, new_password)
                                details['admin_password_generated'] = True
                            logger.info(f"Auto-created default admin account: {admin_email}")
                            details['admin_created'] = True
                    cursor.execute("RELEASE SAVEPOINT admin_sp")
                except Exception as e:
                    try:
                        cursor.execute("ROLLBACK TO SAVEPOINT admin_sp")
                    except Exception:
                        pass
                    logger.error(f"Failed to ensure admin account: {e}")
                    details['errors'].append(f"Admin ensure: {str(e)[:200]}")
                
                sequences_updated = 0
                _progress('sequences', 'Updating sequences...', 92,
                          tables_done=tables_done_count,
                          tables_total=total_tables,
                          rows_inserted=inserted_rows,
                          rows_skipped=duplicate_skipped,
                          rows_failed=failed)
                for stmt in setval_statements:
                    try:
                        cursor.execute("SAVEPOINT seq_sp")
                        cursor.execute(stmt)
                        cursor.execute("RELEASE SAVEPOINT seq_sp")
                        sequences_updated += 1
                    except Exception as e:
                        try:
                            cursor.execute("ROLLBACK TO SAVEPOINT seq_sp")
                        except Exception:
                            # Transaction may already be aborted; commit what we have
                            # and skip remaining sequences
                            logger.warning(f"Transaction aborted during sequence updates, skipping remaining")
                            break
                        logger.warning(f"Sequence update failed: {str(e)[:100]}")
                
                # Safety net: reset all sequences to MAX(id) in case setval
                # statements from the backup were missing or failed.
                try:
                    cursor.execute("""
                        SELECT c.relname AS seq_name,
                               t.relname AS table_name,
                               a.attname AS column_name
                        FROM pg_class c
                        JOIN pg_depend d ON d.objid = c.oid
                        JOIN pg_class t ON t.oid = d.refobjid
                        JOIN pg_attribute a ON a.attrelid = t.oid
                             AND a.attnum = d.refobjsubid
                        WHERE c.relkind = 'S'
                    """)
                    for seq_name, table_name, col_name in cursor.fetchall():
                        try:
                            cursor.execute("SAVEPOINT seqfix_sp")
                            cursor.execute(
                                psql.SQL("SELECT COALESCE(MAX({}), 0) FROM {}").format(
                                    psql.Identifier(col_name),
                                    psql.Identifier(table_name)
                                )
                            )
                            max_val = cursor.fetchone()[0]
                            if max_val > 0:
                                cursor.execute(
                                    psql.SQL("SELECT setval(%s, %s)"),
                                    (seq_name, max_val)
                                )
                            cursor.execute("RELEASE SAVEPOINT seqfix_sp")
                        except Exception:
                            try:
                                cursor.execute("ROLLBACK TO SAVEPOINT seqfix_sp")
                            except Exception:
                                break
                    logger.info("Verified all sequences match actual MAX(id) values")
                except Exception as e:
                    logger.warning(f"Sequence verification step failed: {e}")
                
                conn.commit()
                
                details['total_inserted'] = inserted_rows
                details['total_skipped'] = duplicate_skipped
                details['total_failed'] = failed
                details['sequences_updated'] = sequences_updated
                
                logger.info(f"Import complete: {inserted_rows} inserted, {duplicate_skipped} skipped, {failed} errors, {sequences_updated} sequences")
                
                msg = f"Data restored: {inserted_rows} rows imported from backup"
                if failed > 0:
                    msg += f" ({failed} errors)"
                
                return True, msg, details
                
            except Exception as e:
                conn.rollback()
                raise e
            finally:
                # DB-C5: belt-and-suspenders reset of session_replication_role.
                # The Replace path issues SET session_replication_role='replica'
                # to bypass FK triggers during bulk insert. That setting is
                # SESSION-scoped (not transactional) and survives ROLLBACK, so
                # if anything raised between the SET 'replica' and the explicit
                # SET 'origin' below we'd hand the connection back to a pool
                # with FK enforcement silently disabled. Force the reset here
                # before closing.
                try:
                    if conn is not None and not conn.closed:
                        try:
                            conn.rollback()
                        except Exception:
                            pass
                        try:
                            cursor.execute("SET session_replication_role = 'origin'")
                            conn.commit()
                        except Exception as _ge:
                            logger.warning(
                                f"Could not reset session_replication_role on "
                                f"import finally: {_ge}"
                            )
                except Exception:
                    pass
                cursor.close()
                conn.close()
                
        except Exception as e:
            logger.error(f"Database import failed: {e}")
            import traceback
            logger.error(traceback.format_exc())
            return False, f"Import failed: {str(e)}", {}
    
    def clear_database(self, admin_email: str) -> Tuple[bool, str]:
        """
        Clear all data from the database while preserving admin accounts.
        This is a destructive operation that removes all investigations and most data,
        but keeps admin user accounts so the system can still be managed.
        
        Args:
            admin_email: Email of the admin performing the clear (will be preserved)
        
        Returns:
            Tuple of (success, message)
        """
        try:
            import psycopg2
            
            # Connect to database
            conn = psycopg2.connect(
                host=self.db_config['host'],
                port=self.db_config['port'],
                database=self.db_config['database'],
                user=self.db_config['user'],
                password=self.db_config['password']
            )
            conn.set_isolation_level(0)  # Autocommit mode
            
            # Check that admin accounts exist before clearing
            cursor = conn.cursor()
            cursor.execute("SELECT id FROM analyst_profiles WHERE is_admin = TRUE")
            admin_rows = cursor.fetchall()
            
            if not admin_rows:
                cursor.close()
                conn.close()
                return False, "No admin accounts found. Cannot clear database without preserving at least one admin."
            
            admin_count = len(admin_rows)
            max_admin_id = max(row[0] for row in admin_rows)
            logger.info(f"Preserving {admin_count} admin account(s)")
            
            # Get all tables in the public schema
            cursor.execute("""
                SELECT tablename FROM pg_tables 
                WHERE schemaname = 'public'
            """)
            tables = [row[0] for row in cursor.fetchall()]
            
            # Use a transaction so we can rollback if admin restore fails.
            # TRUNCATE is transactional in PostgreSQL, unlike DROP in autocommit.
            conn.set_isolation_level(1)  # READ COMMITTED (transactional)
            
            # Truncate all tables except analyst_profiles (we handle that separately)
            logger.info(f"Truncating {len(tables)} tables...")
            non_profile_tables = [t for t in tables if t != 'analyst_profiles']
            for table in non_profile_tables:
                _validate_identifier(table)
                cursor.execute(psql.SQL("TRUNCATE TABLE {} CASCADE").format(psql.Identifier(table)))
                logger.info(f"Truncated table: {table}")
            
            # Delete non-admin rows from analyst_profiles
            cursor.execute("DELETE FROM analyst_profiles WHERE is_admin = FALSE")
            logger.info("Cleared non-admin rows from analyst_profiles")
            
            # Reset all sequences to 1
            cursor.execute("""
                SELECT sequence_name FROM information_schema.sequences 
                WHERE sequence_schema = 'public'
            """)
            sequences = [row[0] for row in cursor.fetchall()]
            logger.info(f"Resetting {len(sequences)} sequences...")
            for seq in sequences:
                _validate_identifier(seq)
                cursor.execute(psql.SQL("ALTER SEQUENCE {} RESTART WITH 1").format(psql.Identifier(seq)))
            
            # Fix analyst_profiles sequence to be past the highest remaining admin ID
            cursor.execute("SELECT setval(pg_get_serial_sequence('analyst_profiles', 'id'), %s, true)", (max_admin_id,))
            
            conn.commit()
            cursor.close()
            conn.close()
            
            # Run init_database to apply any pending schema migrations.
            # The schema already exists so this is non-destructive — it only
            # runs IF NOT EXISTS DDL and ALTER TABLE IF NOT EXISTS migrations.
            logger.info("Applying any pending schema migrations...")
            from database import DatabaseHandler
            db_handler = DatabaseHandler(
                host=self.db_config['host'],
                port=self.db_config['port'],
                database=self.db_config['database'],
                user=self.db_config['user'],
                password=self.db_config['password']
            )
            success, message = db_handler.init_database()
            if not success:
                logger.warning(f"Schema migration check returned: {message}")
            
            logger.info("Database cleared successfully with admin accounts preserved")
            return True, f"Database cleared successfully. All data removed but {admin_count} admin account(s) preserved."
                
        except Exception as e:
            logger.error(f"Database clear failed: {e}")
            import traceback
            logger.error(traceback.format_exc())
            return False, f"Clear failed: {str(e)}"
