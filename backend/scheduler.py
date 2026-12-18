"""
T3.12 — Background scheduler for periodic maintenance jobs.

Wires APScheduler's AsyncIOScheduler into the FastAPI lifespan so we can run:

  * Daily MITRE ATT&CK STIX bundle refresh (best-effort; skipped airgapped).
  * 5-minute health probe over every enabled external data source.

Jobs are intentionally defensive: failures only log warnings — never crash the
scheduler thread or the API process. The scheduler is a singleton per process;
``start_scheduler()`` is idempotent.
"""

from __future__ import annotations

import asyncio
import logging
from datetime import datetime, timezone
from typing import Optional

from apscheduler.schedulers.asyncio import AsyncIOScheduler
from apscheduler.triggers.interval import IntervalTrigger

logger = logging.getLogger(__name__)

_scheduler: Optional[AsyncIOScheduler] = None

# Domains we refresh on the daily MITRE job.
_MITRE_DOMAINS = ("enterprise-attack", "ics-attack", "mobile-attack")


async def _job_refresh_mitre(db) -> None:
    """Re-download all MITRE STIX bundles and upsert into the DB."""
    try:
        from mitre_attack import download_stix_bundle, parse_stix_bundle
    except Exception as imp_err:
        logger.warning(f"[scheduler] MITRE refresh skipped — import failed: {imp_err}")
        return

    for domain in _MITRE_DOMAINS:
        try:
            logger.info(f"[scheduler] Refreshing MITRE domain: {domain}")
            bundle, version = download_stix_bundle(domain)
            parsed = parse_stix_bundle(bundle, domain)
            counts = db.mitre_sync_domain(parsed, domain, version, synced_by=None)
            logger.info(f"[scheduler] MITRE {domain} refreshed v{version}: {counts}")
        except Exception as e:
            # Airgapped environments will hit this every day — keep it warning,
            # not error, so it doesn't pollute alerting dashboards.
            logger.warning(f"[scheduler] MITRE refresh failed for {domain}: {e}")


async def _job_probe_data_sources(ds_manager) -> None:
    """Run test_connection() against every loaded data source and log results."""
    try:
        sources = ds_manager.sources
    except Exception as e:
        logger.warning(f"[scheduler] data-source probe skipped — manager unavailable: {e}")
        return

    if not sources:
        return

    for source_id, src in sources.items():
        name = getattr(src, "name", f"source#{source_id}")
        try:
            result = await src.test_connection()
            ok = bool(result.get("ok", result.get("success", False))) if isinstance(result, dict) else False
            if ok:
                logger.debug(f"[scheduler] data-source healthy: {name}")
            else:
                msg = (result or {}).get("message") or (result or {}).get("error") or "unknown"
                logger.warning(f"[scheduler] data-source unhealthy ({name}): {msg}")
        except Exception as e:
            logger.warning(f"[scheduler] data-source probe error ({name}): {e}")


async def _job_coordinated_data_source_health(db, ds_manager) -> None:
    from integration_health_schedule import run_coordinated_probe_job
    try:
        outcome = await run_coordinated_probe_job(db, ds_manager, _job_probe_data_sources)
        if outcome["status"] == "recovery_required":
            logger.error("[scheduler] integration health requires offline recovery; selected checks skipped")
    except Exception as exc:
        logger.error("[scheduler] coordinated data-source probe failed (%s); checks skipped",
                     type(exc).__name__)


async def _job_run_due_passive_discovery(db, ds_manager) -> None:
    """Poll the DB-backed opt-in schedule; log failures without hiding them."""
    from ipam_passive_schedule_worker import run_due_passive_discovery
    try:
        outcome = await run_due_passive_discovery(db, ds_manager)
        if outcome and outcome["status"] != "completed":
            logger.warning("[scheduler] passive discovery job %s: %s", outcome["id"], outcome["status"])
    except Exception:
        logger.exception("[scheduler] passive discovery job failed")
        raise


async def _job_run_due_active_scans(db, ipam_advanced_service) -> None:
    """Dispatch any active-scan profiles whose schedule has come due."""
    try:
        due_profiles = db.get_due_scan_profiles()
    except Exception as e:
        logger.warning(f"[scheduler] active-scan due-check failed: {e}")
        return

    for profile in due_profiles:
        profile_id = profile.get("id")
        try:
            # Advance next_run_at first so a slow/failed run can't cause a tight retry loop.
            ipam_advanced_service.schedule_next_run(profile)
            job_id = ipam_advanced_service.start_scan_job(profile_id=profile_id, trigger_type="scheduled")
            if not job_id:
                continue
            db.update_scan_job(job_id, status="queued", summary_json={"targets": 0, "methods": [], "profile_id": profile_id})
            await asyncio.to_thread(ipam_advanced_service.execute_scan_job, job_id, profile_id, "scheduled")
            logger.info(f"[scheduler] scheduled active scan ran (profile={profile_id}, job={job_id})")
        except Exception as e:
            logger.warning(f"[scheduler] scheduled active scan failed (profile={profile_id}): {e}")


async def _job_monitor_managed_devices(db, ipam_advanced_service) -> None:
    """Check enabled managed devices and pull configurations when due."""
    try:
        import device_connectors
        devices = db.list_managed_devices_for_monitoring()
    except Exception as e:
        logger.warning(f"[scheduler] managed-device monitor skipped: {e}")
        return

    for device in devices:
        device_id = device.get("id")
        if not device_id or not db.claim_managed_device_monitor(device_id, 5):
            continue
        try:
            credential = db.resolve_managed_device_credential(device)
            spec = device_connectors.PLATFORM_COMMANDS.get(device.get("platform"), {})
            port = device.get("port") or spec.get("port", 22)
            reachability = await asyncio.to_thread(
                device_connectors.test_connectivity,
                device["host"], port, 6.0,
            )
            if not reachability.get("reachable"):
                db.record_managed_device_connection_check(
                    device_id, "unreachable", reachability.get("error"),
                )
                continue
            auth = await asyncio.to_thread(
                device_connectors.test_authenticated_connection,
                device["platform"], device["host"], port, credential,
                bool(device.get("verify_tls")), 10.0,
            )
            if not auth.get("authenticated"):
                db.record_managed_device_connection_check(
                    device_id, "authentication_failed", auth.get("error"),
                )
                continue
            db.record_managed_device_connection_check(device_id, "healthy")

            last_pull = device.get("last_pull_at")
            interval = max(5, int(device.get("pull_interval_minutes") or 60))
            due = not last_pull or (datetime.now(timezone.utc) - _as_utc(last_pull)).total_seconds() >= interval * 60
            if due and ipam_advanced_service is not None:
                result = await asyncio.to_thread(
                    ipam_advanced_service.pull_managed_device,
                    device_id, "scheduler",
                )
                if not result.get("success"):
                    logger.warning(f"[scheduler] managed-device pull failed ({device_id}): {result.get('error')}")
        except Exception as e:
            db.record_managed_device_connection_check(device_id, "monitor_error", str(e))
            logger.warning(f"[scheduler] managed-device monitor error ({device_id}): {e}")


def _as_utc(value):
    from datetime import timezone
    return value.replace(tzinfo=timezone.utc) if value.tzinfo is None else value.astimezone(timezone.utc)


async def _job_generate_scheduled_digest(db) -> None:
    """B4: if an admin has enabled the recurring executive-summary digest and it's
    due (per the configured daily/weekly frequency), generate and store one.
    """
    from datetime import timedelta, timezone

    try:
        enabled = db.get_platform_setting("ai_digest_schedule_enabled", "false") == "true"
        if not enabled:
            return
        frequency = db.get_platform_setting("ai_digest_schedule_frequency", "daily")
        days_window = int(db.get_platform_setting("ai_digest_schedule_days", "1") or "1")
        interval = timedelta(days=7) if frequency == "weekly" else timedelta(days=1)

        history = db.get_executive_summary_history(limit=1)
        if history:
            last_at = history[0].get("created_at")
            if last_at:
                last_at = _as_utc(last_at) if hasattr(last_at, "tzinfo") else None
                if last_at and (datetime.now(timezone.utc) - last_at) < interval:
                    return
    except Exception as e:
        logger.warning(f"[scheduler] AI digest schedule check failed: {e}")
        return

    try:
        import main as app_main
    except Exception as e:
        logger.warning(f"[scheduler] AI digest skipped — main import failed: {e}")
        return

    try:
        await app_main._run_scheduled_executive_summary_digest(db, days_window)
        logger.info(f"[scheduler] AI executive summary digest generated ({days_window}d)")
    except Exception as e:
        logger.warning(f"[scheduler] AI digest generation failed: {e}")


def start_scheduler(db, ds_manager, ipam_advanced_service=None) -> Optional[AsyncIOScheduler]:
    """
    Idempotent. Starts the singleton AsyncIOScheduler and registers maintenance
    jobs. Returns the scheduler (or None if startup failed).
    """
    global _scheduler
    if _scheduler is not None and _scheduler.running:
        return _scheduler

    try:
        sched = AsyncIOScheduler(timezone="UTC")

        # Daily MITRE refresh — first run after 1 hour so a freshly-restarted
        # container doesn't immediately hammer GitHub during boot.
        sched.add_job(
            _job_refresh_mitre,
            trigger=IntervalTrigger(hours=24),
            args=[db],
            id="mitre_refresh",
            replace_existing=True,
            misfire_grace_time=3600,
            coalesce=True,
            max_instances=1,
        )

        # 5-minute external data source health probe.
        sched.add_job(
            _job_coordinated_data_source_health,
            trigger=IntervalTrigger(minutes=5),
            args=[db, ds_manager],
            id="data_source_health",
            replace_existing=True,
            misfire_grace_time=120,
            coalesce=True,
            max_instances=1,
        )

        # B4: hourly check for a due admin-configured executive-summary digest.
        sched.add_job(
            _job_generate_scheduled_digest,
            trigger=IntervalTrigger(minutes=60),
            args=[db],
            id="ai_digest_schedule",
            replace_existing=True,
            misfire_grace_time=1800,
            coalesce=True,
            max_instances=1,
        )

        # Every worker polls; a dedicated PostgreSQL advisory lock elects one.
        # With no enabled schedule this job only checks state and does no discovery.
        sched.add_job(
            _job_run_due_passive_discovery,
            trigger=IntervalTrigger(minutes=1),
            args=[db, ds_manager],
            id="ipam_passive_discovery",
            replace_existing=True,
            misfire_grace_time=60,
            coalesce=True,
            max_instances=1,
        )

        # 1-minute check for due active-scan profile schedules.
        if ipam_advanced_service is not None:
            sched.add_job(
                _job_run_due_active_scans,
                trigger=IntervalTrigger(minutes=1),
                args=[db, ipam_advanced_service],
                id="active_scan_scheduler",
                replace_existing=True,
                misfire_grace_time=60,
                coalesce=True,
                max_instances=1,
            )
            sched.add_job(
                _job_monitor_managed_devices,
                trigger=IntervalTrigger(minutes=1),
                args=[db, ipam_advanced_service],
                id="managed_device_monitor",
                replace_existing=True,
                misfire_grace_time=120,
                coalesce=True,
                max_instances=1,
            )

        sched.start()
        _scheduler = sched
        logger.info("[scheduler] Background scheduler started (managed_device_monitor: 1m, active_scan_scheduler: 1m, data_source_health: 5m, ai_digest_schedule: 60m, mitre_refresh: 24h)")
        return sched
    except Exception as e:
        logger.error(f"[scheduler] Failed to start: {e}")
        return None


def stop_scheduler() -> None:
    """Gracefully shut down the scheduler if it's running."""
    global _scheduler
    if _scheduler is None:
        return
    try:
        _scheduler.shutdown(wait=False)
        logger.info("[scheduler] Background scheduler stopped")
    except Exception as e:
        logger.warning(f"[scheduler] Shutdown error: {e}")
    finally:
        _scheduler = None
