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

import logging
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
            ok = bool(result.get("success")) if isinstance(result, dict) else False
            if ok:
                logger.debug(f"[scheduler] data-source healthy: {name}")
            else:
                msg = (result or {}).get("message") or (result or {}).get("error") or "unknown"
                logger.warning(f"[scheduler] data-source unhealthy ({name}): {msg}")
        except Exception as e:
            logger.warning(f"[scheduler] data-source probe error ({name}): {e}")


def start_scheduler(db, ds_manager) -> Optional[AsyncIOScheduler]:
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
            _job_probe_data_sources,
            trigger=IntervalTrigger(minutes=5),
            args=[ds_manager],
            id="data_source_health",
            replace_existing=True,
            misfire_grace_time=120,
            coalesce=True,
            max_instances=1,
        )

        sched.start()
        _scheduler = sched
        logger.info("[scheduler] Background scheduler started (mitre_refresh: 24h, data_source_health: 5m)")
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
