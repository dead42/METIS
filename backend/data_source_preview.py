"""Count-only saved-source previews with separately bounded synchronous workers.

The HTTP wait is bounded, not OS DNS, database-driver I/O, or cleanup. A stuck
operation retains its slot indefinitely, including after client cancellation.
At most two previews can be outstanding per backend process; additional work is
rejected rather than queued. Policy evaluation has its own independent pool.
Workers are daemon threads: process exit does not wait for stuck work and may
interrupt cleanup without running finally blocks. No persistent writes belong
in this pipeline.
"""

from copy import copy
from typing import Any, Dict

from data_sources_service import (
    BoundedWorker,
    _ADAPTERS,
    enforce_trusted_target_policy,
    normalize_connection_config,
)


class PreviewError(Exception):
    def __init__(self, status_code: int, detail: str):
        super().__init__(detail)
        self.status_code = status_code
        self.detail = detail


class DataSourcePreviewService:
    def __init__(self, max_workers: int = 2, timeout: float = 8.0):
        self._worker = BoundedWorker(max_workers, timeout, 'ds-preview')

    async def preview(self, db, source_id: int, query: str, decrypt_fn) -> Dict[str, Any]:
        return await self._worker.run(lambda: self._preview_sync(db, source_id, query, decrypt_fn))

    @staticmethod
    def _preview_sync(db, source_id: int, query: str, decrypt_fn) -> Dict[str, Any]:
        # DatabaseHandler's non-pool fallback shares one mutable connection.
        # Refuse that mode rather than race other request threads on it.
        pool = db.connection_pool
        if not pool:
            raise PreviewError(503, 'Preview requires the application database pool to be available')
        # Pin the threaded pool in a lightweight reader. If the application's
        # handler drops its pool during shutdown, this reader must fail against
        # the closed pool, never enter the shared-connection fallback.
        db = copy(db)
        db.connection_pool = pool
        db.connection = None
        try:
            row = db.get_data_source(source_id)
        except RuntimeError as exc:
            raise PreviewError(503, 'Unable to load data source') from exc
        if not row:
            raise PreviewError(404, 'Data source not found')
        if not row.get('enabled'):
            raise PreviewError(409, 'Enable the saved data source before previewing')

        def current_targets():
            try:
                return db.list_trusted_data_source_targets(enabled_only=True)
            except RuntimeError as exc:
                raise PreviewError(503, 'Trusted data-source target policy is unavailable') from exc

        try:
            source_type = row['source_type']
            adapter_cls = _ADAPTERS.get(source_type)
            if adapter_cls is None:
                raise ValueError('Unsupported source type')
            # Only saved settings enter the worker. Never accept draft targets,
            # arbitrary SQL, caller-supplied secrets, or private runtime fields.
            cfg = {
                key: value for key, value in (row.get('connection_config') or {}).items()
                if not key.startswith('_') and key not in ('password', 'api_key')
            }
            cfg = normalize_connection_config(source_type, cfg)
            cfg['_trusted_target_provider'] = current_targets
            enforce_trusted_target_policy(cfg)
            auth_type = cfg.get('auth_type', 'none')
            allowed = {'none', 'basic', 'api_key'} if source_type == 'elasticsearch' else {'basic'}
            if auth_type not in allowed:
                raise ValueError('Unsupported authentication type')
            active_secret = {'basic': 'password', 'api_key': 'api_key'}.get(auth_type)
            if auth_type == 'basic' and not str(cfg.get('username') or '').strip():
                raise ValueError('Basic authentication requires a username')
            if active_secret:
                try:
                    secret = decrypt_fn(cfg.get(active_secret + '_encrypted'))
                except Exception:
                    secret = None
                if not secret:
                    raise PreviewError(422, 'Stored secret is unavailable; save a new secret before previewing')
                cfg['_decrypted_' + active_secret] = secret
            for key in ('password_encrypted', 'api_key_encrypted'):
                cfg.pop(key, None)
            query_cfg = row.get('query_config') or {}
            if not isinstance(query_cfg, dict):
                raise ValueError('Invalid saved query settings')
            adapter = adapter_cls(row['id'], row['name'], cfg, query_cfg, [])
            # This synchronous adapter method owns connection/client cleanup.
            # No nested executor or asyncio DNS task can outlive the worker slot.
            result = adapter.preview_count_sync(query)
            return {'status': result['status'], 'count': result['count']}
        except PreviewError:
            raise
        except ValueError as exc:
            raise PreviewError(422, 'Preview requires valid saved settings and a trusted target') from exc


source_preview_service = DataSourcePreviewService()
