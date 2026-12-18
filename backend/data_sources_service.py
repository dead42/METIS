"""
Multi-Data-Source Service for METIS.

Provides a unified interface for querying multiple external data sources
(Elasticsearch, PostgreSQL, and others). Each source type implements
the BaseDataSource ABC, and DataSourceManager orchestrates fan-out
queries across all enabled sources.

Replaces the single-connection ElasticsearchService singleton approach.
"""

import asyncio
import json
import logging
import re
import ssl
import ipaddress
import socket
import threading
from collections import deque
from concurrent.futures import Future
from urllib.parse import urlsplit
from abc import ABC, abstractmethod
from datetime import datetime, timedelta
from typing import Any, Dict, List, Optional, Tuple

import httpx

logger = logging.getLogger(__name__)

_DEFAULT_PORTS = {'elasticsearch': 9200, 'postgresql': 5432}
_DEFAULT_SCHEMES = {'elasticsearch': 'https', 'postgresql': 'postgresql'}
_HOSTNAME_RE = re.compile(r'^(?=.{1,253}\.?$)(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)*[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.?$')
_PREVIEW_COUNT_LIMIT = 1000


def _preview_result(count: int, limited: bool = False) -> Dict[str, Any]:
    return {
        'status': 'limited' if limited or count > _PREVIEW_COUNT_LIMIT else 'ok',
        'count': min(max(count, 0), _PREVIEW_COUNT_LIMIT),
    }


def _canonical_host(host: str) -> str:
    host = (host or '').strip()
    if not host or any(value in host for value in ('://', '/', '@', '?', '#', '\\')):
        raise ValueError('Host must be a literal IP address or hostname')
    host = host[1:-1] if host.startswith('[') and host.endswith(']') else host
    try:
        return ipaddress.ip_address(host).compressed
    except ValueError:
        normalized = host.rstrip('.').lower()
        if not _HOSTNAME_RE.fullmatch(normalized):
            raise ValueError('Host must be a literal IP address or valid hostname')
        return normalized


def normalize_trusted_target(target_kind: str, target_value: str) -> Tuple[str, str]:
    """Validate and canonicalize an administrator-approved target entry."""
    kind = (target_kind or '').strip().lower()
    value = (target_value or '').strip()
    if kind == 'ip':
        if '/' in value:
            raise ValueError('An IP trusted target cannot include a CIDR prefix')
        try:
            return kind, ipaddress.ip_address(value).compressed
        except ValueError:
            raise ValueError('Trusted IP targets must be literal IPv4 or IPv6 addresses')
    if kind == 'cidr':
        try:
            return kind, str(ipaddress.ip_network(value, strict=False))
        except ValueError:
            raise ValueError('Trusted CIDR targets must be valid IPv4 or IPv6 networks')
    if kind == 'hostname':
        host = _canonical_host(value)
        try:
            ipaddress.ip_address(host)
        except ValueError:
            return kind, host
        raise ValueError('Trusted hostname targets cannot be IP addresses')
    raise ValueError('Trusted target kind must be ip, cidr, or hostname')


def resolve_target_addresses(host: str) -> List[ipaddress._BaseAddress]:
    """Resolve a connection host immediately before use without logging DNS data."""
    try:
        return [ipaddress.ip_address(host)]
    except ValueError:
        pass
    try:
        records = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
        return list({ipaddress.ip_address(record[4][0]) for record in records})
    except (socket.gaierror, ValueError):
        raise ValueError('Unable to resolve the configured hostname')


def _address_is_approved(address: ipaddress._BaseAddress, enabled_targets: List[Dict[str, Any]], host: str = '') -> bool:
    for target in enabled_targets:
        try:
            if target.get('target_kind') == 'ip' and address == ipaddress.ip_address(target.get('target_value')):
                return True
            if target.get('target_kind') == 'cidr' and address in ipaddress.ip_network(target.get('target_value'), strict=False):
                return True
            if target.get('target_kind') == 'hostname' and host:
                if _canonical_host(target.get('target_value', '')) == host:
                    return True
        except ValueError:
            logger.warning('Ignoring malformed trusted data-source target id=%s', target.get('id'))
    return False


def is_target_trusted(host: str, trusted_targets: List[Dict[str, Any]]) -> bool:
    """Match a host against enabled database policy entries and current DNS answers."""
    host = _canonical_host(host)
    enabled_targets = [target for target in trusted_targets if target.get('enabled', False)]
    addresses = resolve_target_addresses(host)
    if not addresses:
        return False
    return all(_address_is_approved(address, enabled_targets, host) for address in addresses)


def evaluate_trusted_target(host: str, trusted_targets: List[Dict[str, Any]]) -> Dict[str, Any]:
    """Evaluate the same all-address policy used by connectors, without connecting.

    match is the enabled policy entries that collectively authorize the host,
    or null on denial. A DNS answer alone never grants trust.
    """
    host = _canonical_host(host)
    addresses = resolve_target_addresses(host)
    enabled = [target for target in trusted_targets if target.get('enabled', False)]
    trusted = bool(addresses) and all(
        _address_is_approved(address, enabled, host) for address in addresses
    )
    matches = [
        {key: target.get(key) for key in ('id', 'target_kind', 'target_value')}
        for target in enabled
        if any(_address_is_approved(address, [target], host) for address in addresses)
    ] if trusted else None
    return {'trusted': trusted, 'match': matches}


class BoundedWorkerBusy(RuntimeError):
    pass


class TargetPolicyEvaluationBusy(BoundedWorkerBusy):
    pass


class _DaemonWorkerPool:
    """Fixed daemon threads, with no executor atexit registration or replacement.

    BoundedWorker gates all outstanding operations. The queue is additionally
    bounded here, and shutdown never cancels accepted work or frees its permit.
    Unlike ThreadPoolExecutor, these workers are not joined at interpreter exit:
    process exit may interrupt operations without executing their finally blocks.
    """

    def __init__(self, max_workers: int, thread_name_prefix: str):
        if max_workers <= 0:
            raise ValueError('max_workers must be greater than 0')
        self._max_workers = max_workers
        self._thread_name_prefix = thread_name_prefix
        self._condition = threading.Condition()
        self._work = deque()
        self._threads = []
        self._shutdown = False

    def submit(self, operation):
        with self._condition:
            if self._shutdown:
                raise RuntimeError('Cannot submit work after shutdown')
            if len(self._work) >= self._max_workers:
                raise BoundedWorkerBusy('Worker capacity is busy; try again later')
            # Start the fixed pool lazily. Never replace a stuck/dead worker.
            try:
                while len(self._threads) < self._max_workers:
                    thread = threading.Thread(
                        target=self._run, daemon=True,
                        name=f'{self._thread_name_prefix}-{len(self._threads)}',
                    )
                    thread.start()
                    self._threads.append(thread)
            except BaseException:
                # Fail closed if pool startup is incomplete; do not retry by
                # creating replacement threads or leave queued work stranded.
                self._shutdown = True
                self._condition.notify_all()
                raise
            future = Future()
            self._work.append((future, operation))
            self._condition.notify()
            return future

    def _run(self):
        while True:
            with self._condition:
                while not self._work and not self._shutdown:
                    self._condition.wait()
                if not self._work:
                    return
                future, operation = self._work.popleft()
            if future.set_running_or_notify_cancel():
                try:
                    result = operation()
                except BaseException as exc:
                    future.set_exception(exc)
                else:
                    future.set_result(result)
                    del result
            # Do not retain the last operation's credentials/traceback while idle.
            del future, operation

    def shutdown(self, wait: bool = False):
        """Drain accepted work; by default never wait for a stuck operation.

        Explicit wait=True is only for callers that know their work terminates
        (e.g. isolated tests). No shutdown/atexit hook invokes it automatically.
        """
        with self._condition:
            self._shutdown = True
            threads = tuple(self._threads)
            self._condition.notify_all()
        if wait:
            for thread in threads:
                thread.join()


class BoundedWorker:
    """Bound caller wait and outstanding work, not the OS resolver itself.

    Permits are released only by actual worker completion, never by cancellation
    or an HTTP timeout. Thus stuck DNS/DB operations cannot grow the worker queue.
    Daemon workers do not hold interpreter exit open; cleanup at exit is best
    effort, not guaranteed. Use only for the read-only preview/policy operations.
    """

    def __init__(self, max_workers: int = 2, timeout: float = 3.0,
                 thread_name_prefix: str = 'ds-worker', busy_error=BoundedWorkerBusy):
        self._executor = _DaemonWorkerPool(max_workers, thread_name_prefix)
        self._slots = threading.BoundedSemaphore(max_workers)
        self.timeout = timeout
        self._busy_error = busy_error

    async def run(self, operation) -> Dict[str, Any]:
        if not self._slots.acquire(blocking=False):
            raise self._busy_error('Worker capacity is busy; try again later')
        try:
            future = self._executor.submit(operation)
        except BaseException:
            self._slots.release()
            raise
        future.add_done_callback(lambda completed: self._slots.release())
        wrapped = asyncio.wrap_future(future)
        # A worker may fail after its HTTP caller has gone away. Consume that
        # outcome without cancelling the worker or releasing its slot early.
        wrapped.add_done_callback(lambda completed: None if completed.cancelled() else completed.exception())
        return await asyncio.wait_for(asyncio.shield(wrapped), timeout=self.timeout)


class BoundedTargetPolicyEvaluator(BoundedWorker):
    def __init__(self, max_workers: int = 2, timeout: float = 3.0):
        super().__init__(max_workers, timeout, 'ds-policy', TargetPolicyEvaluationBusy)

    async def evaluate(self, host: str, target_provider) -> Dict[str, Any]:
        return await self.run(lambda: evaluate_trusted_target(host, target_provider()))


target_policy_evaluator = BoundedTargetPolicyEvaluator()


def describe_untrusted_target(host: str, trusted_targets: List[Dict[str, Any]]) -> str:
    """Explain a policy denial so an administrator can approve the right entry."""
    generic = 'This target is not enabled in the trusted data-source target policy'
    try:
        canonical = _canonical_host(host)
    except ValueError as exc:
        return str(exc)
    try:
        addresses = resolve_target_addresses(canonical)
    except ValueError:
        return f'{canonical} could not be resolved, so it is not enabled by the trusted data-source target policy'
    if not addresses:
        return generic
    enabled_targets = [target for target in trusted_targets if target.get('enabled', False)]
    unapproved = sorted({str(address) for address in addresses if not _address_is_approved(address, enabled_targets, canonical)})
    if not unapproved:
        return generic
    if canonical in unapproved:
        return (f'{canonical} is not enabled in the trusted data-source target policy. '
                'Approve it as an IP or CIDR target to allow the connection.')
    return (f'{canonical} resolves to {", ".join(unapproved)}, which is not enabled in the trusted '
            'data-source target policy. Approve this exact hostname to trust its current and future DNS answers, '
            'or approve each address (or a CIDR that contains it) individually.')


def enforce_trusted_target_policy(config: Dict[str, Any]) -> None:
    """Enforce the runtime policy attached by the API or source manager."""
    target_provider = config.get('_trusted_target_provider')
    trusted_targets = target_provider() if target_provider else config.get('_trusted_targets')
    if trusted_targets is None:
        raise ValueError('Data-source target policy is unavailable')
    if not is_target_trusted(config.get('host', ''), trusted_targets):
        raise ValueError(describe_untrusted_target(config.get('host', ''), trusted_targets))


def _normalise_base_path(value: Any) -> str:
    path = (value or '').strip()
    if not path:
        return ''
    parsed = urlsplit(path)
    if parsed.scheme or parsed.netloc or parsed.username or parsed.password or parsed.query or parsed.fragment or '@' in path:
        raise ValueError('Base path cannot contain credentials, a query, or a fragment')
    if not path.startswith('/'):
        path = '/' + path
    return path.rstrip('/')


def build_connector_url(config: Dict[str, Any]) -> str:
    host = config['host']
    host_part = f'[{host}]' if ':' in host else host
    return f"{config['scheme']}://{host_part}:{config['port']}{config.get('base_path', '')}"


def normalize_connection_config(source_type: str, config: Dict[str, Any]) -> Dict[str, Any]:
    """Validate and migrate a connection target to a structured configuration."""
    if source_type not in _DEFAULT_PORTS:
        raise ValueError('Unsupported source type')
    normalized = dict(config or {})
    legacy_url = (normalized.get('url') or '').strip()
    if legacy_url:
        parsed = urlsplit(legacy_url)
        if parsed.username or parsed.password or '@' in parsed.netloc:
            raise ValueError('Connection URLs cannot include credentials')
        allowed_schemes = {'http', 'https'} if source_type == 'elasticsearch' else {'postgresql', 'postgres'}
        if parsed.scheme not in allowed_schemes or not parsed.hostname or parsed.query or parsed.fragment:
            raise ValueError('Connection URL is malformed or uses an unsupported scheme')
        # A URL-only payload must not be blocked by blank structured fields.
        for field in ('scheme', 'host', 'port', 'base_path'):
            if normalized.get(field) in (None, ''):
                normalized.pop(field, None)
        normalized.setdefault('scheme', parsed.scheme if source_type == 'elasticsearch' else 'postgresql')
        normalized.setdefault('host', parsed.hostname)
        try:
            legacy_port = parsed.port
        except ValueError:
            raise ValueError('Connection URL has an invalid port')
        if legacy_port is not None:
            normalized.setdefault('port', legacy_port)
        elif source_type == 'elasticsearch':
            # A proxied cluster URL without a port uses the scheme's default, not 9200.
            normalized.setdefault('port', 443 if parsed.scheme == 'https' else 80)
        if source_type == 'elasticsearch':
            normalized.setdefault('base_path', parsed.path)
        normalized.pop('url', None)

    normalized['host'] = _canonical_host(normalized.get('host'))
    try:
        port = int(normalized.get('port', _DEFAULT_PORTS[source_type]))
    except (TypeError, ValueError):
        raise ValueError('Port must be a number between 1 and 65535')
    if not 1 <= port <= 65535:
        raise ValueError('Port must be between 1 and 65535')
    normalized['port'] = port
    normalized['scheme'] = normalized.get('scheme') or _DEFAULT_SCHEMES[source_type]
    try:
        timeout = int(normalized.get('timeout_seconds', 5))
    except (TypeError, ValueError):
        raise ValueError('Timeout must be between 1 and 60 seconds')
    if not 1 <= timeout <= 60:
        raise ValueError('Timeout must be between 1 and 60 seconds')
    normalized['timeout_seconds'] = timeout
    if source_type == 'elasticsearch':
        if normalized['scheme'] not in ('http', 'https'):
            raise ValueError('Elasticsearch scheme must be HTTP or HTTPS')
        normalized['base_path'] = _normalise_base_path(normalized.get('base_path'))
        if 'verify_ssl' in normalized and not isinstance(normalized['verify_ssl'], bool):
            raise ValueError('verify_ssl must be a boolean')
        normalized.setdefault('verify_ssl', True)
    else:
        normalized['scheme'] = 'postgresql'
        if normalized.get('ssl_mode', 'prefer') not in ('prefer', 'require', 'verify-ca', 'verify-full'):
            raise ValueError('An encrypted PostgreSQL SSL mode is required')
    return normalized


def classify_connection_error(error: Exception) -> str:
    """Map transport failures to stable, non-sensitive user-facing messages."""
    if isinstance(error, httpx.TimeoutException):
        return 'Connection timed out'
    if isinstance(error, httpx.ConnectError):
        message = str(error).lower()
        if 'certificate' in message or 'ssl' in message or 'tls' in message:
            return 'TLS verification failed. For an IP address, the certificate must include that IP in its SAN.'
        return 'Unable to connect to the configured host and port'
    if isinstance(error, httpx.HTTPStatusError):
        return 'The data source rejected the connection request'
    return 'Connection test failed'

# Regex for safe PostgreSQL identifiers
_SAFE_PG_IDENT = re.compile(r'^[a-zA-Z_][a-zA-Z0-9_.]*$')

def _safe_ident(name: str) -> str:
    """Validate a string is a safe SQL identifier (table or column name)."""
    if not _SAFE_PG_IDENT.match(name):
        raise ValueError(f"Unsafe SQL identifier rejected: {name!r}")
    return name


# ---------------------------------------------------------------------------
#  Abstract base
# ---------------------------------------------------------------------------

class BaseDataSource(ABC):
    """
    Abstract base class for all external data source adapters.
    Each adapter handles connection lifecycle, schema discovery,
    and querying specific to a backend type.
    """

    def __init__(self, source_id: int, name: str, source_type: str,
                 connection_config: Dict[str, Any],
                 query_config: Dict[str, Any],
                 capabilities: List[str]):
        self.source_id = source_id
        self.name = name
        self.source_type = source_type
        self.connection_config = connection_config
        self.query_config = query_config
        self.capabilities = capabilities
        self._configured = False

    @property
    def is_configured(self) -> bool:
        return self._configured

    def has_capability(self, cap: str) -> bool:
        return cap in self.capabilities

    @abstractmethod
    async def configure(self) -> None:
        """Initialise the connection / client from stored config."""
        ...

    @abstractmethod
    async def test_connection(self) -> Dict[str, Any]:
        """Test connectivity.  Returns ``{'ok': True/False, ...}``."""
        ...

    @abstractmethod
    async def discover_schema(self) -> List[Dict[str, Any]]:
        """Return available indices / tables / collections with metadata."""
        ...

    @abstractmethod
    async def search_contextual(
        self,
        ips: List[str] = None,
        mitre_techniques: List[str] = None,
        cves: List[str] = None,
        keywords: List[str] = None,
        limit: int = 10,
    ) -> List[Dict[str, Any]]:
        """Contextual search using extracted investigation tokens."""
        ...

    @abstractmethod
    async def search_flexible(
        self,
        target: str,
        query: str,
        time_range: Optional[str] = None,
        limit: int = 15,
    ) -> Dict[str, Any]:
        """Flexible search against a specific index/table."""
        ...

    @abstractmethod
    async def search_ip(
        self,
        ip_address: str,
        time_range: str = '7d',
        limit_per_group: int = 5,
    ) -> Dict[str, Any]:
        """Search for an IP across all available data."""
        ...

    @abstractmethod
    async def close(self) -> None:
        """Release resources."""
        ...


# ---------------------------------------------------------------------------
#  Elasticsearch adapter
# ---------------------------------------------------------------------------

class ElasticsearchDataSource(BaseDataSource):
    """Elasticsearch data source adapter using httpx (no elasticsearch-py)."""

    def __init__(self, source_id: int, name: str,
                 connection_config: Dict[str, Any],
                 query_config: Dict[str, Any],
                 capabilities: List[str]):
        super().__init__(source_id, name, 'elasticsearch',
                         connection_config, query_config, capabilities)
        self._client: Optional[httpx.AsyncClient] = None

    async def configure(self) -> None:
        # Close old client if reconfiguring
        if self._client:
            try:
                await self._client.aclose()
            except Exception:
                pass
            self._client = None

        try:
            cfg = normalize_connection_config('elasticsearch', self.connection_config)
            enforce_trusted_target_policy(cfg)
        except ValueError as exc:
            logger.warning('Elasticsearch source %s has an invalid connection target: %s', self.source_id, exc)
            self._configured = False
            return
        self.connection_config = cfg

        verify = cfg.get('verify_ssl', True)
        timeout = httpx.Timeout(
            connect=5.0,
            read=float(cfg.get('timeout_seconds', 5)),
            write=5.0,
            pool=5.0,
        )
        headers = {'Content-Type': 'application/json'}
        auth = None

        auth_type = cfg.get('auth_type', 'none')
        if auth_type not in ('none', 'basic', 'api_key'):
            logger.warning('Elasticsearch source %s has an unsupported authentication type', self.source_id)
            self._configured = False
            return
        if auth_type == 'basic':
            password = cfg.get('_decrypted_password') or cfg.get('password') or ''
            if not cfg.get('username') or not password:
                logger.warning('Elasticsearch source %s has incomplete basic authentication', self.source_id)
                self._configured = False
                return
            auth = httpx.BasicAuth(cfg['username'], password)
        elif auth_type == 'api_key':
            api_key = cfg.get('_decrypted_api_key') or cfg.get('api_key')
            if not api_key:
                logger.warning('Elasticsearch source %s has no API key', self.source_id)
                self._configured = False
                return
            headers['Authorization'] = f"ApiKey {api_key}"

        self._client = httpx.AsyncClient(
            base_url=build_connector_url(cfg),
            headers=headers,
            auth=auth,
            verify=verify,
            timeout=timeout,
            trust_env=False,
        )
        self._configured = True

    def _get_client(self) -> httpx.AsyncClient:
        if not self._configured or self._client is None:
            raise RuntimeError(f'ES source "{self.name}" not configured')
        enforce_trusted_target_policy(self.connection_config)
        return self._client

    def preview_count_sync(self, query: str) -> Dict[str, Any]:
        """Worker-only count query. No async resolver executor or shared client.

        Cleanup completes in this method before its worker permit is released.
        Preserve the configured hostname and TLS verification, including SNI.
        """
        cfg = normalize_connection_config('elasticsearch', self.connection_config)
        enforce_trusted_target_policy(cfg)
        auth_type = cfg.get('auth_type', 'none')
        auth = None
        headers = {'Content-Type': 'application/json', 'Accept-Encoding': 'identity'}
        if auth_type == 'basic':
            password = cfg.get('_decrypted_password')
            if not cfg.get('username') or not password:
                raise ValueError('Basic authentication requires saved credentials')
            auth = httpx.BasicAuth(cfg['username'], password)
        elif auth_type == 'api_key':
            key = cfg.get('_decrypted_api_key')
            if not key:
                raise ValueError('API key authentication requires saved credentials')
            headers['Authorization'] = f'ApiKey {key}'
        elif auth_type != 'none':
            raise ValueError('Unsupported authentication type')
        pattern = (self.query_config or {}).get('index_pattern') or '*'
        if not isinstance(pattern, str) or not re.fullmatch(r'[A-Za-z0-9_*.,-]{1,253}', pattern):
            raise ValueError('Preview requires a valid configured index pattern')
        with httpx.Client(
            base_url=build_connector_url(cfg), headers=headers, auth=auth,
            verify=cfg['verify_ssl'], trust_env=False, follow_redirects=False,
            timeout=httpx.Timeout(3.0),
        ) as client:
            # Re-read policy immediately before the network operation.
            enforce_trusted_target_policy(cfg)
            with client.stream('POST', f'{pattern}/_search', json={
                'size': 0, 'track_total_hits': _PREVIEW_COUNT_LIMIT + 1,
                'terminate_after': _PREVIEW_COUNT_LIMIT + 1, 'timeout': '2s',
                'query': {'multi_match': {'query': query, 'type': 'phrase', 'lenient': True}},
            }) as response:
                response.raise_for_status()
                if response.headers.get('content-encoding', '').lower() not in ('', 'identity'):
                    raise RuntimeError('Unexpected compressed preview response')
                body = bytearray()
                for chunk in response.iter_bytes(chunk_size=8192):
                    if len(body) + len(chunk) > 65536:
                        raise RuntimeError('Preview response is too large')
                    body.extend(chunk)
                try:
                    data = json.loads(body)
                except (ValueError, UnicodeError) as exc:
                    raise RuntimeError('Invalid preview response') from exc
            if data.get('timed_out'):
                raise TimeoutError('Preview timed out')
            if data.get('_shards', {}).get('failed', 0):
                raise RuntimeError('Preview returned partial results')
            try:
                total = data['hits']['total']
                return _preview_result(
                    int(total['value']),
                    bool(data.get('terminated_early')) or total.get('relation') != 'eq',
                )
            except (KeyError, TypeError, ValueError) as exc:
                raise RuntimeError('Invalid preview count') from exc

    # -- test -----------------------------------------------------------------

    async def test_connection(self) -> Dict[str, Any]:
        if not self._configured:
            return {'ok': False, 'error': 'Source not configured'}
        try:
            enforce_trusted_target_policy(self.connection_config)
            client = self._get_client()
            resp = await client.get('')
            resp.raise_for_status()
            info = resp.json()
            return {
                'ok': True,
                'source_id': self.source_id,
                'source_name': self.name,
                'cluster_name': info.get('cluster_name', 'unknown'),
                'version': info.get('version', {}).get('number', 'unknown'),
                'tagline': info.get('tagline', ''),
            }
        except (httpx.ConnectError, httpx.TimeoutException, httpx.HTTPStatusError) as exc:
            logger.warning('Elasticsearch connection test failed for source %s: %s', self.source_id, exc)
            return {'ok': False, 'error': classify_connection_error(exc)}
        except Exception as e:
            logger.warning('Elasticsearch connection test failed for source %s: %s', self.source_id, e)
            return {'ok': False, 'error': 'Connection test failed'}

    # -- schema discovery -----------------------------------------------------

    async def discover_schema(self, *, strict: bool = False,
                              allow_pattern_fallback: bool = True) -> List[Dict[str, Any]]:
        if not self._configured:
            if strict:
                raise ValueError('Data source is not configured')
            return []
        try:
            client = self._get_client()
            resp = await client.get(
                '_cat/indices?format=json&h=index,docs.count,store.size,status&expand_wildcards=all'
            )
            resp.raise_for_status()
            raw = resp.json()
            indices = []
            for idx in raw:
                name = idx.get('index', '')
                if name.startswith('.') and not name.startswith('.ds-'):
                    continue
                indices.append({
                    'name': name,
                    'docs_count': int(idx.get('docs.count', 0) or 0),
                    'store_size': idx.get('store.size', ''),
                    'status': idx.get('status', ''),
                    'data_type': self._classify_index(name),
                    'schema_type': 'index',
                })
            indices.sort(key=lambda x: x['docs_count'], reverse=True)
            return indices
        except httpx.HTTPStatusError as e:
            # Some read-only Elasticsearch roles can query data but cannot
            # enumerate cluster indices. Fall back to the configured pattern.
            pattern = (self.query_config or {}).get('index_pattern') or '*'
            status = e.response.status_code if e.response is not None else 'unknown'
            if not allow_pattern_fallback or status not in (401, 403):
                raise
            logger.warning(f'[{self.name}] Index discovery returned HTTP {status}; using configured pattern {pattern!r}')
            return [
                {'name': pattern, 'docs_count': 1, 'store_size': '', 'status': 'unknown',
                 'data_type': data_type, 'schema_type': 'pattern'}
                for data_type in (
                    'network_connections', 'network_metadata', 'web_traffic', 'firewall', 'file_activity',
                    'ids_alerts', 'ids_metadata', 'dns', 'host_events', 'authentication',
                    'alerts', 'other',
                )
            ]
        except Exception as e:
            logger.warning(f'[{self.name}] Index discovery failed ({type(e).__name__}: {e})')
            if strict:
                raise
            return []

    async def discover_schema_for_ipam(self) -> List[Dict[str, Any]]:
        """Do not mistake schema transport failures for an empty inventory."""
        return await self.discover_schema(strict=True)

    async def get_field_mappings(self, index_pattern: str) -> Dict[str, Any]:
        if not self._configured:
            return {}
        try:
            client = self._get_client()
            resp = await client.get(f'{index_pattern}/_field_caps?fields=*')
            resp.raise_for_status()
            raw = resp.json().get('fields', {})
            fields = {}
            skip_prefixes = ('_', '@version')
            for fname, type_map in raw.items():
                if any(fname.startswith(p) for p in skip_prefixes):
                    if fname != '@timestamp':
                        continue
                for ftype, info in type_map.items():
                    fields[fname] = {
                        'type': ftype,
                        'searchable': info.get('searchable', False),
                        'aggregatable': info.get('aggregatable', False),
                    }
                    break
            return fields
        except Exception as e:
            logger.warning(f'[{self.name}] Field mapping discovery failed for {index_pattern}: {e}')
            return {}

    async def find_ip_fields(self, index_pattern: str) -> List[str]:
        fields = await self.get_field_mappings(index_pattern)
        ip_fields = []
        ip_keywords = ('ip', 'addr', 'host', 'src', 'dst', 'source', 'dest',
                        'client', 'server', 'orig_h', 'resp_h')
        for fname, info in fields.items():
            if info.get('type') == 'ip':
                ip_fields.append(fname)
            elif any(kw in fname.lower() for kw in ip_keywords) and info.get('searchable'):
                ip_fields.append(fname)
        return ip_fields

    # -- contextual search ----------------------------------------------------

    async def search_contextual(
        self,
        ips: List[str] = None,
        mitre_techniques: List[str] = None,
        cves: List[str] = None,
        keywords: List[str] = None,
        limit: int = 10,
    ) -> List[Dict[str, Any]]:
        if not self._configured:
            return []

        qcfg = self.query_config or {}
        fm = qcfg.get('field_mapping') or {}
        if isinstance(fm, str):
            fm = json.loads(fm)

        should_clauses: List[Dict] = []

        # IP clauses
        ip_fields = fm.get('ip_fields', ['source.ip', 'destination.ip'])
        for ip in (ips or [])[:10]:
            for field in ip_fields:
                should_clauses.append({'term': {field: ip}})

        # MITRE technique clauses
        mitre_field = fm.get('mitre_field', 'threat.technique.id')
        for mt in (mitre_techniques or [])[:10]:
            should_clauses.append({'term': {mitre_field: mt}})
            should_clauses.append({'term': {mitre_field: mt.lower()}})

        # CVE clauses
        cve_field = fm.get('cve_field', 'vulnerability.id')
        desc_field = fm.get('description_field', 'message')
        for cve in (cves or [])[:5]:
            should_clauses.append({'term': {cve_field: cve}})
            should_clauses.append({'match_phrase': {desc_field: cve}})

        # Keyword clauses
        title_field = fm.get('title_field', 'rule.name')
        for kw in (keywords or [])[:8]:
            should_clauses.append({
                'multi_match': {
                    'query': kw,
                    'fields': [title_field, desc_field],
                    'type': 'best_fields',
                }
            })

        if not should_clauses:
            return []

        index_pattern = qcfg.get('index_pattern',
                                  self.connection_config.get('index_pattern', '*'))
        max_results = min(limit, qcfg.get('max_results', 10), 20)

        body = {
            'size': max_results,
            'query': {
                'bool': {
                    'should': should_clauses,
                    'minimum_should_match': 1,
                }
            },
            'sort': [{'_score': 'desc'}],
            '_source': True,
        }

        try:
            client = self._get_client()
            resp = await client.post(f'{index_pattern}/_search', json=body)
            resp.raise_for_status()
            data = resp.json()
            hits = data.get('hits', {}).get('hits', [])
            return self._normalise_hits(hits, fm)
        except httpx.TimeoutException:
            logger.warning(f'[{self.name}] Contextual ES query timed out')
            return []
        except Exception as e:
            logger.warning(f'[{self.name}] Contextual ES query failed: {e}')
            return []

    # -- flexible search ------------------------------------------------------

    async def search_flexible(
        self,
        target: str,
        query: str,
        time_range: Optional[str] = None,
        limit: int = 15,
    ) -> Dict[str, Any]:
        """
        ``target`` is an index pattern.
        ``query`` is free-text that gets turned into ES query clauses.
        """
        if not self._configured:
            return {'total': 0, 'hits': [], 'error': 'Not configured'}

        queries = self._build_flexible_query(query)

        time_field = (self.query_config or {}).get('time_field', '@timestamp')
        must_clauses = []
        if time_range:
            gte = self._parse_time_range(time_range)
            if gte:
                must_clauses.append({'range': {time_field: {
                    'gte': gte, 'format': 'strict_date_optional_time'}}})

        body: Dict[str, Any] = {
            'size': min(limit, 50),
            'query': {
                'bool': {
                    'should': queries,
                    'minimum_should_match': 1,
                }
            },
            'sort': [{time_field: {'order': 'desc', 'unmapped_type': 'date'}}],
            '_source': True,
        }
        if must_clauses:
            body['query']['bool']['filter'] = must_clauses

        try:
            client = self._get_client()
            search_url = f'/{target}/_search'
            if '*' in target or '?' in target:
                search_url += '?expand_wildcards=all'
            resp = await client.post(
                search_url, json=body,
                timeout=httpx.Timeout(connect=5.0, read=15.0, write=5.0, pool=5.0),
            )
            resp.raise_for_status()
            data = resp.json()
            total = data.get('hits', {}).get('total', {})
            total_val = total.get('value', 0) if isinstance(total, dict) else total
            raw_hits = data.get('hits', {}).get('hits', [])
            return {
                'total': total_val,
                'hits': self._normalise_hits_generic(raw_hits),
                'index_pattern': target,
                'source_id': self.source_id,
                'source_name': self.name,
            }
        except httpx.TimeoutException:
            logger.warning(f'[{self.name}] Flexible search timed out for {target}')
            return {'total': 0, 'hits': [], 'error': 'Search timed out'}
        except Exception as e:
            logger.warning(f'[{self.name}] Flexible search failed for {target}: {e}')
            return {'total': 0, 'hits': [], 'error': str(e)}

    async def _count_by_index(
        self,
        queries: List[Dict[str, Any]],
        time_range: Optional[str] = None,
        time_field: str = '@timestamp',
    ) -> List[Dict[str, Any]]:
        if not self._configured:
            return []

        must_clauses = []
        if time_range:
            gte = self._parse_time_range(time_range)
            if gte:
                must_clauses.append({'range': {time_field: {
                    'gte': gte, 'format': 'strict_date_optional_time'}}})

        body: Dict[str, Any] = {
            'size': 0,
            'query': {
                'bool': {
                    'should': queries,
                    'minimum_should_match': 1,
                }
            },
            'aggs': {
                'by_index': {
                    'terms': {'field': '_index', 'size': 50}
                }
            },
        }
        if must_clauses:
            body['query']['bool']['filter'] = must_clauses

        try:
            client = self._get_client()
            resp = await client.post(
                '/*/_search?expand_wildcards=all', json=body,
                timeout=httpx.Timeout(connect=5.0, read=15.0, write=5.0, pool=5.0),
            )
            resp.raise_for_status()
            data = resp.json()
            buckets = data.get('aggregations', {}).get('by_index', {}).get('buckets', [])
            results = []
            for b in buckets:
                idx_name = b.get('key', '')
                if idx_name.startswith('.') and not idx_name.startswith('.ds-'):
                    continue
                results.append({
                    'index': idx_name,
                    'count': b.get('doc_count', 0),
                    'data_type': self._classify_index(idx_name),
                })
            results.sort(key=lambda x: x['count'], reverse=True)
            return results
        except Exception as e:
            logger.warning(f'[{self.name}] count_by_index failed: {e}')
            return []

    # -- IP search ------------------------------------------------------------

    async def search_ip(
        self,
        ip_address: str,
        time_range: str = '7d',
        limit_per_group: int = 5,
    ) -> Dict[str, Any]:
        if not self._configured:
            return {'error': 'Not configured', 'indices': {}}

        ip_queries = [
            {'term': {'source.ip': ip_address}},
            {'term': {'destination.ip': ip_address}},
            {'term': {'client.ip': ip_address}},
            {'term': {'server.ip': ip_address}},
            {'term': {'host.ip': ip_address}},
            {'term': {'related.ip': ip_address}},
            {'term': {'src_ip': ip_address}},
            {'term': {'dst_ip': ip_address}},
            {'term': {'id.orig_h': ip_address}},
            {'term': {'id.resp_h': ip_address}},
            {'match_phrase': {'message': ip_address}},
            {'query_string': {'query': f'"{ip_address}"', 'default_operator': 'AND'}},
        ]

        index_counts = await self._count_by_index(ip_queries, time_range=time_range)

        results = {}
        for idx_info in index_counts[:10]:
            idx_name = idx_info['index']
            search_result = await self.search_flexible(
                target=idx_name,
                query=ip_address,
                time_range=time_range,
                limit=limit_per_group,
            )
            results[idx_name] = {
                'total': idx_info['count'],
                'data_type': idx_info['data_type'],
                'sample_hits': search_result.get('hits', []),
            }

        return {
            'ip': ip_address,
            'time_range': time_range,
            'source_id': self.source_id,
            'source_name': self.name,
            'total_indices': len(results),
            'total_hits': sum(ic['count'] for ic in index_counts),
            'indices': results,
        }

    async def close(self) -> None:
        self._configured = False
        client, self._client = self._client, None
        if client:
            await client.aclose()

    # -- helpers --------------------------------------------------------------

    def _build_flexible_query(self, query: str) -> List[Dict]:
        ip_pattern = re.compile(r'^(?:\d{1,3}\.){3}\d{1,3}$')
        port_pattern = re.compile(r'^(?:port\s*)?(\d{1,5})$', re.IGNORECASE)
        ip_port_pattern = re.compile(r'^(?:\d{1,3}\.){3}\d{1,3}[:\s]+(\d{1,5})$')
        queries = []
        token = query.strip()

        port_match = port_pattern.match(token)
        ip_port_match = ip_port_pattern.match(token)

        if ip_pattern.match(token):
            for field in ['source.ip', 'destination.ip', 'client.ip', 'server.ip',
                          'host.ip', 'src_ip', 'dst_ip', 'id.orig_h', 'id.resp_h',
                          'related.ip']:
                queries.append({'term': {field: token}})
            queries.append({'match_phrase': {'message': token}})
            queries.append({'query_string': {'query': f'"{token}"', 'default_operator': 'AND'}})
        elif ip_port_match:
            port_val = int(ip_port_match.group(1))
            ip_val = token.split(':')[0].split()[0]
            for field in ['source.ip', 'destination.ip', 'client.ip', 'server.ip',
                          'host.ip', 'src_ip', 'dst_ip', 'id.orig_h', 'id.resp_h',
                          'related.ip']:
                queries.append({'term': {field: ip_val}})
            for pf in ['source.port', 'destination.port', 'id.orig_p', 'id.resp_p',
                        'src_port', 'dst_port', 'port']:
                queries.append({'term': {pf: port_val}})
            queries.append({'match_phrase': {'message': token}})
        elif port_match:
            port_val = int(port_match.group(1))
            if 0 < port_val <= 65535:
                for pf in ['source.port', 'destination.port', 'id.orig_p', 'id.resp_p',
                            'src_port', 'dst_port', 'port']:
                    queries.append({'term': {pf: port_val}})
                queries.append({'match_phrase': {'message': str(port_val)}})
        else:
            queries.append({'multi_match': {
                'query': token, 'fields': ['*'], 'type': 'best_fields'}})
            queries.append({'match_phrase': {'message': token}})
            queries.append({'query_string': {
                'query': f'"{token}"', 'default_operator': 'AND'}})

        return queries

    @staticmethod
    def _classify_index(name: str) -> str:
        n = name.lower()
        # Malcolm / Arkime: arkime_sessions3-YYMMDD holds connection records
        # (their Zeek + Suricata + raw-PCAP session view).
        if 'arkime_sessions' in n or 'sessions2-' in n or 'sessions3-' in n:
            return 'network_connections'
        if 'arkime_files' in n:
            return 'file_activity'
        if 'arkime_history' in n or 'arkime_stats' in n or 'arkime_dstats' in n:
            return 'other'
        if 'suricata' in n and 'alert' in n:
            return 'ids_alerts'
        if 'suricata' in n:
            return 'ids_metadata'
        if 'zeek' in n and 'conn' in n:
            return 'network_connections'
        if 'zeek' in n and 'dns' in n:
            return 'dns'
        if 'zeek' in n and ('http' in n or 'ssl' in n or 'tls' in n):
            return 'web_traffic'
        if 'zeek' in n and 'file' in n:
            return 'file_activity'
        if 'zeek' in n:
            return 'network_metadata'
        if 'sysmon' in n or 'winlog' in n or 'windows' in n:
            return 'host_events'
        if 'firewall' in n or 'paloalto' in n or 'fortinet' in n or 'checkpoint' in n:
            return 'firewall'
        if 'dns' in n:
            return 'dns'
        if 'proxy' in n or 'squid' in n or 'bluecoat' in n:
            return 'proxy'
        if 'endpoint' in n or 'edr' in n or 'crowdstrike' in n or 'sentinel' in n:
            return 'endpoint'
        if 'auth' in n or 'logon' in n or 'ldap' in n:
            return 'authentication'
        if 'alert' in n or 'detection' in n or 'sigma' in n:
            return 'alerts'
        return 'other'

    @staticmethod
    def _parse_time_range(time_range: str) -> Optional[str]:
        now = datetime.utcnow()
        match = re.match(r'^(\d+)([hdmw])$', time_range.strip().lower())
        if not match:
            return None
        val, unit = int(match.group(1)), match.group(2)
        if unit == 'h':
            dt = now - timedelta(hours=val)
        elif unit == 'd':
            dt = now - timedelta(days=val)
        elif unit == 'm':
            dt = now - timedelta(minutes=val)
        elif unit == 'w':
            dt = now - timedelta(weeks=val)
        else:
            return None
        return dt.strftime('%Y-%m-%dT%H:%M:%S.000Z')

    def _normalise_hits_generic(self, hits: list) -> List[Dict[str, Any]]:
        results = []
        for hit in hits:
            src = hit.get('_source', {})
            record = {
                'id': hit.get('_id', ''),
                'index': hit.get('_index', ''),
                'score': hit.get('_score', 0),
                'timestamp': (
                    self._deep_get(src, '@timestamp', '') or
                    self._deep_get(src, 'timestamp', '') or
                    self._deep_get(src, 'event.created', '')
                ),
                'source_ip': (
                    self._deep_get(src, 'source.ip', '') or
                    self._deep_get(src, 'src_ip', '') or
                    self._deep_get(src, 'id.orig_h', '')
                ),
                'dest_ip': (
                    self._deep_get(src, 'destination.ip', '') or
                    self._deep_get(src, 'dst_ip', '') or
                    self._deep_get(src, 'id.resp_h', '')
                ),
                'source_mac': (
                    self._deep_get(src, 'source.mac', '') or
                    self._deep_get(src, 'src_mac', '') or
                    self._deep_get(src, 'id.orig_l2_addr', '') or
                    self._deep_get(src, 'ethernet.src', '')
                ),
                'dest_mac': (
                    self._deep_get(src, 'destination.mac', '') or
                    self._deep_get(src, 'dst_mac', '') or
                    self._deep_get(src, 'id.resp_l2_addr', '') or
                    self._deep_get(src, 'ethernet.dst', '')
                ),
                'source_port': (
                    self._deep_get(src, 'source.port', '') or
                    self._deep_get(src, 'id.orig_p', '')
                ),
                'dest_port': (
                    self._deep_get(src, 'destination.port', '') or
                    self._deep_get(src, 'id.resp_p', '')
                ),
                'event_action': self._deep_get(src, 'event.action', ''),
                'event_category': self._deep_get(src, 'event.category', ''),
                'rule_name': (
                    self._deep_get(src, 'rule.name', '') or
                    self._deep_get(src, 'alert.signature', '') or
                    self._deep_get(src, 'suricata.eve.alert.signature', '')
                ),
                'severity': (
                    self._deep_get(src, 'event.severity', '') or
                    self._deep_get(src, 'alert.severity', '') or
                    self._deep_get(src, 'suricata.eve.alert.severity', '')
                ),
                'message': self._truncate(
                    self._deep_get(src, 'message', '') or
                    self._deep_get(src, 'event.original', ''),
                    500
                ),
                'mitre_technique': (
                    self._deep_get(src, 'threat.technique.id', '') or
                    self._deep_get(src, 'rule.mitre.id', '')
                ),
                'dns_query': (
                    self._deep_get(src, 'dns.question.name', '') or
                    self._deep_get(src, 'zeek.dns.query', '')
                ),
                'http_host': (
                    self._deep_get(src, 'url.domain', '') or
                    self._deep_get(src, 'http.request.host', '') or
                    self._deep_get(src, 'zeek.http.host', '')
                ),
                'user_agent': (
                    self._deep_get(src, 'user_agent.original', '') or
                    self._deep_get(src, 'http.request.headers.user-agent', '') or
                    self._deep_get(src, 'zeek.http.user_agent', '')
                ),
                'bytes_in': (
                    self._deep_get(src, 'destination.bytes', '') or
                    self._deep_get(src, 'zeek.conn.resp_bytes', '')
                ),
                'bytes_out': (
                    self._deep_get(src, 'source.bytes', '') or
                    self._deep_get(src, 'zeek.conn.orig_bytes', '')
                ),
                'protocol': (
                    self._deep_get(src, 'network.protocol', '') or
                    self._deep_get(src, 'network.transport', '')
                ),
                'process_name': self._deep_get(src, 'process.name', ''),
                'user_name': (
                    self._deep_get(src, 'user.name', '') or
                    self._deep_get(src, 'winlog.event_data.TargetUserName', '')
                ),
            }
            record = {k: v for k, v in record.items() if v not in ('', None, 0)}
            record.setdefault('id', hit.get('_id', ''))
            record.setdefault('index', hit.get('_index', ''))
            # Tag with source
            record['_data_source'] = self.name
            record['_data_source_id'] = self.source_id
            results.append(record)
        return results

    def _normalise_hits(self, hits: list, fm: dict) -> List[Dict[str, Any]]:
        results = []
        title_field = fm.get('title_field', 'rule.name')
        desc_field = fm.get('description_field', 'message')
        ts_field = fm.get('timestamp_field', '@timestamp')
        sev_field = fm.get('severity_field', 'event.severity')
        src_ip_field = fm.get('source_ip_field', 'source.ip')
        dst_ip_field = fm.get('dest_ip_field', 'destination.ip')

        for hit in hits:
            src = hit.get('_source', {})
            results.append({
                'id': hit.get('_id', ''),
                'index': hit.get('_index', ''),
                'score': hit.get('_score', 0),
                'title': self._deep_get(src, title_field, ''),
                'description': self._truncate(self._deep_get(src, desc_field, ''), 300),
                'timestamp': self._deep_get(src, ts_field, ''),
                'severity': self._deep_get(src, sev_field, ''),
                'source_ip': self._deep_get(src, src_ip_field, ''),
                'dest_ip': self._deep_get(src, dst_ip_field, ''),
                '_data_source': self.name,
                '_data_source_id': self.source_id,
            })
        return results

    @staticmethod
    def _deep_get(d: dict, dotted_key: str, default=''):
        keys = dotted_key.split('.')
        val = d
        for k in keys:
            if isinstance(val, dict):
                val = val.get(k)
            else:
                return default
            if val is None:
                return default
        if isinstance(val, list):
            return ', '.join(str(v) for v in val[:5])
        return val

    @staticmethod
    def _truncate(text, length=300):
        if not text or not isinstance(text, str):
            return str(text) if text else ''
        return text[:length] + ('...' if len(text) > length else '')


# ---------------------------------------------------------------------------
#  PostgreSQL adapter
# ---------------------------------------------------------------------------

class PostgresDataSource(BaseDataSource):
    """PostgreSQL data source adapter using psycopg2 (sync, run in executor)."""

    def __init__(self, source_id: int, name: str,
                 connection_config: Dict[str, Any],
                 query_config: Dict[str, Any],
                 capabilities: List[str]):
        super().__init__(source_id, name, 'postgresql',
                         connection_config, query_config, capabilities)
        self._conn_params: Dict[str, Any] = {}

    async def configure(self) -> None:
        try:
            cfg = normalize_connection_config('postgresql', self.connection_config)
            enforce_trusted_target_policy(cfg)
        except ValueError as exc:
            logger.warning('PostgreSQL source %s has an invalid connection target: %s', self.source_id, exc)
            self._configured = False
            return
        self.connection_config = cfg
        if cfg.get('auth_type') != 'basic':
            logger.warning('PostgreSQL source %s has an unsupported authentication type', self.source_id)
            self._configured = False
            return
        password = cfg.get('_decrypted_password') or cfg.get('password') or ''
        if not cfg.get('username') or not password:
            logger.warning('PostgreSQL source %s has incomplete basic authentication', self.source_id)
            self._configured = False
            return

        self._conn_params = {
            'host': cfg['host'],
            'port': int(cfg.get('port', 5432)),
            'dbname': cfg.get('database', 'postgres'),
            'user': cfg['username'],
            'password': password,
            'connect_timeout': int(cfg.get('timeout_seconds', 5)),
        }
        ssl_mode = cfg.get('ssl_mode', 'prefer')
        if ssl_mode and ssl_mode != 'disable':
            self._conn_params['sslmode'] = ssl_mode

        self._configured = True

    def _get_connection(self):
        """Create a new psycopg2 connection (sync)."""
        import psycopg2
        from psycopg2.extras import RealDictCursor
        if not self._configured:
            raise ValueError('Data source is not configured')
        enforce_trusted_target_policy(self.connection_config)
        conn = psycopg2.connect(**self._conn_params)
        conn.autocommit = True
        return conn

    def preview_count_sync(self, query: str) -> Dict[str, Any]:
        """Worker-only read-only SELECT; no nested thread or connection pool.

        Counts the first saved search table, using at most ten saved columns.
        The worker retains ownership until rollback/close actually finish.
        """
        import psycopg2
        from psycopg2 import sql
        cfg = normalize_connection_config('postgresql', self.connection_config)
        if cfg.get('auth_type') != 'basic' or not cfg.get('username') or not cfg.get('_decrypted_password'):
            raise ValueError('PostgreSQL preview requires saved basic credentials')
        tables = (self.query_config or {}).get('search_tables') or []
        if not isinstance(tables, list) or not tables or not isinstance(tables[0], dict):
            raise ValueError('Preview requires a configured search table')
        table = tables[0]
        name = table.get('table', '')
        if (not isinstance(name, str) or len(name.split('.')) > 2
                or any(not re.fullmatch(r'[A-Za-z_][A-Za-z0-9_]*', part) for part in name.split('.'))):
            raise ValueError('Preview requires a valid configured table')
        try:
            query = str(ipaddress.ip_address(query))
            is_ip = True
        except ValueError:
            is_ip = False
        columns = table.get('ip_columns' if is_ip else 'text_columns') or []
        if not isinstance(columns, list) or not columns:
            raise ValueError('Preview requires saved IP or text columns for this input')
        columns = columns[:10]
        if any(not isinstance(col, str) or not re.fullmatch(r'[A-Za-z_][A-Za-z0-9_]*', col) for col in columns):
            raise ValueError('Preview requires valid configured column names')
        conditions = [
            sql.SQL('{}::text = %s' if is_ip else 'strpos(lower({}::text), lower(%s)) > 0').format(sql.Identifier(col))
            for col in columns
        ]
        statement = sql.SQL(
            'SELECT COUNT(*) FROM (SELECT 1 FROM {} WHERE {} LIMIT %s) AS preview_matches'
        ).format(sql.Identifier(*name.split('.')), sql.SQL(' OR ').join(conditions))
        enforce_trusted_target_policy(cfg)
        conn = None
        cur = None
        try:
            conn = psycopg2.connect(
                host=cfg['host'], port=cfg['port'], dbname=cfg.get('database', 'postgres'),
                user=cfg['username'], password=cfg['_decrypted_password'],
                sslmode=cfg.get('ssl_mode', 'prefer'), connect_timeout=3,
                options=(
                    '-c default_transaction_read_only=on -c statement_timeout=2000 '
                    '-c lock_timeout=500 -c idle_in_transaction_session_timeout=3000'
                ),
            )
            conn.set_session(readonly=True, autocommit=False)
            cur = conn.cursor()
            cur.execute(statement, [query] * len(columns) + [_PREVIEW_COUNT_LIMIT + 1])
            return _preview_result(int(cur.fetchone()[0]))
        except (psycopg2.errors.QueryCanceled, psycopg2.errors.LockNotAvailable) as exc:
            raise TimeoutError('Preview timed out') from exc
        finally:
            if conn is not None:
                try:
                    if cur is not None:
                        cur.close()
                finally:
                    try:
                        conn.rollback()
                    finally:
                        conn.close()

    # -- test -----------------------------------------------------------------

    async def test_connection(self) -> Dict[str, Any]:
        if not self._configured:
            return {'ok': False, 'error': 'Source not configured'}
        try:
            loop = asyncio.get_event_loop()
            result = await loop.run_in_executor(None, self._test_sync)
            return result
        except Exception as exc:
            logger.warning('PostgreSQL connection test failed for source %s: %s', self.source_id, exc)
            return {'ok': False, 'error': 'Unable to connect to the configured host and port'}

    def _test_sync(self) -> Dict[str, Any]:
        import psycopg2
        from psycopg2.extras import RealDictCursor
        conn = None
        try:
            conn = self._get_connection()
            cur = conn.cursor(cursor_factory=RealDictCursor)
            cur.execute("SELECT version()")
            row = cur.fetchone()
            cur.execute("SELECT current_database()")
            db_row = cur.fetchone()
            cur.close()
            return {
                'ok': True,
                'source_id': self.source_id,
                'source_name': self.name,
                'version': row.get('version', 'unknown') if row else 'unknown',
                'database': db_row.get('current_database', '') if db_row else '',
            }
        except psycopg2.OperationalError as exc:
            logger.warning('PostgreSQL connection test failed for source %s: %s', self.source_id, exc)
            return {'ok': False, 'error': 'Unable to connect to the configured host and port'}
        except Exception as exc:
            logger.warning('PostgreSQL connection test failed for source %s: %s', self.source_id, exc)
            return {'ok': False, 'error': 'Connection test failed'}
        finally:
            if conn:
                try:
                    conn.close()
                except Exception:
                    pass

    # -- schema discovery -----------------------------------------------------

    async def discover_schema(self) -> List[Dict[str, Any]]:
        if not self._configured:
            raise ValueError('Data source is not configured')
        try:
            loop = asyncio.get_event_loop()
            return await loop.run_in_executor(None, self._discover_schema_sync)
        except Exception as e:
            logger.warning(f'[{self.name}] Schema discovery failed: {e}')
            raise

    def _discover_schema_sync(self) -> List[Dict[str, Any]]:
        import psycopg2
        from psycopg2.extras import RealDictCursor
        conn = None
        try:
            conn = self._get_connection()
            cur = conn.cursor(cursor_factory=RealDictCursor)
            # Get tables with row counts
            qcfg = self.query_config or {}
            schemas = qcfg.get('schemas', ['public'])
            if isinstance(schemas, str):
                schemas = [s.strip() for s in schemas.split(',')]

            placeholders = ','.join(['%s'] * len(schemas))
            cur.execute(f"""
                SELECT
                    schemaname AS schema,
                    tablename AS name,
                    pg_total_relation_size(schemaname || '.' || tablename) AS size_bytes,
                    (SELECT reltuples::bigint FROM pg_class
                     WHERE oid = (schemaname || '.' || tablename)::regclass) AS row_estimate
                FROM pg_tables
                WHERE schemaname IN ({placeholders})
                ORDER BY row_estimate DESC
            """, schemas)
            rows = cur.fetchall()
            tables = []
            for r in rows:
                size_bytes = int(r.get('size_bytes', 0) or 0)
                if size_bytes > 1073741824:
                    size_str = f"{size_bytes / 1073741824:.1f}gb"
                elif size_bytes > 1048576:
                    size_str = f"{size_bytes / 1048576:.1f}mb"
                elif size_bytes > 1024:
                    size_str = f"{size_bytes / 1024:.1f}kb"
                else:
                    size_str = f"{size_bytes}b"
                tables.append({
                    'name': f"{r['schema']}.{r['name']}" if r['schema'] != 'public' else r['name'],
                    'docs_count': int(r.get('row_estimate', 0) or 0),
                    'store_size': size_str,
                    'status': 'open',
                    'data_type': 'table',
                    'schema_type': 'table',
                })
            cur.close()
            return tables
        except Exception as e:
            logger.warning(f'[{self.name}] PG schema discovery error: {e}')
            raise
        finally:
            if conn:
                try:
                    conn.close()
                except Exception:
                    pass

    # -- contextual search ----------------------------------------------------

    async def search_contextual(
        self,
        ips: List[str] = None,
        mitre_techniques: List[str] = None,
        cves: List[str] = None,
        keywords: List[str] = None,
        limit: int = 10,
    ) -> List[Dict[str, Any]]:
        if not self._configured:
            return []
        qcfg = self.query_config or {}
        search_tables = qcfg.get('search_tables', [])
        if not search_tables:
            return []

        try:
            loop = asyncio.get_event_loop()
            return await asyncio.wait_for(
                loop.run_in_executor(
                    None,
                    self._search_contextual_sync,
                    ips, mitre_techniques, cves, keywords, limit, search_tables,
                ),
                timeout=5.0,
            )
        except asyncio.TimeoutError:
            logger.warning(f'[{self.name}] PG contextual search timed out')
            return []
        except Exception as e:
            logger.warning(f'[{self.name}] PG contextual search error: {e}')
            return []

    def _search_contextual_sync(
        self,
        ips, mitre_techniques, cves, keywords, limit, search_tables,
    ) -> List[Dict[str, Any]]:
        import psycopg2
        from psycopg2.extras import RealDictCursor
        conn = None
        results = []
        try:
            conn = self._get_connection()
            cur = conn.cursor(cursor_factory=RealDictCursor)

            for tbl_cfg in search_tables[:5]:
                table_name = tbl_cfg.get('table')
                text_columns = tbl_cfg.get('text_columns', [])
                ip_columns = tbl_cfg.get('ip_columns', [])
                ts_column = tbl_cfg.get('timestamp_column', None)
                if not table_name:
                    continue

                conditions = []
                params = []

                # IP search
                for ip in (ips or [])[:10]:
                    for col in ip_columns:
                        safe_col = _safe_ident(col)
                        conditions.append(f"{safe_col}::text = %s")
                        params.append(ip)

                # Text search (MITRE, CVE, keywords)
                search_terms = (mitre_techniques or []) + (cves or []) + (keywords or [])
                for term in search_terms[:15]:
                    for col in text_columns:
                        safe_col = _safe_ident(col)
                        conditions.append(f"{safe_col}::text ILIKE %s")
                        params.append(f'%{term}%')

                if not conditions:
                    continue

                where_clause = ' OR '.join(conditions)
                safe_table = _safe_ident(table_name)
                order = f"ORDER BY {_safe_ident(ts_column)} DESC" if ts_column else ""
                sql = f'SELECT * FROM "{safe_table}" WHERE {where_clause} {order} LIMIT %s'
                params.append(min(limit, 20))

                try:
                    cur.execute(sql, params)
                    rows = cur.fetchall()
                    for row in rows:
                        record = {}
                        for k, v in dict(row).items():
                            if isinstance(v, datetime):
                                record[k] = v.isoformat()
                            elif isinstance(v, (dict, list)):
                                record[k] = json.dumps(v, default=str)
                            else:
                                record[k] = str(v) if v is not None else None
                        record['_data_source'] = self.name
                        record['_data_source_id'] = self.source_id
                        record['_table'] = table_name
                        results.append(record)
                except Exception as tbl_err:
                    logger.warning(f'[{self.name}] Search in {table_name} failed: {tbl_err}')

            cur.close()
            return results[:limit]
        except Exception as e:
            logger.warning(f'[{self.name}] PG contextual search error: {e}')
            return results
        finally:
            if conn:
                try:
                    conn.close()
                except Exception:
                    pass

    # -- flexible search ------------------------------------------------------

    async def search_flexible(
        self,
        target: str,
        query: str,
        time_range: Optional[str] = None,
        limit: int = 15,
    ) -> Dict[str, Any]:
        """
        ``target`` is a table name.
        ``query`` is free-text to search across all text columns.
        """
        if not self._configured:
            return {'total': 0, 'hits': [], 'error': 'Not configured'}
        try:
            loop = asyncio.get_event_loop()
            return await asyncio.wait_for(
                loop.run_in_executor(
                    None, self._search_flexible_sync, target, query, time_range, limit
                ),
                timeout=10.0,
            )
        except asyncio.TimeoutError:
            return {'total': 0, 'hits': [], 'error': 'Search timed out'}
        except Exception as e:
            return {'total': 0, 'hits': [], 'error': str(e)}

    def _search_flexible_sync(
        self, target: str, query: str, time_range: str, limit: int
    ) -> Dict[str, Any]:
        import psycopg2
        from psycopg2.extras import RealDictCursor
        conn = None
        try:
            conn = self._get_connection()
            cur = conn.cursor(cursor_factory=RealDictCursor)

            # Get text columns for the target table
            cur.execute("""
                SELECT column_name, data_type
                FROM information_schema.columns
                WHERE table_name = %s
                AND data_type IN ('text', 'character varying', 'inet', 'cidr', 'jsonb', 'json')
                LIMIT 30
            """, (target.split('.')[-1],))
            columns = cur.fetchall()

            if not columns:
                # Fall back to full-text search on all columns
                safe_target = _safe_ident(target)
                cur.execute(f'SELECT * FROM "{safe_target}" LIMIT %s', (min(limit, 50),))
            else:
                conditions = []
                params = []
                for col in columns:
                    col_name = _safe_ident(col['column_name'])
                    conditions.append(f"{col_name}::text ILIKE %s")
                    params.append(f'%{query}%')

                where_clause = ' OR '.join(conditions)

                # Time range filter
                ts_col = self._find_timestamp_column(cur, target)
                time_filter = ''
                if time_range and ts_col:
                    gte = self._parse_pg_time_range(time_range)
                    if gte:
                        time_filter = f" AND {ts_col} >= %s"
                        params.append(gte)

                # Count first
                safe_target = _safe_ident(target)
                count_sql = f'SELECT COUNT(*) AS cnt FROM "{safe_target}" WHERE ({where_clause}){time_filter}'
                cur.execute(count_sql, params)
                total = cur.fetchone().get('cnt', 0)

                params.append(min(limit, 50))
                order = f"ORDER BY {_safe_ident(ts_col)} DESC" if ts_col else ""
                sql = f'SELECT * FROM "{safe_target}" WHERE ({where_clause}){time_filter} {order} LIMIT %s'
                cur.execute(sql, params)

            rows = cur.fetchall()
            total = total if 'total' in locals() else len(rows)

            hits = []
            for row in rows:
                record = {}
                for k, v in dict(row).items():
                    if isinstance(v, datetime):
                        record[k] = v.isoformat()
                    elif isinstance(v, (dict, list)):
                        record[k] = json.dumps(v, default=str)
                    else:
                        record[k] = str(v) if v is not None else None
                record['_data_source'] = self.name
                record['_data_source_id'] = self.source_id
                record['_table'] = target
                hits.append(record)

            cur.close()
            return {
                'total': total,
                'hits': hits,
                'source_id': self.source_id,
                'source_name': self.name,
                'table': target,
            }
        except Exception as e:
            logger.warning(f'[{self.name}] PG flexible search error in {target}: {e}')
            return {'total': 0, 'hits': [], 'error': str(e)}
        finally:
            if conn:
                try:
                    conn.close()
                except Exception:
                    pass

    def _find_timestamp_column(self, cursor, table_name: str) -> Optional[str]:
        """Try to find a timestamp column in a table."""
        cursor.execute("""
            SELECT column_name FROM information_schema.columns
            WHERE table_name = %s
            AND data_type IN ('timestamp without time zone', 'timestamp with time zone')
            ORDER BY ordinal_position
            LIMIT 1
        """, (table_name.split('.')[-1],))
        row = cursor.fetchone()
        return row['column_name'] if row else None

    @staticmethod
    def _parse_pg_time_range(time_range: str) -> Optional[str]:
        now = datetime.utcnow()
        match = re.match(r'^(\d+)([hdmw])$', time_range.strip().lower())
        if not match:
            return None
        val, unit = int(match.group(1)), match.group(2)
        if unit == 'h':
            dt = now - timedelta(hours=val)
        elif unit == 'd':
            dt = now - timedelta(days=val)
        elif unit == 'm':
            dt = now - timedelta(minutes=val)
        elif unit == 'w':
            dt = now - timedelta(weeks=val)
        else:
            return None
        return dt.strftime('%Y-%m-%d %H:%M:%S')

    # -- IP search ------------------------------------------------------------

    async def search_ip(
        self,
        ip_address: str,
        time_range: str = '7d',
        limit_per_group: int = 5,
    ) -> Dict[str, Any]:
        if not self._configured:
            return {'error': 'Not configured', 'tables': {}}
        try:
            loop = asyncio.get_event_loop()
            return await asyncio.wait_for(
                loop.run_in_executor(
                    None, self._search_ip_sync, ip_address, time_range, limit_per_group
                ),
                timeout=10.0,
            )
        except asyncio.TimeoutError:
            return {'error': 'Search timed out', 'ip': ip_address, 'tables': {}}
        except Exception as e:
            return {'error': str(e), 'ip': ip_address, 'tables': {}}

    def _search_ip_sync(
        self, ip_address: str, time_range: str, limit_per_group: int
    ) -> Dict[str, Any]:
        import psycopg2
        from psycopg2.extras import RealDictCursor
        conn = None
        try:
            conn = self._get_connection()
            cur = conn.cursor(cursor_factory=RealDictCursor)

            qcfg = self.query_config or {}
            search_tables = qcfg.get('search_tables', [])

            results = {}
            total_hits = 0
            for tbl_cfg in search_tables[:10]:
                table_name = tbl_cfg.get('table')
                ip_columns = tbl_cfg.get('ip_columns', [])
                if not table_name or not ip_columns:
                    continue

                # Validate identifiers to prevent SQL injection
                safe_table = _safe_ident(table_name)
                conditions = []
                params = []
                for col in ip_columns:
                    safe_col = _safe_ident(col)
                    conditions.append(f"{safe_col}::text = %s")
                    params.append(ip_address)

                where_clause = ' OR '.join(conditions)
                # Count
                cur.execute(f"SELECT COUNT(*) AS cnt FROM {safe_table} WHERE {where_clause}", params)
                count = cur.fetchone().get('cnt', 0)
                if count == 0:
                    continue

                total_hits += count

                # Sample rows
                ts_col = self._find_timestamp_column(cur, table_name)
                order = f"ORDER BY {_safe_ident(ts_col)} DESC" if ts_col else ""
                params.append(limit_per_group)
                cur.execute(
                    f"SELECT * FROM {safe_table} WHERE {where_clause} {order} LIMIT %s",
                    params
                )
                rows = cur.fetchall()
                sample_hits = []
                for row in rows:
                    record = {}
                    for k, v in dict(row).items():
                        if isinstance(v, datetime):
                            record[k] = v.isoformat()
                        elif isinstance(v, (dict, list)):
                            record[k] = json.dumps(v, default=str)
                        else:
                            record[k] = str(v) if v is not None else None
                    record['_data_source'] = self.name
                    record['_data_source_id'] = self.source_id
                    record['_table'] = table_name
                    sample_hits.append(record)

                results[table_name] = {
                    'total': count,
                    'data_type': 'table',
                    'sample_hits': sample_hits,
                }

            cur.close()
            return {
                'ip': ip_address,
                'time_range': time_range,
                'source_id': self.source_id,
                'source_name': self.name,
                'total_tables': len(results),
                'total_hits': total_hits,
                'tables': results,
            }
        except Exception as e:
            logger.warning(f'[{self.name}] PG IP search error: {e}')
            return {'error': str(e), 'ip': ip_address, 'tables': {}}
        finally:
            if conn:
                try:
                    conn.close()
                except Exception:
                    pass

    async def close(self) -> None:
        pass  # psycopg2 connections are per-query, nothing to close


# ---------------------------------------------------------------------------
#  Data Source Manager (Registry)
# ---------------------------------------------------------------------------

# Factory mapping: source_type → adapter class
_ADAPTERS: Dict[str, type] = {
    'elasticsearch': ElasticsearchDataSource,
    'postgresql': PostgresDataSource,
}


class DataSourceManager:
    """
    Registry that holds all configured DataSource adapters and provides
    fan-out query methods across enabled sources.
    """

    def __init__(self):
        self._sources: Dict[int, BaseDataSource] = {}
        self._source_generations: Dict[int, int] = {}
        self._registry_lock = asyncio.Lock()

    @property
    def sources(self) -> Dict[int, BaseDataSource]:
        return dict(self._sources)

    def get_source(self, source_id: int) -> Optional[BaseDataSource]:
        return self._sources.get(source_id)

    async def invalidate_source(self, source_id: int) -> None:
        """Tombstone immediately; serialize resource cleanup with reloads.

        Do not wait for a slow reload to revoke a committed changed/deleted
        source. Generations also revoke adapters still being configured by it.
        No await occurs during this fail-closed registry mutation.
        """
        self._source_generations[source_id] = self._source_generations.get(source_id, 0) + 1
        source = self._sources.pop(source_id, None)
        if source is not None:
            source._configured = False
        async with self._registry_lock:
            if source is not None:
                try:
                    await source.close()
                except Exception:
                    logger.warning('Failed to close invalidated data source #%s', source_id)

    def get_enabled(self, capability: Optional[str] = None, *,
                    allowed_source_ids=None) -> List[BaseDataSource]:
        """Return enabled+configured sources, optionally filtered by capability."""
        out = []
        for s in self._sources.values():
            if allowed_source_ids is not None and s.source_id not in allowed_source_ids:
                continue
            if s.is_configured:
                if capability and not s.has_capability(capability):
                    continue
                out.append(s)
        return out

    def for_workspace(self, db, mission_id: int, actor_id: int, *, required_capability=None):
        """Return a per-request, fail-closed view; never mutate the global registry."""
        return WorkspaceDataSourceManager(self, db, mission_id, actor_id, required_capability)

    def get_es_sources(self) -> List[ElasticsearchDataSource]:
        """Convenience: all enabled ES sources."""
        return [s for s in self.get_enabled() if isinstance(s, ElasticsearchDataSource)]

    def get_pg_sources(self) -> List[PostgresDataSource]:
        """Convenience: all enabled PG sources."""
        return [s for s in self.get_enabled() if isinstance(s, PostgresDataSource)]

    async def reload_all(self, db_instance, decrypt_fn=None) -> int:
        """
        (Re)load all enabled sources from the database.
        Closes old adapters, creates and configures new ones.

        ``db_instance`` must have a ``list_data_sources(enabled_only)`` method.
        ``decrypt_fn`` is an optional callable to decrypt encrypted secrets
        (e.g. ``decrypt_token``).

        Returns number of successfully loaded sources.
        """
        async with self._registry_lock:
            return await self._reload_all_locked(db_instance, decrypt_fn)

    async def _reload_all_locked(self, db_instance, decrypt_fn=None) -> int:
        # Fetch first: a failed list must not erase the working registry.
        rows = db_instance.list_data_sources(enabled_only=True)
        generations = dict(self._source_generations)
        # Detach a snapshot before awaiting close. Invalidation may tombstone a
        # source while this lock is held, but cannot change our cleanup snapshot.
        old_sources = list(self._sources.values())
        self._sources = {}
        for src in old_sources:
            src._configured = False
        for src in old_sources:
            try:
                await src.close()
            except Exception:
                pass

        for row in rows:
            source_type = row.get('source_type', 'elasticsearch')
            adapter_cls = _ADAPTERS.get(source_type)
            if not adapter_cls:
                logger.warning(f"Unknown data source type '{source_type}' for source #{row['id']} ({row['name']})")
                continue

            conn_cfg = row.get('connection_config', {})
            if isinstance(conn_cfg, str):
                conn_cfg = json.loads(conn_cfg)
            conn_cfg = dict(conn_cfg)
            conn_cfg['_trusted_target_provider'] = lambda: db_instance.list_trusted_data_source_targets(enabled_only=True)
            query_cfg = row.get('query_config', {})
            if isinstance(query_cfg, str):
                query_cfg = json.loads(query_cfg)

            # Decrypt encrypted secrets if decrypt_fn is provided
            if decrypt_fn:
                if conn_cfg.get('password_encrypted'):
                    try:
                        decrypted = decrypt_fn(conn_cfg['password_encrypted'])
                        if decrypted is not None:
                            conn_cfg['_decrypted_password'] = decrypted
                        else:
                            logger.warning(f"Decryption returned None for password of source #{row['id']} — "
                                           f"password may have been encrypted with a different key")
                    except Exception as e:
                        logger.warning(f"Failed to decrypt password for source #{row['id']}: {e}")
                if conn_cfg.get('api_key_encrypted'):
                    try:
                        decrypted = decrypt_fn(conn_cfg['api_key_encrypted'])
                        if decrypted is not None:
                            conn_cfg['_decrypted_api_key'] = decrypted
                        else:
                            logger.warning(f"Decryption returned None for API key of source #{row['id']}")
                    except Exception as e:
                        logger.warning(f"Failed to decrypt API key for source #{row['id']}: {e}")

            adapter = adapter_cls(
                source_id=row['id'],
                name=row['name'],
                connection_config=conn_cfg,
                query_config=query_cfg,
                capabilities=row.get('capabilities', []),
            )
            try:
                await adapter.configure()
                # An older reload may have read this row before a concurrent
                # committed edit/delete. It must not resurrect the old adapter.
                if self._source_generations.get(row['id'], 0) != generations.get(row['id'], 0):
                    adapter._configured = False
                    await adapter.close()
                    continue
                self._sources[row['id']] = adapter
                logger.info(f"Loaded data source #{row['id']} '{row['name']}' ({source_type})")
            except Exception as e:
                logger.error(f"Failed to configure data source #{row['id']} '{row['name']}': {e}")

        # An invalidation can remove a published source during a later await.
        loaded = len(self._sources)
        logger.info(f"DataSourceManager: {loaded}/{len(rows)} sources loaded")
        return loaded

    # -- fan-out query methods ------------------------------------------------

    async def search_all_contextual(
        self,
        ips: List[str] = None,
        mitre_techniques: List[str] = None,
        cves: List[str] = None,
        keywords: List[str] = None,
        limit: int = 10,
        timeout: float = 3.0,
        *,
        allowed_source_ids=None,
    ) -> List[Dict[str, Any]]:
        """
        Fan out contextual search across all sources that have the
        'contextual_suggestions' capability.  Returns merged results.
        """
        sources = (self.get_enabled('contextual_suggestions') if allowed_source_ids is None
                   else self.get_enabled('contextual_suggestions', allowed_source_ids=allowed_source_ids))
        if not sources:
            return []

        async def _search_one(src: BaseDataSource):
            try:
                return await asyncio.wait_for(
                    src.search_contextual(
                        ips=ips,
                        mitre_techniques=mitre_techniques,
                        cves=cves,
                        keywords=keywords,
                        limit=limit,
                    ),
                    timeout=timeout,
                )
            except asyncio.TimeoutError:
                logger.warning(f'[{src.name}] contextual search timed out')
                return []
            except Exception as e:
                logger.warning(f'[{src.name}] contextual search error: {e}')
                return []

        all_results = await asyncio.gather(*[_search_one(s) for s in sources])
        merged = []
        for batch in all_results:
            merged.extend(batch)

        # Sort by score if available, else keep order and truncate
        merged.sort(key=lambda x: x.get('score', 0), reverse=True)
        return merged[:limit * 2]  # slightly generous limit

    async def search_all_ip(
        self,
        ip_address: str,
        time_range: str = '7d',
        limit_per_group: int = 5,
        timeout: float = 10.0,
        *,
        capability: str,
        allowed_source_ids=None,
    ) -> Dict[str, Any]:
        """Fan out using the caller's explicit permission; never broaden on empty."""
        if capability not in ('search', 'ai_tools'):
            raise ValueError('IP search capability must be search or ai_tools')
        sources = (self.get_enabled(capability) if allowed_source_ids is None
                   else self.get_enabled(capability, allowed_source_ids=allowed_source_ids))
        if not sources:
            return {'ip': ip_address, 'total_hits': 0, 'sources': []}

        async def _search_one(src: BaseDataSource):
            try:
                return await asyncio.wait_for(
                    src.search_ip(ip_address, time_range, limit_per_group),
                    timeout=timeout,
                )
            except asyncio.TimeoutError:
                return {'error': 'Timed out', 'source_name': src.name}
            except Exception as e:
                return {'error': str(e), 'source_name': src.name}

        all_results = await asyncio.gather(*[_search_one(s) for s in sources])
        total_hits = sum(r.get('total_hits', 0) for r in all_results if not r.get('error'))
        return {
            'ip': ip_address,
            'time_range': time_range,
            'total_hits': total_hits,
            'total_sources': len(all_results),
            'sources': all_results,
        }

    async def discover_all_schema(self, timeout: float = 10.0, *, allowed_source_ids=None) -> List[Dict[str, Any]]:
        """Discover schema (indices/tables) from all enabled sources."""
        sources = (self.get_enabled('ai_tools') if allowed_source_ids is None
                   else self.get_enabled('ai_tools', allowed_source_ids=allowed_source_ids))
        if not sources:
            return []

        async def _discover_one(src: BaseDataSource):
            try:
                schema = await asyncio.wait_for(src.discover_schema(), timeout=timeout)
                for item in schema:
                    item['_data_source'] = src.name
                    item['_data_source_id'] = src.source_id
                    item['_source_type'] = src.source_type
                return schema
            except Exception as e:
                logger.warning(f'[{src.name}] Schema discovery error: {e}')
                return []

        all_results = await asyncio.gather(*[_discover_one(s) for s in sources])
        merged = []
        for batch in all_results:
            merged.extend(batch)
        return merged

    async def test_source(self, source_id: int,
                          connection_config: Dict[str, Any],
                          source_type: str = 'elasticsearch',
                          query_config: Dict[str, Any] = None) -> Dict[str, Any]:
        """
        Test connectivity for a source (may be an unsaved/ad-hoc config).
        Creates a temporary adapter, tests, then closes.
        """
        adapter_cls = _ADAPTERS.get(source_type)
        if not adapter_cls:
            return {'ok': False, 'error': f'Unknown source type: {source_type}'}

        adapter = adapter_cls(
            source_id=source_id or 0,
            name='test',
            connection_config=connection_config,
            query_config=query_config or {},
            capabilities=[],
        )
        try:
            await adapter.configure()
            result = await adapter.test_connection()
            return result
        except Exception as e:
            return {'ok': False, 'error': str(e)}
        finally:
            await adapter.close()

    async def close_all(self) -> None:
        async with self._registry_lock:
            sources = list(self._sources.values())
            self._sources = {}
            for src in sources:
                src._configured = False
            for src in sources:
                try:
                    await src.close()
                except Exception:
                    pass


class WorkspaceDataSourceManager:
    """Narrow query interface; every operation resolves current policy afresh."""

    def __init__(self, manager, db, mission_id, actor_id, required_capability=None):
        self._manager = manager
        self._db = db
        self._mission_id = mission_id
        self._actor_id = actor_id
        self._required_capability = required_capability

    def _allowed(self):
        from hunt_source_assignments import get_query_source_ids
        return get_query_source_ids(self._db, self._mission_id, self._actor_id)

    def get_enabled(self, capability=None):
        allowed = self._allowed()
        return [
            source for source in self._manager.get_enabled(capability)
            if source.source_id in allowed
            and (not self._required_capability or source.has_capability(self._required_capability))
        ]

    def get_source(self, source_id):
        return next((source for source in self.get_enabled() if source.source_id == source_id), None)

    def get_es_sources(self):
        allowed = self._allowed()
        return [
            source for source in self._manager.get_es_sources()
            if source.source_id in allowed
            and (not self._required_capability or source.has_capability(self._required_capability))
        ]

    async def search_all_contextual(self, *args, **kwargs):
        if 'allowed_source_ids' in kwargs:
            raise ValueError("Workspace source policy cannot be overridden")
        allowed = frozenset(source.source_id for source in self.get_enabled('contextual_suggestions'))
        return await self._manager.search_all_contextual(*args, **kwargs, allowed_source_ids=allowed)

    async def search_all_ip(self, *args, **kwargs):
        if 'allowed_source_ids' in kwargs:
            raise ValueError("Workspace source policy cannot be overridden")
        capability = kwargs.get('capability')
        allowed = frozenset(source.source_id for source in self.get_enabled(capability))
        return await self._manager.search_all_ip(*args, **kwargs, allowed_source_ids=allowed)

    async def discover_all_schema(self, *args, **kwargs):
        if 'allowed_source_ids' in kwargs:
            raise ValueError("Workspace source policy cannot be overridden")
        allowed = frozenset(source.source_id for source in self.get_enabled('ai_tools'))
        return await self._manager.discover_all_schema(*args, **kwargs, allowed_source_ids=allowed)


# Module-level singleton
ds_manager = DataSourceManager()
