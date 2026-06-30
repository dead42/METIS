"""
Elasticsearch Integration Service for METIS.

Provides async querying of an external Elasticsearch instance.
Supports:
  - Contextual search (tokens extracted from investigation text)
  - Index discovery (find what data is available)
  - Field mapping discovery (understand schema of any index)
  - Flexible multi-index search (adaptive queries per data type)
Connection details are stored in the elasticsearch_config DB table.
"""

import asyncio
import logging
import ssl
import json
import re
from typing import Any, Dict, List, Optional, Tuple
from datetime import datetime, timedelta

import httpx

logger = logging.getLogger(__name__)


class ElasticsearchService:
    """Lightweight async Elasticsearch client using httpx (no elasticsearch-py dependency)."""

    def __init__(self):
        self._config: Optional[Dict[str, Any]] = None
        self._client: Optional[httpx.AsyncClient] = None

    def configure(self, config: Dict[str, Any]):
        """Load config from the DB row dict and (re)create the httpx client."""
        self._config = config
        # Close old client if reconfiguring
        if self._client:
            try:
                asyncio.get_event_loop().create_task(self._client.aclose())
            except Exception:
                pass
            self._client = None

    @property
    def is_configured(self) -> bool:
        return bool(self._config and self._config.get('enabled') and self._config.get('url'))

    def _get_client(self) -> httpx.AsyncClient:
        """Lazy-create the httpx async client."""
        if self._client is None:
            cfg = self._config or {}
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
            if auth_type == 'basic' and cfg.get('username'):
                password = cfg.get('_decrypted_password', '')
                auth = httpx.BasicAuth(cfg['username'], password)
            elif auth_type == 'api_key' and cfg.get('_decrypted_api_key'):
                headers['Authorization'] = f"ApiKey {cfg['_decrypted_api_key']}"

            self._client = httpx.AsyncClient(
                base_url=cfg['url'].rstrip('/'),
                headers=headers,
                auth=auth,
                verify=verify,
                timeout=timeout,
            )
        return self._client

    async def test_connection(self) -> Dict[str, Any]:
        """Test connectivity to the configured ES instance. Returns status info."""
        if not self._config or not self._config.get('url'):
            return {'ok': False, 'error': 'No Elasticsearch URL configured'}
        try:
            client = self._get_client()
            resp = await client.get('/')
            resp.raise_for_status()
            info = resp.json()
            return {
                'ok': True,
                'cluster_name': info.get('cluster_name', 'unknown'),
                'version': info.get('version', {}).get('number', 'unknown'),
                'tagline': info.get('tagline', ''),
            }
        except httpx.ConnectError as e:
            return {'ok': False, 'error': f'Connection failed: {e}'}
        except httpx.TimeoutException:
            return {'ok': False, 'error': 'Connection timed out'}
        except Exception as e:
            return {'ok': False, 'error': str(e)}

    async def search_contextual(
        self,
        ips: List[str] = None,
        mitre_techniques: List[str] = None,
        cves: List[str] = None,
        keywords: List[str] = None,
        limit: int = 10,
    ) -> List[Dict[str, Any]]:
        """
        Build a bool/should ES query from the extracted tokens and return
        normalised hit dicts.
        """
        if not self.is_configured:
            return []

        cfg = self._config
        fm = cfg.get('field_mapping') or {}
        if isinstance(fm, str):
            fm = json.loads(fm)

        should_clauses: List[Dict] = []

        # --- IP clauses ---
        ip_fields = fm.get('ip_fields', ['source.ip', 'destination.ip'])
        for ip in (ips or [])[:10]:
            for field in ip_fields:
                should_clauses.append({'term': {field: ip}})

        # --- MITRE technique clauses ---
        mitre_field = fm.get('mitre_field', 'threat.technique.id')
        for mt in (mitre_techniques or [])[:10]:
            should_clauses.append({'term': {mitre_field: mt}})
            # Also search lowercase variant
            should_clauses.append({'term': {mitre_field: mt.lower()}})

        # --- CVE clauses ---
        cve_field = fm.get('cve_field', 'vulnerability.id')
        desc_field = fm.get('description_field', 'message')
        for cve in (cves or [])[:5]:
            should_clauses.append({'term': {cve_field: cve}})
            should_clauses.append({'match_phrase': {desc_field: cve}})

        # --- Keyword clauses ---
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

        index_pattern = cfg.get('index_pattern', '*')
        max_results = min(limit, cfg.get('max_results', 10), 20)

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
            resp = await client.post(
                f'/{index_pattern}/_search',
                json=body,
            )
            resp.raise_for_status()
            data = resp.json()
            hits = data.get('hits', {}).get('hits', [])
            return self._normalise_hits(hits, fm)
        except httpx.TimeoutException:
            logger.warning('Elasticsearch query timed out')
            return []
        except Exception as e:
            logger.warning(f'Elasticsearch query failed: {e}')
            return []

    # ------------------------------------------------------------------
    #  Index & field discovery
    # ------------------------------------------------------------------

    async def discover_indices(self) -> List[Dict[str, Any]]:
        """
        Return a list of available indices with doc count and size.
        Groups by base pattern (strips date suffixes) and categorises by
        data type inferred from the index name.
        """
        if not self.is_configured:
            return []
        try:
            client = self._get_client()
            resp = await client.get('/_cat/indices?format=json&h=index,docs.count,store.size,status&expand_wildcards=all')
            resp.raise_for_status()
            raw = resp.json()
            indices = []
            for idx in raw:
                name = idx.get('index', '')
                if name.startswith('.') and not name.startswith('.ds-'):  # skip system indices but keep data streams
                    continue
                indices.append({
                    'index': name,
                    'docs_count': int(idx.get('docs.count', 0) or 0),
                    'store_size': idx.get('store.size', ''),
                    'status': idx.get('status', ''),
                    'data_type': self._classify_index(name),
                })
            # Sort by doc count desc
            indices.sort(key=lambda x: x['docs_count'], reverse=True)
            return indices
        except Exception as e:
            logger.warning(f'Index discovery failed: {e}')
            return []

    @staticmethod
    def _classify_index(name: str) -> str:
        """Infer data type from index name."""
        n = name.lower()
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

    async def get_field_mappings(self, index_pattern: str) -> Dict[str, Any]:
        """
        Get field capabilities for an index pattern.  Returns a dict of
        field_name → {type, searchable, aggregatable} limited to the most
        useful fields.
        """
        if not self.is_configured:
            return {}
        try:
            client = self._get_client()
            resp = await client.get(f'/{index_pattern}/_field_caps?fields=*')
            resp.raise_for_status()
            raw = resp.json().get('fields', {})
            fields = {}
            # Filter to useful fields (skip internal/meta)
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
                    break  # take first type mapping
            return fields
        except Exception as e:
            logger.warning(f'Field mapping discovery failed for {index_pattern}: {e}')
            return {}

    async def find_ip_fields(self, index_pattern: str) -> List[str]:
        """Discover which fields in an index contain IP data."""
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

    # ------------------------------------------------------------------
    #  Flexible search (adaptive per-index)
    # ------------------------------------------------------------------

    async def search_flexible(
        self,
        index_pattern: str,
        queries: List[Dict[str, Any]],
        time_range: Optional[str] = None,
        time_field: str = '@timestamp',
        limit: int = 15,
        sort_field: Optional[str] = None,
    ) -> Dict[str, Any]:
        """
        Run a flexible bool/should search against any index pattern.
        
        ``queries`` is a list of raw ES query clauses (term, match, etc.)
        that will be placed inside a bool/should.
        
        ``time_range`` can be '1h','6h','24h','7d','30d','90d' and adds
        a range filter on ``time_field``.

        Returns: {total, hits: [...normalised dicts...], index_pattern, raw_aggs}
        """
        if not self.is_configured:
            return {'total': 0, 'hits': [], 'error': 'Elasticsearch not configured'}

        must_clauses = []
        if time_range:
            gte = self._parse_time_range(time_range)
            if gte:
                must_clauses.append({'range': {time_field: {'gte': gte, 'format': 'strict_date_optional_time'}}})

        body: Dict[str, Any] = {
            'size': min(limit, 50),
            'query': {
                'bool': {
                    'should': queries,
                    'minimum_should_match': 1,
                }
            },
            'sort': [{sort_field or time_field: {'order': 'desc', 'unmapped_type': 'date'}}],
            '_source': True,
        }
        if must_clauses:
            body['query']['bool']['filter'] = must_clauses

        try:
            client = self._get_client()
            search_url = f'/{index_pattern}/_search'
            # Include data streams in wildcard resolution
            if '*' in index_pattern or '?' in index_pattern:
                search_url += '?expand_wildcards=all'
            resp = await client.post(
                search_url,
                json=body,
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
                'index_pattern': index_pattern,
            }
        except httpx.TimeoutException:
            logger.warning(f'Flexible search timed out for {index_pattern}')
            return {'total': 0, 'hits': [], 'error': 'Search timed out'}
        except Exception as e:
            logger.warning(f'Flexible search failed for {index_pattern}: {e}')
            return {'total': 0, 'hits': [], 'error': str(e)}

    async def count_by_index(
        self,
        queries: List[Dict[str, Any]],
        time_range: Optional[str] = None,
        time_field: str = '@timestamp',
    ) -> List[Dict[str, Any]]:
        """
        Search across all indices (``*``) and return per-index hit counts.
        Useful for discovering which indices contain relevant data before
        doing deeper searches.
        """
        if not self.is_configured:
            return []

        must_clauses = []
        if time_range:
            gte = self._parse_time_range(time_range)
            if gte:
                must_clauses.append({'range': {time_field: {'gte': gte, 'format': 'strict_date_optional_time'}}})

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
                '/*/_search?expand_wildcards=all',
                json=body,
                timeout=httpx.Timeout(connect=5.0, read=15.0, write=5.0, pool=5.0),
            )
            resp.raise_for_status()
            data = resp.json()
            total = data.get('hits', {}).get('total', {})
            total_val = total.get('value', 0) if isinstance(total, dict) else total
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
            logger.warning(f'count_by_index failed: {e}')
            return []

    async def search_ip_across_indices(
        self,
        ip_address: str,
        time_range: str = '7d',
        limit_per_index: int = 5,
    ) -> Dict[str, Any]:
        """
        Comprehensive IP search: first discover which indices have hits,
        then pull sample docs from each. Returns per-index results.
        """
        if not self.is_configured:
            return {'error': 'Elasticsearch not configured', 'indices': {}}

        # Build broad IP query — search common IP field names
        # Covers ECS, Zeek, Suricata, and common vendor schemas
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

        # Step 1: find which indices have hits
        index_counts = await self.count_by_index(ip_queries, time_range=time_range)

        # Step 2: fetch sample docs from top indices
        results = {}
        for idx_info in index_counts[:10]:  # top 10 indices
            idx_name = idx_info['index']
            search_result = await self.search_flexible(
                index_pattern=idx_name,
                queries=ip_queries,
                time_range=time_range,
                limit=limit_per_index,
            )
            results[idx_name] = {
                'total': idx_info['count'],
                'data_type': idx_info['data_type'],
                'sample_hits': search_result.get('hits', []),
            }

        return {
            'ip': ip_address,
            'time_range': time_range,
            'total_indices': len(results),
            'total_hits': sum(ic['count'] for ic in index_counts),
            'indices': results,
        }

    # ------------------------------------------------------------------
    #  Helpers
    # ------------------------------------------------------------------

    @staticmethod
    def _parse_time_range(time_range: str) -> Optional[str]:
        """Convert shorthand like '24h','7d' to ISO timestamp."""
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
        """
        Normalise ES hits without assuming a fixed schema.
        Extracts common fields when present, preserves the full _source
        under a 'fields' key for the LLM to inspect.
        """
        results = []
        for hit in hits:
            src = hit.get('_source', {})
            # Extract common ECS / well-known fields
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
            # Remove empty fields to save context tokens
            record = {k: v for k, v in record.items() if v not in ('', None, 0)}
            # Preserve id and index always
            record.setdefault('id', hit.get('_id', ''))
            record.setdefault('index', hit.get('_index', ''))
            results.append(record)
        return results

    def _normalise_hits(self, hits: list, fm: dict) -> List[Dict[str, Any]]:
        """Convert raw ES hits into a uniform list of dicts for the frontend."""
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
            })
        return results

    @staticmethod
    def _deep_get(d: dict, dotted_key: str, default=''):
        """Resolve a dotted key path like 'source.ip' from a nested dict."""
        keys = dotted_key.split('.')
        val = d
        for k in keys:
            if isinstance(val, dict):
                val = val.get(k)
            else:
                return default
            if val is None:
                return default
        # If the value is a list, join
        if isinstance(val, list):
            return ', '.join(str(v) for v in val[:5])
        return val

    @staticmethod
    def _truncate(text, length=300):
        if not text or not isinstance(text, str):
            return str(text) if text else ''
        return text[:length] + ('...' if len(text) > length else '')

    async def close(self):
        if self._client:
            await self._client.aclose()
            self._client = None


# Module-level singleton
es_service = ElasticsearchService()
