"""Focused security regression tests for external data-source targets."""

import asyncio
import json
import pathlib
import sys
import threading
import unittest
from datetime import datetime, timezone
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock, patch

import httpx
from fastapi.testclient import TestClient

BACKEND_DIR = pathlib.Path(__file__).resolve().parents[1]
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from data_sources_service import (
    DataSourceManager,
    BoundedTargetPolicyEvaluator,
    TargetPolicyEvaluationBusy,
    ElasticsearchDataSource,
    PostgresDataSource,
    build_connector_url,
    enforce_trusted_target_policy,
    classify_connection_error,
    is_target_trusted,
    normalize_connection_config,
    normalize_trusted_target,
)
from database import DatabaseHandler
# Importing main constructs its DB handler. Unit tests must never open the
# developer's configured database, even before endpoint mocks are installed.
with patch('database.pool.ThreadedConnectionPool'):
    import main as app_main
from auth import SessionData
from ai_service import ToolExecutor
from data_source_preview import PreviewError

class DataSourceTargetValidationTests(unittest.TestCase):
    def test_legacy_url_migrates_to_structured_elasticsearch_target(self):
        config = normalize_connection_config('elasticsearch', {
            'url': 'https://10.30.100.25:9200/elastic',
        })
        self.assertEqual(config['host'], '10.30.100.25')
        self.assertEqual(config['port'], 9200)
        self.assertEqual(config['base_path'], '/elastic')
        self.assertNotIn('url', config)
        self.assertEqual(build_connector_url(config), 'https://10.30.100.25:9200/elastic')
        self.assertTrue(config['verify_ssl'])

    def test_url_only_payload_with_blank_structured_fields_is_accepted(self):
        config = normalize_connection_config('elasticsearch', {
            'url': 'https://elastic.example.com:9243/es',
            'scheme': '', 'host': '', 'port': '', 'base_path': '',
        })
        self.assertEqual(config['host'], 'elastic.example.com')
        self.assertEqual(config['port'], 9243)
        self.assertEqual(config['base_path'], '/es')

    def test_proxied_url_without_a_port_uses_the_scheme_default(self):
        https_config = normalize_connection_config('elasticsearch', {
            'url': 'https://kibana.example.com/elasticsearch',
        })
        self.assertEqual(https_config['port'], 443)
        self.assertEqual(build_connector_url(https_config), 'https://kibana.example.com:443/elasticsearch')
        http_config = normalize_connection_config('elasticsearch', {'url': 'http://es.example.com'})
        self.assertEqual(http_config['port'], 80)

    def test_ipv6_target_is_bracketed_when_url_is_constructed(self):
        config = normalize_connection_config('elasticsearch', {
            'host': '2001:4860:4860::8888', 'port': 9243,
        })
        self.assertEqual(build_connector_url(config), 'https://[2001:4860:4860::8888]:9243')

    def test_rejects_userinfo_and_bad_base_path(self):
        with self.assertRaisesRegex(ValueError, 'cannot include credentials'):
            normalize_connection_config('elasticsearch', {'url': 'https://admin:secret@es.example:9200'})
        with self.assertRaisesRegex(ValueError, 'Base path'):
            normalize_connection_config('elasticsearch', {'host': '10.30.100.25', 'base_path': '/x?token=secret'})

    def test_rejects_invalid_port_and_host(self):
        with self.assertRaisesRegex(ValueError, 'Port must be between'):
            normalize_connection_config('elasticsearch', {'host': '10.30.100.25', 'port': 65536})
        with self.assertRaisesRegex(ValueError, 'Host'):
            normalize_connection_config('elasticsearch', {'host': 'https://es.example'})
        with self.assertRaisesRegex(ValueError, 'invalid port'):
            normalize_connection_config('elasticsearch', {'url': 'https://es.example:not-a-port'})

    def test_verify_ssl_defaults_secure_and_preserves_explicit_false(self):
        self.assertTrue(normalize_connection_config('elasticsearch', {'host': 'es.example'})['verify_ssl'])
        self.assertFalse(normalize_connection_config('elasticsearch', {'host': 'es.example', 'verify_ssl': False})['verify_ssl'])

    def test_verify_ssl_rejects_non_boolean_values(self):
        with self.assertRaisesRegex(ValueError, 'verify_ssl must be a boolean'):
            normalize_connection_config('elasticsearch', {'host': 'es.example', 'verify_ssl': 'false'})

    def test_target_policy_defaults_to_deny_and_matches_ip_cidr_and_enabled_flag(self):
        self.assertFalse(is_target_trusted('10.30.100.25', []))
        self.assertTrue(is_target_trusted('10.30.100.25', [{'target_kind': 'cidr', 'target_value': '10.30.0.0/16', 'enabled': True}]))
        self.assertFalse(is_target_trusted('10.30.100.25', [{'target_kind': 'cidr', 'target_value': '10.30.0.0/16', 'enabled': False}]))

    def test_hostname_approval_covers_all_current_and_rotated_dns_answers(self):
        targets = [
            {'target_kind': 'hostname', 'target_value': 'securityonion.local', 'enabled': True},
        ]
        with patch('data_sources_service.resolve_target_addresses', return_value=[
            app_main.ipaddress.ip_address('10.30.100.25'),
            app_main.ipaddress.ip_address('10.30.101.25'),
        ]):
            self.assertTrue(is_target_trusted('securityonion.local', targets))

    def test_hostname_approval_does_not_authorize_another_hostname(self):
        targets = [{'target_kind': 'hostname', 'target_value': 'securityonion.local', 'enabled': True}]
        with patch('data_sources_service.resolve_target_addresses', return_value=[
            app_main.ipaddress.ip_address('10.30.101.25'),
        ]):
            self.assertFalse(is_target_trusted('other.local', targets))

    def test_hostname_approval_is_case_and_trailing_dot_insensitive(self):
        targets = [{'target_kind': 'hostname', 'target_value': 'SecurityOnion.Local.', 'enabled': True}]
        with patch('data_sources_service.resolve_target_addresses', return_value=[
            app_main.ipaddress.ip_address('10.30.101.25'),
        ]):
            self.assertTrue(is_target_trusted('SECURITYONION.LOCAL', targets))

    def test_hostname_approval_does_not_authorize_disabled_entry_or_unresolved_name(self):
        targets = [{'target_kind': 'hostname', 'target_value': 'securityonion.local', 'enabled': False}]
        with patch('data_sources_service.resolve_target_addresses', return_value=[
            app_main.ipaddress.ip_address('10.30.101.25'),
        ]):
            self.assertFalse(is_target_trusted('securityonion.local', targets))
        with patch('data_sources_service.resolve_target_addresses', side_effect=ValueError('Unable to resolve the configured hostname')):
            with self.assertRaisesRegex(ValueError, 'Unable to resolve'):
                is_target_trusted('securityonion.local', [
                    {'target_kind': 'hostname', 'target_value': 'securityonion.local', 'enabled': True},
                ])

    def test_denial_message_names_the_resolved_address_that_needs_approval(self):
        targets = []
        config = {'host': 'securityonion.local', '_trusted_targets': targets}
        with patch('data_sources_service.resolve_target_addresses', return_value=[
            app_main.ipaddress.ip_address('10.30.101.25'),
        ]):
            with self.assertRaises(ValueError) as denial:
                enforce_trusted_target_policy(config)
        message = str(denial.exception)
        self.assertIn('10.30.101.25', message)
        self.assertIn('not enabled', message)
        self.assertIn('Approve this exact hostname', message)

    def test_denial_message_for_a_literal_ip_asks_for_an_ip_or_cidr_entry(self):
        with self.assertRaisesRegex(ValueError, r'10\.30\.100\.25 is not enabled'):
            enforce_trusted_target_policy({'host': '10.30.100.25', '_trusted_targets': []})

    def test_policy_provider_is_queried_at_enforcement_time(self):
        targets = []
        config = {'host': '10.30.100.25', '_trusted_target_provider': lambda: targets}
        with self.assertRaisesRegex(ValueError, 'not enabled'):
            enforce_trusted_target_policy(config)
        targets.append({'target_kind': 'ip', 'target_value': '10.30.100.25', 'enabled': True})
        enforce_trusted_target_policy(config)

    def test_hostname_with_approved_dns_address_is_trusted(self):
        targets = [
            {'target_kind': 'hostname', 'target_value': 'securityonion.local', 'enabled': True},
            {'target_kind': 'ip', 'target_value': '10.30.100.25', 'enabled': True},
        ]
        with patch('data_sources_service.resolve_target_addresses', return_value=[
            app_main.ipaddress.ip_address('10.30.100.25'),
        ]):
            self.assertTrue(is_target_trusted('securityonion.local', targets))
        self.assertEqual(normalize_connection_config('elasticsearch', {'host': 'securityonion.local'})['host'], 'securityonion.local')

    def test_trusted_target_validation_canonicalizes_values(self):
        self.assertEqual(normalize_trusted_target('ip', '10.30.100.25'), ('ip', '10.30.100.25'))
        self.assertEqual(normalize_trusted_target('cidr', '10.30.100.25/24'), ('cidr', '10.30.100.0/24'))
        self.assertEqual(normalize_trusted_target('hostname', 'SecurityOnion.Local.'), ('hostname', 'securityonion.local'))

    def test_connection_errors_are_safe_and_actionable(self):
        error = classify_connection_error(httpx.ConnectError('certificate verify failed for https://user:secret@host'))
        self.assertIn('TLS verification failed', error)
        self.assertNotIn('secret', error)


class ConnectorIsolationTests(unittest.TestCase):
    def test_normalise_hits_extracts_common_mac_fields(self):
        source = ElasticsearchDataSource(1, 'test', {}, {}, [])
        hits = source._normalise_hits_generic([
            {'_id': 'ecs', '_source': {
                'source': {'ip': '192.0.2.10', 'mac': 'AA:BB:CC:DD:EE:01'},
                'destination': {'ip': '192.0.2.20', 'mac': 'AA:BB:CC:DD:EE:02'},
            }},
            {'_id': 'zeek', '_source': {
                'id': {'orig_h': '192.0.2.10', 'orig_l2_addr': 'AA:BB:CC:DD:EE:03',
                       'resp_h': '192.0.2.20', 'resp_l2_addr': 'AA:BB:CC:DD:EE:04'},
            }},
            {'_id': 'flat', '_source': {
                'src_ip': '192.0.2.10', 'src_mac': 'AA:BB:CC:DD:EE:05',
                'dst_ip': '192.0.2.20', 'dst_mac': 'AA:BB:CC:DD:EE:06',
            }},
        ])
        self.assertEqual(hits[0]['source_mac'], 'AA:BB:CC:DD:EE:01')
        self.assertEqual(hits[0]['dest_mac'], 'AA:BB:CC:DD:EE:02')
        self.assertEqual(hits[1]['source_mac'], 'AA:BB:CC:DD:EE:03')
        self.assertEqual(hits[1]['dest_mac'], 'AA:BB:CC:DD:EE:04')
        self.assertEqual(hits[2]['source_mac'], 'AA:BB:CC:DD:EE:05')
        self.assertEqual(hits[2]['dest_mac'], 'AA:BB:CC:DD:EE:06')

    def test_elasticsearch_connector_does_not_inherit_proxy_environment(self):
        captured = {}

        class FakeClient:
            async def aclose(self):
                pass

        def make_client(**kwargs):
            captured.update(kwargs)
            return FakeClient()

        config = normalize_connection_config('elasticsearch', {'host': '10.30.100.25'})
        config['_trusted_targets'] = [{'target_kind': 'ip', 'target_value': '10.30.100.25', 'enabled': True}]
        source = ElasticsearchDataSource(1, 'test', config, {}, [])
        with patch('data_sources_service.httpx.AsyncClient', side_effect=make_client):
            asyncio.run(source.configure())
        self.assertFalse(captured['trust_env'])

    def test_elasticsearch_connector_passes_verify_false_without_changing_transport_settings(self):
        captured = {}

        class FakeClient:
            async def aclose(self):
                pass

        def make_client(**kwargs):
            captured.update(kwargs)
            return FakeClient()

        config = normalize_connection_config('elasticsearch', {'host': '10.30.100.25', 'verify_ssl': False})
        config['_trusted_targets'] = [{'target_kind': 'ip', 'target_value': '10.30.100.25', 'enabled': True}]
        source = ElasticsearchDataSource(1, 'test', config, {}, [])
        with patch('data_sources_service.httpx.AsyncClient', side_effect=make_client):
            asyncio.run(source.configure())
        self.assertFalse(captured['verify'])
        self.assertFalse(captured['trust_env'])

    def test_unknown_auth_type_cannot_configure_an_adapter(self):
        source = ElasticsearchDataSource(
            1, 'test', {'host': '10.30.100.25', 'auth_type': 'unknown', '_trusted_targets': [
                {'target_kind': 'ip', 'target_value': '10.30.100.25', 'enabled': True},
            ]}, {}, [],
        )
        asyncio.run(source.configure())
        self.assertFalse(source.is_configured)


class DataSourceEndpointTests(unittest.TestCase):
    def setUp(self):
        self.user = SessionData(
            analyst_id=7, analyst_name='Admin', email='admin@example.test', is_admin=True,
            must_change_password=False, created_at=datetime.now(timezone.utc),
            last_activity=datetime.now(timezone.utc),
        )
        self.stored_source = {
            'id': 9,
            'name': 'Security Onion',
            'source_type': 'elasticsearch',
            'connection_config': {'host': '10.30.100.25', 'port': 9200, 'verify_ssl': True},
            'query_config': {},
        }
        self.trusted_targets = [
            {'target_kind': 'cidr', 'target_value': '10.30.100.0/24', 'enabled': True},
        ]

    def test_submitted_edits_do_not_update_persisted_health_status(self):
        fake_db = MagicMock()
        fake_db.get_data_source.return_value = self.stored_source
        fake_db.list_trusted_data_source_targets.return_value = self.trusted_targets
        fake_manager = MagicMock()
        fake_manager.test_source = AsyncMock(return_value={'ok': True})
        payload = app_main.DataSourceTestRequest(
            source_type='elasticsearch',
            connection_config={'host': '10.30.100.26', 'port': 9200},
        )
        with patch.object(app_main, 'db', fake_db), \
             patch.object(app_main, 'ds_manager', fake_manager), \
             patch.object(app_main, 'get_current_user', return_value=self.user):
            result = asyncio.run(app_main.test_data_source(9, payload, 'session'))
        self.assertTrue(result['ok'])
        fake_db.update_data_source_test_status.assert_not_called()
        self.assertEqual(fake_db.add_audit_log.call_args.kwargs['action'], 'data_source_tested')

    def test_invalid_verify_ssl_returns_http_400_on_write_and_test_endpoints(self):
        fake_db = MagicMock()
        fake_db.get_data_source.return_value = self.stored_source
        fake_db.list_trusted_data_source_targets.return_value = self.trusted_targets
        fake_manager = MagicMock()
        fake_manager.reload_all = AsyncMock()
        fake_manager.invalidate_source = AsyncMock()
        invalid_config = {'host': '10.30.100.25', 'port': 9200, 'verify_ssl': 'false'}
        create_payload = app_main.DataSourceRequest(
            name='Security Onion', connection_config=invalid_config,
        )
        update_payload = app_main.DataSourceRequest(
            name='Security Onion', connection_config=invalid_config,
        )
        test_payload = app_main.DataSourceTestRequest(
            source_type='elasticsearch', connection_config=invalid_config,
        )
        with patch.object(app_main, 'db', fake_db), \
             patch.object(app_main, 'ds_manager', fake_manager), \
             patch.object(app_main, 'get_current_user', return_value=self.user):
            with self.assertRaisesRegex(app_main.HTTPException, 'verify_ssl must be a boolean') as create_error:
                asyncio.run(app_main.create_data_source(create_payload, 'session'))
            with self.assertRaisesRegex(app_main.HTTPException, 'verify_ssl must be a boolean') as update_error:
                asyncio.run(app_main.update_data_source(9, update_payload, 'session'))
            with self.assertRaisesRegex(app_main.HTTPException, 'verify_ssl must be a boolean') as stored_test_error:
                asyncio.run(app_main.test_data_source(9, test_payload, 'session'))
            with self.assertRaisesRegex(app_main.HTTPException, 'verify_ssl must be a boolean') as adhoc_test_error:
                asyncio.run(app_main.test_data_source_adhoc(test_payload, 'session'))
        for error in (create_error, update_error, stored_test_error, adhoc_test_error):
            self.assertEqual(error.exception.status_code, 400)

    def test_stored_test_persists_safe_status_and_audit_is_redacted(self):
        fake_db = MagicMock()
        fake_db.get_data_source.return_value = self.stored_source
        fake_db.list_trusted_data_source_targets.return_value = self.trusted_targets
        fake_manager = MagicMock()
        fake_manager.test_source = AsyncMock(return_value={'ok': False, 'error': 'Connection timed out'})
        with patch.object(app_main, 'db', fake_db), \
             patch.object(app_main, 'ds_manager', fake_manager), \
             patch.object(app_main, 'get_current_user', return_value=self.user):
            asyncio.run(app_main.test_data_source(9, app_main.DataSourceTestRequest(), 'session'))
        call = fake_db.update_data_source_test_status.call_args
        self.assertEqual(call.args, (9, 'failed: Connection timed out'))
        details = call.kwargs['audit']['details']
        self.assertEqual(call.kwargs['audit']['actor_id'], 7)
        self.assertEqual(call.kwargs['audit']['actor_name'], 'Admin')
        fake_db.add_audit_log.assert_not_called()
        self.assertEqual(details['host'], '10.30.100.25')
        self.assertNotIn('password', details)
        self.assertNotIn('url', details)

    def test_list_and_get_redact_legacy_url_userinfo(self):
        stored = dict(self.stored_source, connection_config={
            'url': 'https://legacy-user:legacy-secret@10.30.100.25:9200',
            'password_encrypted': 'ciphertext',
        })
        fake_db = MagicMock()
        fake_db.list_data_sources.return_value = [stored]
        fake_db.get_data_source.return_value = stored
        with patch.object(app_main, 'db', fake_db), \
             patch.object(app_main, 'get_current_user', return_value=self.user):
            listed = asyncio.run(app_main.list_data_sources(False, 'session'))
            fetched = asyncio.run(app_main.get_data_source(9, 'session'))
        for response in (listed['sources'][0], fetched['source']):
            self.assertNotIn('url', response['connection_config'])
            self.assertNotIn('legacy-secret', str(response))
            self.assertTrue(response['connection_config']['requires_credential_reentry'])

    def test_authentication_validation_on_create_update_and_test(self):
        basic_missing_password = app_main.DataSourceRequest(
            name='Security Onion',
            connection_config={'host': '10.30.100.25', 'auth_type': 'basic', 'username': 'admin'},
        )
        fake_db = MagicMock()
        existing = dict(self.stored_source, connection_config={
            'host': '10.30.100.25', 'auth_type': 'basic', 'username': 'admin', 'password_encrypted': 'saved',
        })
        fake_db.get_data_source.return_value = existing
        fake_db.list_trusted_data_source_targets.return_value = self.trusted_targets
        fake_db.update_data_source.return_value = (True, dict(existing))
        fake_manager = MagicMock()
        fake_manager.reload_all = AsyncMock()
        fake_manager.invalidate_source = AsyncMock()
        update_payload = app_main.DataSourceRequest(
            name='Security Onion',
            connection_config={'host': '10.30.100.25', 'auth_type': 'basic', 'username': 'admin'},
        )
        with patch.object(app_main, 'db', fake_db), \
             patch.object(app_main, 'ds_manager', fake_manager), \
             patch.object(app_main, 'get_current_user', return_value=self.user):
            with self.assertRaises(app_main.HTTPException):
                asyncio.run(app_main.create_data_source(basic_missing_password, 'session'))
            asyncio.run(app_main.update_data_source(9, update_payload, 'session'))
            self.assertEqual(fake_db.update_data_source.call_args.args[1]['connection_config']['password_encrypted'], 'saved')
            for config in (
                {'host': '10.30.100.25', 'auth_type': 'unknown'},
                {'host': '10.30.100.25', 'auth_type': 'api_key'},
            ):
                with self.assertRaises(app_main.HTTPException):
                    asyncio.run(app_main.test_data_source_adhoc(
                        app_main.DataSourceTestRequest(source_type='elasticsearch', connection_config=config), 'session'
                    ))

    def test_client_supplied_encrypted_credentials_cannot_create_or_update(self):
        fake_db = MagicMock()
        fake_db.list_trusted_data_source_targets.return_value = self.trusted_targets
        fake_db.get_data_source.return_value = dict(self.stored_source, connection_config={
            'host': '10.30.100.25', 'auth_type': 'basic', 'username': 'admin', 'password_encrypted': 'saved',
        })
        fake_manager = MagicMock()
        fake_manager.reload_all = AsyncMock()
        create_payload = app_main.DataSourceRequest(
            name='Security Onion',
            connection_config={
                'host': '10.30.100.25', 'auth_type': 'basic', 'username': 'admin',
                'password_encrypted': 'attacker-controlled',
            },
        )
        update_payload = app_main.DataSourceRequest(
            name='Security Onion',
            connection_config={
                'host': '10.30.100.25', 'auth_type': 'api_key', 'api_key_encrypted': 'attacker-controlled',
            },
        )
        with patch.object(app_main, 'db', fake_db), \
             patch.object(app_main, 'ds_manager', fake_manager), \
             patch.object(app_main, 'get_current_user', return_value=self.user):
            for call in (
                lambda: app_main.create_data_source(create_payload, 'session'),
                lambda: app_main.update_data_source(9, update_payload, 'session'),
            ):
                with self.assertRaisesRegex(app_main.HTTPException, 'server-managed'):
                    asyncio.run(call())
        fake_db.create_data_source.assert_not_called()
        fake_db.update_data_source.assert_not_called()

    def test_trusted_target_crud_actions_are_audited_without_secrets(self):
        fake_db = MagicMock()
        target = {'id': 4, 'target_kind': 'ip', 'target_value': '10.30.100.25', 'enabled': True}
        fake_db.create_trusted_data_source_target.return_value = (True, target)
        fake_db.update_trusted_data_source_target.return_value = (True, target)
        fake_db.delete_trusted_data_source_target.return_value = True
        fake_manager = MagicMock()
        fake_manager.reload_all = AsyncMock()
        payload = app_main.TrustedDataSourceTargetRequest(target_kind='ip', target_value='10.30.100.25')
        with patch.object(app_main, 'db', fake_db), \
             patch.object(app_main, 'ds_manager', fake_manager), \
             patch.object(app_main, 'get_current_user', return_value=self.user):
            asyncio.run(app_main.create_trusted_data_source_target(payload, 'session'))
            asyncio.run(app_main.update_trusted_data_source_target(4, payload, 'session'))
            asyncio.run(app_main.delete_trusted_data_source_target(4, 'session'))
        self.assertEqual(fake_manager.reload_all.await_count, 3)
        audits = [
            method.call_args.kwargs['audit'] for method in (
                fake_db.create_trusted_data_source_target,
                fake_db.update_trusted_data_source_target,
                fake_db.delete_trusted_data_source_target,
            )
        ]
        self.assertEqual(
            [audit['action'] for audit in audits],
            ['data_source_target_approved', 'data_source_target_updated', 'data_source_target_deleted'],
        )
        self.assertTrue(all(audit['actor_id'] == 7 for audit in audits))
        self.assertNotIn('password', str(audits))
        fake_db.add_audit_log.assert_not_called()

    def test_responses_redact_all_encrypted_credential_fields(self):
        source = dict(self.stored_source, connection_config={
            'host': '10.30.100.25', 'password_encrypted': 'ciphertext',
            'secret_encrypted': 'attacker-controlled',
        })
        masked = app_main._mask_data_source_secrets(source)
        self.assertNotIn('password_encrypted', masked['connection_config'])
        self.assertNotIn('secret_encrypted', masked['connection_config'])
        self.assertNotIn('ciphertext', str(masked))
        self.assertNotIn('attacker-controlled', str(masked))


class SchedulerProbeTests(unittest.TestCase):
    def test_probe_treats_adapter_ok_result_as_healthy(self):
        try:
            import scheduler
        except ModuleNotFoundError as exc:
            if exc.name == 'apscheduler':
                self.skipTest('APScheduler is not installed in the local test environment')
            raise
        source = SimpleNamespace(name='Security Onion', test_connection=AsyncMock(return_value={'ok': True}))
        manager = SimpleNamespace(sources={1: source})
        with self.assertLogs('scheduler', level='DEBUG') as logs:
            asyncio.run(scheduler._job_probe_data_sources(manager))
        self.assertTrue(any('data-source healthy: Security Onion' in message for message in logs.output))


class DraftCredentialBoundaryTests(unittest.TestCase):
    """Synthetic secrets only; adapters and DB are always mocked."""

    def setUp(self):
        DataSourceEndpointTests.setUp(self)
        self.config = {
            'host': '10.30.100.25', 'port': 9200, 'scheme': 'https',
            'base_path': '/es', 'auth_type': 'basic', 'username': 'reader',
        }
        self.stored_source['connection_config'] = dict(self.config, password_encrypted='synthetic-cipher')
        self.fake_db = MagicMock()
        self.fake_db.get_data_source.return_value = self.stored_source
        self.fake_db.list_trusted_data_source_targets.return_value = self.trusted_targets
        self.manager = MagicMock(test_source=AsyncMock(return_value={'ok': True}))
        self.decrypt = MagicMock(return_value='synthetic-secret')
        for name, value in (
            ('db', self.fake_db), ('ds_manager', self.manager),
            ('decrypt_token', self.decrypt),
        ):
            patcher = patch.object(app_main, name, value)
            patcher.start()
            self.addCleanup(patcher.stop)
        patcher = patch.object(app_main, 'get_current_user', return_value=self.user)
        patcher.start()
        self.addCleanup(patcher.stop)

    def run_draft(self, config, **kwargs):
        return asyncio.run(app_main.test_data_source(
            9, app_main.DataSourceTestRequest(connection_config=config, **kwargs), 'session'))

    def test_same_identity_reuses_secret_without_saving_health(self):
        self.assertTrue(self.run_draft(self.config)['ok'])
        cfg = self.manager.test_source.call_args.kwargs['connection_config']
        self.assertEqual(cfg['_decrypted_password'], 'synthetic-secret')
        self.assertNotIn('password_encrypted', cfg)
        self.fake_db.update_data_source_test_status.assert_not_called()
        self.assertEqual(self.fake_db.add_audit_log.call_args.kwargs['actor_id'], 7)
        self.assertEqual(self.fake_db.add_audit_log.call_args.kwargs['actor_name'], 'Admin')

    def test_changed_target_and_auth_identity_require_fresh_secret_before_decryption(self):
        for key, value in (
            ('host', '10.30.100.26'), ('port', 9243), ('scheme', 'http'),
            ('base_path', '/different'), ('username', 'another-reader'),
            ('auth_type', 'api_key'),
        ):
            with self.subTest(field=key):
                with self.assertRaises(app_main.HTTPException) as error:
                    self.run_draft(dict(self.config, **{key: value}))
                self.assertEqual(error.exception.status_code, 422)
                self.assertIn('new secret is required', error.exception.detail)
        self.decrypt.assert_not_called()
        self.manager.test_source.assert_not_awaited()
        self.fake_db.update_data_source_test_status.assert_not_called()

    def test_fresh_secret_allows_new_target_without_decrypting_stored_secret(self):
        result = self.run_draft(dict(self.config, host='10.30.100.26', password='synthetic-new'))
        self.assertTrue(result['ok'])
        self.decrypt.assert_not_called()
        cfg = self.manager.test_source.call_args.kwargs['connection_config']
        self.assertEqual(cfg['_decrypted_password'], 'synthetic-new')
        self.fake_db.update_data_source_test_status.assert_not_called()

    def test_source_type_change_requires_new_secret(self):
        with self.assertRaises(app_main.HTTPException) as error:
            self.run_draft(self.config, source_type='postgresql')
        self.assertEqual(error.exception.status_code, 422)
        self.assertIn('new secret is required', error.exception.detail)
        self.decrypt.assert_not_called()
        self.manager.test_source.assert_not_awaited()

    def test_canonical_hostname_and_port_are_not_identity_changes(self):
        self.stored_source['connection_config']['host'] = 'SENSOR.EXAMPLE.TEST.'
        config = dict(self.config, host='sensor.example.test', port='9200')
        with patch('data_sources_service.resolve_target_addresses', return_value=[
            app_main.ipaddress.ip_address('10.30.100.25'),
        ]):
            self.assertTrue(self.run_draft(config)['ok'])
        self.decrypt.assert_called_once_with('synthetic-cipher')

    def test_fresh_api_key_wins_over_saved_api_key(self):
        self.stored_source['connection_config'] = dict(
            self.config, auth_type='api_key', api_key_encrypted='synthetic-old-key')
        self.run_draft(dict(self.config, auth_type='api_key', api_key='synthetic-new-key'))
        self.decrypt.assert_not_called()
        cfg = self.manager.test_source.call_args.kwargs['connection_config']
        self.assertEqual(cfg['_decrypted_api_key'], 'synthetic-new-key')
        self.assertNotIn('_decrypted_password', cfg)

    def test_api_key_retention_obeys_target_boundary(self):
        self.stored_source['connection_config'] = dict(
            self.config, auth_type='api_key', api_key_encrypted='synthetic-old-key')
        with self.assertRaises(app_main.HTTPException) as error:
            self.run_draft(dict(self.config, auth_type='api_key', host='10.30.100.26'))
        self.assertEqual(error.exception.status_code, 422)
        self.decrypt.assert_not_called()

    def test_postgres_draft_inherits_type_and_database_is_part_of_identity(self):
        self.config = {
            'host': '10.30.100.25', 'port': 5432, 'auth_type': 'basic',
            'username': 'reader', 'database': 'synthetic',
        }
        self.stored_source.update(source_type='postgresql', connection_config=dict(
            self.config, password_encrypted='synthetic-cipher'))
        self.assertTrue(self.run_draft(self.config)['ok'])
        self.assertEqual(self.manager.test_source.call_args.kwargs['source_type'], 'postgresql')
        self.decrypt.reset_mock()
        with self.assertRaises(app_main.HTTPException) as error:
            self.run_draft(dict(self.config, database='other'))
        self.assertEqual(error.exception.status_code, 422)
        self.decrypt.assert_not_called()

    def test_missing_source_and_failed_decryption_never_reach_adapter(self):
        self.fake_db.get_data_source.return_value = None
        with self.assertRaises(app_main.HTTPException) as error:
            self.run_draft(self.config)
        self.assertEqual(error.exception.status_code, 404)
        self.fake_db.get_data_source.return_value = self.stored_source
        self.decrypt.return_value = None
        self.assertFalse(self.run_draft(self.config)['ok'])
        self.manager.test_source.assert_not_awaited()

    def test_tests_reject_client_managed_credential_representations(self):
        for field in ('password_encrypted', '_decrypted_password', '_decrypted_api_key'):
            with self.subTest(field=field):
                with self.assertRaises(app_main.HTTPException):
                    self.run_draft(dict(self.config, **{field: 'synthetic-injected'}))
                with self.assertRaises(app_main.HTTPException):
                    asyncio.run(app_main.test_data_source_adhoc(
                        app_main.DataSourceTestRequest(
                            connection_config=dict(self.config, **{field: 'synthetic-injected'})),
                        'session'))
        self.decrypt.assert_not_called()
        self.manager.test_source.assert_not_awaited()

    def test_failed_health_write_is_not_reported_as_success(self):
        self.fake_db.update_data_source_test_status.return_value = False
        with self.assertRaises(app_main.HTTPException) as error:
            asyncio.run(app_main.test_data_source(9, app_main.DataSourceTestRequest(), 'session'))
        self.assertEqual(error.exception.status_code, 500)

    def test_explicit_empty_draft_fields_do_not_save_health_or_restore_saved_query(self):
        self.stored_source['query_config'] = {'index_pattern': 'synthetic-*'}
        result = asyncio.run(app_main.test_data_source(
            9, app_main.DataSourceTestRequest(query_config={}), 'session'))
        self.assertTrue(result['ok'])
        self.assertEqual(self.manager.test_source.call_args.kwargs['query_config'], {})
        self.fake_db.update_data_source_test_status.assert_not_called()
        self.run_draft({})
        self.fake_db.update_data_source_test_status.assert_not_called()


class PolicyEvaluationTests(unittest.TestCase):
    def evaluate(self, targets, host='sensor.example.test'):
        return asyncio.run(app_main.evaluate_data_source_trusted_target(
            app_main.TrustedDataSourceTargetEvaluationRequest(host=host), 'session'))

    def test_actual_policy_not_dns_alone_and_all_answers_must_be_authorized(self):
        fake_db = MagicMock()
        addresses = [app_main.ipaddress.ip_address(ip) for ip in ('192.0.2.1', '198.51.100.2')]
        targets = [{'id': 1, 'target_kind': 'ip', 'target_value': '192.0.2.1', 'enabled': True}]
        fake_db.list_trusted_data_source_targets.return_value = targets
        with patch.object(app_main, 'db', fake_db), \
             patch.object(app_main, 'get_current_user', return_value=SimpleNamespace(is_admin=True)), \
             patch('data_sources_service.resolve_target_addresses', return_value=addresses):
            self.assertEqual(self.evaluate(targets), {'trusted': False, 'match': None})
            targets.append({'id': 2, 'target_kind': 'cidr', 'target_value': '198.51.100.0/24', 'enabled': True})
            result = self.evaluate(targets)
            self.assertTrue(result['trusted'])
            self.assertEqual([entry['id'] for entry in result['match']], [1, 2])
            targets.clear()
            self.assertEqual(self.evaluate(targets), {'trusted': False, 'match': None})
            targets.append({'id': 3, 'target_kind': 'hostname', 'target_value': 'sensor.example.test', 'enabled': False})
            self.assertFalse(self.evaluate(targets)['trusted'])
            targets[0]['enabled'] = True
            self.assertTrue(self.evaluate(targets, 'SENSOR.EXAMPLE.TEST.')['trusted'])
        fake_db.get_data_source.assert_not_called()
        fake_db.add_audit_log.assert_not_called()
        fake_db.update_data_source_test_status.assert_not_called()

    def test_auth_validation_resolution_and_database_failures_are_explicit(self):
        fake_db = MagicMock()
        for user in (None, SimpleNamespace(is_admin=False)):
            with patch.object(app_main, 'db', fake_db), \
                 patch.object(app_main, 'get_current_user', return_value=user):
                with self.assertRaises(app_main.HTTPException) as error:
                    self.evaluate([])
                self.assertEqual(error.exception.status_code, 403)
        fake_db.list_trusted_data_source_targets.assert_not_called()
        with patch.object(app_main, 'db', fake_db), \
             patch.object(app_main, 'get_current_user', return_value=SimpleNamespace(is_admin=True)):
            with self.assertRaises(app_main.HTTPException) as error:
                self.evaluate([], 'https://invalid.example.test')
            self.assertEqual(error.exception.status_code, 422)
            with patch('data_sources_service.resolve_target_addresses', side_effect=ValueError('Unable to resolve')):
                with self.assertRaises(app_main.HTTPException) as error:
                    self.evaluate([])
                self.assertEqual(error.exception.status_code, 422)
            fake_db.list_trusted_data_source_targets.side_effect = RuntimeError('unavailable')
            with self.assertRaises(app_main.HTTPException) as error:
                self.evaluate([])
            self.assertEqual(error.exception.status_code, 503)

    def test_post_api_shape_csrf_and_admin_gate(self):
        client = TestClient(
            app_main.app, cookies={'session_token': 'synthetic', 'csrf_token': 'synthetic'},
            headers={'X-CSRF-Token': 'synthetic'},
        )
        fake_db = MagicMock()
        fake_db.list_trusted_data_source_targets.return_value = []
        user = SimpleNamespace(is_admin=False)
        with patch.object(app_main, 'db', fake_db), \
             patch.object(app_main.Session, 'get_session', return_value=user), \
             patch.object(app_main, 'get_current_user', return_value=user):
            response = client.post(
                '/api/admin/data-sources/trusted-targets/evaluate', json={'host': '192.0.2.1'})
            self.assertEqual(response.status_code, 403)
            fake_db.list_trusted_data_source_targets.assert_not_called()
            user.is_admin = True
            response = client.post(
                '/api/admin/data-sources/trusted-targets/evaluate', json={'host': '192.0.2.1'})
            self.assertEqual(response.status_code, 200)
            self.assertEqual(response.json(), {'trusted': False, 'match': None})
            response = client.post(
                '/api/admin/data-sources/trusted-targets/evaluate', json={'host': '192.0.2.1'},
                headers={'X-CSRF-Token': 'incorrect'})
            self.assertEqual(response.status_code, 403)


class BoundedPolicyEvaluationTests(unittest.TestCase):
    def test_slow_dns_does_not_block_loop_and_timeout_or_cancel_does_not_free_worker(self):
        for cancel in (False, True):
            with self.subTest(cancel=cancel):
                async def scenario():
                    evaluator = BoundedTargetPolicyEvaluator(max_workers=1, timeout=10.0 if cancel else 0.03)
                    loop = asyncio.get_running_loop()
                    loop_thread = threading.get_ident()
                    started = asyncio.Event()
                    release = threading.Event()
                    def resolve(host):
                        self.assertNotEqual(threading.get_ident(), loop_thread)
                        loop.call_soon_threadsafe(started.set)
                        if not release.wait(2):
                            raise AssertionError('Synthetic DNS worker was not released')
                        return [app_main.ipaddress.ip_address('192.0.2.1')]
                    provider = MagicMock(return_value=[
                        {'target_kind': 'hostname', 'target_value': 'sensor.example.test', 'enabled': True}])
                    try:
                        with patch('data_sources_service.resolve_target_addresses', side_effect=resolve) as dns:
                            task = asyncio.create_task(evaluator.evaluate('sensor.example.test', provider))
                            await asyncio.wait_for(started.wait(), 1)
                            # The resolver is still blocked, but unrelated loop work runs.
                            heartbeat = asyncio.Event()
                            loop.call_soon(heartbeat.set)
                            await asyncio.wait_for(heartbeat.wait(), 0.5)
                            self.assertFalse(release.is_set())
                            if cancel:
                                task.cancel()
                                with self.assertRaises(asyncio.CancelledError):
                                    await task
                            else:
                                with self.assertRaises(asyncio.TimeoutError):
                                    await task
                            with self.assertRaises(TargetPolicyEvaluationBusy):
                                await evaluator.evaluate('192.0.2.1', provider)
                            dns.assert_called_once()
                            provider.assert_called_once()
                            release.set()
                            # Wait for *actual* completion, not just HTTP timeout.
                            evaluator._executor.shutdown(wait=True)
                            await asyncio.sleep(0)
                            self.assertTrue(evaluator._slots.acquire(blocking=False))
                            evaluator._slots.release()
                    finally:
                        release.set()
                        evaluator._executor.shutdown(wait=True)
                asyncio.run(scenario())

    def test_database_provider_also_runs_off_loop_and_failed_work_releases_capacity(self):
        async def scenario():
            evaluator = BoundedTargetPolicyEvaluator(max_workers=1)
            thread_id = threading.get_ident()
            def unavailable():
                self.assertNotEqual(threading.get_ident(), thread_id)
                raise RuntimeError('synthetic outage')
            try:
                with self.assertRaises(RuntimeError):
                    await evaluator.evaluate('192.0.2.1', unavailable)
                provider = MagicMock(return_value=[
                    {'target_kind': 'ip', 'target_value': '192.0.2.1', 'enabled': True}])
                self.assertTrue((await evaluator.evaluate('192.0.2.1', provider))['trusted'])
            finally:
                evaluator._executor.shutdown(wait=True)
        asyncio.run(scenario())

    def test_evaluation_route_reports_busy_and_timeout_without_trust_guess(self):
        fake_db = MagicMock()
        evaluator = SimpleNamespace(evaluate=AsyncMock())
        with patch.object(app_main, 'db', fake_db), \
             patch.object(app_main, 'get_current_user', return_value=SimpleNamespace(is_admin=True)), \
             patch('data_sources_service.target_policy_evaluator', evaluator):
            for exc, status in ((TargetPolicyEvaluationBusy(), 503), (asyncio.TimeoutError(), 504)):
                evaluator.evaluate.side_effect = exc
                response = asyncio.run(app_main.evaluate_data_source_trusted_target(
                    app_main.TrustedDataSourceTargetEvaluationRequest(host='sensor.example.test'), 'synthetic'))
                self.assertEqual(response.status_code, status)
        self.assertEqual(fake_db.method_calls, [])


class DataSourceFailureTests(unittest.TestCase):
    def setUp(self):
        self.user = SimpleNamespace(
            analyst_id=7, analyst_name='Admin', email='admin@example.test', is_admin=True)

    def test_lookup_outage_is_503_not_source_not_found_for_all_saved_lookup_callers(self):
        fake_db = MagicMock()
        fake_db.get_data_source.side_effect = RuntimeError('synthetic outage')
        with patch.object(app_main, 'db', fake_db), \
             patch.object(app_main, 'get_current_user', return_value=self.user):
            calls = (
                app_main.get_data_source(9, 'synthetic'),
                app_main.update_data_source(9, app_main.DataSourceRequest(
                    name='synthetic', connection_config={'host': '192.0.2.1'}), 'synthetic'),
                app_main.test_data_source(9, app_main.DataSourceTestRequest(), 'synthetic'),
            )
            for call in calls:
                with self.assertRaises(app_main.HTTPException) as error:
                    asyncio.run(call)
                self.assertEqual(error.exception.status_code, 503)
                self.assertEqual(error.exception.detail, 'Unable to load data source')
        fake_db.update_data_source.assert_not_called()
        fake_db.update_data_source_test_status.assert_not_called()

    def test_list_endpoints_do_not_report_empty_on_database_failure(self):
        fake_db = MagicMock()
        fake_db.list_data_sources.side_effect = RuntimeError('unavailable')
        fake_db.list_trusted_data_source_targets.side_effect = RuntimeError('unavailable')
        with patch.object(app_main, 'db', fake_db), \
             patch.object(app_main, 'get_current_user', return_value=self.user):
            for call in (
                app_main.list_data_sources(False, 'session'),
                app_main.list_trusted_data_source_targets('session'),
                app_main.test_all_data_sources('session'),
            ):
                with self.assertRaises(app_main.HTTPException) as error:
                    asyncio.run(call)
                self.assertEqual(error.exception.status_code, 503)

    def test_bulk_includes_unloaded_unconfigured_timeout_and_exception_sources(self):
        rows = [dict(id=i, name=f'synthetic-{i}', source_type='elasticsearch') for i in range(1, 6)]
        fake_db = MagicMock()
        fake_db.list_data_sources.return_value = rows
        srcs = {
            1: SimpleNamespace(is_configured=True, test_connection=AsyncMock(return_value={'ok': True})),
            3: SimpleNamespace(is_configured=False, test_connection=AsyncMock()),
            4: SimpleNamespace(is_configured=True, test_connection=AsyncMock(side_effect=asyncio.TimeoutError)),
            5: SimpleNamespace(is_configured=True, test_connection=AsyncMock(side_effect=RuntimeError('synthetic-secret'))),
        }
        manager = MagicMock()
        manager.get_source.side_effect = srcs.get
        with patch.object(app_main, 'db', fake_db), \
             patch.object(app_main, 'ds_manager', manager), \
             patch.object(app_main, 'get_current_user', return_value=self.user):
            result = asyncio.run(app_main.test_all_data_sources('session'))
            self.assertEqual((result['total'], result['ok_count']), (5, 1))
            self.assertNotIn('synthetic-secret', str(result))
            self.assertEqual([r['source_id'] for r in result['results']], [1, 2, 3, 4, 5])
            srcs[3].test_connection.assert_not_awaited()
            self.assertEqual(fake_db.update_data_source_test_status.call_count, 5)
            fake_db.update_data_source_test_status.return_value = False
            with self.assertRaises(app_main.HTTPException) as error:
                asyncio.run(app_main.test_all_data_sources('session'))
            self.assertEqual(error.exception.status_code, 500)

    def test_admin_schema_discovery_surfaces_http_transport_and_pg_failures(self):
        source = ElasticsearchDataSource(9, 'synthetic', {}, {}, [])
        source._configured = True
        client = MagicMock()
        source._get_client = MagicMock(return_value=client)
        pg_source = PostgresDataSource(10, 'synthetic-pg', {}, {}, [])
        pg_source._configured = True
        pg_source._get_connection = MagicMock(side_effect=RuntimeError('synthetic-secret'))
        manager = MagicMock()
        with patch.object(app_main, 'get_current_user', return_value=self.user), \
             patch.object(app_main, 'ds_manager', manager), patch.object(app_main, 'db', MagicMock()):
            for status in (401, 403, 500):
                response = httpx.Response(status, request=httpx.Request('GET', 'https://synthetic.test'))
                client.get = AsyncMock(return_value=response)
                manager.get_source.return_value = source
                with self.assertRaises(app_main.HTTPException) as error:
                    asyncio.run(app_main.discover_data_source_schema(9, 'session'))
                self.assertEqual(error.exception.detail, 'Schema discovery failed')
            client.get = AsyncMock(side_effect=httpx.ConnectError('synthetic-secret'))
            with self.assertRaises(app_main.HTTPException):
                asyncio.run(app_main.discover_data_source_schema(9, 'session'))
            manager.get_source.return_value = pg_source
            with self.assertRaises(app_main.HTTPException):
                asyncio.run(app_main.discover_data_source_schema(10, 'session'))
            manager.get_source.return_value = source
            client.get = AsyncMock(return_value=httpx.Response(
                200, json=[], request=httpx.Request('GET', 'https://synthetic.test')))
            result = asyncio.run(app_main.discover_data_source_schema(9, 'session'))
            self.assertEqual(result['schema'], [])
            self.assertEqual(result['total'], 0)

    def test_failed_reload_preserves_registry_and_propagates_error(self):
        manager = DataSourceManager()
        source = SimpleNamespace(close=AsyncMock())
        manager._sources = {9: source}
        fake_db = MagicMock()
        fake_db.list_data_sources.side_effect = RuntimeError('unavailable')
        with self.assertRaises(RuntimeError):
            asyncio.run(manager.reload_all(fake_db))
        self.assertIs(manager.get_source(9), source)
        source.close.assert_not_awaited()


class AICapabilityTests(unittest.TestCase):
    def test_ip_search_has_no_capability_bypass_fallback(self):
        manager = DataSourceManager()
        source = ElasticsearchDataSource(9, 'synthetic', {}, {}, ['search'])
        source._configured = True
        source.search_ip = AsyncMock(return_value={'total_hits': 1})
        manager._sources = {9: source}
        result = asyncio.run(manager.search_all_ip('192.0.2.1', capability='ai_tools'))
        self.assertEqual(result['sources'], [])
        source.search_ip.assert_not_awaited()

    def test_ipam_and_ai_callers_select_their_own_capability(self):
        manager = DataSourceManager()
        search_source = ElasticsearchDataSource(9, 'search-only', {}, {}, ['search'])
        ai_source = ElasticsearchDataSource(10, 'ai-only', {}, {}, ['ai_tools'])
        for src, count in ((search_source, 3), (ai_source, 7)):
            src._configured = True
            src.search_ip = AsyncMock(return_value={'total_hits': count, 'source_id': src.source_id})
        manager._sources = {9: search_source, 10: ai_source}
        manager.search_all_ip = AsyncMock(wraps=manager.search_all_ip)
        request = SimpleNamespace(json=AsyncMock(return_value={'ip': '192.0.2.1'}))
        with patch.object(app_main, 'ds_manager', manager), \
             patch.object(app_main, 'get_current_user', return_value=SimpleNamespace(is_admin=False)):
            response = asyncio.run(app_main.search_ip_in_datasources(request, 'synthetic'))
        body = json.loads(response.body)
        self.assertEqual(body['total_hits'], 3)
        self.assertEqual(body['sources'][0]['source_id'], 9)
        self.assertEqual(manager.search_all_ip.call_args.kwargs['capability'], 'search')
        search_source.search_ip.assert_awaited_once()
        ai_source.search_ip.assert_not_awaited()
        search_source.search_ip.reset_mock()
        legacy = SimpleNamespace(is_configured=True, search_ip_across_indices=AsyncMock())
        executor = ToolExecutor(MagicMock(), es_service=legacy, ds_manager=manager)
        result = asyncio.run(executor._tool_search_es_ip('192.0.2.1'))
        self.assertEqual(result['total_hits'], 7)
        self.assertEqual(manager.search_all_ip.call_args.kwargs['capability'], 'ai_tools')
        search_source.search_ip.assert_not_awaited()
        ai_source.search_ip.assert_awaited_once()
        legacy.search_ip_across_indices.assert_not_awaited()
        manager._sources = {9: search_source}
        self.assertFalse(asyncio.run(executor._tool_search_es_ip('192.0.2.1'))['available'])
        search_source.search_ip.assert_not_awaited()
        legacy.search_ip_across_indices.assert_not_awaited()

    def test_shared_ip_search_rejects_missing_or_broadened_capability(self):
        manager = DataSourceManager()
        with self.assertRaises(TypeError):
            manager.search_all_ip('192.0.2.1')
        for capability in (None, '', 'contextual_suggestions'):
            with self.subTest(capability=capability), self.assertRaises(ValueError):
                asyncio.run(manager.search_all_ip('192.0.2.1', capability=capability))

    def test_explicit_index_source_must_be_configured_and_ai_enabled(self):
        manager = DataSourceManager()
        excluded = ElasticsearchDataSource(9, 'search-only', {}, {}, ['search'])
        allowed = ElasticsearchDataSource(10, 'ai-only', {}, {}, ['ai_tools'])
        for src in (excluded, allowed):
            src._configured = True
            src.search_flexible = AsyncMock(return_value={'total': 1, 'hits': []})
        manager._sources = {9: excluded, 10: allowed}
        legacy = SimpleNamespace(is_configured=True, search_flexible=AsyncMock())
        executor = ToolExecutor(MagicMock(), es_service=legacy, ds_manager=manager)
        for source_id in (9, 0, 999):
            result = asyncio.run(executor._tool_search_es_index('events', 'synthetic', source_id=source_id))
            self.assertFalse(result['available'])
        excluded.search_flexible.assert_not_awaited()
        self.assertTrue(asyncio.run(executor._tool_search_es_index(
            'events', 'synthetic', source_id=10))['available'])
        allowed.search_flexible.assert_awaited_once()
        allowed._configured = False
        self.assertFalse(asyncio.run(executor._tool_search_es_index(
            'events', 'synthetic', source_id=10))['available'])
        legacy.search_flexible.assert_not_awaited()

    def test_manager_backed_tools_never_fall_back_to_legacy_when_ai_sources_absent(self):
        legacy = SimpleNamespace(
            is_configured=True, discover_indices=AsyncMock(return_value=[]),
            search_flexible=AsyncMock(return_value={'total': 0, 'hits': []}),
            search_ip_across_indices=AsyncMock(return_value={'total_hits': 0, 'indices': {}}),
        )
        manager = DataSourceManager()
        executor = ToolExecutor(MagicMock(), es_service=legacy, ds_manager=manager)
        for sources in ({}, {9: ElasticsearchDataSource(9, 'search-only', {}, {}, ['search'])}):
            manager._sources = sources
            for source in sources.values():
                source._configured = True
            self.assertFalse(asyncio.run(executor._tool_discover_es_indices())['available'])
            self.assertFalse(asyncio.run(executor._tool_search_es_index('events', 'synthetic'))['available'])
            self.assertFalse(asyncio.run(executor._tool_search_es_ip('192.0.2.1'))['available'])
        legacy.discover_indices.assert_not_awaited()
        legacy.search_flexible.assert_not_awaited()
        legacy.search_ip_across_indices.assert_not_awaited()
        executor.ds_manager = None
        self.assertTrue(asyncio.run(executor._tool_discover_es_indices())['available'])
        self.assertTrue(asyncio.run(executor._tool_search_es_index('events', 'synthetic'))['available'])
        self.assertTrue(asyncio.run(executor._tool_search_es_ip('192.0.2.1'))['available'])
        legacy.discover_indices.assert_awaited_once()
        legacy.search_flexible.assert_awaited_once()
        legacy.search_ip_across_indices.assert_awaited_once()

    def test_alert_and_beaconing_only_use_ai_enabled_sources(self):
        manager = DataSourceManager()
        excluded = ElasticsearchDataSource(9, 'excluded', {}, {}, ['search'])
        allowed = ElasticsearchDataSource(10, 'allowed', {}, {}, ['ai_tools'])
        for src in (excluded, allowed):
            src._configured = True
        excluded._get_client = MagicMock(side_effect=AssertionError('capability bypass'))
        allowed._get_client = MagicMock()
        allowed.discover_schema = AsyncMock(return_value=[])
        manager._sources = {9: excluded, 10: allowed}
        executor = ToolExecutor(MagicMock(), ds_manager=manager)
        with patch('ipam_discovery_service.BeaconingEnricher') as enricher:
            enricher.return_value.enrich = AsyncMock(return_value={})
            asyncio.run(executor._tool_get_beaconing_candidates(ip_address='192.0.2.1'))
            enricher.return_value.enrich.assert_awaited_once_with('192.0.2.1', allowed, time_range='7d')
        asyncio.run(executor._tool_search_alerts())
        excluded._get_client.assert_not_called()
        allowed._get_client.assert_called_once()


class SourceInvalidationTests(unittest.TestCase):
    def test_invalidation_during_reload_close_uses_detached_snapshot(self):
        async def scenario():
            from data_sources_service import _ADAPTERS
            manager = DataSourceManager()
            started, release = asyncio.Event(), asyncio.Event()
            async def close():
                started.set()
                await release.wait()
            first = SimpleNamespace(_configured=True, close=AsyncMock(side_effect=close))
            second = SimpleNamespace(_configured=True, close=AsyncMock())
            manager._sources = {1: first, 2: second}
            stale = SimpleNamespace(_configured=True, configure=AsyncMock(), close=AsyncMock())
            retained = SimpleNamespace(_configured=True, configure=AsyncMock(), close=AsyncMock())
            fake_db = MagicMock()
            fake_db.list_data_sources.return_value = [
                {'id': 2, 'name': 'stale', 'source_type': 'elasticsearch'},
                {'id': 3, 'name': 'retained', 'source_type': 'elasticsearch'},
            ]
            factory = lambda **kwargs: stale if kwargs['source_id'] == 2 else retained
            with patch.dict(_ADAPTERS, {'elasticsearch': factory}):
                reload = asyncio.create_task(manager.reload_all(fake_db))
                await asyncio.wait_for(started.wait(), 1)
                invalidate = asyncio.create_task(manager.invalidate_source(2))
                await asyncio.sleep(0)
                self.assertIsNone(manager.get_source(2))
                release.set()
                self.assertEqual(await asyncio.wait_for(reload, 1), 1)
                await asyncio.wait_for(invalidate, 1)
            first.close.assert_awaited_once()
            second.close.assert_awaited_once()
            stale.close.assert_awaited_once()
            self.assertEqual(manager.sources, {3: retained})
            retained.close.assert_not_awaited()
        asyncio.run(scenario())

    def test_overlapping_reloads_are_serialized_and_newest_registry_survives(self):
        async def scenario():
            from data_sources_service import _ADAPTERS
            manager = DataSourceManager()
            started, release = asyncio.Event(), asyncio.Event()
            async def close():
                started.set()
                await release.wait()
            old = SimpleNamespace(_configured=True, close=AsyncMock(side_effect=close))
            first = SimpleNamespace(_configured=True, configure=AsyncMock(), close=AsyncMock())
            newest = SimpleNamespace(_configured=True, configure=AsyncMock(), close=AsyncMock())
            manager._sources = {9: old}
            fake_db = MagicMock()
            fake_db.list_data_sources.side_effect = [
                [{'id': 1, 'name': 'first', 'source_type': 'elasticsearch'}],
                [{'id': 2, 'name': 'newest', 'source_type': 'elasticsearch'}],
            ]
            factory = lambda **kwargs: first if kwargs['source_id'] == 1 else newest
            with patch.dict(_ADAPTERS, {'elasticsearch': factory}):
                older = asyncio.create_task(manager.reload_all(fake_db))
                await asyncio.wait_for(started.wait(), 1)
                newer = asyncio.create_task(manager.reload_all(fake_db))
                await asyncio.sleep(0)
                self.assertEqual(fake_db.list_data_sources.call_count, 1)
                self.assertFalse(newer.done())
                release.set()
                self.assertEqual(await asyncio.wait_for(asyncio.gather(older, newer), 1), [1, 1])
            self.assertEqual(manager.sources, {2: newest})
            first.close.assert_awaited_once()
            newest.close.assert_not_awaited()
        asyncio.run(scenario())

    def test_close_all_waits_for_reload_and_closes_its_published_snapshot(self):
        async def scenario():
            from data_sources_service import _ADAPTERS
            manager = DataSourceManager()
            started, release = asyncio.Event(), asyncio.Event()
            async def configure():
                started.set()
                await release.wait()
            source = SimpleNamespace(_configured=True, configure=configure, close=AsyncMock())
            fake_db = MagicMock()
            fake_db.list_data_sources.return_value = [
                {'id': 9, 'name': 'synthetic', 'source_type': 'elasticsearch'}]
            with patch.dict(_ADAPTERS, {'elasticsearch': lambda **kwargs: source}):
                reload = asyncio.create_task(manager.reload_all(fake_db))
                await asyncio.wait_for(started.wait(), 1)
                close = asyncio.create_task(manager.close_all())
                await asyncio.sleep(0)
                self.assertFalse(close.done())
                release.set()
                await asyncio.wait_for(asyncio.gather(reload, close), 1)
            self.assertEqual(manager.sources, {})
            self.assertFalse(source._configured)
            source.close.assert_awaited_once()
        asyncio.run(scenario())

    def test_invalidation_prevents_an_older_inflight_reload_from_resurrecting_source(self):
        async def scenario():
            from data_sources_service import _ADAPTERS
            manager = DataSourceManager()
            started, release = asyncio.Event(), asyncio.Event()
            async def configure():
                started.set()
                await release.wait()
            source = SimpleNamespace(_configured=True, configure=configure, close=AsyncMock())
            fake_db = MagicMock()
            fake_db.list_data_sources.return_value = [{
                'id': 9, 'name': 'old', 'source_type': 'elasticsearch', 'connection_config': {},
            }]
            with patch.dict(_ADAPTERS, {'elasticsearch': MagicMock(return_value=source)}):
                task = asyncio.create_task(manager.reload_all(fake_db))
                await asyncio.wait_for(started.wait(), 1)
                invalidation = asyncio.create_task(manager.invalidate_source(9))
                await asyncio.sleep(0)
                self.assertEqual(manager._source_generations[9], 1)
                release.set()
                self.assertEqual(await asyncio.wait_for(task, 1), 0)
                await asyncio.wait_for(invalidation, 1)
            self.assertIsNone(manager.get_source(9))
            self.assertFalse(source._configured)
            source.close.assert_awaited_once()
        asyncio.run(scenario())

    def test_invalidated_postgres_reference_cannot_open_another_connection(self):
        manager = DataSourceManager()
        source = PostgresDataSource(9, 'synthetic', {}, {}, ['search', 'ai_tools'])
        source._configured = True
        manager._sources = {9: source}
        asyncio.run(manager.invalidate_source(9))
        with patch('psycopg2.connect') as connect, self.assertRaises(ValueError):
            source._get_connection()
        connect.assert_not_called()
        self.assertEqual(manager.get_enabled('ai_tools'), [])

    def test_committed_update_disable_and_delete_invalidate_before_failed_reload(self):
        user = SimpleNamespace(analyst_id=7, analyst_name='Admin', email='admin@example.test', is_admin=True)
        for operation in ('update', 'disable', 'delete'):
            with self.subTest(operation=operation):
                manager = DataSourceManager()
                old = ElasticsearchDataSource(9, 'old', {}, {}, ['search', 'ai_tools'])
                unaffected = ElasticsearchDataSource(10, 'unaffected', {}, {}, ['search'])
                for src in (old, unaffected):
                    src._configured = True
                    src.close = AsyncMock()
                # Even a failed close must not leave the old source selectable.
                old.close.side_effect = RuntimeError('synthetic close failure')
                manager._sources = {9: old, 10: unaffected}
                fake_db = MagicMock()
                existing = {'id': 9, 'name': 'old', 'source_type': 'elasticsearch',
                            'connection_config': {'host': '192.0.2.1'}}
                fake_db.get_data_source.return_value = existing
                fake_db.update_data_source.return_value = (True, existing)
                fake_db.delete_data_source.return_value = True
                fake_db.list_trusted_data_source_targets.return_value = [
                    {'target_kind': 'cidr', 'target_value': '192.0.2.0/24', 'enabled': True},
                ]
                fake_db.list_data_sources.side_effect = RuntimeError('synthetic list failure')
                with patch.object(app_main, 'db', fake_db), \
                     patch.object(app_main, 'ds_manager', manager), \
                     patch.object(app_main, 'get_current_user', return_value=user):
                    with self.assertRaises(app_main.HTTPException) as error:
                        if operation == 'delete':
                            asyncio.run(app_main.delete_data_source_endpoint(9, 'synthetic'))
                        else:
                            asyncio.run(app_main.update_data_source(9, app_main.DataSourceRequest(
                                name='changed', enabled=operation != 'disable',
                                connection_config={'host': '192.0.2.2'},
                            ), 'synthetic'))
                self.assertEqual(error.exception.status_code, 503)
                self.assertIsNone(manager.get_source(9))
                self.assertFalse(old.is_configured)
                self.assertIs(manager.get_source(10), unaffected)
                self.assertEqual(manager.get_enabled('search'), [unaffected])
                unaffected.close.assert_not_awaited()
                with self.assertRaises(RuntimeError):
                    old._get_client()

    def test_failed_mutation_does_not_evict_existing_adapter(self):
        manager = DataSourceManager()
        source = ElasticsearchDataSource(9, 'existing', {}, {}, ['search'])
        source._configured = True
        manager._sources = {9: source}
        fake_db = MagicMock()
        fake_db.delete_data_source.return_value = False
        user = SimpleNamespace(analyst_id=7, analyst_name='Admin', email='admin@example.test', is_admin=True)
        with patch.object(app_main, 'db', fake_db), patch.object(app_main, 'ds_manager', manager), \
             patch.object(app_main, 'get_current_user', return_value=user):
            with self.assertRaises(app_main.HTTPException):
                asyncio.run(app_main.delete_data_source_endpoint(9, 'synthetic'))
        self.assertIs(manager.get_source(9), source)
        self.assertTrue(source.is_configured)
        fake_db.list_data_sources.assert_not_called()


class PreviewEndpointTests(unittest.TestCase):
    def setUp(self):
        self.db = MagicMock()
        self.manager = MagicMock()
        self.service = SimpleNamespace(preview=AsyncMock(return_value={'status': 'ok', 'count': 5}))
        self.user = SimpleNamespace(is_admin=True)
        for name, value in (('db', self.db), ('ds_manager', self.manager)):
            patcher = patch.object(app_main, name, value)
            patcher.start()
            self.addCleanup(patcher.stop)
        patcher = patch('data_source_preview.source_preview_service', self.service)
        patcher.start()
        self.addCleanup(patcher.stop)
        patcher = patch.object(app_main, 'get_current_user', side_effect=lambda token: self.user)
        patcher.start()
        self.addCleanup(patcher.stop)

    def preview(self):
        return asyncio.run(app_main.preview_data_source(
            9, app_main.DataSourcePreviewRequest(query='synthetic keyword'), 'synthetic'))

    def test_preview_delegates_the_complete_pipeline_without_inline_work(self):
        self.service.preview.return_value['hits'] = [{'secret': 'synthetic-record'}]
        self.db.get_data_source.side_effect = AssertionError('No lookup on event loop')
        with patch('socket.getaddrinfo', side_effect=AssertionError('No DNS allowed')), \
             patch.object(app_main, 'decrypt_token', side_effect=AssertionError('No secret access')), \
             patch.object(app_main, '_apply_trusted_target_policy', side_effect=AssertionError('No policy work')):
            response = self.preview()
        self.assertEqual(response, {'status': 'ok', 'count': 5})
        args = self.service.preview.call_args.args
        self.assertIs(args[0], self.db)
        self.assertEqual(args[1:3], (9, 'synthetic keyword'))
        self.db.assert_not_called()
        self.assertEqual(self.db.method_calls, [])
        self.assertEqual(self.manager.method_calls, [])

    def test_preview_retains_admin_gate(self):
        self.user.is_admin = False
        with self.assertRaises(app_main.HTTPException) as error:
            self.preview()
        self.assertEqual(error.exception.status_code, 403)
        self.user = None
        with self.assertRaises(app_main.HTTPException) as error:
            self.preview()
        self.assertEqual(error.exception.status_code, 403)
        self.assertEqual(self.db.method_calls, [])
        self.assertEqual(self.manager.method_calls, [])
        self.service.preview.assert_not_awaited()

    def test_preview_busy_timeout_and_failures_are_honest_and_redacted(self):
        from data_sources_service import BoundedWorkerBusy
        for exc, status in (
            (BoundedWorkerBusy(), 503), (TimeoutError(), 504),
            (httpx.ReadTimeout('synthetic-secret'), 504),
            (PreviewError(503, 'Unable to load data source'), 503),
            (PreviewError(404, 'Data source not found'), 404),
            (PreviewError(409, 'Enable the saved data source before previewing'), 409),
            (PreviewError(422, 'Invalid saved settings'), 422),
            (RuntimeError('synthetic-secret'), 502),
        ):
            with self.subTest(status=status):
                self.service.preview.side_effect = exc
                response = self.preview()
                self.assertEqual(response.status_code, status)
                self.assertNotIn('synthetic-secret', response.body.decode())
                self.assertNotIn('count', json.loads(response.body))
        self.assertEqual(self.db.method_calls, [])
        self.assertEqual(self.manager.method_calls, [])

    def test_single_bounded_literal_input_no_sql_or_configuration_fields(self):
        from pydantic import ValidationError
        for query in ('', ' ', 'x' * 201, 'contains\x00null', 'two\nlines'):
            with self.subTest(query=query), self.assertRaises(ValidationError):
                app_main.DataSourcePreviewRequest(query=query)
        for extra in ('sql', 'target', 'connection_config', 'limit'):
            with self.subTest(extra=extra), self.assertRaises(ValidationError):
                app_main.DataSourcePreviewRequest(query='synthetic', **{extra: 'forbidden'})

    def test_preview_http_contract_and_csrf(self):
        client = TestClient(
            app_main.app, cookies={'session_token': 'synthetic', 'csrf_token': 'synthetic'},
            headers={'X-CSRF-Token': 'synthetic'},
        )
        with patch.object(app_main.Session, 'get_session', return_value=self.user):
            response = client.post('/api/admin/data-sources/9/preview', json={'query': '192.0.2.1'})
            self.assertEqual(response.status_code, 200)
            self.assertEqual(response.json(), {'status': 'ok', 'count': 5})
            self.assertEqual(client.post('/api/admin/data-sources/9/preview',
                                        json={'query': 'synthetic', 'limit': 99999}).status_code, 422)
            response = client.post('/api/admin/data-sources/9/preview', json={'query': 'synthetic'},
                                   headers={'X-CSRF-Token': 'incorrect'})
            self.assertEqual(response.status_code, 403)
        self.assertEqual(self.db.method_calls, [])
        self.assertEqual(self.manager.method_calls, [])
        self.service.preview.assert_awaited_once()


class DataSourceOptInTests(unittest.TestCase):
    def test_model_defaults_exclude_ai_and_explicit_ai_opt_in_remains_available(self):
        config = {'host': '192.0.2.1'}
        default = app_main.DataSourceRequest(name='synthetic', connection_config=config)
        self.assertEqual(default.capabilities, ['search', 'contextual_suggestions'])
        explicit = app_main.DataSourceRequest(name='synthetic', connection_config=config, capabilities=['ai_tools'])
        self.assertEqual(explicit.capabilities, ['ai_tools'])

    def test_create_defaults_and_update_omission_preserve_existing_capabilities(self):
        user = SimpleNamespace(analyst_id=7, analyst_name='Admin', email='admin@example.test', is_admin=True)
        row = {
            'id': 9, 'name': 'synthetic', 'source_type': 'elasticsearch',
            'connection_config': {'host': '192.0.2.1', 'auth_type': 'none'},
            'capabilities': ['search', 'ai_tools'],
        }
        db = MagicMock()
        db.get_data_source.return_value = row
        db.create_data_source.return_value = (True, row)
        db.update_data_source.return_value = (True, row)
        db.list_trusted_data_source_targets.return_value = [
            {'target_kind': 'ip', 'target_value': '192.0.2.1', 'enabled': True}]
        manager = SimpleNamespace(reload_all=AsyncMock(), invalidate_source=AsyncMock())
        payload = app_main.DataSourceRequest(name='synthetic', connection_config={'host': '192.0.2.1'})
        with patch.object(app_main, 'db', db), patch.object(app_main, 'ds_manager', manager), \
             patch.object(app_main, 'get_current_user', return_value=user):
            asyncio.run(app_main.create_data_source(payload, 'synthetic'))
            self.assertEqual(db.create_data_source.call_args.args[0]['capabilities'],
                             ['search', 'contextual_suggestions'])
            opt_in = app_main.DataSourceRequest(
                name='synthetic', connection_config={'host': '192.0.2.1'}, capabilities=['ai_tools'])
            asyncio.run(app_main.create_data_source(opt_in, 'synthetic'))
            self.assertEqual(db.create_data_source.call_args.args[0]['capabilities'], ['ai_tools'])
            asyncio.run(app_main.update_data_source(9, payload, 'synthetic'))
            self.assertEqual(db.update_data_source.call_args.args[1]['capabilities'], ['search', 'ai_tools'])
            explicit = app_main.DataSourceRequest(
                name='synthetic', connection_config={'host': '192.0.2.1'}, capabilities=[])
            asyncio.run(app_main.update_data_source(9, explicit, 'synthetic'))
            self.assertEqual(db.update_data_source.call_args.args[1]['capabilities'], [])


class DataSourceTransactionTests(unittest.TestCase):
    def setUp(self):
        # Bypass initialization entirely: these are cursor/transaction unit tests.
        self.db = DatabaseHandler.__new__(DatabaseHandler)
        self.conn = MagicMock()
        self.cursor = self.conn.cursor.return_value
        self.cursor.fetchone.return_value = {'id': 9}
        self.cursor.rowcount = 1
        self.db.get_connection = MagicMock(return_value=self.conn)
        self.db.return_connection = MagicMock()
        self.audit = {
            'action': 'synthetic_action', 'actor_id': 7, 'actor_name': 'Admin',
            'target_type': 'external_data_source', 'target_id': 9,
        }
        self.data = {'name': 'synthetic', 'target_kind': 'ip', 'target_value': '192.0.2.1'}

    def test_list_query_failure_rolls_back_and_raises(self):
        self.cursor.execute.side_effect = RuntimeError('synthetic')
        for method in (self.db.list_data_sources, self.db.list_trusted_data_source_targets):
            with self.assertRaises(RuntimeError):
                method()
        self.assertEqual(self.conn.rollback.call_count, 2)

    def test_lookup_failure_propagates_but_missing_row_remains_none(self):
        self.cursor.execute.side_effect = RuntimeError('synthetic outage')
        with self.assertRaisesRegex(RuntimeError, 'Unable to load data source'):
            self.db.get_data_source(9)
        self.conn.rollback.assert_called_once()
        self.db.return_connection.assert_called_once_with(self.conn)
        self.cursor.execute.side_effect = None
        self.cursor.fetchone.return_value = None
        self.assertIsNone(self.db.get_data_source(9))

    def test_create_helper_defaults_do_not_implicitly_enable_ai_tools(self):
        self.assertTrue(self.db.create_data_source({'name': 'synthetic'})[0])
        self.assertEqual(self.cursor.execute.call_args.args[1][6], ['search', 'contextual_suggestions'])
        self.assertTrue(self.db.create_data_source({'name': 'synthetic', 'capabilities': ['ai_tools']})[0])
        self.assertEqual(self.cursor.execute.call_args.args[1][6], ['ai_tools'])
    def test_required_audit_failure_rolls_back_every_mutation(self):
        def execute(sql, params):
            if 'INSERT INTO audit_log' in sql:
                raise RuntimeError('synthetic audit failure')
        self.cursor.execute.side_effect = execute
        calls = (
            lambda: self.db.create_data_source(self.data, audit=self.audit),
            lambda: self.db.update_data_source(9, self.data, audit=self.audit),
            lambda: self.db.delete_data_source(9, audit=self.audit),
            lambda: self.db.create_trusted_data_source_target(self.data, audit=self.audit),
            lambda: self.db.update_trusted_data_source_target(9, self.data, audit=self.audit),
            lambda: self.db.delete_trusted_data_source_target(9, audit=self.audit),
            lambda: self.db.update_data_source_test_status(9, 'success', audit=self.audit),
        )
        for call in calls:
            with self.subTest(call=call):
                result = call()
                self.assertFalse(result[0] if isinstance(result, tuple) else result)
        self.conn.commit.assert_not_called()
        self.assertEqual(self.conn.rollback.call_count, 7)

    def test_health_reset_is_part_of_configuration_update_and_history_precedes_commit(self):
        events = []
        self.cursor.execute.side_effect = lambda sql, params: events.append((sql, params))
        self.conn.commit.side_effect = lambda: events.append(('COMMIT', ()))
        self.assertTrue(self.db.update_data_source(9, {
            'source_type': 'postgresql', 'connection_config': {'host': '192.0.2.1'},
            'query_config': {'schemas': ['public']},
        }, audit=self.audit)[0])
        sql, params = events[0]
        self.assertIn('last_tested_at = CASE WHEN', sql)
        self.assertIn('last_test_status = CASE WHEN', sql)
        self.assertEqual(sql.count('IS DISTINCT FROM'), 6)
        self.assertIn("THEN 'untested' ELSE last_test_status END", sql)
        self.assertEqual(params[0], 'postgresql')
        self.assertEqual(params[:3], params[3:6])
        self.assertIn('INSERT INTO audit_log', events[1][0])
        self.assertEqual(events[1][1][2:4], (7, 'Admin'))
        self.assertEqual(events[2][0], 'COMMIT')


if __name__ == '__main__':
    unittest.main()