"""Focused security regression tests for external data-source targets."""

import asyncio
import pathlib
import sys
import unittest
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock, patch

import httpx

BACKEND_DIR = pathlib.Path(__file__).resolve().parents[1]
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from data_sources_service import (
    ElasticsearchDataSource,
    build_connector_url,
    enforce_trusted_target_policy,
    classify_connection_error,
    is_target_trusted,
    normalize_connection_config,
    normalize_trusted_target,
)
import main as app_main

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
        self.user = SimpleNamespace(id=7, name='Admin', email='admin@example.test', is_admin=True)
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
        fake_db.update_data_source_test_status.assert_called_once_with(9, 'failed: Connection timed out')
        details = fake_db.add_audit_log.call_args.kwargs['details']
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
        self.assertEqual(
            [call.kwargs['action'] for call in fake_db.add_audit_log.call_args_list],
            ['data_source_target_approved', 'data_source_target_updated', 'data_source_target_deleted'],
        )
        self.assertNotIn('password', str(fake_db.add_audit_log.call_args_list))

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


if __name__ == '__main__':
    unittest.main()