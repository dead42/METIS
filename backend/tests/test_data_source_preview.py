"""Synthetic preview tests. No real database, resolver, or connector is used."""

import asyncio
import gzip
import pathlib
import subprocess
import sys
import textwrap
import threading
import unittest
from unittest.mock import MagicMock, patch

import httpx

BACKEND_DIR = pathlib.Path(__file__).resolve().parents[1]
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from data_source_preview import DataSourcePreviewService, PreviewError
from data_sources_service import (
    BoundedWorker, BoundedWorkerBusy, ElasticsearchDataSource, PostgresDataSource, _ADAPTERS,
    resolve_target_addresses,
)


def saved_source(source_type='elasticsearch'):
    return {
        'id': 9, 'name': 'synthetic', 'enabled': True, 'source_type': source_type,
        'connection_config': {
            'host': '192.0.2.1', 'auth_type': 'basic', 'username': 'reader',
            'password_encrypted': 'synthetic-cipher',
        },
        'query_config': {'search_tables': [{
            'table': 'public.events', 'ip_columns': ['source_ip'], 'text_columns': ['message', 'name'],
        }]},
    }


def metadata_db(row=None):
    db = MagicMock()
    db.connection_pool = True
    db.get_data_source.return_value = row if row is not None else saved_source()
    db.list_trusted_data_source_targets.return_value = [
        {'target_kind': 'ip', 'target_value': '192.0.2.1', 'enabled': True}]
    return db


class PreviewWorkerTests(unittest.TestCase):
    def test_metadata_reader_cannot_fall_back_to_shared_connection_if_pool_is_dropped(self):
        from database import DatabaseHandler
        db = DatabaseHandler.__new__(DatabaseHandler)
        pool = MagicMock()
        db.connection_pool = pool
        db.connection = None
        conn = MagicMock()
        conn.cursor.return_value.fetchone.return_value = saved_source()
        conn.cursor.return_value.fetchall.return_value = [
            {'target_kind': 'ip', 'target_value': '192.0.2.1', 'enabled': True}]
        def drop_application_pool():
            db.connection_pool = None
            return conn
        pool.getconn.side_effect = drop_application_pool
        adapter = MagicMock()
        adapter.preview_count_sync.return_value = {'status': 'ok', 'count': 1}
        with patch.dict(_ADAPTERS, {'elasticsearch': MagicMock(return_value=adapter)}), \
             patch('psycopg2.connect', side_effect=AssertionError('No fallback connection')) as connect:
            result = DataSourcePreviewService._preview_sync(db, 9, 'synthetic', lambda value: 'synthetic-secret')
        self.assertEqual(result, {'status': 'ok', 'count': 1})
        self.assertIsNone(db.connection_pool)
        self.assertGreaterEqual(pool.getconn.call_count, 2)
        connect.assert_not_called()

    def test_entire_pipeline_and_cleanup_retain_slot_after_timeout_or_cancellation(self):
        for stage in ('lookup', 'policy', 'dns', 'decrypt', 'operation', 'cleanup'):
            for cancel in (False, True):
                with self.subTest(stage=stage, cancel=cancel):
                    async def scenario():
                        service = DataSourcePreviewService(max_workers=1, timeout=10 if cancel else 0.02)
                        db = metadata_db()
                        started, release = asyncio.Event(), threading.Event()
                        loop = asyncio.get_running_loop()
                        loop_thread = threading.get_ident()
                        calls = []

                        def work(name):
                            self.assertNotEqual(threading.get_ident(), loop_thread)
                            calls.append(name)
                            if name == stage:
                                loop.call_soon_threadsafe(started.set)
                                if not release.wait(2):
                                    raise AssertionError('Synthetic worker was not released')

                        def lookup(source_id):
                            work('lookup')
                            return saved_source()

                        def policy(**kwargs):
                            work('policy')
                            return [{'target_kind': 'ip', 'target_value': '192.0.2.1', 'enabled': True}]

                        def dns(host):
                            work('dns')
                            return resolve_target_addresses('192.0.2.1')

                        def decrypt(value):
                            work('decrypt')
                            return 'synthetic-secret'

                        class Adapter:
                            def __init__(self, source_id, name, cfg, qcfg, capabilities):
                                self.cfg = cfg

                            def preview_count_sync(self, query):
                                try:
                                    work('operation')
                                    self_outer.assertEqual(self.cfg['_decrypted_password'], 'synthetic-secret')
                                    self_outer.assertNotIn('password_encrypted', self.cfg)
                                    return {'status': 'ok', 'count': 1}
                                finally:
                                    work('cleanup')

                        self_outer = self
                        db.get_data_source.side_effect = lookup
                        db.list_trusted_data_source_targets.side_effect = policy
                        try:
                            with patch.dict(_ADAPTERS, {'elasticsearch': Adapter}), \
                                 patch('data_sources_service.resolve_target_addresses', side_effect=dns):
                                task = asyncio.create_task(service.preview(db, 9, 'synthetic', decrypt))
                                await asyncio.wait_for(started.wait(), 1)
                                # Progress on the event loop while a synchronous stage blocks.
                                heartbeat = asyncio.Event()
                                loop.call_soon(heartbeat.set)
                                await asyncio.wait_for(heartbeat.wait(), 0.5)
                                if cancel:
                                    task.cancel()
                                    with self.assertRaises(asyncio.CancelledError):
                                        await task
                                else:
                                    with self.assertRaises(TimeoutError):
                                        await task
                                with self.assertRaises(BoundedWorkerBusy):
                                    await service.preview(db, 9, 'second', decrypt)
                                self.assertEqual(db.get_data_source.call_count, 1)
                                release.set()
                                service._worker._executor.shutdown(wait=True)
                                await asyncio.sleep(0)
                                self.assertEqual(calls, ['lookup', 'policy', 'dns', 'decrypt', 'operation', 'cleanup'])
                                self.assertTrue(service._worker._slots.acquire(blocking=False))
                                service._worker._slots.release()
                        finally:
                            release.set()
                            service._worker._executor.shutdown(wait=True)
                        self.assertEqual({call[0] for call in db.method_calls},
                                         {'get_data_source', 'list_trusted_data_source_targets'})
                    asyncio.run(scenario())

    def test_saved_lookup_outage_missing_disabled_and_pool_failure_are_distinct(self):
        service = DataSourcePreviewService()
        try:
            for value, expected in ((None, 404), (dict(saved_source(), enabled=False), 409)):
                db = metadata_db()
                db.get_data_source.return_value = value
                with self.assertRaises(PreviewError) as error:
                    service._preview_sync(db, 9, 'synthetic', MagicMock())
                self.assertEqual(error.exception.status_code, expected)
                db.list_trusted_data_source_targets.assert_not_called()
            db = metadata_db()
            db.get_data_source.side_effect = RuntimeError('synthetic outage')
            with self.assertRaises(PreviewError) as error:
                service._preview_sync(db, 9, 'synthetic', MagicMock())
            self.assertEqual(error.exception.status_code, 503)
            db.connection_pool = None
            db.get_data_source.reset_mock()
            with self.assertRaises(PreviewError) as error:
                service._preview_sync(db, 9, 'synthetic', MagicMock())
            self.assertEqual(error.exception.status_code, 503)
            db.get_data_source.assert_not_called()
        finally:
            service._worker._executor.shutdown(wait=True)

    def test_current_policy_and_saved_secret_are_required_before_adapter_operation(self):
        service = DataSourcePreviewService()
        db = metadata_db()
        decrypt = MagicMock(return_value='synthetic-secret')
        try:
            with patch.dict(_ADAPTERS, {'elasticsearch': MagicMock()}) as adapters:
                db.list_trusted_data_source_targets.return_value = []
                with self.assertRaises(PreviewError) as error:
                    service._preview_sync(db, 9, 'synthetic', decrypt)
                self.assertEqual(error.exception.status_code, 422)
                decrypt.assert_not_called()
                adapters['elasticsearch'].assert_not_called()
                db.list_trusted_data_source_targets.side_effect = RuntimeError('synthetic outage')
                with self.assertRaises(PreviewError) as error:
                    service._preview_sync(db, 9, 'synthetic', decrypt)
                self.assertEqual(error.exception.status_code, 503)
                db.list_trusted_data_source_targets.side_effect = None
                db.list_trusted_data_source_targets.return_value = [
                    {'target_kind': 'ip', 'target_value': '192.0.2.1', 'enabled': True}]
                decrypt.return_value = None
                with self.assertRaises(PreviewError) as error:
                    service._preview_sync(db, 9, 'synthetic', decrypt)
                self.assertEqual(error.exception.status_code, 422)
                adapters['elasticsearch'].assert_not_called()
        finally:
            service._worker._executor.shutdown(wait=True)

    def test_preview_and_policy_evaluation_use_independent_worker_pools(self):
        from data_source_preview import source_preview_service
        from data_sources_service import target_policy_evaluator
        self.assertIsNot(source_preview_service._worker._executor, target_policy_evaluator._executor)
        self.assertIsNot(source_preview_service._worker._slots, target_policy_evaluator._slots)


class DaemonWorkerShutdownTests(unittest.TestCase):
    def test_stuck_preview_and_policy_workers_allow_normal_subprocess_exit(self):
        # A genuinely never-released operation must not hang this test runner.
        # subprocess.run bounds failures and kills only its own child on timeout.
        script = textwrap.dedent(r'''
            import asyncio
            from contextlib import nullcontext
            import sys
            import threading
            from unittest.mock import MagicMock, patch

            sys.path.insert(0, sys.argv[1])
            kind, mode = sys.argv[2:]
            with patch('psycopg2.connect', side_effect=AssertionError('Database access forbidden')) as connect, \
                 patch('psycopg2.pool.ThreadedConnectionPool') as pool, \
                 patch('httpx.Client', side_effect=AssertionError('HTTP access forbidden')):
                from data_source_preview import DataSourcePreviewService
                from data_sources_service import BoundedTargetPolicyEvaluator, BoundedWorkerBusy

                async def scenario():
                    loop = asyncio.get_running_loop()
                    started = asyncio.Event()
                    calls = []
                    never_release = threading.Event()

                    def record_start(thread_id):
                        calls.append(thread_id)
                        if len(calls) == 2:
                            started.set()

                    def stuck(*args, **kwargs):
                        loop.call_soon_threadsafe(record_start, threading.get_ident())
                        never_release.wait()  # No timeout, release, or forced process exit.
                        raise AssertionError('Stuck operation unexpectedly resumed')

                    timeout = 10 if mode == 'cancel' else 0.05
                    db = MagicMock()
                    db.connection_pool = True
                    db.list_trusted_data_source_targets.return_value = [{
                        'target_kind': 'hostname', 'target_value': 'sensor.example.test', 'enabled': True,
                    }]
                    conn = MagicMock()
                    conn.cursor.return_value.fetchone.return_value = (1,)
                    cleanup = kind == 'preview-cleanup'
                    if kind == 'policy-dns':
                        worker = BoundedTargetPolicyEvaluator(max_workers=2, timeout=timeout)
                        invoke = lambda: worker.evaluate(
                            'sensor.example.test',
                            lambda: db.list_trusted_data_source_targets(enabled_only=True))
                    else:
                        service = DataSourcePreviewService(max_workers=2, timeout=timeout)
                        worker = service._worker
                        db.get_data_source.return_value = {
                            'id': 9, 'name': 'synthetic', 'enabled': True,
                            'source_type': 'postgresql' if cleanup else 'elasticsearch',
                            'connection_config': {
                                'host': '192.0.2.1' if cleanup else 'sensor.example.test',
                                'auth_type': 'basic', 'username': 'reader',
                                'password_encrypted': 'synthetic-cipher',
                            },
                            'query_config': {'search_tables': [{
                                'table': 'events', 'text_columns': ['message'],
                            }]},
                        }
                        if cleanup:
                            db.list_trusted_data_source_targets.return_value = [{
                                'target_kind': 'ip', 'target_value': '192.0.2.1', 'enabled': True,
                            }]
                            conn.rollback.side_effect = stuck
                        invoke = lambda: service.preview(db, 9, 'synthetic', lambda _: 'synthetic-secret')
                    dns = AssertionError('Real DNS forbidden') if cleanup else stuck
                    # Install after loop construction: Windows asyncio uses a
                    # loopback socketpair for its internal wakeup pipe.
                    with patch('socket.socket.connect', side_effect=AssertionError('Network access forbidden')), \
                         patch('socket.getaddrinfo', side_effect=dns), \
                         (patch('psycopg2.connect', return_value=conn) if cleanup else nullcontext()):
                        tasks = [asyncio.create_task(invoke()) for _ in range(2)]
                        await asyncio.wait_for(started.wait(), 3)
                        if mode == 'cancel':
                            for task in tasks:
                                task.cancel()
                        results = await asyncio.gather(*tasks, return_exceptions=True)
                        expected = asyncio.CancelledError if mode == 'cancel' else TimeoutError
                        assert all(isinstance(result, expected) for result in results), results
                        for _ in range(20):
                            try:
                                await invoke()
                            except BoundedWorkerBusy:
                                pass
                            else:
                                raise AssertionError('Stuck work released capacity')
                        assert len(calls) == len(set(calls)) == 2, calls
                        threads = worker._executor._threads
                        assert len(threads) == 2
                        assert all(thread.daemon and thread.is_alive() for thread in threads)
                        assert not never_release.is_set()
                        if cleanup:
                            conn.close.assert_not_called()
                            conn.commit.assert_not_called()
                        # Exercise both implicit interpreter exit and explicit
                        # non-waiting shutdown with the same stuck operations.
                        if mode == 'cancel':
                            worker._executor.shutdown()
                        assert all(thread.is_alive() for thread in threads)

                asyncio.run(scenario())
                connect.assert_not_called()
                pool.assert_not_called()
            print('NORMAL_EXIT_WITH_STUCK_WORKERS', flush=True)
        ''')
        for kind in ('policy-dns', 'preview-dns', 'preview-cleanup'):
            for mode in ('timeout', 'cancel'):
                with self.subTest(kind=kind, mode=mode):
                    result = subprocess.run(
                        [sys.executable, '-I', '-c', script, str(BACKEND_DIR), kind, mode],
                        capture_output=True, text=True, timeout=15,
                    )
                    self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
                    self.assertIn('NORMAL_EXIT_WITH_STUCK_WORKERS', result.stdout)

    def test_fixed_daemon_threads_are_reused_and_explicit_shutdown_drains(self):
        async def scenario():
            worker = BoundedWorker(max_workers=2)
            try:
                await worker.run(lambda: {'thread': threading.get_ident()})
                threads = tuple(worker._executor._threads)
                self.assertEqual(len(threads), 2)
                self.assertTrue(all(thread.daemon for thread in threads))
                for _ in range(20):
                    result = await worker.run(lambda: {'thread': threading.get_ident()})
                    self.assertIn(result['thread'], {thread.ident for thread in threads})
                self.assertEqual(tuple(worker._executor._threads), threads)
            finally:
                worker._executor.shutdown(wait=True)
            self.assertTrue(all(not thread.is_alive() for thread in threads))
            with self.assertRaises(RuntimeError):
                await worker.run(lambda: {})
            # Rejected submissions do not leak the separately owned permits.
            self.assertTrue(worker._slots.acquire(blocking=False))
            self.assertTrue(worker._slots.acquire(blocking=False))
            worker._slots.release()
            worker._slots.release()
        asyncio.run(scenario())


class PreviewAdapterTests(unittest.TestCase):
    def test_es_count_only_caps_preserves_hostname_tls_and_closes(self):
        cfg = {
            'host': 'sensor.example.test', 'scheme': 'https', 'port': 9243, 'base_path': '/es',
            'verify_ssl': True, 'auth_type': 'api_key', '_decrypted_api_key': 'synthetic-key',
            '_trusted_target_provider': MagicMock(return_value=[
                {'target_kind': 'hostname', 'target_value': 'sensor.example.test', 'enabled': True}]),
        }
        source = ElasticsearchDataSource(9, 'synthetic', cfg, {'index_pattern': 'events-*'}, [])
        client = MagicMock()
        client.__enter__.return_value = client
        client.stream.return_value.__enter__.return_value = httpx.Response(200, json={
            'hits': {'total': {'value': 1001, 'relation': 'gte'}, 'hits': [{'secret': 'synthetic-record'}]},
        }, request=httpx.Request('POST', 'https://sensor.example.test'))
        with patch('data_sources_service.httpx.Client', return_value=client) as factory, \
             patch('data_sources_service.resolve_target_addresses', return_value=resolve_target_addresses('192.0.2.1')):
            result = source.preview_count_sync('192.0.2.1')
        self.assertEqual(result, {'status': 'limited', 'count': 1000})
        options = factory.call_args.kwargs
        self.assertEqual(options['base_url'], 'https://sensor.example.test:9243/es')
        self.assertTrue(options['verify'])
        self.assertFalse(options['trust_env'])
        self.assertFalse(options['follow_redirects'])
        self.assertEqual(options['headers']['Authorization'], 'ApiKey synthetic-key')
        self.assertEqual(options['timeout'].connect, 3.0)
        body = client.stream.call_args.kwargs['json']
        self.assertEqual(body['size'], 0)
        self.assertEqual(body['timeout'], '2s')
        self.assertEqual(body['track_total_hits'], 1001)
        cfg['_trusted_target_provider'].assert_called()
        self.assertEqual(cfg['_trusted_target_provider'].call_count, 2)
        client.stream.return_value.__exit__.assert_called_once()
        client.__exit__.assert_called_once()

    def test_es_policy_revocation_and_partial_or_timed_out_search_never_report_success(self):
        targets = [{'target_kind': 'ip', 'target_value': '192.0.2.1', 'enabled': True}]
        provider = MagicMock(side_effect=[targets, []])
        source = ElasticsearchDataSource(9, 'synthetic', {
            'host': '192.0.2.1', '_trusted_target_provider': provider,
        }, {}, [])
        client = MagicMock()
        client.__enter__.return_value = client
        with patch('data_sources_service.httpx.Client', return_value=client):
            with self.assertRaises(ValueError):
                source.preview_count_sync('synthetic')
            client.stream.assert_not_called()
            client.__exit__.assert_called_once()
            provider.side_effect = None
            provider.return_value = targets
            for data, error in (({'timed_out': True}, TimeoutError), ({'_shards': {'failed': 1}}, RuntimeError)):
                client.stream.return_value.__enter__.return_value = httpx.Response(
                    200, json=data, request=httpx.Request('POST', 'https://synthetic.test'))
                with self.assertRaises(error):
                    source.preview_count_sync('synthetic')

    def test_es_response_size_compression_and_invalid_json_fail_closed(self):
        source = ElasticsearchDataSource(9, 'synthetic', {
            'host': '192.0.2.1', '_trusted_targets': [
                {'target_kind': 'ip', 'target_value': '192.0.2.1', 'enabled': True}],
        }, {}, [])
        client = MagicMock()
        client.__enter__.return_value = client
        with patch('data_sources_service.httpx.Client', return_value=client):
            for content, headers in (
                (b'x' * 65537, {}), (b'not-json', {}),
                (gzip.compress(b'compressed'), {'content-encoding': 'gzip'}),
                (b'{"hits":{"total":{"value":"invalid"}}}', {}),
            ):
                with self.subTest(headers=headers):
                    client.stream.return_value.__enter__.return_value = httpx.Response(
                        200, content=content, headers=headers,
                        request=httpx.Request('POST', 'https://synthetic.test'))
                    with self.assertRaises(RuntimeError):
                        source.preview_count_sync('synthetic')

    def test_pg_readonly_statement_connection_limits_parameterization_and_cleanup(self):
        row = saved_source('postgresql')
        cfg = dict(row['connection_config'], host='pg.example.test', ssl_mode='verify-full',
                   _decrypted_password='synthetic-secret')
        source = PostgresDataSource(9, 'synthetic', cfg, row['query_config'], [])
        conn = MagicMock()
        cursor = conn.cursor.return_value
        cursor.fetchone.return_value = (1001,)
        with patch('data_sources_service.enforce_trusted_target_policy') as policy, \
             patch('psycopg2.connect', return_value=conn) as connect:
            result = source.preview_count_sync("literal %_'; DROP TABLE events; --")
            self.assertEqual(result, {'status': 'limited', 'count': 1000})
            options = connect.call_args.kwargs
            self.assertEqual(options['host'], 'pg.example.test')
            self.assertEqual(options['sslmode'], 'verify-full')
            self.assertEqual(options['connect_timeout'], 3)
            self.assertIn('default_transaction_read_only=on', options['options'])
            self.assertIn('statement_timeout=2000', options['options'])
            self.assertIn('lock_timeout=500', options['options'])
            conn.set_session.assert_called_once_with(readonly=True, autocommit=False)
            statement, params = cursor.execute.call_args.args
            self.assertIn("Identifier('public', 'events')", str(statement))
            self.assertIn('SELECT COUNT(*)', str(statement))
            self.assertNotIn('DROP TABLE', str(statement))
            self.assertEqual(params, ["literal %_'; DROP TABLE events; --"] * 2 + [1001])
            self.assertEqual(cursor.execute.call_count, 1)
            policy.assert_called_once()
            cursor.close.assert_called_once()
            conn.commit.assert_not_called()
            conn.rollback.assert_called_once()
            conn.close.assert_called_once()
            cursor.execute.reset_mock()
            cursor.fetchone.return_value = (2,)
            self.assertEqual(source.preview_count_sync('192.0.2.1'), {'status': 'ok', 'count': 2})
            self.assertEqual(cursor.execute.call_args.args[1], ['192.0.2.1', 1001])

    def test_pg_statement_and_lock_timeouts_close_without_commit(self):
        import psycopg2
        row = saved_source('postgresql')
        cfg = dict(row['connection_config'], _decrypted_password='synthetic-secret')
        source = PostgresDataSource(9, 'synthetic', cfg, row['query_config'], [])
        for error in (psycopg2.errors.QueryCanceled, psycopg2.errors.LockNotAvailable):
            conn = MagicMock()
            conn.cursor.return_value.execute.side_effect = error('synthetic timeout')
            with patch('data_sources_service.enforce_trusted_target_policy'), \
                 patch('psycopg2.connect', return_value=conn):
                with self.assertRaises(TimeoutError):
                    source.preview_count_sync('synthetic')
            conn.rollback.assert_called_once()
            conn.close.assert_called_once()
            conn.commit.assert_not_called()

    def test_pg_invalid_identifiers_and_untrusted_target_do_not_connect(self):
        row = saved_source('postgresql')
        cfg = dict(row['connection_config'], _decrypted_password='synthetic-secret', _trusted_targets=[])
        source = PostgresDataSource(9, 'synthetic', cfg, {}, [])
        with patch('psycopg2.connect') as connect:
            for config in ({}, {'search_tables': [{'table': 'events;DROP', 'text_columns': ['message']}]},
                           {'search_tables': [{'table': 'events', 'text_columns': ['message;DROP']}]},
                           row['query_config']):
                source.query_config = config
                with self.assertRaises(ValueError):
                    source.preview_count_sync('synthetic')
            connect.assert_not_called()

    def test_actual_pg_cleanup_holds_preview_worker_after_http_timeout(self):
        async def scenario():
            service = DataSourcePreviewService(max_workers=1, timeout=0.02)
            db = metadata_db(saved_source('postgresql'))
            started, release = asyncio.Event(), threading.Event()
            loop = asyncio.get_running_loop()
            conn = MagicMock()
            conn.cursor.return_value.fetchone.return_value = (1,)
            def rollback():
                loop.call_soon_threadsafe(started.set)
                if not release.wait(2):
                    raise AssertionError('Synthetic cleanup was not released')
            conn.rollback.side_effect = rollback
            try:
                with patch('psycopg2.connect', return_value=conn):
                    task = asyncio.create_task(service.preview(db, 9, 'synthetic', lambda value: 'synthetic-secret'))
                    await asyncio.wait_for(started.wait(), 1)
                    with self.assertRaises(TimeoutError):
                        await task
                    with self.assertRaises(BoundedWorkerBusy):
                        await service.preview(db, 9, 'another', lambda value: 'synthetic-secret')
                    conn.close.assert_not_called()
                    release.set()
                    service._worker._executor.shutdown(wait=True)
                    conn.close.assert_called_once()
                    conn.commit.assert_not_called()
            finally:
                release.set()
                service._worker._executor.shutdown(wait=True)
        asyncio.run(scenario())


if __name__ == '__main__':
    unittest.main()
