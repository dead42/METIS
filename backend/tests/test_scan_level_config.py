import unittest

try:
    from scan_level_config import resolve_scan_level_config, build_active_scan_profile, build_ipam_identity_update_from_scan_result
except ModuleNotFoundError:
    from backend.scan_level_config import resolve_scan_level_config, build_active_scan_profile, build_ipam_identity_update_from_scan_result


class ScanLevelConfigTests(unittest.TestCase):
    def test_quick_level_uses_tighter_scope(self):
        config = resolve_scan_level_config('quick', 100)
        self.assertEqual(config['max_enrich'], 40)
        self.assertEqual(config['batch_size'], 5)
        self.assertEqual(config['label'], 'Quick')

    def test_balanced_level_uses_default_scope(self):
        config = resolve_scan_level_config('balanced', 100)
        self.assertEqual(config['max_enrich'], 100)
        self.assertEqual(config['batch_size'], 10)
        self.assertEqual(config['label'], 'Balanced')

    def test_deep_level_uses_broader_scope(self):
        config = resolve_scan_level_config('deep', 100)
        self.assertEqual(config['max_enrich'], 250)
        self.assertEqual(config['batch_size'], 15)
        self.assertEqual(config['label'], 'Deep')

    def test_unknown_level_falls_back_to_balanced(self):
        config = resolve_scan_level_config('custom', 100)
        self.assertEqual(config['max_enrich'], 100)
        self.assertEqual(config['batch_size'], 10)

    def test_levels_define_topology_node_budget(self):
        self.assertEqual(resolve_scan_level_config('quick')['topology_max_nodes'], 250)
        self.assertEqual(resolve_scan_level_config('balanced')['topology_max_nodes'], 500)
        self.assertEqual(resolve_scan_level_config('deep')['topology_max_nodes'], 1000)

    def test_build_active_scan_profile_normalizes_device_type_scope(self):
        profile = build_active_scan_profile(
            name='Core Switch Review',
            scope_type='device_type',
            scope={'device_type': 'switch'},
            schedule={'enabled': True, 'frequency': 'daily', 'time': '03:00'},
            methods={'tcp_probe': True, 'banner_grab': True},
            enabled=True,
            rate_limit_per_second=20,
            concurrency=8,
            timeout_seconds=45,
        )

        self.assertEqual(profile['name'], 'Core Switch Review')
        self.assertEqual(profile['scope_type'], 'device_type')
        self.assertEqual(profile['scope']['device_type'], 'switch')
        self.assertEqual(profile['schedule']['frequency'], 'daily')
        self.assertEqual(profile['schedule']['interval_minutes'], 60 * 24)
        self.assertEqual(profile['rate_limit_per_second'], 20)
        self.assertEqual(profile['concurrency'], 8)
        self.assertEqual(profile['timeout_seconds'], 45)
        self.assertIsNotNone(profile.get('next_run_at'))

    def test_build_active_scan_profile_rejects_missing_scope_data(self):
        with self.assertRaises(ValueError):
            build_active_scan_profile(
                name='Broken Profile',
                scope_type='subnet',
                scope={},
            )

    def test_summarize_active_scan_device_identity_normalizes_common_fields(self):
        result = {
            'hostname': 'core-sw-01',
            'device_type': 'Switch',
            'os': 'Cisco IOS',
            'manufacturer': 'Cisco',
            'mac_address': 'AA:BB:CC:DD:EE:FF',
            'note': 'Core distribution switch',
        }
        normalized = __import__('backend.scan_level_config', fromlist=['summarize_active_scan_device_identity']).summarize_active_scan_device_identity(result)
        self.assertEqual(normalized['system_name'], 'core-sw-01')
        self.assertEqual(normalized['device_type'], 'Switch')
        self.assertEqual(normalized['os'], 'Cisco IOS')
        self.assertEqual(normalized['mac_address'], 'AA:BB:CC:DD:EE:FF')
        self.assertIn('Cisco', normalized['description'])

    def test_build_ipam_identity_update_from_scan_result_keeps_valid_fields(self):
        result = {
            'device_identity': {
                'hostname': 'fw-01',
                'device_type': 'Firewall',
                'os': 'Palo Alto',
                'vendor': 'Palo Alto Networks',
                'mac_address': '00:11:22:33:44:55',
                'summary': 'Edge firewall'
            }
        }
        updates = build_ipam_identity_update_from_scan_result(result)
        self.assertEqual(updates['system_name'], 'fw-01')
        self.assertEqual(updates['device_type'], 'Firewall')
        self.assertEqual(updates['os'], 'Palo Alto')
        self.assertEqual(updates['mac_address'], '00:11:22:33:44:55')
        self.assertIn('Edge firewall', updates['description'])

    def test_summarize_active_scan_device_identity_handles_nested_result_payloads(self):
        result = {
            'result': {
                'device_identity': {
                    'hostname': 'core-sw-02',
                    'device_type': 'Switch',
                    'os': 'Cisco IOS-XE',
                    'vendor': 'Cisco',
                    'mac_address': 'AA:BB:CC:DD:EE:10',
                    'summary': 'Core switch'
                }
            }
        }
        normalized = __import__('backend.scan_level_config', fromlist=['summarize_active_scan_device_identity']).summarize_active_scan_device_identity(result)
        self.assertEqual(normalized['system_name'], 'core-sw-02')
        self.assertEqual(normalized['device_type'], 'Switch')
        self.assertEqual(normalized['os'], 'Cisco IOS-XE')
        self.assertEqual(normalized['mac_address'], 'AA:BB:CC:DD:EE:10')
        self.assertIn('Core switch', normalized['description'])


if __name__ == '__main__':
    unittest.main()
