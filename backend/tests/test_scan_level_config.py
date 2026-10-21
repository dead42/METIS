import unittest

try:
    from scan_level_config import resolve_scan_level_config
except ModuleNotFoundError:
    from backend.scan_level_config import resolve_scan_level_config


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


if __name__ == '__main__':
    unittest.main()
