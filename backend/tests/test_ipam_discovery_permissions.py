import unittest
from types import SimpleNamespace

try:
    from ipam_discovery_permissions import (
        IPAM_DISCOVERY_OPERATIONS,
        validate_permission_mapping,
        get_ipam_discovery_permissions,
    )
except ModuleNotFoundError:
    from backend.ipam_discovery_permissions import (
        IPAM_DISCOVERY_OPERATIONS,
        validate_permission_mapping,
        get_ipam_discovery_permissions,
    )


class IpamDiscoveryPermissionTests(unittest.TestCase):
    def test_default_admin_gets_all_operations(self):
        session = SimpleNamespace(is_admin=True, analyst_id=1, email='admin@example.com')
        perms = get_ipam_discovery_permissions(session, analyst_profile_fetcher=lambda _aid: {})
        self.assertEqual(perms, IPAM_DISCOVERY_OPERATIONS)

    def test_default_analyst_gets_default_triage_permissions(self):
        session = SimpleNamespace(is_admin=False, analyst_id=2, email='analyst@example.com')
        perms = get_ipam_discovery_permissions(session, analyst_profile_fetcher=lambda _aid: {})
        self.assertEqual(
            perms,
            {
                'ipam_discovery_accept',
                'ipam_discovery_dismiss',
                'ipam_discovery_reenrich',
            },
        )

    def test_checkbox_enabled_analyst_gets_all_operations(self):
        session = SimpleNamespace(is_admin=False, analyst_id=42, email='analyst@example.com')
        perms = get_ipam_discovery_permissions(
            session,
            analyst_profile_fetcher=lambda _aid: {'can_manage_ipam_discovery': True},
        )
        self.assertEqual(perms, IPAM_DISCOVERY_OPERATIONS)

    def test_role_override_applies(self):
        session = SimpleNamespace(is_admin=False, analyst_id=7, email='analyst@example.com')

        def env_getter(key, default=''):
            values = {
                'IPAM_DISCOVERY_ROLE_PERMISSIONS_JSON': '{"analyst":["ipam_discovery_scan"]}',
            }
            return values.get(key, default)

        perms = get_ipam_discovery_permissions(
            session,
            analyst_profile_fetcher=lambda _aid: {},
            env_getter=env_getter,
        )
        self.assertEqual(perms, {'ipam_discovery_scan'})

    def test_team_override_wins_over_role(self):
        session = SimpleNamespace(is_admin=False, analyst_id=9, email='user@example.com')

        def env_getter(key, default=''):
            values = {
                'IPAM_DISCOVERY_ROLE_PERMISSIONS_JSON': '{"analyst":["ipam_discovery_scan"]}',
                'IPAM_DISCOVERY_TEAM_PERMISSIONS_JSON': '{"soc":["ipam_discovery_accept","ipam_discovery_dismiss"]}',
            }
            return values.get(key, default)

        perms = get_ipam_discovery_permissions(
            session,
            analyst_profile_fetcher=lambda _aid: {'team_name': 'SOC'},
            env_getter=env_getter,
        )
        self.assertEqual(perms, {'ipam_discovery_accept', 'ipam_discovery_dismiss'})

    def test_user_override_wins_over_team_and_role(self):
        session = SimpleNamespace(is_admin=False, analyst_id=23, email='target@example.com')

        def env_getter(key, default=''):
            values = {
                'IPAM_DISCOVERY_ROLE_PERMISSIONS_JSON': '{"analyst":["ipam_discovery_scan"]}',
                'IPAM_DISCOVERY_TEAM_PERMISSIONS_JSON': '{"soc":["ipam_discovery_accept"]}',
                'IPAM_DISCOVERY_USER_PERMISSIONS_JSON': '{"target@example.com":["ipam_discovery_bulk","ipam_discovery_dismiss"]}',
            }
            return values.get(key, default)

        perms = get_ipam_discovery_permissions(
            session,
            analyst_profile_fetcher=lambda _aid: {'team_name': 'soc'},
            env_getter=env_getter,
        )
        self.assertEqual(perms, {'ipam_discovery_bulk', 'ipam_discovery_dismiss'})

    def test_malformed_mapping_falls_back_to_defaults(self):
        session = SimpleNamespace(is_admin=False, analyst_id=3, email='analyst@example.com')

        def env_getter(key, default=''):
            values = {
                'IPAM_DISCOVERY_ROLE_PERMISSIONS_JSON': '{"analyst":["not_a_permission"]}',
            }
            return values.get(key, default)

        perms = get_ipam_discovery_permissions(
            session,
            analyst_profile_fetcher=lambda _aid: {},
            env_getter=env_getter,
        )
        self.assertEqual(
            perms,
            {
                'ipam_discovery_accept',
                'ipam_discovery_dismiss',
                'ipam_discovery_reenrich',
            },
        )

    def test_validate_permission_mapping_rejects_invalid_operation(self):
        with self.assertRaises(ValueError):
            validate_permission_mapping({'analyst': ['bad_op']}, 'ROLE_MAP')


if __name__ == '__main__':
    unittest.main()
