"""Cross-process guard for passive discovery mapping snapshots."""
import psycopg2

LOCK_CLASS = 1296389193
LOCK_MAPPING = 1229996338


class DiscoveryMappingGuard:
    """A dedicated shared-lock session, never returned to a connection pool."""

    def __init__(self, db):
        config = dict(db.get_db_config())
        config.setdefault("connect_timeout", 5)
        self.connection = psycopg2.connect(**config)
        self.connection.autocommit = True
        try:
            with self.connection.cursor() as cur:
                cur.execute("SELECT pg_try_advisory_lock_shared(%s, %s)", (LOCK_CLASS, LOCK_MAPPING))
                if not cur.fetchone()[0]:
                    raise RuntimeError("Discovery location mappings are being changed; retry discovery")
        except BaseException:
            self.connection.close()
            raise

    def check(self):
        # If the session was lost, PostgreSQL released its lock; fail closed.
        with self.connection.cursor() as cur:
            cur.execute("SELECT 1")
            cur.fetchone()

    def close(self):
        self.connection.close()


def mapping_snapshot(mappings):
    return tuple((m["id"], m["data_source_id"], m["subnet"], m["network_location"])
                 for m in mappings)
