"""Shared test setup.

Several suites exercise a real PostgreSQL through ``DatabaseHandler``. They rely
on the schema the application creates at startup, so create it once per run
when a database is reachable. Without a database those suites fail on their own
assertions, as before; nothing here connects to anything the tests would not.
"""

import pathlib
import sys

import psycopg2
import pytest

BACKEND_DIR = pathlib.Path(__file__).resolve().parents[1]
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))


@pytest.fixture(scope="session", autouse=True)
def initialized_schema():
    from database import DatabaseHandler

    handler = DatabaseHandler(min_connections=1, max_connections=2)
    try:
        psycopg2.connect(connect_timeout=3, **handler.get_db_config()).close()
    except psycopg2.OperationalError:
        yield False
        return
    ok, message = handler.init_database()
    handler.close()
    if not ok:
        pytest.exit(f"Could not initialize the test database schema: {message}", returncode=2)
    yield True
