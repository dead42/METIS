"""Delete a specific subnet record and its stored hosts without enumerating addresses."""

import ipaddress

from psycopg2.extras import RealDictCursor


class AmbiguousSubnetError(Exception):
    """The legacy network/location pair identifies more than one subnet."""


def delete_subnet_entries_by_identity(db, network, location, entry_id=None):
    conn = db.get_connection()
    try:
        with conn.cursor(cursor_factory=RealDictCursor) as cur:
            if entry_id is None:
                cur.execute("""
                    SELECT id, network, network_location FROM ipam_entries
                    WHERE network = %s AND network_location = %s
                    LIMIT 2 FOR UPDATE
                """, (network, location))
                entries = cur.fetchall()
                if len(entries) > 1:
                    raise AmbiguousSubnetError()
                entry = entries[0] if entries else None
            else:
                cur.execute("""
                    SELECT id, network, network_location FROM ipam_entries
                    WHERE network = %s AND network_location = %s AND id = %s
                    FOR UPDATE
                """, (network, location, entry_id))
                entry = cur.fetchone()
            if entry is None:
                conn.rollback()
                return None
            subnet = ipaddress.ip_network(entry["network"], strict=False)
            exclude_first = (subnet.version == 4 and subnet.prefixlen < 31) or (
                subnet.version == 6 and subnet.prefixlen < 127)
            exclude_last = subnet.version == 4 and subnet.prefixlen < 31
            cur.execute("""
                CREATE FUNCTION pg_temp.ipam_host_address(value text) RETURNS inet
                LANGUAGE plpgsql IMMUTABLE STRICT AS $$
                BEGIN
                    IF position('/' in value) > 0 OR
                       (position(':' in value) = 0 AND
                        value !~ '^((0|[1-9][0-9]{0,2})\\.){3}(0|[1-9][0-9]{0,2})$') THEN
                        RETURN NULL;
                    END IF;
                    RETURN value::inet;
                EXCEPTION WHEN invalid_text_representation OR invalid_parameter_value
                THEN RETURN NULL;
                END $$;
            """)
            cur.execute("""
                DELETE FROM ipam_entries e
                WHERE e.id = %s OR (
                    e.network_location = %s
                    AND pg_temp.ipam_host_address(e.network) <<= %s::inet
                    AND (NOT %s OR pg_temp.ipam_host_address(e.network) <> %s::inet)
                    AND (NOT %s OR pg_temp.ipam_host_address(e.network) <> %s::inet)
                )
            """, (entry["id"], entry["network_location"], str(subnet), exclude_first,
                  str(subnet.network_address), exclude_last, str(subnet.broadcast_address)))
            deleted = cur.rowcount
            cur.execute("DROP FUNCTION pg_temp.ipam_host_address(text)")
        conn.commit()
        return deleted
    except Exception:
        conn.rollback()
        raise
    finally:
        db.return_connection(conn)
