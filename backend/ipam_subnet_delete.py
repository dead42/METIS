"""Delete a specific subnet record and its stored hosts without enumerating addresses."""

import ipaddress

from psycopg2.extras import RealDictCursor
from psycopg2.extras import Json
from database import _authorize_ipam_origin, _require_ipam_scope_schema


class AmbiguousSubnetError(Exception):
    """The legacy network/location pair identifies more than one subnet."""


def delete_subnet_entries_by_identity(db, network, location, entry_id=None, *,
                                      actor=None, mission_id=None, audit_action=False):
    conn = db.get_connection()
    try:
        with conn.cursor(cursor_factory=RealDictCursor) as cur:
            if mission_id is not None:
                _require_ipam_scope_schema(cur)
            scope_sql = (" AND NULLIF(to_jsonb(ipam_entries)->>'origin_mission_id', '')::integer = %s"
                         if mission_id is not None else "")
            if entry_id is None:
                cur.execute("""
                    SELECT id, network, network_location,
                        NULLIF(to_jsonb(ipam_entries)->>'origin_mission_id', '')::integer AS origin
                    FROM ipam_entries WHERE network = %s AND network_location = %s
                """ + scope_sql + " ORDER BY id LIMIT 2",
                            (network, location, mission_id) if mission_id is not None else (network, location))
                entries = cur.fetchall()
                if len(entries) > 1:
                    raise AmbiguousSubnetError()
                entry = entries[0] if entries else None
            else:
                cur.execute("""
                    SELECT id, network, network_location,
                        NULLIF(to_jsonb(ipam_entries)->>'origin_mission_id', '')::integer AS origin
                    FROM ipam_entries
                    WHERE network = %s AND network_location = %s AND id = %s
                """ + scope_sql,
                            (network, location, entry_id, mission_id) if mission_id is not None
                            else (network, location, entry_id))
                entry = cur.fetchone()
            if entry is None:
                conn.rollback()
                return None
            origin = entry["origin"]
            _authorize_ipam_origin(cur, origin, actor)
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
                SELECT e.id, e.network, e.network_location FROM ipam_entries e
                WHERE (to_jsonb(e)->>'origin_mission_id') IS NOT DISTINCT FROM %s
                AND (e.id = %s OR (
                    e.network_location = %s
                    AND pg_temp.ipam_host_address(e.network) <<= %s::inet
                    AND (NOT %s OR pg_temp.ipam_host_address(e.network) <> %s::inet)
                    AND (NOT %s OR pg_temp.ipam_host_address(e.network) <> %s::inet)
                )) ORDER BY e.id FOR UPDATE
            """, (str(origin) if origin is not None else None, entry["id"], entry["network_location"],
                  str(subnet), exclude_first, str(subnet.network_address), exclude_last, str(subnet.broadcast_address)))
            locked = cur.fetchall()
            if not any(row["id"] == entry["id"] and row["network"] == network
                       and row["network_location"] == location for row in locked):
                conn.rollback()
                return None
            cur.execute("DELETE FROM ipam_entries WHERE id = ANY(%s)", ([row["id"] for row in locked],))
            deleted = cur.rowcount
            cur.execute("DROP FUNCTION pg_temp.ipam_host_address(text)")
            if audit_action:
                actor = actor or {}
                cur.execute("""INSERT INTO audit_log
                    (action, category, actor_id, actor_name, actor_email, details)
                    VALUES ('delete_subnet', 'ipam', %s, %s, %s, %s)""",
                    (actor.get('id'), actor.get('name'), actor.get('email'),
                     Json({'entry_id': entry_id, 'subnet': network, 'network_location': location,
                           'deleted': deleted})))
        conn.commit()
        return deleted
    except Exception:
        conn.rollback()
        raise
    finally:
        db.return_connection(conn)
