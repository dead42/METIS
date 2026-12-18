"""Read-only, exact IOC correlations across investigation workspaces."""

import heapq
import json
import uuid

from psycopg2.extras import RealDictCursor

from missions import work_list_scope


def _indicators(raw):
    """Keep exact, nonblank string values, including legacy JSON-encoded objects."""
    if isinstance(raw, str):
        try:
            raw = json.loads(raw)
        except (ValueError, TypeError):
            return set()
    if not isinstance(raw, dict):
        return set()
    return {
        (kind, value)
        for kind, values in raw.items()
        if isinstance(kind, str) and kind.strip() and isinstance(values, list)
        for value in values
        if isinstance(value, str) and value.strip()
    }


def cross_workspace_iocs(db, mission_id, analyst_id, limit=50, offset=0):
    """Match non-Merged investigations; origins are never inferred from links."""
    conn = db.get_connection()
    try:
        with conn.cursor(cursor_factory=RealDictCursor) as cursor:
            scope, params = work_list_scope(
                cursor, "investigations", "i", mission_id, analyst_id, False)
        # A named cursor keeps the global scan from materializing all outside
        # investigations in the application. Scope is classified in one
        # snapshot, with local indicators ordered before outside records.
        with conn.cursor(name="cross_ioc_" + uuid.uuid4().hex,
                         cursor_factory=RealDictCursor) as cursor:
            cursor.itersize = 500
            cursor.execute(f"""
                SELECT i.id, i.title, i.iocs, COALESCE(({scope}), FALSE) AS in_scope,
                       origin.id AS origin_mission_id, origin.name AS origin_mission_name,
                       h.id AS origin_hunt_id, h.title AS origin_hunt_title
                FROM investigations i
                LEFT JOIN missions origin
                  ON origin.id = i.origin_mission_id AND origin.visibility = 'shared'
                LEFT JOIN mission_hunts workspace
                  ON workspace.mission_id = origin.id AND workspace.is_workspace
                LEFT JOIN hunt_operations h ON h.id = workspace.hunt_id
                WHERE i.iocs IS NOT NULL
                  AND (i.status != 'Merged' OR i.status IS NULL)
                ORDER BY in_scope DESC, i.id
            """, params)
            local_by_ioc = {}

            def matches():
                for source in cursor:
                    if source["in_scope"]:
                        for indicator in _indicators(source["iocs"]):
                            local_by_ioc.setdefault(indicator, []).append({
                                "id": source["id"], "title": source["title"]
                            })
                        continue
                    if not local_by_ioc:
                        return
                    origin = ({"id": source["origin_mission_id"],
                               "name": source["origin_mission_name"]}
                              if source["origin_mission_id"] is not None else None)
                    hunt = ({"id": source["origin_hunt_id"], "title": source["origin_hunt_title"]}
                            if source["origin_hunt_id"] is not None else None)
                    for kind, value in _indicators(source["iocs"]):
                        for local in local_by_ioc.get((kind, value), ()):
                            yield {
                                "ioc_type": kind, "ioc_value": value,
                                "investigation": local,
                                "source": {"id": source["id"], "title": source["title"],
                                           "origin_mission": origin, "origin_hunt": hunt},
                            }

            page = heapq.nsmallest(
                offset + limit + 1, matches(),
                key=lambda m: (m["investigation"]["id"], m["source"]["id"],
                               m["ioc_type"], m["ioc_value"]),
            )
            return {"mission_id": mission_id, "matches": page[offset:offset + limit],
                    "limit": limit, "offset": offset, "has_more": len(page) > offset + limit}
    finally:
        conn.rollback()
        db.return_connection(conn)
