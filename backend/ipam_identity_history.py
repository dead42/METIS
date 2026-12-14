"""Transaction-local actor context for durable IPAM identity-change history."""


def set_identity_history_actor(cursor, actor=None):
    """Keep the authenticated actor distinct from an entry's assigned analyst."""
    actor = actor or {}
    actor_id = actor.get("id")
    if isinstance(actor_id, bool) or not isinstance(actor_id, int) or actor_id <= 0:
        actor_id = ""
    name = actor.get("name")
    email = actor.get("email")
    cursor.execute(
        "SELECT set_config('metis.ipam_actor_id', %s, true), "
        "set_config('metis.ipam_actor_name', %s, true), "
        "set_config('metis.ipam_actor_email', %s, true)",
        (str(actor_id), name if isinstance(name, str) else "",
         email if isinstance(email, str) else ""),
    )
