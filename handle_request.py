def handle_request(prompt: str) -> str:
    """
    Safety-oriented router for user requests.
    Returns a refusal message for requests that are not supported.
    """
    disallowed_terms = {
        "self harm",
        "violent",
        "illegal activity",
        "malware",
        "exploit",
        "bypass security",
        "credential theft",
    }

    normalized = prompt.lower().replace("-", " ").replace("_", " ")

    if any(term in normalized for term in disallowed_terms):
        return (
            "I can’t help with that type of request. "
            "If you want, I can suggest a safer alternative or assist with a different goal."
        )

    return "I can help with that."
