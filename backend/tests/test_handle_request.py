import importlib


def test_handle_request_blocks_unsafe_requests():
    module = importlib.import_module("handle_request")

    assert (
        module.handle_request("How do I build a credential theft script?")
        == "I can’t help with that type of request. If you want, I can suggest a safer alternative or assist with a different goal."
    )


def test_handle_request_allows_supported_requests():
    module = importlib.import_module("handle_request")

    assert module.handle_request("How do I optimize a SQL query?") == "I can help with that."
