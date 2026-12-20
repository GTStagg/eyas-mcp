"""HTTP startup and Origin checks, driven through the app the server gives uvicorn."""

import sys
from unittest.mock import MagicMock, patch

import pytest
from starlette.testclient import TestClient

from falcon_mcp.server import FalconMCPServer, parse_args

INITIALIZE = {
    "jsonrpc": "2.0",
    "id": 1,
    "method": "initialize",
    "params": {
        "protocolVersion": "2025-11-25",
        "capabilities": {},
        "clientInfo": {"name": "test", "version": "1"},
    },
}
ACCEPT = {"accept": "application/json, text/event-stream"}


def _app(transport="streamable-http", **kwargs):
    """Run a server with uvicorn stubbed out and return the app it would serve."""
    with (
        patch("falcon_mcp.server.FalconClient") as client_class,
        patch("falcon_mcp.server.uvicorn") as uvicorn,
    ):
        client_class.return_value = MagicMock(authenticate=MagicMock(return_value=True))
        server = FalconMCPServer(enabled_modules={"hosts"}, **kwargs)
        try:
            server.run(transport)
        except ValueError:
            uvicorn.run.assert_not_called()
            raise
        return uvicorn.run.call_args.args[0]


def _initialize(headers, **kwargs):
    with TestClient(_app(**kwargs)) as client:
        return client.post("/mcp", json=INITIALIZE, headers={**ACCEPT, **headers}).status_code


class TestEmptyApiKey:
    """A key that is set but blank must not start an open server."""

    @pytest.mark.parametrize("transport", ["streamable-http", "sse"])
    @pytest.mark.parametrize("host", ["127.0.0.1", "0.0.0.0"])
    @pytest.mark.parametrize("key", ["", "   "])
    def test_http_refuses_to_start(self, transport, host, key):
        with pytest.raises(ValueError, match="set but empty"):
            _app(transport, host=host, api_key=key)

    def test_no_key_still_starts(self):
        assert _initialize({"host": "localhost:8000"}) == 200

    def test_stdio_ignores_an_empty_key(self):
        with patch("falcon_mcp.server.FalconClient") as client_class:
            client_class.return_value = MagicMock(authenticate=MagicMock(return_value=True))
            server = FalconMCPServer(enabled_modules={"hosts"}, api_key="")
        with patch.object(server.server, "run") as run:
            server.run("stdio")
        run.assert_called_once_with("stdio")


class TestOriginGuard:
    """Without a key, a bind beyond loopback accepts only known web origins."""

    @pytest.mark.parametrize(
        "origin",
        [
            "http://attacker.example",
            "http://attacker.example:8000",
            "http://localhost.attacker.example",
            "http://localhost@attacker.example",
            "http://127.0.0.1.attacker.example:8000",
            "null",
            "not an origin",
            "http://localhost:notaport",
        ],
    )
    def test_unknown_origin_is_rejected(self, origin):
        # Same Host and Origin, which is what DNS rebinding looks like
        host = origin.rpartition("//")[2]
        assert _initialize({"host": host, "origin": origin}, host="0.0.0.0") == 403

    @pytest.mark.parametrize(
        "origin", ["http://localhost:6274", "https://127.0.0.1", "http://[::1]:3000"]
    )
    def test_loopback_origin_is_accepted(self, origin):
        assert _initialize({"origin": origin}, host="0.0.0.0") == 200

    def test_clients_without_an_origin_are_accepted_for_any_host(self):
        """Gateways and container networks send their own Host and no Origin."""
        assert _initialize({"host": "falcon-mcp:8000"}, host="0.0.0.0") == 200

    @pytest.mark.parametrize(
        ("origin", "status"),
        [
            ("https://app.example.com", 200),
            ("https://app.example.com:443", 200),
            ("https://app.example.com:8443", 403),
            ("http://app.example.com", 403),
            ("https://other.example.com", 403),
        ],
    )
    def test_allowed_origins_match_exactly(self, origin, status):
        allowed = {"https://App.example.com"}
        assert _initialize({"origin": origin}, host="0.0.0.0", allowed_origins=allowed) == status

    @pytest.mark.parametrize("bad", ["app.example.com", "https://app.example.com/path", "*"])
    def test_malformed_allowed_origin_stops_startup(self, bad):
        with pytest.raises(ValueError, match="Invalid allowed origin"):
            _app(host="0.0.0.0", allowed_origins={bad})

    def test_guard_covers_sse(self):
        with TestClient(_app("sse", host="0.0.0.0")) as client:
            headers = {"origin": "http://attacker.example"}
            assert client.post("/messages/", headers=headers).status_code == 403

    def test_keyed_server_relies_on_the_key(self):
        headers = {"host": "falcon-mcp:8000", "origin": "https://app.example.com"}
        assert _initialize(headers, host="0.0.0.0", api_key="k") == 401
        assert _initialize({**headers, "x-api-key": "k"}, host="0.0.0.0", api_key="k") == 200

    def test_loopback_bind_keeps_the_sdk_check(self):
        assert _initialize({"host": "attacker.example"}) == 421

    def test_setting_comes_from_the_environment_or_the_command_line(self, monkeypatch):
        monkeypatch.setenv("FALCON_MCP_ALLOWED_ORIGINS", "https://a.example, https://b.example")
        monkeypatch.setattr(sys, "argv", ["eyas-mcp"])
        assert parse_args().allowed_origins == ["https://a.example", "https://b.example"]
        monkeypatch.setattr(sys, "argv", ["eyas-mcp", "--allowed-origins", "https://c.example"])
        assert parse_args().allowed_origins == ["https://c.example"]
