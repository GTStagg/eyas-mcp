"""Tests for falcon_check_access: the tenant summary and the read-scope check."""

import asyncio
import inspect
import re
import unittest
from typing import Any
from unittest.mock import AsyncMock, MagicMock, patch

from falconpy._endpoint import api_endpoints
from mcp.server.mcpserver import Context

from falcon_mcp import registry
from falcon_mcp.access import (
    SCOPE_PROBES,
    UNCHECKED_READ_SCOPES,
    check_scopes,
    describe_connection,
)
from falcon_mcp.common.api_scopes import API_SCOPE_REQUIREMENTS
from falcon_mcp.modules.base import BaseModule
from falcon_mcp.server import FalconMCPServer

# Made-up values. Never put a real CID or client ID here.
FAKE_CID = "0123456789abcdef0123456789abfake"
FAKE_CLIENT_ID = "fedcba9876543210fedcba9876c0ffee"

TENANT_OPERATIONS = {"GetSensorInstallersCCIDByQuery", "CombinedDevicesByFilter"}


def run(coro: Any) -> Any:
    return asyncio.run(coro)


def fake_client(answers: dict[str, Any] | None = None, login_status: int = 201) -> MagicMock:
    """A FalconClient whose reads return `answers[operation]`, or an empty 200."""
    client = MagicMock()
    client.client_id = FAKE_CLIENT_ID
    client.member_cid = None
    client.client.base_url = "https://api.us-2.crowdstrike.com"
    client.client._login_handler.return_value = {
        "status_code": login_status,
        "headers": {"X-Cs-Region": "us-2"},
    }

    async def command(operation: str, **_: Any) -> dict[str, Any]:
        answer = (answers or {}).get(operation, {"status_code": 200, "body": {"resources": []}})
        if isinstance(answer, Exception):
            raise answer
        return answer

    client.command_async = AsyncMock(side_effect=command)
    return client


def _ops_by_scope() -> dict[str, set[str]]:
    """Map each read scope to the modules whose source names an operation needing it."""
    registry.discover_modules()
    owners: dict[str, set[str]] = {}
    for name, cls in registry.AVAILABLE_MODULES.items():
        files = {
            inspect.getmodule(base)
            for base in cls.__mro__
            if base.__module__.startswith("falcon_mcp.modules") and base is not BaseModule
        }
        source = "".join(inspect.getsource(f) for f in files if f)
        for operation in set(re.findall(r"""["'](\w+)["']""", source)):
            for scope in API_SCOPE_REQUIREMENTS.get(operation, []):
                if scope.endswith(":read"):
                    owners.setdefault(scope, set()).add(name)
    return owners


class TestProbeTable(unittest.TestCase):
    """The table is written by hand, so check it against the code it describes."""

    def test_every_read_scope_is_probed_or_explained(self):
        listed = {p.scope: set(p.modules) for p in SCOPE_PROBES}
        listed.update({s: set(m) for s, (m, _) in UNCHECKED_READ_SCOPES.items()})
        self.assertEqual(listed, _ops_by_scope())

    def test_no_scope_is_listed_twice(self):
        scopes = [p.scope for p in SCOPE_PROBES] + list(UNCHECKED_READ_SCOPES)
        self.assertEqual(len(scopes), len(set(scopes)))

    def test_each_probe_needs_the_scope_it_checks(self):
        for probe in SCOPE_PROBES:
            with self.subTest(scope=probe.scope):
                self.assertEqual(API_SCOPE_REQUIREMENTS[probe.operation], [probe.scope])

    def test_every_call_is_a_get(self):
        """A check must never be able to change the tenant."""
        verbs = {row[0]: row[1] for row in api_endpoints}
        routes = {(row[1], row[2].split("?")[0]) for row in api_endpoints}
        for probe in SCOPE_PROBES:
            with self.subTest(scope=probe.scope):
                if probe.override:
                    verb, route = probe.override.split(",")
                    self.assertIn((verb, route), routes)
                else:
                    verb = verbs[probe.operation]
                self.assertEqual(verb, "GET")
        for operation in TENANT_OPERATIONS:
            self.assertEqual(verbs[operation], "GET")


class TestDescribeConnection(unittest.TestCase):
    def test_reports_region_client_and_shortened_cid(self):
        client = fake_client(
            {
                "GetSensorInstallersCCIDByQuery": {
                    "status_code": 200,
                    "body": {"resources": [f"{FAKE_CID.upper()}-A1"]},
                }
            }
        )
        result = run(describe_connection(client))

        self.assertTrue(result["connected"])
        self.assertEqual(result["region"], "us-2")
        self.assertEqual(result["api_client_id_ends_with"], "c0ffee")
        self.assertEqual(result["tenant"]["cid"], "****fake")
        self.assertNotIn(FAKE_CID, str(result).lower())
        self.assertNotIn(FAKE_CLIENT_ID, str(result))
        client.client._login_handler.assert_called_once_with(stateful=False)

    def test_falls_back_to_a_host_record(self):
        client = fake_client(
            {
                "GetSensorInstallersCCIDByQuery": {"status_code": 403, "body": {}},
                "CombinedDevicesByFilter": {
                    "status_code": 200,
                    "body": {"resources": [{"cid": FAKE_CID}]},
                },
            }
        )
        tenant = run(describe_connection(client))["tenant"]
        self.assertEqual(tenant["cid"], "****fake")
        self.assertIn("child", tenant["note"])

    def test_says_when_the_tenant_cannot_be_identified(self):
        client = fake_client(
            {
                "GetSensorInstallersCCIDByQuery": {"status_code": 403, "body": {}},
                "CombinedDevicesByFilter": {"status_code": 403, "body": {}},
            }
        )
        tenant = run(describe_connection(client))["tenant"]
        self.assertIsNone(tenant["cid"])
        self.assertIn("Sensor Download:read", tenant["note"])

    def test_failed_login_stops_before_any_other_call(self):
        client = fake_client(login_status=401)
        result = run(describe_connection(client))
        self.assertFalse(result["connected"])
        self.assertNotIn("tenant", result)
        client.command_async.assert_not_called()

    def test_login_exception_reports_not_connected(self):
        client = fake_client()
        client.client._login_handler.side_effect = OSError("network down")
        self.assertFalse(run(describe_connection(client))["connected"])


class TestCheckScopes(unittest.TestCase):
    def test_only_probes_the_given_modules(self):
        client = fake_client()
        result = run(check_scopes(client, {"hosts"}))
        self.assertEqual(
            set(result["working"]),
            {
                "Alerts:read",
                "Assets:read",
                "Hosts:read",
                "NGSIEM:read",
                "Network Containment Allowlist:read",
                "Quarantined Files:read",
                "Vulnerabilities:read",
            },
        )
        self.assertEqual(client.command_async.await_count, 7)
        self.assertEqual(result["not_checked"], [])

    def test_sorts_each_outcome(self):
        no_route = {
            "status_code": 403,
            "body": {"errors": [{"message": "proxy config not found for customer"}]},
        }
        client = fake_client(
            {
                "queryPreventionPolicies": {"status_code": 403, "body": {"errors": []}},
                "queryRTResponsePolicies": no_route,
                "querySensorUpdatePolicies": {"status_code": 400, "body": {}},
                "query_rule_groups": RuntimeError("boom"),
            }
        )
        result = run(check_scopes(client, {"policies"}))

        denied = {row["scope"]: row for row in result["denied"]}
        self.assertEqual(
            set(denied), {"Prevention Policies:read", "Response Policies:read"}
        )
        self.assertIn("not granted", denied["Prevention Policies:read"]["reason"])
        self.assertIn("no route", denied["Response Policies:read"]["reason"])
        # Only the loaded module is named, though the scope serves others too.
        self.assertEqual(denied["Prevention Policies:read"]["modules"], ["policies"])
        # A 400 or a crash proves nothing about the scope.
        self.assertEqual(
            {row["scope"] for row in result["unknown"]},
            {"Sensor Update Policies:read", "Firewall Management:read"},
        )
        self.assertIn("Device Control Policies:read", result["working"])

    def test_stops_probing_once_rate_limited(self):
        registry.discover_modules()
        client = fake_client()
        client.command_async = AsyncMock(return_value={"status_code": 429, "body": {}})
        result = run(check_scopes(client, set(registry.AVAILABLE_MODULES)))
        self.assertEqual(result["working"], [])
        self.assertEqual(len(result["unknown"]), len(SCOPE_PROBES))
        self.assertLess(client.command_async.await_count, len(SCOPE_PROBES) // 2)

    def test_explains_scopes_it_does_not_check(self):
        result = run(check_scopes(fake_client(), {"audit"}))
        self.assertEqual([row["scope"] for row in result["not_checked"]], ["Audit:read"])
        self.assertIn("Write scopes", result["note"])


@patch("falcon_mcp.server.FalconClient")
class TestCheckAccessTool(unittest.TestCase):
    """The tool as a client reaches it, in both modes."""

    def _call(self, mock_class, arguments, **server_args) -> dict[str, Any]:
        client = fake_client()
        client.authenticate.return_value = True
        mock_class.return_value = client
        server = FalconMCPServer(enabled_modules={"hosts"}, **server_args)
        tool = server.server._tool_manager._tools["falcon_check_access"]
        assert tool.annotations is not None
        self.assertTrue(tool.annotations.read_only_hint)
        return run(tool.run(arguments, Context()))

    def test_scopes_are_opt_in(self, mock_class):
        for dynamic in (False, True):
            with self.subTest(dynamic=dynamic):
                result = self._call(mock_class, {}, dynamic=dynamic)
                self.assertNotIn("scopes", result)
                self.assertEqual(result["server"]["dynamic"], dynamic)
                self.assertFalse(result["server"]["read_only"])

    def test_checks_the_loaded_modules(self, mock_class):
        result = self._call(mock_class, {"check_scopes": True}, read_only=True)
        self.assertIn("Hosts:read", result["scopes"]["working"])
        self.assertTrue(result["server"]["read_only"])
        self.assertIn("filters_active", result["server"])


if __name__ == "__main__":
    unittest.main()
