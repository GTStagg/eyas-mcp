"""Tests for falcon_get_guide and dynamic mode's read-only executor."""

import asyncio
import json
import unittest
from typing import Any
from unittest.mock import MagicMock, patch

from mcp import Client
from mcp.server.mcpserver import Context
from mcp.server.mcpserver.resources import TextResource
from mcp.types import TextContent

from falcon_mcp.server import FalconMCPServer

HOSTS_GUIDE = "falcon://hosts/search/fql-guide"


def _server(**kwargs: Any) -> FalconMCPServer:
    with patch("falcon_mcp.server.FalconClient") as client_class:
        client = MagicMock()
        client.authenticate.return_value = True
        client.command.return_value = {"status_code": 200, "body": {"resources": []}}
        client_class.return_value = client
        return FalconMCPServer(**kwargs)


def _run(server: FalconMCPServer, tool_name: str, arguments: dict[str, Any]) -> Any:
    tool = server.server._tool_manager._tools[tool_name]
    return asyncio.run(tool.run(arguments, Context()))


class TestGetGuide(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = _server()

    def test_every_resource_is_readable_through_the_tool(self):
        resources = self.server.server._resource_manager.list_resources()
        self.assertGreater(len(resources), 50)
        for resource in resources:
            with self.subTest(uri=str(resource.uri)):
                # get_guide only serves text, so another resource type would be lost.
                self.assertIsInstance(resource, TextResource)
                text = _run(self.server, "falcon_get_guide", {"uri": str(resource.uri)})
                self.assertEqual(text, resource.text)

    def test_lists_guides_in_a_fixed_order(self):
        listing = _run(self.server, "falcon_get_guide", {})
        self.assertEqual(listing["total"], len(listing["guides"]))
        self.assertEqual(list(listing["guides"]), sorted(listing["guides"]))
        self.assertIn(HOSTS_GUIDE, listing["guides"])

    def test_unknown_guide_suggests_close_names(self):
        result = _run(self.server, "falcon_get_guide", {"uri": "falcon://hosts/fql-guide"})
        self.assertIn("error", result)
        self.assertIn(HOSTS_GUIDE, result["similar"])

    def test_client_receives_plain_text(self):
        """A guide is Markdown; JSON-quoting it would escape every line break."""

        async def fetch() -> str:
            async with Client(self.server.server, mode="legacy") as session:
                result = await session.call_tool("falcon_get_guide", {"uri": HOSTS_GUIDE})
                content = result.content[0]
                assert isinstance(content, TextContent)
                return content.text

        text = asyncio.run(fetch())
        self.assertIn("\n", text)
        self.assertFalse(text.startswith('"'))

    def test_available_in_dynamic_mode_and_named_in_the_instructions(self):
        for dynamic in (False, True):
            with self.subTest(dynamic=dynamic):
                server = _server(enabled_modules={"hosts"}, dynamic=dynamic)
                tool = server.server._tool_manager._tools["falcon_get_guide"]
                self.assertTrue(tool.annotations.read_only_hint)
                self.assertIn("falcon_get_guide", server.server.instructions)


class TestReadOnlyExecutor(unittest.TestCase):
    """One approval of falcon_call_read_only_tool must never cover a write."""

    @classmethod
    def setUpClass(cls):
        cls.server = _server(dynamic=True)
        cls.entries = cls.server._dynamic_mode.catalog.entries

    def _call(self, tool_name: str, server: FalconMCPServer | None = None) -> Any:
        return _run(
            server or self.server,
            "falcon_call_read_only_tool",
            {"tool_name": tool_name, "parameters": {}},
        )

    def test_is_annotated_read_only_beside_the_general_executor(self):
        tools = self.server.server._tool_manager._tools
        self.assertTrue(tools["falcon_call_read_only_tool"].annotations.read_only_hint)
        self.assertIsNone(tools["falcon_execute_tool"].annotations)

    def test_refuses_every_tool_that_is_not_a_read(self):
        writes = [
            name
            for name, entry in self.entries.items()
            if not entry.tool.annotations.read_only_hint
        ]
        self.assertGreater(len(writes), 80)
        for name in writes:
            with self.subTest(tool=name):
                with patch.object(type(self.entries[name].tool), "run") as run:
                    entry = self.entries[name]
                    refusal = asyncio.run(
                        self.server._dynamic_mode._call_read_only_tool(name, {})
                    )
                    run.assert_not_called()
                self.assertIn("falcon_execute_tool", refusal["error"])
                self.assertEqual(refusal["tool"], entry.tool.name)

    def test_refuses_a_tool_without_annotations(self):
        server = _server(enabled_modules={"hosts"}, dynamic=True)
        server._dynamic_mode.catalog.entries["falcon_search_hosts"].tool.annotations = None
        self.assertIn("error", self._call("falcon_search_hosts", server))

    def test_runs_a_read_the_same_way_as_the_general_executor(self):
        arguments = {"tool_name": "falcon_search_hosts", "parameters": {"limit": 1}}
        read = _run(self.server, "falcon_call_read_only_tool", arguments)
        self.assertNotIn("error", read)
        self.assertEqual(
            json.dumps(read), json.dumps(_run(self.server, "falcon_execute_tool", arguments))
        )

    def test_unknown_and_withheld_names_are_explained(self):
        self.assertIn("Unknown tool", self._call("falcon_no_such_tool")["error"])
        server = _server(enabled_modules={"hosts"}, dynamic=True, read_only=True)
        self.assertIn("withholds it", self._call("falcon_delete_hosts", server)["error"])

    def test_search_results_say_which_executor_to_use(self):
        hint = _run(self.server, "falcon_search_tools", {"query": "hosts"})["hint"]
        self.assertIn("falcon_call_read_only_tool", hint)
        self.assertIn("falcon_execute_tool", hint)


if __name__ == "__main__":
    unittest.main()
