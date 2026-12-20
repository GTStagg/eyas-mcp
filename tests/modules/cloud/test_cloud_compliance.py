"""Tests for cloud compliance tools (part of CloudModule)."""

import unittest

from falcon_mcp.modules.cloud.cloud import CloudModule
from tests.modules.utils.test_modules import TestModules


def _ok(resources, pagination=None):
    return {"status_code": 200, "body": {"meta": {"pagination": pagination or {}}, "resources": resources}}


_FORBIDDEN = {"status_code": 403, "body": {"errors": [{"message": "access denied"}]}}


class TestComplianceSearches(TestModules):
    """Frameworks and controls share the same query-then-get flow."""

    def setUp(self):
        self.setup_module(CloudModule)
        self.tools = (
            (self.module.search_compliance_frameworks, "QueryComplianceFrameworks", "GetComplianceFrameworks"),
            (self.module.search_compliance_controls, "QueryComplianceControls", "GetComplianceControls"),
        )

    def test_queries_then_gets_details_in_query_order(self):
        for tool, query, get in self.tools:
            with self.subTest(tool=tool.__name__):
                self.mock_client.command.reset_mock()
                self.mock_client.command.side_effect = [
                    _ok(["b", "a"], {"offset": 2, "limit": 2, "total": 9}),
                    _ok([{"uuid": "a"}, {"uuid": "b"}]),
                ]
                result = tool(filter="f:'x'", limit=2, offset=0, sort="s.asc")

                first, second = self.mock_client.command.call_args_list
                self.assertEqual(first.args[0], query)
                self.assertEqual(
                    first.kwargs["parameters"], {"filter": "f:'x'", "limit": 2, "offset": 0, "sort": "s.asc"}
                )
                self.assertEqual(second.args[0], get)
                self.assertEqual(second.kwargs["parameters"], {"ids": ["b", "a"]})
                self.assertEqual([r["uuid"] for r in result["results"]], ["b", "a"])
                self.assertEqual(result["pagination"]["total"], 9)
                self.assertEqual(result["filter_used"], "f:'x'")

    def test_no_matches_skips_the_details_call(self):
        for tool, _, _ in self.tools:
            with self.subTest(tool=tool.__name__):
                self.mock_client.command.reset_mock()
                self.mock_client.command.side_effect = [_ok([], {"offset": 0, "limit": 5, "total": 0})]
                result = tool(filter=None, limit=5, offset=None, sort=None)
                self.assertEqual(result["results"], [])
                self.assertEqual(result["pagination"]["total"], 0)
                self.assertEqual(self.mock_client.command.call_count, 1)

    def test_errors_from_either_step_are_returned(self):
        for tool, _, _ in self.tools:
            for responses in ([_FORBIDDEN], [_ok(["a"]), _FORBIDDEN]):
                with self.subTest(tool=tool.__name__, step=len(responses)):
                    self.mock_client.command.side_effect = responses
                    result = tool(filter=None, limit=5, offset=None, sort=None)
                    self.assertIsInstance(result, list)
                    self.assertIn("error", result[0])


class TestGetCompliancePosture(TestModules):
    """Test cases for falcon_get_compliance_posture."""

    def setUp(self):
        self.setup_module(CloudModule)
        self.framework = {
            "id": "fw-1",
            "name": "CIS Example",
            "version": "1.0",
            "authority": "CIS",
            "created_by": "someone",
            "posture": {"score": 49},
            "sections": [
                {
                    "name": "Logging",
                    "posture": {"score": 50},
                    "requirements": [
                        {"id": "c-1", "version": "1.1", "name": "Zero", "posture": {"score": 0}},
                        {"id": "c-2", "version": "1.2", "name": "Full", "posture": {"score": 100}},
                        {"id": "c-3", "version": "1.3", "name": "Unscored", "posture": {"score": None}},
                    ],
                },
                {"name": "Empty", "posture": None, "requirements": None},
            ],
        }

    def _call(self, **kwargs):
        args = {"framework_ids": ["fw-1"], "filter": None, "include_requirements": False, **kwargs}
        return self.module.get_compliance_posture(**args)

    def test_summary_counts_requirements_without_listing_them(self):
        self.mock_client.command.return_value = _ok([self.framework])
        result = self._call()

        self.mock_client.command.assert_called_once_with(
            "cloud_compliance_framework_posture_summaries", parameters={"ids": ["fw-1"]}
        )
        framework = result["results"][0]
        self.assertEqual(framework["score"], 49)
        self.assertNotIn("created_by", framework)
        self.assertEqual(
            framework["sections"],
            [
                {
                    "name": "Logging",
                    "score": 50,
                    "requirements_scored": 2,
                    "requirements_below_100": 1,
                    "requirements_not_scored": 1,
                },
                {
                    "name": "Empty",
                    "score": None,
                    "requirements_scored": 0,
                    "requirements_below_100": 0,
                    "requirements_not_scored": 0,
                },
            ],
        )
        self.assertNotIn("filter_used", result)

    def test_include_requirements_keeps_zero_scores_and_drops_unscored(self):
        self.mock_client.command.return_value = _ok([self.framework])
        section = self._call(include_requirements=True)["results"][0]["sections"][0]
        self.assertEqual(
            section["requirements"],
            [
                {"id": "c-1", "requirement": "1.1", "name": "Zero", "score": 0},
                {"id": "c-2", "requirement": "1.2", "name": "Full", "score": 100},
            ],
        )
        self.assertEqual(section["requirements_not_scored"], 1)

    def test_filter_is_sent_and_duplicate_ids_are_removed(self):
        self.mock_client.command.return_value = _ok([self.framework])
        result = self._call(framework_ids=["fw-1", "fw-1"], filter="cloud_provider:'aws'")
        self.assertEqual(
            self.mock_client.command.call_args.kwargs["parameters"],
            {"ids": ["fw-1"], "filter": "cloud_provider:'aws'"},
        )
        self.assertEqual(result["filter_used"], "cloud_provider:'aws'")

    def test_error_is_returned(self):
        self.mock_client.command.return_value = {
            "status_code": 404,
            "body": {"errors": [{"message": "error getting frameworks: not found"}]},
        }
        result = self._call(framework_ids=["missing"])
        self.assertIsInstance(result, list)
        self.assertIn("error", result[0])


if __name__ == "__main__":
    unittest.main()
