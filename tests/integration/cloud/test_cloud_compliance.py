"""Integration tests for cloud compliance tools. All read-only."""

import pytest

from falcon_mcp.modules.cloud.cloud import CloudModule
from tests.integration.utils.base_integration_test import BaseIntegrationTest


@pytest.mark.integration
class TestCloudComplianceIntegration(BaseIntegrationTest):
    """Integration tests for compliance frameworks, controls and posture."""

    @pytest.fixture(autouse=True)
    def setup_module(self, falcon_client):
        self.module = CloudModule(falcon_client)

    def _cis_aws(self):
        result = self.call_method(
            self.module.search_compliance_frameworks,
            filter="compliance_framework_authority:'CIS'+compliance_framework_name:*'*aws foundations*'",
            sort="compliance_framework_name.desc",
            limit=1,
        )
        self.assert_no_error(result, context="search_compliance_frameworks")
        return self.skip_unless_tenant_has(result, "CIS AWS frameworks", "search_compliance_frameworks")[0]

    def test_search_compliance_frameworks_returns_details(self):
        framework = self._cis_aws()
        assert framework["authority"] == "CIS"
        assert "aws foundations" in framework["name"].lower()

    def test_control_sort_survives_the_details_call(self):
        """The details endpoint scrambles the order, so this fails without the reorder."""
        name = self._cis_aws()["name"]
        result = self.call_method(
            self.module.search_compliance_controls,
            filter=f"compliance_control_benchmark_name:'{name}'",
            sort="compliance_control_section.asc",
            limit=100,
        )
        self.assert_no_error(result, context="search_compliance_controls")
        sections = [control["section_name"] for control in result["results"]]
        assert len(set(sections)) > 1
        assert sections == sorted(sections, key=str.lower)

    def test_posture_requirements_are_the_framework_controls(self):
        framework = self._cis_aws()
        controls = self.call_method(
            self.module.search_compliance_controls,
            filter=f"compliance_control_benchmark_name:'{framework['name']}'",
            limit=500,
        )
        self.assert_no_error(controls, context="search_compliance_controls")
        posture = self.call_method(
            self.module.get_compliance_posture,
            framework_ids=[framework["uuid"]],
            include_requirements=True,
        )
        self.assert_no_error(posture, context="get_compliance_posture")
        sections = posture["results"][0]["sections"]
        counted = sum(s["requirements_scored"] + s["requirements_not_scored"] for s in sections)
        assert counted == controls["pagination"]["total"]
        listed = {r["id"] for s in sections for r in s["requirements"]}
        assert listed <= {control["uuid"] for control in controls["results"]}

    def test_paging_one_framework_by_requirement_is_complete(self):
        """The paging advice in the `offset` description: no control repeated or skipped."""
        name = self._cis_aws()["name"]
        seen: list[str] = []
        offset, total = 0, None
        while total is None or offset < total:
            page = self.call_method(
                self.module.search_compliance_controls,
                filter=f"compliance_control_benchmark_name:'{name}'",
                sort="compliance_control_requirement.asc",
                limit=20,
                offset=offset,
            )
            self.assert_no_error(page, context="search_compliance_controls")
            assert page["results"], "a page before the total came back empty"
            seen += [control["uuid"] for control in page["results"]]
            offset, total = page["pagination"]["offset"], page["pagination"]["total"]
        assert len(seen) == len(set(seen)) == total
