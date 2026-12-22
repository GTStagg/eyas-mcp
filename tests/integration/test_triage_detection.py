"""Live checks for falcon_triage_detection. Read-only. Assert shapes only: never tenant values.

Kept apart from test_detections.py, whose tests include writes.
"""

import json

import pytest

from falcon_mcp.modules.detections import DetectionsModule
from tests.integration.utils.base_integration_test import BaseIntegrationTest

STATES = {"ok", "not_found", "not_applicable", "unavailable", "error"}


@pytest.mark.integration
class TestTriageDetectionIntegration(BaseIntegrationTest):
    @pytest.fixture(autouse=True)
    def setup_module(self, falcon_client):
        self.module = DetectionsModule(falcon_client)

    def newest(self, product: str) -> str:
        found = self.call_method(
            self.module.search_detections,
            filter=f"product:'{product}'",
            sort="timestamp.desc",
            limit=1,
        )
        records = self.records(found, context=product)
        if not records:
            self.skip_with_warning(f"No {product} alerts in this tenant", "triage_detection")
        return records[0]["composite_id"]

    @pytest.mark.parametrize("product", ["epp", "idp", "ngsiem", "thirdparty"])
    def test_every_lookup_settles(self, product):
        composite_id = self.newest(product)
        result = self.call_method(self.module.triage_detection, composite_id=composite_id)

        self.assert_no_error(result, context=product)
        assert result["detection"]["composite_id"] == composite_id
        for section in ("host", "file", "process"):
            assert result[section]["lookup"] in STATES
        # A missing scope is a legitimate gap; an error means a request was wrong.
        for group in result["related"]["groups"].values():
            assert group["lookup"] in {"ok", "not_applicable"}
        for section in ("host", "file", "process"):
            assert result[section]["lookup"] != "error"
        assert len(json.dumps(result)) < 25000

    def test_related_filters_match_what_they_claim(self):
        """Falcon answers a wrong field name with zero results, not an error.

        So check that each filter finds at least the alerts it listed when it runs again
        through the search tool, and that an endpoint alert's own host group isn't empty
        by mistake: without the exclusion, it must match the alert itself.
        """
        composite_id = self.newest("epp")
        result = self.call_method(self.module.triage_detection, composite_id=composite_id)
        groups = result["related"]["groups"]
        exclusion = f"+composite_id:!'{composite_id}'"
        for name in ("same_aggregate", "same_host", "same_file"):
            fql = groups[name]["filter"]
            assert exclusion in fql
            only_this = fql.replace(exclusion, f"+composite_id:'{composite_id}'")
            found = self.call_method(self.module.search_detections, filter=only_this, limit=1)
            assert len(self.records(found, context=name)) == 1, name

    def test_unknown_detection_is_an_error(self):
        known = self.newest("epp")
        missing = f"{known.split(':')[0]}:ind:{'0' * 32}:1-1-1"
        result = self.call_method(self.module.triage_detection, composite_id=missing)
        assert "error" in result
