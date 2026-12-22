"""Live checks for falcon_get_host_changes. Read-only. Assert shapes only: never tenant values.

Kept apart from test_hosts.py, whose tests include writes.
"""

import json
import time

import pytest

from falcon_mcp.common.host_changes import DAY_MS, iso
from falcon_mcp.modules.hosts import HostsModule
from tests.integration.utils.base_integration_test import BaseIntegrationTest


@pytest.mark.integration
class TestHostChangesIntegration(BaseIntegrationTest):
    @pytest.fixture(autouse=True)
    def setup_module(self, falcon_client):
        self.module = HostsModule(falcon_client)

    def newest(self, platform: str) -> str:
        found = self.call_method(
            self.module.search_hosts,
            filter=f"platform_name:'{platform}'",
            sort="last_seen.desc",
            limit=1,
        )
        records = self.records(found, context=platform)
        if not records:
            self.skip_with_warning(f"No {platform} hosts in this tenant", "host_changes")
        return records[0]["device_id"]

    @pytest.mark.parametrize("platform", ["Windows", "Mac", "Linux"])
    def test_every_source_settles(self, platform):
        device_id = self.newest(platform)
        result = self.call_method(self.module.get_host_changes, device_id=device_id)

        self.assert_no_error(result, context=platform)
        assert result["host"]["device_id"] == device_id
        # A missing scope is a legitimate gap; an error means a request was wrong.
        for name, source in result["sources"].items():
            assert source["lookup"] != "error", name
        # A host seen recently has sent events, so an empty search means a broken query.
        if result["sources"]["sensor_events"]["lookup"] != "unavailable":
            assert result["sources"]["sensor_events"]["events_go_back_to"]
        times = [entry["time"] for entry in result["timeline"]]
        assert times == sorted(times)
        assert all(result["window"]["from"] <= t <= result["window"]["to"] for t in times)
        assert len(json.dumps(result)) < 60000

    def test_a_past_window_stays_inside_its_bounds(self):
        end = iso(int(time.time() * 1000) - 3 * DAY_MS)
        result = self.call_method(
            self.module.get_host_changes,
            device_id=self.newest("Windows"),
            hours_back=48,
            end_time=end,
        )
        self.assert_no_error(result, context="past window")
        assert result["window"]["to"] == end
        for entry in result["timeline"]:
            assert result["window"]["from"] <= entry["time"] <= end, entry["change"]

    def test_unknown_host_is_an_error(self):
        result = self.call_method(self.module.get_host_changes, device_id="0" * 32)
        assert "error" in result
