"""Tests for falcon_triage_detection and the helpers that condense its result."""

import asyncio
import copy
import json
import re
import unittest
from typing import Any
from unittest.mock import AsyncMock, MagicMock

from falcon_mcp.client import FalconClient
from falcon_mcp.common import alert_brief
from falcon_mcp.common.alert_brief import Lookup, read_lookup, related_filters, related_window
from falcon_mcp.modules.detections import DetectionsModule

# Made-up values. Never put real tenant data here.
CID = "c" * 32
AID = "a" * 32
OTHER_AID = "b" * 32
SHA256 = "d" * 64
USER_SID = "S-1-5-21-1111111111-2222222222-3333333333-1001"
COMPOSITE_ID = f"{CID}:ind:{AID}:1-2-3"
AGGREGATE_ID = f"aggind:{AID}:77"
PROCESS = f"pid:{AID}:100"
CHILD = f"pid:{AID}:101"


def answer(resources: Any = None, status: int = 200, total: int | None = None, errors: Any = None):
    body: dict[str, Any] = {"resources": resources or [], "errors": errors or []}
    if total is not None:
        body["meta"] = {"pagination": {"total": total}}
    return {"status_code": status, "body": body}


def endpoint_alert(**changes: Any) -> dict[str, Any]:
    """An endpoint alert shaped, and about as large, as the live ones."""
    alert = {
        "composite_id": COMPOSITE_ID,
        "id": f"ind:{AID}:1-2-3",
        "cid": CID,
        "aggregate_id": AGGREGATE_ID,
        "agent_id": AID,
        "name": "SuspiciousScript",
        "description": "A script did something unusual.",
        "product": "epp",
        "type": "ldt",
        "severity": 70,
        "severity_name": "High",
        "status": "new",
        "show_in_ui": False,
        "timestamp": "2026-12-10T12:00:00.123Z",
        "tactic": "Execution",
        "technique": "PowerShell",
        "technique_id": "T1059.001",
        "mitre_attack": [
            {"tactic": "Execution", "technique_id": "T1059.001", "technique": "PowerShell"}
        ],
        "triggering_process_graph_id": PROCESS,
        "filename": "powershell.exe",
        "filepath": "\\Device\\powershell.exe",
        "cmdline": "powershell.exe -enc " + "A" * 5000,
        "sha256": SHA256,
        "user_name": "alex",
        "user_id": USER_SID,
        "parent_details": {"filename": "cmd.exe", "cmdline": "cmd.exe", "sha256": "e" * 64},
        "grandparent_details": {"filename": "explorer.exe", "cmdline": "x" * 13000},
        "device": {"device_id": AID, "hostname": "HOST-1", "status": "normal", "cid": CID},
        "pattern_disposition_details": {f"flag_{n}": False for n in range(28)},
        "automated_triage": {"triage_outcome": "inconclusive"},
        "comments": [
            {"timestamp": f"2026-12-10T12:0{n}:00Z", "value": f"note {n}"} for n in range(5)
        ],
        "scenario": "suspicious_activity",
    }
    alert.update(changes)
    return {k: v for k, v in alert.items() if v is not None}


def related_alert(number: int, **changes: Any) -> dict[str, Any]:
    return endpoint_alert(composite_id=f"{CID}:ind:{AID}:{number}", name=f"Related {number}") | changes


def vertex(process_id: str, **edges: list[dict[str, Any]]) -> dict[str, Any]:
    return {
        "id": process_id,
        "properties": {"ImageFileName": "child.exe", "CommandLine": "child.exe /x"},
        "edges": edges,
    }


class FakeFalcon:
    """Answers reads by operation, and records what was asked."""

    def __init__(self, alert: dict[str, Any] | None = None) -> None:
        self.alert = endpoint_alert() if alert is None else alert
        self.related = {n: related_alert(n) for n in range(1, 40)}
        self.search_ids: dict[str, list[int]] = {
            "aggregate_id:": [1, 2],
            "device.device_id:": [2, 3],
            "sha256:": [4],
            "user_id:": [5],
        }
        self.overrides: dict[str, Any] = {}
        self.calls: list[tuple[str, dict[str, Any]]] = []

    async def command(self, operation: str, **kwargs: Any) -> Any:
        self.calls.append((operation, kwargs))
        if operation in self.overrides:
            override = self.overrides[operation]
            if callable(override):
                override = override(kwargs)
            if isinstance(override, Exception):
                raise override
            if override is not None:
                return override
        return copy.deepcopy(getattr(self, operation)(kwargs))

    def PostEntitiesAlertsV2(self, kwargs):
        ids = kwargs["body"]["composite_ids"]
        if ids == [self.alert["composite_id"]]:
            return answer([self.alert])
        # Reversed, because the API doesn't keep the order asked for
        return answer([r for r in self.related.values() if r["composite_id"] in ids][::-1])

    def GetQueriesAlertsV2(self, kwargs):
        fql = kwargs["parameters"]["filter"].lstrip("(")
        numbers = next(ids for prefix, ids in self.search_ids.items() if fql.startswith(prefix))
        ids = [f"{CID}:ind:{AID}:{n}" for n in numbers]
        return answer(ids[: kwargs["parameters"]["limit"]], total=len(numbers))

    def PostDeviceDetailsV2(self, _):
        return answer(
            [{"device_id": AID, "hostname": "HOST-1", "status": "contained", "device_policies": {}}]
        )

    def GetOnlineState_V1(self, _):
        return answer([{"id": AID, "state": "online"}])

    def indicator_get_device_count_v1(self, _):
        return answer([{"device_count": 132, "type": "sha256", "value": SHA256}])

    def combined_summary_get(self, kwargs):
        if kwargs["parameters"]["ids"] == [PROCESS]:
            return answer(
                [
                    vertex(
                        PROCESS,
                        child_process=[{"id": CHILD}],
                        control_graph=[{"id": "ctg:x"}],
                        dns=[{"properties": {"DomainName": "example.test"}}] * 2,
                        ipv4=[
                            {"properties": {"RemoteAddressIP4": "192.0.2.1", "RemotePort": "443"}}
                        ],
                        module=[{"object_id": "f" * 64}] * 10,
                    )
                ]
            )
        return answer([vertex(i) for i in kwargs["parameters"]["ids"]])


class TriageCase(unittest.TestCase):
    def setUp(self) -> None:
        self.falcon = FakeFalcon()

    def triage(self, **arguments: Any) -> dict[str, Any]:
        client = MagicMock(spec=FalconClient)
        client.command_async = AsyncMock(side_effect=self.falcon.command)
        defaults = {
            "composite_id": COMPOSITE_ID,
            "window_days": 7,
            "max_related": 10,
            "max_text_chars": 1000,
        }
        return asyncio.run(
            DetectionsModule(client).triage_detection(**{**defaults, **arguments})
        )

    def called(self, operation: str) -> list[dict[str, Any]]:
        return [kwargs for name, kwargs in self.falcon.calls if name == operation]


class TestEndpointDetection(TriageCase):
    def test_gathers_every_section(self):
        result = self.triage()

        self.assertEqual(result["gaps"], [])
        self.assertEqual(result["detection"]["composite_id"], COMPOSITE_ID)
        self.assertIs(result["detection"]["show_in_ui"], False)
        self.assertEqual(result["falcon_automated_triage"]["triage_outcome"], "inconclusive")
        self.assertEqual(result["user"]["user_id"], USER_SID)
        self.assertEqual(result["file"]["hosts_that_ran_it"], 132)
        for section in ("host", "file", "process"):
            self.assertEqual(result[section]["lookup"], "ok")

    def test_host_is_read_live_not_from_the_alert(self):
        """Containment may have changed since the alert was raised."""
        host = self.triage()["host"]
        self.assertEqual(host["status"], "contained")
        self.assertEqual(host["online_state"], "online")
        self.assertNotIn("device_policies", host)

    def test_process_shows_lineage_children_and_activity(self):
        process = self.triage()["process"]
        self.assertEqual(process["process"]["filename"], "powershell.exe")
        self.assertEqual(process["parent"]["filename"], "cmd.exe")
        self.assertEqual(process["grandparent"]["filename"], "explorer.exe")
        self.assertEqual(process["children"]["count"], 1)
        self.assertNotIn("count_is_minimum", process["children"])
        self.assertEqual(process["children"]["shown"][0]["image"], "child.exe")
        self.assertEqual(
            process["activity"],
            {
                "dns": {"count": 2, "seen": ["example.test"]},
                "ipv4": {"count": 1, "seen": ["192.0.2.1 port 443"]},
                # Threat Graph lists ten at most, and hashes alone aren't worth showing
                "module": {"count": 10, "count_is_minimum": True},
            },
        )

    def test_newest_comments_come_first(self):
        comments = self.triage()["comments"]
        self.assertEqual(comments["total"], 5)
        self.assertEqual([c["value"] for c in comments["newest"]], ["note 4", "note 3", "note 2"])

    def test_result_stays_compact(self):
        """An endpoint alert alone is about 25,000 characters."""
        self.falcon.search_ids = {k: list(range(1, 40)) for k in self.falcon.search_ids}
        self.assertLess(len(json.dumps(self.triage())), 16000)

    def test_long_text_is_clipped_and_can_be_raised(self):
        clipped = self.triage()["process"]["process"]["cmdline"]
        self.assertIn("[truncated:", clipped)
        self.assertLess(len(clipped), 1200)
        whole = self.triage(max_text_chars=20000)["process"]["process"]["cmdline"]
        self.assertEqual(whole, endpoint_alert()["cmdline"])

    def test_clipped_text_says_exactly_how_much_was_cut(self):
        self.falcon.alert["brand_new_field"] = "z" * 5000
        text = self.triage()["detection"]["other_fields"]["brand_new_field"]
        self.assertIn("[truncated: 4000 more characters", text)
        self.assertEqual(text.count("[truncated:"), 1)

    def test_no_children_is_an_answer(self):
        self.falcon.overrides["combined_summary_get"] = answer([vertex(PROCESS)])
        children = self.triage()["process"]["children"]
        self.assertEqual(children, {"lookup": "ok", "count": 0, "shown": []})
        self.assertEqual(len(self.called("combined_summary_get")), 1)

    def test_capped_children_are_reported_as_a_minimum(self):
        edges = [{"id": f"pid:{AID}:{n}"} for n in range(200, 210)]
        self.falcon.overrides["combined_summary_get"] = lambda kw: (
            answer([vertex(PROCESS, child_process=edges)])
            if kw["parameters"]["ids"] == [PROCESS]
            else None
        )
        self.falcon.alert["child_process_ids"] = [f"pid:{AID}:{n}" for n in range(205, 215)]
        children = self.triage()["process"]["children"]
        self.assertEqual(children["count"], 15)
        self.assertIs(children["count_is_minimum"], True)
        self.assertEqual(len(children["shown"]), 10)


class TestRelatedAlerts(TriageCase):
    def test_merges_groups_without_repeats(self):
        related = self.triage()["related"]
        rows = {r["composite_id"].rsplit(":", 1)[1]: r for r in related["alerts"]}
        self.assertEqual(set(rows), {"1", "2", "3", "4", "5"})
        self.assertEqual(rows["2"]["found_by"], ["same_aggregate", "same_host"])
        self.assertEqual(rows["4"]["name"], "Related 4")
        self.assertEqual({n: g["total"] for n, g in related["groups"].items()},
                         {"same_aggregate": 2, "same_host": 2, "same_file": 1, "same_user": 1})

    def test_one_busy_group_does_not_crowd_out_the_others(self):
        self.falcon.search_ids["aggregate_id:"] = list(range(10, 40))
        related = self.triage(max_related=4)["related"]
        self.assertEqual(len(related["alerts"]), 4)
        self.assertEqual(
            {name for row in related["alerts"] for name in row["found_by"]},
            {"same_aggregate", "same_host", "same_file", "same_user"},
        )
        self.assertEqual(related["groups"]["same_aggregate"]["total"], 30)

    def test_window_follows_the_alert_not_today(self):
        self.assertEqual(
            self.triage(window_days=2)["related"]["window"],
            {"from": "2026-12-08T12:00:00Z", "to": "2026-12-12T12:00:00Z"},
        )

    def test_every_search_leaves_out_the_detection_itself(self):
        self.triage()
        searches = self.called("GetQueriesAlertsV2")
        self.assertEqual(len(searches), 4)
        for kwargs in searches:
            self.assertIn(f"+composite_id:!'{COMPOSITE_ID}'", kwargs["parameters"]["filter"])

    def test_failed_details_keep_the_ids(self):
        self.falcon.overrides["PostEntitiesAlertsV2"] = lambda kw: (
            None if kw["body"]["composite_ids"] == [COMPOSITE_ID] else answer(status=500)
        )
        result = self.triage()
        self.assertEqual(len(result["related"]["alerts"]), 5)
        self.assertEqual(result["related"]["alert_details_lookup"]["lookup"], "error")
        self.assertEqual(len(result["gaps"]), 1)


class TestFailedLookups(TriageCase):
    """A failed lookup must never read as an empty answer."""

    def test_missing_scope_is_named_and_listed_as_a_gap(self):
        cases = {
            "PostDeviceDetailsV2": ("host", "Hosts:read"),
            "combined_summary_get": ("process", "Threatgraph:read"),
            "indicator_get_device_count_v1": ("file", "IOC Management:read"),
        }
        for operation, (section, scope) in cases.items():
            with self.subTest(operation=operation):
                self.falcon = FakeFalcon()
                self.falcon.overrides[operation] = answer(status=403)
                result = self.triage()
                self.assertEqual(result[section]["lookup"], "unavailable")
                self.assertIn(scope, result[section]["reason"])
                self.assertTrue(any(g.startswith(section) and scope in g for g in result["gaps"]))

    def test_each_failure_leaves_the_rest_intact(self):
        failures = [answer(status=500), answer(status=429), {}, None, RuntimeError("boom")]
        operations = [
            "PostDeviceDetailsV2",
            "GetOnlineState_V1",
            "indicator_get_device_count_v1",
            "combined_summary_get",
            "GetQueriesAlertsV2",
        ]
        for operation in operations:
            for failure in failures:
                with self.subTest(operation=operation, failure=failure):
                    self.falcon = FakeFalcon()
                    # A bare None would mean "no override", so hand back a non-dict
                    self.falcon.overrides[operation] = "unreadable" if failure is None else failure
                    result = self.triage()
                    self.assertEqual(result["detection"]["name"], "SuspiciousScript")
                    self.assertTrue(result["gaps"])

    def test_failed_search_has_no_total(self):
        self.falcon.overrides["GetQueriesAlertsV2"] = answer(status=500)
        related = self.triage()["related"]
        for group in related["groups"].values():
            self.assertEqual(group["lookup"], "error")
            self.assertNotIn("total", group)
        self.assertEqual(related["alerts"], [])

    def test_failed_graph_reports_no_child_count(self):
        self.falcon.overrides["combined_summary_get"] = answer(status=403)
        process = self.triage()["process"]
        self.assertNotIn("children", process)
        self.assertNotIn("activity", process)
        self.assertEqual(process["parent"]["filename"], "cmd.exe")

    def test_failed_host_falls_back_to_the_alert_without_its_containment(self):
        self.falcon.overrides["PostDeviceDetailsV2"] = answer(status=403)
        host = self.triage()["host"]
        self.assertEqual(host["as_recorded_in_alert"], {"device_id": AID, "hostname": "HOST-1"})
        self.assertNotIn("status", host)

    def test_unknown_host_is_not_called_offline(self):
        self.falcon.overrides["PostDeviceDetailsV2"] = answer(
            status=400, errors=[{"message": f"invalid device id [{AID}]"}]
        )
        self.falcon.overrides["GetOnlineState_V1"] = answer([{"id": AID, "state": "offline"}])
        result = self.triage()
        self.assertEqual(result["host"]["lookup"], "not_found")
        self.assertNotIn("online_state", result["host"])
        self.assertEqual(result["gaps"], [])

    def test_file_no_host_ran_and_expired_process_are_answers(self):
        self.falcon.overrides["indicator_get_device_count_v1"] = answer(status=404)
        self.falcon.overrides["combined_summary_get"] = answer(status=404)
        result = self.triage()
        self.assertEqual(result["file"]["lookup"], "not_found")
        self.assertEqual(result["process"]["lookup"], "not_found")
        self.assertEqual(result["gaps"], [])

    def test_identifier_with_an_odd_shape_is_a_gap_not_an_absence(self):
        cases = {
            "triggering_process_graph_id": "process",
            "sha256": "file",
            "aggregate_id": "related.groups.same_aggregate",
        }
        for name, path in cases.items():
            for value, is_gap in (("odd'shape", True), (None, False)):
                with self.subTest(field=name, value=value):
                    self.falcon = FakeFalcon(endpoint_alert(**{name: value}))
                    gaps = [g for g in self.triage()["gaps"] if g.startswith(f"{path}:")]
                    self.assertEqual(bool(gaps), is_gap)

    def test_rate_limit_is_named(self):
        """So a client waits and retries instead of treating it as a permanent failure."""
        self.assertIn("rate limited", str(read_lookup(answer(status=429), "x").reason))

    def test_api_text_naming_the_tenant_is_not_repeated(self):
        for status in (200, 400, 403, 500):
            with self.subTest(status=status):
                lookup = read_lookup(
                    answer(status=status, errors=[{"message": f"proxy config not found {CID}"}]),
                    "combined_summary_get",
                )
                self.assertNotIn(CID, str(lookup.reason))
                self.assertNotEqual(lookup.state, "ok")


class TestTheDetectionItself(TriageCase):
    def test_rejects_an_id_that_could_break_out_of_a_filter(self):
        for bad in ("", "123", f"{CID}:x'+status:'new", f"{CID}:a b", f"{CID}:x\\"):
            with self.subTest(bad=bad):
                self.assertIn("error", self.triage(composite_id=bad))
        self.assertEqual(self.falcon.calls, [])

    def test_missing_or_refused_detection_is_an_error(self):
        for response in (answer(), answer(status=403), answer(status=500)):
            with self.subTest(status=response["status_code"]):
                self.falcon = FakeFalcon()
                self.falcon.overrides["PostEntitiesAlertsV2"] = response
                self.assertIn("error", self.triage())
                self.assertEqual(len(self.falcon.calls), 1)


class TestOtherProducts(TriageCase):
    def test_alert_without_host_file_or_process(self):
        self.falcon.alert = {
            "composite_id": COMPOSITE_ID,
            "name": "Correlation",
            "product": "ngsiem",
            "timestamp": "2026-12-10T12:00:00Z",
            "event_ids": [f"event-{n}" for n in range(300)],
            "references": [{"text": "y" * 900} for _ in range(5)],
        }
        result = self.triage()
        self.assertEqual(result["gaps"], [])
        for section in ("host", "file", "process"):
            self.assertEqual(result[section]["lookup"], "not_applicable")
        self.assertEqual(
            {g["lookup"] for g in result["related"]["groups"].values()}, {"not_applicable"}
        )
        self.assertEqual(len(self.falcon.calls), 1)
        self.assertEqual(result["detection"]["shortened_fields"], {"event_ids": "first 10 of 300"})
        self.assertEqual(result["detection"]["omitted_fields"], ["references"])

    def test_identity_alert_uses_its_endpoint_and_account(self):
        guid = "01234567-89ab-cdef-0123-456789abcdef"
        self.falcon.alert = {
            "composite_id": COMPOSITE_ID,
            "product": "idp",
            "timestamp": "2026-12-10T12:00:00Z",
            "source_endpoint_sensor_id": AID.upper(),
            "source_account_name": "alex",
            "source_account_object_guid": guid,
        }
        result = self.triage()
        self.assertEqual(self.called("PostDeviceDetailsV2")[0]["body"], {"ids": [AID]})
        self.assertEqual(result["user"]["source_account_name"], "alex")
        filters = related_filters(self.falcon.alert, related_window(self.falcon.alert, 7))
        self.assertIn(f"source_account_object_guid:'{guid}'", str(filters["same_user"]))


class TestRelatedFilters(unittest.TestCase):
    def filters(self, **changes: Any) -> dict[str, Any]:
        alert = endpoint_alert(**changes)
        return related_filters(alert, related_window(alert, 7))

    def test_built_in_accounts_are_not_matched(self):
        for sid in ("S-1-5-18", "S-1-5-19", "S-1-5-90-0-1", "0", "501"):
            with self.subTest(sid=sid):
                self.assertIsInstance(self.filters(user_id=sid)["same_user"], Lookup)
        self.assertIsInstance(self.filters(user_id="S-1-12-1-1-2-3-4")["same_user"], str)

    def test_values_that_could_change_the_filter_are_dropped(self):
        attack = "x'+status:'new"
        filters = self.filters(
            aggregate_id=attack,
            sha256=attack,
            user_id=attack,
            agent_id=attack,
            device={"device_id": attack},
        )
        for name, entry in filters.items():
            with self.subTest(group=name):
                self.assertIsInstance(entry, Lookup)

    def test_alternatives_are_grouped(self):
        """`+` binds tighter than `,`, so loose alternatives would escape the window."""
        for name in ("same_host", "same_user"):
            with self.subTest(group=name):
                self.assertRegex(self.filters()[name], r"^\([^()]+\)\+timestamp:>='")

    def test_unusable_timestamp_skips_only_what_needs_a_window(self):
        filters = self.filters(timestamp="soon")
        self.assertIsInstance(filters["same_aggregate"], str)
        for name in ("same_host", "same_file", "same_user"):
            self.assertIsInstance(filters[name], Lookup)


class TestNoFieldIsLostSilently(unittest.TestCase):
    def test_unlisted_fields_are_kept(self):
        brief = alert_brief.brief_alert(endpoint_alert(brand_new_field="kept"), 1000)
        self.assertEqual(brief["other_fields"]["brand_new_field"], "kept")

    def test_docstring_names_every_lookup_state(self):
        doc = DetectionsModule.triage_detection.__doc__ or ""
        states = {
            alert_brief.OK,
            alert_brief.NOT_FOUND,
            alert_brief.NOT_APPLICABLE,
            alert_brief.UNAVAILABLE,
            alert_brief.ERROR,
        }
        self.assertLessEqual(states, set(re.findall(r"`(\w+)`", doc)))


if __name__ == "__main__":
    unittest.main()
