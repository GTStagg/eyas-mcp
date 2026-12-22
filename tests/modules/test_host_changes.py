"""Tests for falcon_get_host_changes and the helpers that build its timeline."""

import asyncio
import copy
import json
import re
import unittest
from typing import Any
from unittest.mock import AsyncMock, MagicMock, patch

from falcon_mcp.client import FalconClient
from falcon_mcp.common import host_changes
from falcon_mcp.common.alert_brief import Lookup
from falcon_mcp.common.host_changes import Window, iso, to_ms
from falcon_mcp.modules.hosts import HostsModule

# Made-up values. Never put real tenant data here.
CID = "c" * 32
AID = "a" * 32
DOMAIN_SID = "S-1-5-21-1111111111-2222222222-3333333333"
NOW_S = 1_797_900_000
NOW = NOW_S * 1000
HOUR = host_changes.HOUR_MS
DAY = host_changes.DAY_MS
WEEK = Window(NOW - 7 * DAY, NOW)


def answer(resources: Any = None, status: int = 200, total: int | None = None, errors: Any = None):
    body: dict[str, Any] = {"resources": resources or [], "errors": errors or []}
    if total is not None:
        body["meta"] = {"pagination": {"total": total}}
    return {"status_code": status, "body": body}


def row(kind: str, first: int, last: int | None = None, inside: int = 1, **keys: str):
    """One group from the sensor event search. Every number arrives as text."""
    values = {f"k{n}": "" for n in range(host_changes._FIELD_COUNT)}
    return {
        "kind": kind,
        "first": str(first),
        "last": str(last or first),
        "inside": str(inside),
        **values,
        **keys,
    }


def heartbeat(first: int = NOW - 20 * DAY, last: int = NOW - HOUR, build: str = "1007.3.1"):
    return row("sensor_build", first, last, 900, k0=build)


def read(*rows: dict[str, Any], window: Window = WEEK) -> host_changes.Findings:
    return host_changes.read_sensor_events(Lookup("ok", resources=list(rows)), window)


class FakeFalcon:
    """Answers reads by operation, and records what was asked."""

    def __init__(self) -> None:
        self.overrides: dict[str, Any] = {}
        self.calls: list[tuple[str, dict[str, Any]]] = []
        self.polls = 0
        self.events = {
            "sensor": [
                heartbeat(),
                row("service_created", NOW - 2 * DAY, k0="Updater", k1="c:\\updater.exe"),
                row("scheduled_task_changed", NOW - 12 * DAY, NOW - DAY, 400, k0="\\Routine"),
            ],
            "sessions": [
                {
                    "ExternalApiType": host_changes.SESSION_END,
                    "SessionId": "s1",
                    "UserName": "alex@example.test",
                    "EndTimestamp": str(NOW_S - 3000),
                    "Commands[1]": "ls",
                    "Commands[0]": "cd c:\\",
                    "Commands[10]": "exit",
                },
                {
                    "ExternalApiType": host_changes.SESSION_START,
                    "SessionId": "s1",
                    "UserName": "alex@example.test",
                    "StartTimestamp": str(NOW_S - 3600),
                },
            ],
            "files": [
                {
                    "Prevalence.Key": "1:0:FILE:WRITE:\\Windows\\hosts:stream",
                    "User.Name": "alex",
                    "Policy.Name": "Baseline",
                    "count": "3",
                    "first": str(NOW - 5 * HOUR),
                    "last": str(NOW - 4 * HOUR),
                }
            ],
        }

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

    @staticmethod
    def search_name(kwargs: dict[str, Any]) -> str:
        query = kwargs["body"]["queryString"]
        if host_changes.FILE_MONITORING in query:
            return "files"
        return "sessions" if host_changes.SESSION_START in query else "sensor"

    def StartSearchV1(self, kwargs):
        return {"status_code": 200, "body": {"id": self.search_name(kwargs)}}

    def GetSearchStatusV1(self, kwargs):
        self.polls += 1
        events = self.events[kwargs["search_id"]]
        return {"status_code": 200, "body": {"done": True, "events": events}}

    def StopSearchV1(self, _):
        return {"status_code": 200, "body": {}}

    def PostDeviceDetailsV2(self, _):
        policy = {"policy_id": "p1", "applied": True, "cid": CID}
        return answer(
            [
                {
                    "device_id": AID,
                    "cid": CID,
                    "hostname": "HOST-1",
                    "platform_name": "Windows",
                    "first_seen": iso(NOW - 90 * DAY),
                    "device_policies": {
                        "prevention": {**policy, "assigned_date": iso(NOW - DAY)[:-1] + ".123456789Z"},
                        "firewall": {**policy, "assigned_date": iso(NOW - 30 * DAY)},
                    },
                }
            ]
        )

    def QueryDeviceLoginHistory(self, _):
        logins = [
            {"user_name": "HOST-1\\alex", "login_time": iso(NOW - n * HOUR)} for n in (1, 5, 999)
        ]
        return answer([{"device_id": AID, "cid": CID, "recent_logins": logins}])

    def QueryGetNetworkAddressHistoryV1(self, _):
        entry = {"ip_address": "192.0.2.1", "mac_address": "00-00-5e-00-53-01"}
        history = [{**entry, "timestamp": iso(NOW - n * DAY)} for n in (3, 60)]
        return answer([{"device_id": AID, "history": history}])

    def combined_applications(self, _):
        app = {"name": "Tool", "vendor": "Example", "version": "1.0", "cid": CID}
        return answer([{**app, "first_seen_timestamp": iso(NOW - 6 * HOUR)}], total=25)

    def GetQueriesAlertsV2(self, _):
        return answer([f"{CID}:ind:{AID}:1"], total=4)

    def PostEntitiesAlertsV2(self, kwargs):
        return answer(
            [
                {
                    "composite_id": composite_id,
                    "name": "SuspiciousScript",
                    "severity_name": "High",
                    "timestamp": iso(NOW - 2 * HOUR),
                    "device": {"cid": CID},
                }
                for composite_id in kwargs["body"]["composite_ids"]
            ]
        )

    def QueryQuarantineFiles(self, _):
        return answer(["q1", "q2"], total=2)

    def GetQuarantineFiles(self, _):
        old, new = iso(NOW - 40 * DAY), iso(NOW - 3 * HOUR)
        item = {"aid": AID, "cid": CID, "username": "alex", "sha256": "d" * 64}
        paths = [{"path": "\\Temp\\bad.exe", "state": "quarantined"}]
        return answer(
            [
                {**item, "paths": paths, "state": "quarantined", "date_created": new},
                {**item, "state": "released", "date_created": old, "date_updated": new},
            ]
        )

    def combinedQueryVulnerabilities(self, kwargs):
        fql = kwargs["parameters"]["filter"]
        total = 7 if "CRITICAL" in fql else 5 if "closed_timestamp" in fql else 253
        return answer([{"id": "v"}], total=total)


class ToolCase(unittest.TestCase):
    def setUp(self) -> None:
        self.falcon = FakeFalcon()
        clock = patch("falcon_mcp.modules.hosts.time")
        self.clock = clock.start()
        self.clock.time.return_value = NOW_S
        self.clock.monotonic.return_value = 0.0
        self.addCleanup(clock.stop)
        poll = patch("falcon_mcp.modules.hosts.CHANGE_SEARCH_POLL_SECONDS", 0)
        poll.start()
        self.addCleanup(poll.stop)

    def changes(self, **arguments: Any) -> dict[str, Any]:
        client = MagicMock(spec=FalconClient)
        client.command_async = AsyncMock(side_effect=self.falcon.command)
        defaults = {
            "device_id": AID,
            "hours_back": 168,
            "end_time": None,
            "max_per_type": 10,
            "max_text_chars": 300,
        }
        return asyncio.run(HostsModule(client).get_host_changes(**{**defaults, **arguments}))

    def called(self, operation: str) -> list[dict[str, Any]]:
        return [kwargs for name, kwargs in self.falcon.calls if name == operation]

    @staticmethod
    def entries(result: dict[str, Any], kind: str) -> list[dict[str, Any]]:
        return [entry for entry in result["timeline"] if entry["change"] == kind]


class TestTimeline(ToolCase):
    def test_merges_every_source_oldest_first(self):
        result = self.changes()

        self.assertEqual(result["gaps"], [])
        self.assertEqual(result["host"]["hostname"], "HOST-1")
        self.assertEqual(
            result["window"], {"from": iso(NOW - 7 * DAY), "to": iso(NOW)}
        )
        times = [entry["time"] for entry in result["timeline"]]
        self.assertEqual(times, sorted(times))
        self.assertEqual(
            set(result["counts"]),
            {
                "detection",
                "file_quarantined",
                "login",
                "monitored_file_changed",
                "network_address",
                "policy_assigned",
                "quarantine_updated",
                "remote_session",
                "service_created",
                "software_first_seen",
            },
        )
        self.assertEqual(set(result["counts"]), {e["change"] for e in result["timeline"]})

    def test_leaves_out_what_falls_outside_the_window(self):
        result = self.changes()

        self.assertEqual(self.entries(result, "login")[0]["count"], 2)
        self.assertEqual(len(self.entries(result, "network_address")), 1)
        policies = self.entries(result, "policy_assigned")[0]["policies"]
        self.assertEqual(policies, [{"type": "prevention", "policy_id": "p1", "applied": True}])

    def test_routine_activity_is_counted_not_listed(self):
        result = self.changes()

        self.assertEqual(self.entries(result, "scheduled_task_changed"), [])
        self.assertEqual(
            result["sources"]["sensor_events"]["also_seen_before_the_window"],
            {"scheduled_task_changed": 1},
        )

    def test_totals_count_what_was_not_fetched(self):
        result = self.changes()

        self.assertEqual(result["counts"]["software_first_seen"], 25)
        self.assertEqual(result["not_shown"], {"software_first_seen": 24, "detection": 3})
        self.assertIn("most severe", result["sources"]["detections"]["notes"][0])

    def test_vulnerabilities_are_only_counted(self):
        self.assertEqual(
            self.changes()["sources"]["vulnerabilities"],
            {"lookup": "ok", "opened": 253, "opened_critical": 7, "closed": 5},
        )

    def test_quarantine_tells_new_files_from_updated_ones(self):
        result = self.changes()

        self.assertEqual(self.entries(result, "file_quarantined")[0]["paths"], ["\\Temp\\bad.exe"])
        self.assertEqual(self.entries(result, "quarantine_updated")[0]["state"], "released")
        self.assertNotIn("notes", result["sources"]["quarantine"])

    def test_says_when_more_files_are_quarantined_than_listed(self):
        self.falcon.overrides["QueryQuarantineFiles"] = answer(["q1", "q2"], total=9)
        source = self.changes()["sources"]["quarantine"]
        self.assertEqual(source["found"], 9)
        self.assertIn("most recently updated", source["notes"][0])

    def test_never_returns_the_cid_as_a_field(self):
        text = json.dumps(self.changes())
        self.assertNotIn('"cid"', text)
        # Composite IDs start with the CID and are needed to look a detection up.
        self.assertEqual(text.count(CID), 1)

    def test_clips_long_text_once(self):
        self.falcon.events["sessions"][0]["Commands[0]"] = "x" * 5000
        command = self.entries(self.changes(), "remote_session")[0]["commands"][0]
        self.assertIn("4700 more characters", command)

    def test_never_clips_an_id_needed_to_look_a_detection_up(self):
        composite_id = f"{CID}:thirdparty:{'x' * 300}"
        self.falcon.overrides["GetQueriesAlertsV2"] = answer([composite_id], total=1)
        entry = self.entries(self.changes(max_text_chars=100), "detection")[0]
        self.assertEqual(entry["composite_id"], composite_id)

    def test_searches_the_baseline_only_for_sensor_events(self):
        self.changes(hours_back=24)

        starts = {
            self.falcon.search_name(call): (call["body"]["start"], call["body"]["end"])
            for call in self.called("StartSearchV1")
        }
        self.assertEqual(
            starts,
            {
                "sensor": (NOW - 15 * DAY, NOW),
                "sessions": (NOW - DAY, NOW),
                "files": (NOW - DAY, NOW),
            },
        )

    def test_every_filter_names_the_host_and_both_ends_of_the_window(self):
        self.changes(hours_back=24, end_time="2026-12-10T12:00:00+02:00")

        start, end = "2026-12-09T10:00:00Z", "2026-12-10T10:00:00Z"
        filters = [
            kwargs["parameters"]["filter"]
            for _, kwargs in self.falcon.calls
            if "filter" in kwargs.get("parameters", {})
        ]
        self.assertEqual(len(filters), 6)
        for fql in filters:
            with self.subTest(fql=fql):
                self.assertIn(AID, fql)
                self.assertIn(f":>='{start}'", fql)
                self.assertIn(f":<='{end}'", fql)
        # Falcon answers `device.device_id` or `device.aid` here with zero, not an error.
        self.assertTrue(self.called("QueryQuarantineFiles")[0]["parameters"]["filter"].startswith("aid:"))


class TestInput(ToolCase):
    def test_rejects_a_bad_device_id_before_any_call(self):
        for bad in ("", "HOST-1", AID + "'", f'{AID}" | x', AID[:-1]):
            with self.subTest(bad=bad):
                self.assertIn("error", self.changes(device_id=bad))
        self.assertEqual(self.falcon.calls, [])

    def test_normalizes_the_device_id(self):
        self.changes(device_id=f" {AID.upper()} ")
        self.assertEqual(self.called("PostDeviceDetailsV2")[0]["body"], {"ids": [AID]})

    def test_rejects_an_unreadable_or_future_end(self):
        for bad in ("yesterday", iso(NOW + HOUR), "2026-13-45T00:00:00Z", ""):
            with self.subTest(bad=bad):
                self.assertIn("end_time", self.changes(end_time=bad)["error"])
        self.assertEqual(self.falcon.calls, [])

    def test_unknown_host_is_an_error(self):
        for response in (
            answer(status=404),
            answer(),
            answer(status=400, errors=[{"message": f"invalid device id [{AID}]"}]),
        ):
            with self.subTest(response=response):
                self.falcon.overrides["PostDeviceDetailsV2"] = response
                self.assertIn("No host has this device ID", self.changes()["error"])
        self.assertEqual(self.called("StartSearchV1"), [])


class TestGaps(ToolCase):
    SOURCES = {
        "PostDeviceDetailsV2": "host_record",
        "QueryDeviceLoginHistory": "logins",
        "QueryGetNetworkAddressHistoryV1": "network_addresses",
        "combined_applications": "software",
        "GetQueriesAlertsV2": "detections",
        "PostEntitiesAlertsV2": "detections",
        "QueryQuarantineFiles": "quarantine",
        "GetQuarantineFiles": "quarantine",
        "combinedQueryVulnerabilities": "vulnerabilities",
    }

    def test_each_failed_source_is_a_gap_and_the_rest_still_answer(self):
        denied = answer(status=403, errors=[{"message": f"denied for {CID}"}])
        for operation, source in self.SOURCES.items():
            for failure in (denied, answer(status=500), RuntimeError("down")):
                with self.subTest(operation=operation, failure=failure):
                    self.falcon = FakeFalcon()
                    self.falcon.overrides[operation] = failure
                    result = self.changes()
                    self.assertEqual(len(result["gaps"]), 1)
                    self.assertTrue(result["gaps"][0].startswith(f"{source}: "))
                    self.assertNotIn("found", result["sources"][source])
                    self.assertTrue(self.entries(result, "service_created"))
                    self.assertNotIn(CID, result["gaps"][0])

    def test_denied_searches_name_the_scope(self):
        self.falcon.overrides["StartSearchV1"] = answer(status=403)
        gaps = self.changes()["gaps"]
        self.assertEqual(
            [gap.split(":")[0] for gap in gaps],
            ["sensor_events", "remote_sessions", "file_monitoring"],
        )
        for gap in gaps:
            self.assertIn("NGSIEM:write", gap)

    def test_failed_or_cancelled_poll_is_a_gap(self):
        cancelled = {"status_code": 200, "body": {"done": True, "cancelled": True, "events": []}}
        for failure in (answer(status=500), RuntimeError("down"), cancelled):
            with self.subTest(failure=failure):
                self.falcon.overrides["GetSearchStatusV1"] = failure
                self.assertEqual(len(self.changes()["gaps"]), 3)

    def test_search_without_a_job_id_is_a_gap(self):
        self.falcon.overrides["StartSearchV1"] = {"status_code": 200, "body": {}}
        self.assertEqual(len(self.changes()["gaps"]), 3)

    def test_slow_search_is_stopped_and_the_rest_still_answer(self):
        self.clock.monotonic.side_effect = [0.0] + [1.0] * 3 + [1000.0] * 10
        self.falcon.overrides["GetSearchStatusV1"] = {"status_code": 200, "body": {"done": False}}
        result = self.changes()

        self.assertEqual(
            {call["id"] for call in self.called("StopSearchV1")}, {"sensor", "sessions", "files"}
        )
        self.assertEqual(len(result["gaps"]), 3)
        self.assertIn("shorter window", result["gaps"][0])
        self.assertTrue(self.entries(result, "login"))

    def test_waits_for_an_unfinished_search(self):
        running = {"status_code": 200, "body": {"done": False, "events": []}}
        seen: list[int] = []

        def first_three_unfinished(_):
            seen.append(1)
            return running if len(seen) <= 3 else None

        self.falcon.overrides["GetSearchStatusV1"] = first_three_unfinished
        result = self.changes()
        self.assertEqual(result["gaps"], [])
        self.assertEqual(len(seen), 6)

    def test_missing_vulnerability_total_is_a_gap(self):
        self.falcon.overrides["combinedQueryVulnerabilities"] = answer([])
        self.assertIn("vulnerabilities: ", self.changes()["gaps"][0])

    def test_no_detections_or_quarantine_is_an_answer(self):
        self.falcon.overrides["GetQueriesAlertsV2"] = answer(total=0)
        self.falcon.overrides["QueryQuarantineFiles"] = answer(total=0)
        result = self.changes()
        self.assertEqual(result["gaps"], [])
        self.assertEqual(result["sources"]["detections"], {"lookup": "ok", "found": 0})
        self.assertEqual(self.called("PostEntitiesAlertsV2"), [])
        self.assertEqual(self.called("GetQuarantineFiles"), [])


class TestNewVersusRoutine(unittest.TestCase):
    def kinds(self, findings):
        return [entry["change"] for entry in findings.changes]

    def test_seen_before_the_window_is_routine(self):
        findings = read(heartbeat(), row("autorun_changed", WEEK.start - 1, NOW - HOUR, 5))
        self.assertEqual(findings.changes, [])
        self.assertEqual(
            findings.details["also_seen_before_the_window"], {"autorun_changed": 1}
        )

    def test_first_seen_at_the_start_of_the_window_is_new(self):
        findings = read(heartbeat(), row("autorun_changed", WEEK.start, k0="key"))
        self.assertEqual(self.kinds(findings), ["autorun_changed"])
        self.assertNotIn("also_seen_before_the_window", findings.details)
        self.assertEqual(findings.notes, [])

    def test_repeats_carry_a_count_and_last_time(self):
        entry = read(heartbeat(), row("service_changed", NOW - DAY, NOW - HOUR, 3)).changes[0]
        self.assertEqual(entry["count"], 3)
        self.assertEqual((entry["time"], entry["last_time"]), (iso(NOW - DAY), iso(NOW - HOUR)))

    def test_short_history_is_flagged(self):
        early = row("service_created", WEEK.start + HOUR)
        known = row("service_created", WEEK.start - HOUR, NOW)
        findings = read(heartbeat(first=WEEK.start - 2 * HOUR), early, known)
        self.assertIn("less than a day", " ".join(findings.notes))
        # Even so, something seen before the window isn't new.
        self.assertEqual(self.kinds(findings), ["service_created"])
        self.assertEqual(findings.details["also_seen_before_the_window"], {"service_created": 1})

        self.assertEqual(read(heartbeat(first=WEEK.start - DAY), early).notes, [])

    def test_history_starting_inside_the_window_is_flagged(self):
        notes = " ".join(read(heartbeat(first=WEEK.start + DAY)).notes)
        self.assertIn("partway through the window", notes)

    def test_a_silent_host_is_not_an_unchanged_host(self):
        findings = read(
            row("sensor_build", NOW - 20 * DAY, WEEK.start - HOUR, 0, k0="1007.3.1")
        )
        self.assertEqual(findings.changes, [])
        self.assertIn("sent nothing", findings.notes[0])

    def test_no_events_at_all_is_not_found(self):
        findings = read()
        self.assertEqual(findings.lookup.state, "not_found")
        self.assertIn("retention", findings.lookup.reason)

    def test_a_new_sensor_build_restart_and_version_are_changes(self):
        findings = read(
            heartbeat(last=NOW - 3 * DAY),
            heartbeat(first=NOW - 3 * DAY, build="1007.3.2"),
            row("host_started", NOW - 3 * DAY, k0="42"),
            row("host_started", NOW - 9 * DAY, NOW - 6 * DAY, k0="41"),
            row("os_version", NOW - DAY, NOW, 9, k0="Windows 11", k1="26300", k2="1000"),
            row("browser_extension", NOW - DAY, NOW, 9, k0="Blocker", k1="abc"),
        )
        self.assertEqual(
            {entry["change"]: entry for entry in findings.changes},
            {
                "sensor_build_first_seen": {
                    "time": iso(NOW - 3 * DAY),
                    "change": "sensor_build_first_seen",
                    "build": "1007.3.2",
                },
                "host_started": {
                    "time": iso(NOW - 3 * DAY),
                    "change": "host_started",
                    "boot_id": "42",
                },
                "os_version_first_seen": {
                    "time": iso(NOW - DAY),
                    "change": "os_version_first_seen",
                    "version": "Windows 11 26300 1000",
                },
                "browser_extension_first_seen": {
                    "time": iso(NOW - DAY),
                    "change": "browser_extension_first_seen",
                    "name": "Blocker",
                    "extension_id": "abc",
                },
            },
        )
        # An earlier boot or build isn't "routine activity".
        self.assertNotIn("also_seen_before_the_window", findings.details)

    def test_group_membership_reads_hexadecimal_ids(self):
        entry = read(
            heartbeat(),
            row("group_member_added", NOW - DAY, k0=DOMAIN_SID, k1="00000220", k2="000003E9"),
        ).changes[0]
        self.assertEqual(entry["account_sid"], f"{DOMAIN_SID}-1001")
        self.assertEqual((entry["group"], entry["group_rid"]), ("Administrators", 544))

    def test_group_membership_without_ids_is_still_listed(self):
        entry = read(heartbeat(), row("group_member_added", NOW - DAY)).changes[0]
        self.assertEqual(entry, {"time": iso(NOW - DAY), "change": "group_member_added"})

    def test_names_who_and_what_made_the_change(self):
        made = {"UserName": "alex\nSYSTEM", "actor": "12345"}
        entry = read(heartbeat(), {**row("service_created", NOW - DAY), **made}).changes[0]
        self.assertEqual((entry["user"], entry["process_id"]), (["alex", "SYSTEM"], "12345"))

        changed = {**row("service_changed", NOW - DAY), **made}
        self.assertNotIn("process_id", read(heartbeat(), changed).changes[0])

        created = {**row("account_created", NOW - DAY, k0="sam"), "UserName": "sam"}
        entry = read(heartbeat(), created).changes[0]
        self.assertEqual(entry["account"], "sam")
        self.assertNotIn("user", entry)

    def test_linux_services_use_their_own_fields(self):
        entry = read(
            heartbeat(), row("service_created", NOW - DAY, k3="a.service", k4="/etc/a.service")
        ).changes[0]
        self.assertEqual((entry["name"], entry["path"]), ("a.service", "/etc/a.service"))


class TestSelection(unittest.TestCase):
    def build(self, *rows: dict[str, Any], limit: int) -> dict[str, Any]:
        return host_changes.build_result({}, WEEK, {"sensor_events": read(heartbeat(), *rows)}, limit)

    def test_keeps_notable_autoruns_then_the_most_recent(self):
        root = "\\REGISTRY\\MACHINE\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion"
        notable = f"{root}\\Image File Execution Options\\sethc.exe"
        rows = [row("autorun_changed", NOW - n * HOUR, k0=f"plain {n}") for n in range(1, 6)]
        rows.append(row("autorun_changed", NOW - 100 * HOUR, k0=notable))
        result = self.build(*rows, limit=3)

        self.assertEqual(
            [entry["key"] for entry in result["timeline"]], [notable, "plain 2", "plain 1"]
        )
        self.assertEqual(result["counts"], {"autorun_changed": 6})
        self.assertEqual(result["not_shown"], {"autorun_changed": 3})

    def test_recognizes_notable_autorun_locations(self):
        base = "\\REGISTRY\\MACHINE\\SOFTWARE\\Microsoft"
        for key, expected in {
            f"{base}\\Windows\\CurrentVersion\\Run": True,
            f"{base}\\Windows\\CurrentVersion\\RunOnce": True,
            f"{base}\\Windows\\CurrentVersion\\RunOnceEx\\1": True,
            f"{base}\\Windows\\CurrentVersion\\Policies\\Explorer\\Run": True,
            f"{base}\\Windows NT\\CurrentVersion\\Winlogon": True,
            "\\REGISTRY\\MACHINE\\SYSTEM\\ControlSet001\\Control\\Lsa": True,
            f"{base}\\Windows\\CurrentVersion\\Runtime": False,
            f"{base}\\Windows\\CurrentVersion\\App Paths\\example.exe": False,
            f"{base}\\Windows Search\\Gather\\Windows\\SystemIndex": False,
        }.items():
            with self.subTest(key=key):
                entry = {"change": "autorun_changed", "key": key}
                self.assertIs(host_changes._is_notable(entry), expected)

    def test_nothing_left_out_says_so(self):
        self.assertEqual(self.build(row("service_created", NOW - DAY), limit=1)["not_shown"], {})


class TestRemoteSessions(unittest.TestCase):
    def sessions(self, *events: dict[str, Any]) -> host_changes.Findings:
        return host_changes.read_remote_sessions(Lookup("ok", resources=list(events)))

    def start(self, session: str = "s1") -> dict[str, Any]:
        return {
            "ExternalApiType": host_changes.SESSION_START,
            "SessionId": session,
            "UserName": "alex",
            "StartTimestamp": str(NOW_S - 60),
        }

    def end(self, **fields: Any) -> dict[str, Any]:
        return {
            "ExternalApiType": host_changes.SESSION_END,
            "SessionId": "s1",
            "UserName": "alex",
            "EndTimestamp": str(NOW_S),
            **fields,
        }

    def test_pairs_start_and_end_with_commands_in_order(self):
        commands = {"Commands[10]": "exit", "Commands[0]": "cd", "Commands[2]": "ls"}
        (entry,) = self.sessions(self.end(**commands), self.start()).changes
        self.assertEqual(entry["commands"], ["cd", "ls", "exit"])
        self.assertEqual((entry["time"], entry["last_time"]), (iso(NOW - 60_000), iso(NOW)))
        self.assertNotIn("note", entry)

    def test_says_when_half_a_session_is_missing(self):
        (only_end,) = self.sessions(self.end()).changes
        self.assertIn("Started before", only_end["note"])
        (only_start,) = self.sessions(self.start()).changes
        self.assertIn("No end recorded", only_start["note"])

    def test_counts_commands_left_out(self):
        commands = {f"Commands[{n}]": f"c{n}" for n in range(25)}
        (entry,) = self.sessions(self.end(**commands), self.start()).changes
        self.assertEqual((len(entry["commands"]), entry["more_commands"]), (20, 5))

    def test_a_full_page_is_flagged(self):
        limit = host_changes.MAX_SESSION_EVENTS
        findings = self.sessions(*(self.start(f"s{n}") for n in range(limit)))
        self.assertIn("most recent", findings.notes[0])


class TestRecords(unittest.TestCase):
    def test_a_full_login_history_is_flagged(self):
        def logins(count: int, spacing: int) -> host_changes.Findings:
            recent = [
                {"user_name": "alex", "login_time": iso(NOW - n * spacing)} for n in range(count)
            ]
            lookup = Lookup("ok", resources=[{"recent_logins": recent}])
            return host_changes.read_logins(lookup, WEEK)

        self.assertIn(iso(NOW - 9 * HOUR), logins(10, HOUR).notes[0])
        self.assertEqual(logins(9, HOUR).notes, [])
        # The oldest is from before the window, so nothing inside it is missing.
        self.assertEqual(logins(10, DAY).notes, [])

    def test_policies_assigned_together_are_one_change(self):
        minute = NOW - DAY - (NOW - DAY) % 60_000
        policies = {
            "prevention": {"policy_id": "a", "assigned_date": iso(minute)},
            "firewall": {"policy_id": "b", "assigned_date": iso(minute + 9000)},
            "fim": {"policy_id": "c", "assigned_date": iso(minute + HOUR)},
            "broken": None,
            "undated": {"policy_id": "d"},
        }
        lookup = Lookup("ok", resources=[{"device_policies": policies}])
        findings = host_changes.read_host_record(lookup, WEEK)
        self.assertEqual(
            [[p["type"] for p in entry["policies"]] for entry in findings.changes],
            [["prevention", "firewall"], ["fim"]],
        )
        self.assertEqual(findings.notes, [])

    def test_a_later_assignment_leaves_the_window_unknown(self):
        past = Window(NOW - 9 * DAY, NOW - 8 * DAY)
        policies = {"prevention": {"policy_id": "a", "assigned_date": iso(NOW - DAY)}}
        lookup = Lookup("ok", resources=[{"device_policies": policies}])
        findings = host_changes.read_host_record(lookup, past)
        self.assertEqual(findings.changes, [])
        self.assertIn("unknown: prevention", findings.notes[0])

    def test_enrollment_is_a_change(self):
        lookup = Lookup("ok", resources=[{"first_seen": iso(NOW - DAY)}])
        self.assertEqual(
            host_changes.read_host_record(lookup, WEEK).changes,
            [{"time": iso(NOW - DAY), "change": "host_first_seen"}],
        )

    def test_file_monitoring_keeps_colons_in_the_path(self):
        rows = [
            {"Prevalence.Key": "1:0:FILE:DELETE:C:\\a", "count": "1", "first": str(NOW)},
            {"Prevalence.Key": "odd", "count": "x", "first": str(NOW)},
        ]
        findings = host_changes.read_file_monitoring(Lookup("ok", resources=rows))
        self.assertEqual(
            [(e.get("action"), e["path"], e.get("count")) for e in findings.changes],
            [("delete", "C:\\a", None), (None, "odd", None)],
        )


class TestTime(unittest.TestCase):
    def test_reads_every_format_falcon_sends(self):
        expected = to_ms("2026-12-10T12:00:00Z")
        self.assertEqual(expected, 1_796_904_000_000)
        for value in (
            "2026-12-10T12:00:00",
            "2026-12-10 12:00:00",
            "2026-12-10T12:00:00.000000000Z",
            "2026-12-10T14:00:00+02:00",
            "1796904000",
            "1796904000.000",
            "1796904000000",
            1796904000000,
            1796904000.0,
        ):
            with self.subTest(value=value):
                self.assertEqual(to_ms(value), expected)

    def test_keeps_milliseconds(self):
        self.assertEqual(to_ms("2026-12-10T12:00:00.12Z"), 1_796_904_000_120)
        self.assertEqual(to_ms("2026-12-10T12:00:00.123456789Z"), 1_796_904_000_123)

    def test_unreadable_is_none(self):
        for value in (None, "", "soon", True, "2026-02-30T00:00:00Z", {}):
            with self.subTest(value=value):
                self.assertIsNone(to_ms(value))


class TestQuery(unittest.TestCase):
    def test_holds_nothing_from_the_caller_but_the_checked_id(self):
        query = host_changes.sensor_event_query(AID, WEEK)
        self.assertEqual(query.count(AID), 1)
        self.assertIn(f"@timestamp >= {WEEK.start}", query)
        self.assertEqual(query.count("{"), query.count("}"))

    def test_every_kind_reaches_the_grouping(self):
        query = host_changes.sensor_event_query(AID, WEEK)
        for kind in host_changes.EVENT_KINDS:
            with self.subTest(kind=kind):
                self.assertIn(f'kind:="{kind.change}"', query)
                for event in kind.events:
                    self.assertEqual(query.count(f'"{event}"'), 1 + self.uses(event))
        keys = set(re.findall(r"\b(k\d):=", query))
        self.assertEqual(keys, {f"k{n}" for n in range(host_changes._FIELD_COUNT)})

    @staticmethod
    def uses(event: str) -> int:
        return sum(event in kind.events for kind in host_changes.EVENT_KINDS)

    def test_one_change_per_event_and_platform(self):
        pairs = [(e, k.platform) for k in host_changes.EVENT_KINDS for e in k.events]
        self.assertEqual(len(pairs), len(set(pairs)))


if __name__ == "__main__":
    unittest.main()
