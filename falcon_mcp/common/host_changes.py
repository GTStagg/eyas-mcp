"""
Build one timeline of what changed on a host, for `falcon_get_host_changes`.

Nothing here calls Falcon. These helpers write the event searches, sort what comes back
into changes, and say what each source could and couldn't answer.

A busy host repeats itself: the same scheduled task can be edited 400 times a week. So
sensor events are searched from before the window too, and only what was first seen
inside it is listed. The rest is counted.
"""

import re
from collections.abc import Iterable
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any

from falcon_mcp.common.alert_brief import (
    ERROR,
    HOST_FIELDS,
    NOT_FOUND,
    OK,
    UNAVAILABLE,
    Lookup,
    pick,
)

HOUR_MS = 3_600_000
DAY_MS = 24 * HOUR_MS
# How far before the window to look for things already seen.
BASELINE_DAYS = 14
# With less history than this, "first seen" says nothing.
MIN_BASELINE_MS = DAY_MS
# QueryDeviceLoginHistory keeps this many logins per host.
LOGIN_CAP = 10
MAX_GROUPS = 20_000
MAX_SESSION_EVENTS = 200
MAX_COMMANDS = 20

SESSION_START = "Event_RemoteResponseSessionStartEvent"
SESSION_END = "Event_RemoteResponseSessionEndEvent"
FILE_MONITORING = "Event_FileIntegrityMonitorRuleMatchedEnriched"

_DIGITS = re.compile(r"\d+(?:\.\d+)?")
_ISO = re.compile(r"(\d{4}-\d\d-\d\d)[T ](\d\d:\d\d:\d\d)(\.\d+)?(Z|[+-]\d\d:?\d\d)?")
_COMMAND = re.compile(r"Commands\[(\d+)\]")


@dataclass(frozen=True)
class EventKind:
    """One type of change, the sensor events that show it, and what identifies it."""

    change: str
    events: tuple[str, ...]
    # (name in the result, event field)
    fields: tuple[tuple[str, str], ...]
    platform: str | None = None


_SERVICE = (
    ("name", "ServiceDisplayName"),
    ("image_path", "ServiceImagePath"),
    ("runs_as", "ServiceObjectName"),
)
_TASK = (("name", "TaskName"), ("command", "TaskExecCommand"), ("arguments", "TaskExecArguments"))
_AUTORUN = (("key", "RegObjectName"), ("value_name", "RegValueName"), ("value", "RegStringValue"))
_MEMBER = (("domain_sid", "DomainSid"), ("group_rid", "GroupRid"), ("user_rid", "UserRid"))
_UNIT = (("name", "SystemdUnitName"), ("path", "SystemdUnitPath"))

HEARTBEAT = "sensor_build"
# Events that report what is there, not a change. Only a first sighting means anything.
_REPORTS = {
    HEARTBEAT: "sensor_build_first_seen",
    "host_started": "host_started",
    "os_version": "os_version_first_seen",
    "browser_extension": "browser_extension_first_seen",
}

EVENT_KINDS: tuple[EventKind, ...] = (
    # Heartbeats show how far back this host's events go, and each sensor build it ran.
    EventKind(HEARTBEAT, ("SensorHeartbeat",), (("build", "ConfigBuild"),)),
    EventKind("host_started", ("AgentOnline",), (("boot_id", "BootId"),)),
    EventKind(
        "os_version",
        ("OsVersionInfo",),
        (("product", "ProductName"), ("build", "BuildNumber"), ("revision", "SubBuildNumber")),
        platform="Win",
    ),
    EventKind(
        "os_version",
        ("OsVersionInfo",),
        (("version", "PlatformVersionString"), ("build", "AppleProductBuildVersion")),
        platform="Mac",
    ),
    EventKind(
        "os_version", ("OsVersionInfo",), (("version", "OSVersionString"),), platform="Lin"
    ),
    EventKind("service_created", ("CreateService", "SystemdServiceCreated"), _SERVICE + _UNIT),
    EventKind("service_changed", ("ModifyServiceBinary",), _SERVICE),
    EventKind("service_deleted", ("SystemdServiceDeleted",), _UNIT),
    EventKind("scheduled_task_created", ("ScheduledTaskRegistered",), _TASK),
    EventKind("scheduled_task_changed", ("ScheduledTaskModified",), _TASK),
    EventKind("scheduled_task_deleted", ("ScheduledTaskDeleted",), _TASK[:1]),
    EventKind("autorun_changed", ("AsepValueUpdate",), _AUTORUN),
    EventKind("suspicious_autorun", ("SuspiciousRegAsepUpdate",), _AUTORUN),
    EventKind(
        "wmi_subscription",
        ("WmiFilterConsumerBindingEtw",),
        (
            ("filter", "WmiFilterName"),
            ("consumer", "WmiConsumerName"),
            ("command", "WmiConsumerCommandLine"),
        ),
    ),
    EventKind("account_created", ("UserAccountCreated",), (("account", "UserName"),)),
    EventKind("account_deleted", ("UserAccountDeleted",), (("account", "UserName"),)),
    EventKind("group_member_added", ("UserAccountAddedToGroup",), _MEMBER),
    EventKind("group_member_removed", ("UserAccountRemovedFromGroup",), _MEMBER),
    EventKind("firewall_rule_set", ("FirewallSetRule",), (("rule", "FirewallRule"),)),
    EventKind(
        "firewall_setting_changed",
        ("FirewallChangeOption",),
        (
            ("setting", "FirewallOption"),
            ("profile", "FirewallProfile"),
            ("value", "FirewallOptionNumericValue"),
        ),
    ),
    EventKind(
        "usb_device_connected",
        ("DcUsbDeviceConnected",),
        (
            ("manufacturer", "DeviceManufacturer"),
            ("product", "DeviceProduct"),
            ("serial_number", "DeviceSerialNumber"),
        ),
    ),
    EventKind(
        "browser_extension",
        ("InstalledBrowserExtension",),
        (("name", "BrowserExtensionName"), ("extension_id", "BrowserExtensionId")),
    ),
    EventKind("critical_file_modified", ("CriticalFileModified",), (("path", "TargetFileName"),)),
)

_FIELD_COUNT = max(len(kind.fields) for kind in EVENT_KINDS)
_KIND_FIELDS: dict[str, tuple[tuple[str, str], ...]] = {}
for _kind in EVENT_KINDS:
    if _kind.platform is None:
        _KIND_FIELDS[_kind.change] = _kind.fields

# Autorun locations that let something else start in place of, or along with, a normal
# program. A host writes to dozens of others, so these are kept first when a list is cut.
_NOTABLE_AUTORUN = re.compile(
    r"\\Image File Execution Options\\|\\Winlogon(\\|$)|\\SilentProcessExit\\"
    r"|\\CurrentVersion\\(Policies\\Explorer\\)?Run(Once|Services)?(Ex)?(\\|$)"
    r"|\\Control\\Lsa(\\|$)|\\Session Manager(\\|$)|\\AppCertDlls|\\CurrentVersion\\Windows$",
    re.IGNORECASE,
)

# Groups built in to every Windows host, by relative ID.
_BUILTIN_GROUPS = {
    544: "Administrators",
    545: "Users",
    546: "Guests",
    547: "Power Users",
    551: "Backup Operators",
    555: "Remote Desktop Users",
    562: "Distributed COM Users",
    578: "Hyper-V Administrators",
    580: "Remote Management Users",
}


@dataclass(frozen=True)
class Window:
    """The period asked about, in Unix epoch milliseconds."""

    start: int
    end: int

    @property
    def baseline_start(self) -> int:
        """When to start looking for things that were already there."""
        return self.start - BASELINE_DAYS * DAY_MS

    def holds(self, moment: int | None) -> bool:
        """Whether a moment falls inside the window."""
        return moment is not None and self.start <= moment <= self.end

    def fql(self, name: str) -> str:
        """An FQL condition that keeps records whose `name` is inside the window."""
        return f"{name}:>='{iso(self.start)}'+{name}:<='{iso(self.end)}'"


@dataclass
class Findings:
    """What one source contributed: its state, its changes and anything to know."""

    lookup: Lookup
    changes: list[dict[str, Any]] = field(default_factory=list)
    # How many changes there are, when more exist than were fetched
    total: int | None = None
    # False when `details` holds the counts
    counted: bool = True
    notes: list[str] = field(default_factory=list)
    details: dict[str, Any] = field(default_factory=dict)

    def describe(self) -> dict[str, Any]:
        """The source's entry in the result."""
        described = self.lookup.describe()
        if self.lookup.state == OK and self.counted:
            described["found"] = self.total if self.total is not None else len(self.changes)
        described.update(self.details)
        if self.notes:
            described["notes"] = self.notes
        return described


# --- Time ------------------------------------------------------------------------------


def to_ms(value: Any) -> int | None:
    """Read any timestamp Falcon sends as epoch milliseconds.

    Sources disagree: epoch seconds with a fraction, epoch milliseconds, and ISO 8601
    with up to nine decimals and sometimes no zone. A missing zone means UTC.
    """
    if isinstance(value, bool) or value is None:
        return None
    text = str(value).strip()
    if _DIGITS.fullmatch(text):
        number = float(text)
        # 1e11 seconds is the year 5138; 1e11 milliseconds is 1973.
        return int(number if number >= 1e11 else number * 1000)
    match = _ISO.fullmatch(text)
    if not match:
        return None
    day, clock, fraction, zone = match.groups()
    try:
        moment = datetime.fromisoformat(
            f"{day}T{clock}{(fraction or '.0')[:7].ljust(7, '0')}"
            f"{'+00:00' if zone in (None, 'Z') else zone}"
        )
    except ValueError:
        return None
    # Integer division of timedeltas, because float seconds lose a millisecond
    return (moment - datetime(1970, 1, 1, tzinfo=timezone.utc)) // timedelta(milliseconds=1)


def iso(ms: int) -> str:
    """Epoch milliseconds as ISO 8601 UTC, to the second."""
    return datetime.fromtimestamp(ms // 1000, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def change(kind: str, first: int, last: int | None = None, **details: Any) -> dict[str, Any]:
    """One timeline entry. Empty details are left out."""
    entry: dict[str, Any] = {"time": iso(first), "change": kind}
    if last is not None and iso(last) != entry["time"]:
        entry["last_time"] = iso(last)
    entry.update({k: v for k, v in details.items() if v not in (None, "", [], {})})
    return entry


# --- Event searches --------------------------------------------------------------------


def _quoted(values: Iterable[str]) -> str:
    return ",".join(f'"{value}"' for value in values)


def sensor_event_query(device_id: str, window: Window) -> str:
    """A search that groups a host's change events by what identifies each change.

    `device_id` must already be validated. The only other values written into the query
    are integers and the constants above.
    """
    branches = []
    for kind in EVENT_KINDS:
        platform = f' | event_platform="{kind.platform}"' if kind.platform else ""
        keys = "".join(f" | k{n}:={name}" for n, (_, name) in enumerate(kind.fields))
        branches.append(
            f"in(#event_simpleName, values=[{_quoted(kind.events)}]){platform}"
            f' | kind:="{kind.change}"{keys};'
        )
    names = dict.fromkeys(event for kind in EVENT_KINDS for event in kind.events)
    keys = ",".join(f"k{n}" for n in range(_FIELD_COUNT))
    return "\n| ".join(
        [
            f'aid="{device_id}"',
            f"in(#event_simpleName, values=[{_quoted(names)}])",
            f"case {{ {' '.join(branches)} }}",
            f'default(value="", field=[{keys}], replaceEmpty=true)',
            f"case {{ test(@timestamp >= {window.start}) | inside:=1; * | inside:=0; }}",
            # An RPC server makes some changes for a caller, and the caller is of interest.
            "case { RpcClientProcessId=* | actor:=RpcClientProcessId; * | actor:=ContextProcessId; }",
            f"groupBy([kind,{keys}], function=[sum(inside, as=inside), "
            "min(@timestamp, as=first), max(@timestamp, as=last), "
            f"collect([UserName], limit=3), selectLast([actor])], limit={MAX_GROUPS})",
            # Heartbeats are kept even when none fall inside, to show the host was silent.
            f'case {{ kind="{HEARTBEAT}"; test(inside > 0); }}',
        ]
    )


def remote_session_query(device_id: str) -> str:
    """A search for the remote response sessions opened on a host."""
    return (
        f'#repo=detections | in(ExternalApiType, values=["{SESSION_START}","{SESSION_END}"])'
        f' | AgentIdString="{device_id}"'
        f" | sort(@timestamp, order=desc, limit={MAX_SESSION_EVENTS})"
    )


def file_monitoring_query(device_id: str) -> str:
    """A search for the changes FileVantage recorded on a host, grouped by file."""
    return (
        f'#repo=detections | ExternalApiType="{FILE_MONITORING}" | AgentIdString="{device_id}"'
        " | groupBy([Prevalence.Key,User.Name,Policy.Name], function=[count(as=count), "
        f"min(@timestamp, as=first), max(@timestamp, as=last)], limit={MAX_GROUPS})"
    )


# --- Sensor events ---------------------------------------------------------------------


def _hex(value: Any) -> int | None:
    try:
        return int(str(value), 16)
    except ValueError:
        return None


def _membership(details: dict[str, Any]) -> dict[str, Any]:
    """Turn the hexadecimal IDs in a group change into a SID and a group name."""
    group, user = _hex(details.get("group_rid")), _hex(details.get("user_rid"))
    domain = details.get("domain_sid")
    if group is None or user is None or not domain:
        return details
    return {
        "account_sid": f"{domain}-{user}",
        "group_rid": group,
        **({"group": _BUILTIN_GROUPS[group]} if group in _BUILTIN_GROUPS else {}),
    }


def _event_details(row: dict[str, Any]) -> dict[str, Any]:
    kind = str(row.get("kind"))
    values = [row.get(f"k{n}") for n in range(_FIELD_COUNT)]
    fields = _KIND_FIELDS.get(kind)
    if fields is None:
        # Only `os_version` differs by platform, and its parts read well side by side.
        return {"version": " ".join(str(v) for v in values if v)}
    details: dict[str, Any] = {}
    for (name, _), value in zip(fields, values, strict=False):
        if value:
            details[name] = value
    if fields is _MEMBER:
        details = _membership(details)

    users = [u for u in str(row.get("UserName") or "").split("\n") if u]
    if users and details.get("account") not in users:
        details["user"] = users[0] if len(users) == 1 else users
    # A service change always names services.exe, never the program that asked for it.
    if row.get("actor") and kind not in _REPORTS and kind != "service_changed":
        details["process_id"] = str(row["actor"])
    return details


def _is_notable(entry: dict[str, Any]) -> bool:
    return entry["change"] == "autorun_changed" and bool(
        _NOTABLE_AUTORUN.search(str(entry.get("key") or ""))
    )


def read_sensor_events(lookup: Lookup, window: Window) -> Findings:
    """Split a host's change events into what is new and what it was already doing."""
    if lookup.state != OK:
        return Findings(lookup)
    rows = [
        (row, first, last)
        for row in lookup.resources
        if (first := to_ms(row.get("first"))) is not None
        and (last := to_ms(row.get("last"))) is not None
    ]
    heartbeats = [(first, last) for row, first, last in rows if row.get("kind") == HEARTBEAT]
    if not heartbeats:
        return Findings(
            Lookup(
                NOT_FOUND,
                reason="No sensor events for this host. They may have passed the retention period.",
            )
        )

    history_from = min(first for first, _ in heartbeats)
    has_baseline = window.start - history_from >= MIN_BASELINE_MS
    findings = Findings(lookup)
    findings.details["events_go_back_to"] = iso(history_from)
    if max(last for _, last in heartbeats) < window.start:
        findings.notes.append("The sensor sent nothing in this window. The host was probably off.")
    elif history_from > window.start + HOUR_MS:
        findings.notes.append(
            "Events start partway through the window, so earlier changes aren't shown."
        )
    if not has_baseline:
        findings.notes.append(
            "There is less than a day of earlier history to compare with, so routine "
            "activity may be listed as new."
        )
    if len(rows) >= MAX_GROUPS:
        findings.notes.append("The host has more distinct events than one search returns.")

    repeated: dict[str, int] = {}
    for row, first, last in rows:
        kind = str(row.get("kind"))
        times = int(float(row.get("inside") or 0))
        if first < window.start:
            if kind not in _REPORTS:
                repeated[kind] = repeated.get(kind, 0) + 1
            continue
        details = _event_details(row)
        if kind in _REPORTS:
            findings.changes.append(change(_REPORTS[kind], first, **details))
        else:
            findings.changes.append(
                change(kind, first, last, count=times if times > 1 else None, **details)
            )
    if repeated:
        findings.details["also_seen_before_the_window"] = dict(sorted(repeated.items()))
    return findings


def _commands(event: dict[str, Any]) -> list[str]:
    found = [
        (int(match.group(1)), str(value))
        for name, value in event.items()
        if (match := _COMMAND.fullmatch(name)) and value
    ]
    return [value for _, value in sorted(found)]


def read_remote_sessions(lookup: Lookup) -> Findings:
    """Pair the start and end of each remote response session."""
    if lookup.state != OK:
        return Findings(lookup)
    sessions: dict[str, dict[str, Any]] = {}
    for event in lookup.resources:
        is_end = event.get("ExternalApiType") == SESSION_END
        moment = to_ms(event.get("EndTimestamp" if is_end else "StartTimestamp")) or to_ms(
            event.get("@timestamp")
        )
        if moment is None:
            continue
        session = sessions.setdefault(str(event.get("SessionId")), {"user": event.get("UserName")})
        session["end" if is_end else "start"] = moment
        if is_end:
            session["commands"] = _commands(event)

    findings = Findings(lookup)
    for session_id, session in sessions.items():
        commands = session.get("commands") or []
        start, end = session.get("start"), session.get("end")
        entry = change(
            "remote_session",
            session["end"] if start is None else start,
            end,
            user=session["user"],
            session_id=session_id,
            commands=commands[:MAX_COMMANDS],
            more_commands=max(len(commands) - MAX_COMMANDS, 0) or None,
        )
        if start is None:
            entry["note"] = "Started before the window. The time shown is when it ended."
        elif end is None:
            entry["note"] = "No end recorded in the window, so its commands aren't known."
        findings.changes.append(entry)
    if len(lookup.resources) >= MAX_SESSION_EVENTS:
        findings.notes.append("Only the most recent sessions were read.")
    return findings


def read_file_monitoring(lookup: Lookup) -> Findings:
    """List the files FileVantage saw change."""
    if lookup.state != OK:
        return Findings(lookup)
    findings = Findings(lookup)
    for row in lookup.resources:
        first = to_ms(row.get("first"))
        if first is None:
            continue
        # Such as `1:0:FILE:WRITE:\\path`, where the path may hold colons too
        parts = str(row.get("Prevalence.Key") or "").split(":", 4)
        known = len(parts) == 5
        count = to_count(row.get("count"))
        findings.changes.append(
            change(
                "monitored_file_changed",
                first,
                to_ms(row.get("last")),
                action=parts[3].lower() if known else None,
                path=parts[4] if known else row.get("Prevalence.Key"),
                user=row.get("User.Name"),
                policy=row.get("Policy.Name"),
                count=count if count and count > 1 else None,
            )
        )
    if not findings.changes:
        findings.notes.append("A host without a FileVantage policy also shows none.")
    return findings


def to_count(value: Any) -> int | None:
    """A count, which the search returns as text."""
    text = str(value)
    return int(float(text)) if _DIGITS.fullmatch(text) else None


# --- Records ---------------------------------------------------------------------------


def brief_host(lookup: Lookup, device_id: str) -> dict[str, Any]:
    """The host's identity and current state."""
    record = lookup.resources[0] if lookup.resources else {}
    return {"device_id": device_id, **pick(record, HOST_FIELDS)}


def read_host_record(lookup: Lookup, window: Window) -> Findings:
    """When the host enrolled, and which policies were assigned to it in the window."""
    if lookup.state != OK or not lookup.resources:
        return Findings(lookup)
    record = lookup.resources[0]
    findings = Findings(lookup)
    enrolled = to_ms(record.get("first_seen"))
    if enrolled is not None and window.holds(enrolled):
        findings.changes.append(change("host_first_seen", enrolled))

    later: list[str] = []
    by_minute: dict[int, list[tuple[int, dict[str, Any]]]] = {}
    for name, policy in (record.get("device_policies") or {}).items():
        assigned = to_ms(policy.get("assigned_date")) if isinstance(policy, dict) else None
        if assigned is None:
            continue
        if assigned > window.end:
            later.append(name)
        elif window.holds(assigned):
            entry = {"type": name, **pick(policy, ("policy_id", "applied"))}
            by_minute.setdefault(assigned // 60_000, []).append((assigned, entry))
    for group in by_minute.values():
        findings.changes.append(
            change("policy_assigned", min(at for at, _ in group), policies=[p for _, p in group])
        )
    if later:
        findings.notes.append(
            "Only the latest assignment of each policy is recorded. These were assigned "
            f"after the window, so what happened inside it is unknown: {', '.join(sorted(later))}."
        )
    return findings


def read_logins(lookup: Lookup, window: Window) -> Findings:
    """Group the host's recent logins by user."""
    if lookup.state != OK:
        return Findings(lookup)
    record = lookup.resources[0] if lookup.resources else {}
    logins = [
        (moment, str(login.get("user_name") or "unknown"))
        for login in record.get("recent_logins") or []
        if (moment := to_ms(login.get("login_time"))) is not None
    ]
    findings = Findings(lookup)
    by_user: dict[str, list[int]] = {}
    for moment, user in logins:
        if window.holds(moment):
            by_user.setdefault(user, []).append(moment)
    for user, moments in by_user.items():
        count = len(moments) if len(moments) > 1 else None
        findings.changes.append(
            change("login", min(moments), max(moments), user=user, count=count)
        )
    oldest = min((moment for moment, _ in logins), default=None)
    if len(logins) >= LOGIN_CAP and oldest is not None and oldest > window.start:
        findings.notes.append(
            f"Falcon keeps only the last {LOGIN_CAP} logins, so any before {iso(oldest)} "
            "aren't shown."
        )
    return findings


def read_addresses(lookup: Lookup, window: Window) -> Findings:
    """List the network addresses recorded for the host in the window."""
    if lookup.state != OK:
        return Findings(lookup)
    record = lookup.resources[0] if lookup.resources else {}
    findings = Findings(lookup)
    for entry in record.get("history") or []:
        moment = to_ms(entry.get("timestamp"))
        if moment is not None and window.holds(moment):
            findings.changes.append(
                change("network_address", moment, **pick(entry, ("ip_address", "mac_address")))
            )
    return findings


def read_software(lookup: Lookup) -> Findings:
    """List applications first seen on the host in the window."""
    findings = Findings(lookup, total=lookup.total)
    for app in lookup.resources if lookup.state == OK else []:
        moment = to_ms(app.get("first_seen_timestamp"))
        if moment is not None:
            findings.changes.append(
                change("software_first_seen", moment, **pick(app, ("name", "vendor", "version")))
            )
    return findings


def read_detections(ids: Lookup, records: Lookup) -> Findings:
    """List detections on the host. `ids` holds the total; `records` the details."""
    if ids.state != OK or records.state in (UNAVAILABLE, ERROR):
        return Findings(ids if ids.state != OK else records)
    findings = Findings(ids, total=ids.total)
    for alert in records.resources:
        moment = to_ms(alert.get("timestamp") or alert.get("created_timestamp"))
        if moment is not None:
            shown = pick(alert, ("severity_name", "status", "tactic", "technique", "composite_id"))
            name = alert.get("display_name") or alert.get("name")
            findings.changes.append(change("detection", moment, name=name, **shown))
    if (ids.total or 0) > len(findings.changes):
        findings.notes.append("The most severe are listed.")
    return findings


def read_quarantine(ids: Lookup, records: Lookup, window: Window) -> Findings:
    """List files quarantined, or whose quarantine state changed, in the window."""
    if ids.state != OK or records.state in (UNAVAILABLE, ERROR):
        return Findings(ids if ids.state != OK else records)
    findings = Findings(ids, total=ids.total)
    for item in records.resources:
        created, updated = to_ms(item.get("date_created")), to_ms(item.get("date_updated"))
        is_new = window.holds(created)
        moment = created if is_new else updated
        if moment is None:
            continue
        paths = [
            p.get("path") for p in item.get("paths") or [] if isinstance(p, dict) and p.get("path")
        ]
        findings.changes.append(
            change(
                "file_quarantined" if is_new else "quarantine_updated",
                moment,
                paths=paths[:3],
                state=item.get("state"),
                user=item.get("username"),
                sha256=item.get("sha256"),
            )
        )
    if (ids.total or 0) > len(findings.changes):
        findings.notes.append("Only the most recently updated are listed.")
    return findings


def read_vulnerabilities(opened: Lookup, critical: Lookup, closed: Lookup) -> Findings:
    """Count vulnerabilities. One monthly update moves hundreds, so none are listed."""
    for lookup in (opened, critical, closed):
        if lookup.state != OK:
            return Findings(lookup)
    if opened.total is None or critical.total is None or closed.total is None:
        return Findings(Lookup(ERROR, reason="Falcon didn't report how many there are."))
    return Findings(
        opened,
        counted=False,
        details={"opened": opened.total, "opened_critical": critical.total, "closed": closed.total},
    )


# --- The result ------------------------------------------------------------------------


def _keep(entries: list[dict[str, Any]], limit: int) -> list[dict[str, Any]]:
    """The entries to show for one type: notable ones, then the most recent."""
    ranked = sorted(entries, key=lambda e: (_is_notable(e), e["time"]), reverse=True)
    return ranked[:limit]


def build_result(
    host: dict[str, Any], window: Window, sources: dict[str, Findings], limit: int
) -> dict[str, Any]:
    """Merge every source into one timeline, oldest first."""
    by_type: dict[str, list[dict[str, Any]]] = {}
    totals: dict[str, int] = {}
    for findings in sources.values():
        for entry in findings.changes:
            by_type.setdefault(entry["change"], []).append(entry)
        kinds = {entry["change"] for entry in findings.changes}
        if findings.total is not None and len(kinds) == 1:
            totals[kinds.pop()] = findings.total

    timeline = [entry for entries in by_type.values() for entry in _keep(entries, limit)]
    timeline.sort(key=lambda entry: entry["time"])
    counts = {
        name: max(totals.get(name, 0), len(entries)) for name, entries in sorted(by_type.items())
    }
    not_shown = {
        name: count - min(len(by_type[name]), limit)
        for name, count in counts.items()
        if count > min(len(by_type[name]), limit)
    }
    return {
        "gaps": [
            f"{name}: {findings.lookup.reason or findings.lookup.state}"
            for name, findings in sources.items()
            if findings.lookup.state != OK
        ],
        "host": host,
        "window": {"from": iso(window.start), "to": iso(window.end)},
        "counts": counts,
        "not_shown": not_shown,
        "timeline": timeline,
        "sources": {name: findings.describe() for name, findings in sources.items()},
    }
