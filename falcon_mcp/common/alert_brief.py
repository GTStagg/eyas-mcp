"""
Condense an alert, and the lookups made around it, for `falcon_triage_detection`.

Nothing here calls Falcon. An endpoint alert is about 25,000 characters, most of it
repeated process blocks and bookkeeping, so these helpers pick out what an analyst
reads and say what was left out.

Every lookup carries a state, because an empty answer and a failed lookup must never
look alike: "no related alerts" is evidence, "couldn't check" is not.
"""

import json
import re
from collections.abc import Iterable
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any

from falcon_mcp.common.api_scopes import get_required_scopes
from falcon_mcp.common.errors import _has_no_gateway_route
from falcon_mcp.common.truncate import clip_long_strings

OK = "ok"
NOT_FOUND = "not_found"
NOT_APPLICABLE = "not_applicable"
UNAVAILABLE = "unavailable"
ERROR = "error"

# Threat Graph's summary lists at most this many edges of each type.
GRAPH_EDGE_CAP = 10
MAX_LIST_ITEMS = 10
MAX_COMMENTS = 3
# An alert field still longer than this after clipping is named, not shown.
MAX_FIELD_CHARS = 2000

AID_RE = re.compile(r"[0-9a-fA-F]{32}")
SHA256_RE = re.compile(r"[0-9a-fA-F]{64}")
# Loaded modules are named only by hash, which tells a reader nothing.
_HASH_RE = re.compile(r"[0-9a-fA-F]{32,64}")
GUID_RE = re.compile(r"[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}")
PROCESS_ID_RE = re.compile(r"pid:[0-9a-fA-F]{32}:\d{1,20}")
COMPOSITE_ID_RE = re.compile(r"[0-9a-fA-F]{32}:[\w:.\-|/@]{1,480}")
AGGREGATE_ID_RE = re.compile(r"[\w:.\-|/@ ]{1,512}")
# Accounts of one domain, machine or Entra tenant. Built-in accounts such as SYSTEM
# (S-1-5-18) share a SID on every Windows host, so matching on one finds noise.
ACCOUNT_SID_RE = re.compile(r"S-1-(?:5-21|12-1)(?:-\d{1,10}){1,5}")

SUMMARY_FIELDS = (
    "composite_id",
    "name",
    "display_name",
    "description",
    "product",
    "type",
    "severity",
    "severity_name",
    "confidence",
    "priority_value",
    "status",
    "resolution",
    "assigned_to_name",
    "tags",
    "timestamp",
    "created_timestamp",
    "updated_timestamp",
    "objective",
    "tactic",
    "technique",
    "technique_id",
    "pattern_disposition_description",
    "lead_id",
    "linked_case_ids",
    "show_in_ui",
    "falcon_host_link",
)

# Shown in another section of the result.
_SHOWN_ELSEWHERE = frozenset(
    {
        "automated_triage",
        "child_process_ids",
        "cmdline",
        "comment",
        "comments",
        "device",
        "dns_requests",
        "filename",
        "filepath",
        "files_written",
        "global_prevalence",
        "grandparent_details",
        "local_prevalence",
        "logon_domain",
        "md5",
        "mitre_attack",
        "network_accesses",
        "parent_details",
        "process_end_time",
        "process_start_time",
        "sha256",
        "triggering_process_graph_id",
        "user_id",
        "user_name",
        "user_principal",
    }
)

# Internal identifiers and duplicates that don't help a reader.
_BOOKKEEPING = frozenset(
    {
        "agent_id",
        "aggregate_id",
        "cid",
        "cloud_indicator",
        "context_timestamp",
        "control_graph_id",
        "crawled_timestamp",
        "data_domains",
        "detection_id",
        "email_sent",
        "event_correlation_id",
        "id",
        "indicator_id",
        "local_process_id",
        "origin_cid",
        "parent_process_id",
        "pattern_disposition",
        "pattern_disposition_details",
        "pattern_id",
        "poly_id",
        "priority_details",
        "process_id",
        "seconds_to_resolved",
        "seconds_to_triaged",
        "sha1",
        "tactic_id",
        "template_id",
        "template_instance_id",
        "template_interface_id",
        "tree_id",
        "tree_root",
        "vendor_pattern_id",
    }
)

HOST_FIELDS = (
    "device_id",
    "hostname",
    "platform_name",
    "os_product_name",
    "os_version",
    "product_type_desc",
    "status",
    "filesystem_containment_status",
    "criticality",
    "tags",
    "machine_domain",
    "ou",
    "site_name",
    "local_ip",
    "external_ip",
    "agent_version",
    "reduced_functionality_mode",
    "rtr_state",
    "host_hidden_status",
    "first_seen",
    "last_seen",
    "last_reboot",
    "service_provider",
    "system_manufacturer",
)

# Edges that describe the graph itself, or that another section already covers.
_STRUCTURAL_EDGES = frozenset(
    {
        "agentic_root_process",
        "child_process",
        "control_graph",
        "has_attribution",
        "ipv4_close",
        "ipv6_close",
        "parent_process",
        "primary_module",
        "trigger_process",
        "triggered_indicator",
        "user",
        "user_session",
    }
)


@dataclass
class Lookup:
    """The outcome of one read: what came back, or why nothing can be concluded."""

    state: str
    resources: list[Any] = field(default_factory=list)
    reason: str | None = None
    total: int | None = None

    def describe(self) -> dict[str, Any]:
        """The state, with the reason when there is one."""
        return {"lookup": self.state, **({"reason": self.reason} if self.reason else {})}


def skipped(reason: str) -> Lookup:
    """A lookup that doesn't apply to this alert."""
    return Lookup(NOT_APPLICABLE, reason=reason)


def no_value(value: Any, what: str) -> Lookup:
    """Why an identifier can't be looked up: the alert lacks it, or it has an odd shape.

    The second is a gap, not an answer, so the two get different states.
    """
    if value in (None, ""):
        return skipped(f"The alert has no {what}.")
    return Lookup(ERROR, reason=f"The alert's {what} isn't in a form this tool can look up.")


def read_lookup(response: Any, operation: str) -> Lookup:
    """Sort a raw FalconPy response into a Lookup.

    The API's own error text is left out of the reason, because it can hold the
    tenant's CID.
    """
    if not isinstance(response, dict):
        return Lookup(ERROR, reason="Falcon sent an answer that couldn't be read.")
    status = response.get("status_code")
    body = response.get("body") or {}
    resources = body.get("resources") or []
    messages = " ".join(
        str(e.get("message") or "") for e in body.get("errors") or [] if isinstance(e, dict)
    ).lower()

    if status == 403:
        if _has_no_gateway_route(response):
            return Lookup(UNAVAILABLE, reason="Falcon has no route to this API for the tenant.")
        scopes = ", ".join(get_required_scopes(operation))
        return Lookup(
            UNAVAILABLE,
            reason=f"Not permitted. Needs {scopes}." if scopes else "Not permitted.",
        )
    # Unknown hosts are refused with a 400, or with errors under a 200.
    if status == 404 or (not resources and "invalid device id" in messages):
        return Lookup(NOT_FOUND)
    if status == 429:
        return Lookup(ERROR, reason="Falcon rate limited this lookup. Try again shortly.")
    if not isinstance(status, int) or not 200 <= status < 300:
        return Lookup(ERROR, reason=f"Falcon answered HTTP {status}." if status else "No answer.")
    if messages and not resources:
        return Lookup(ERROR, reason="Falcon reported an error for this lookup.")

    total = ((body.get("meta") or {}).get("pagination") or {}).get("total")
    return Lookup(OK, resources=list(resources), total=total if isinstance(total, int) else None)


def pick(record: dict[str, Any], fields: Iterable[str]) -> dict[str, Any]:
    """Copy the named fields that hold a value. False and 0 count as values."""
    return {name: record[name] for name in fields if record.get(name) not in (None, "", [], {})}


def _records(value: Any) -> list[dict[str, Any]]:
    return [item for item in value if isinstance(item, dict)] if isinstance(value, list) else []


def _unique(values: Iterable[Any]) -> list[Any]:
    return list(dict.fromkeys(v for v in values if v))


def _full_match(pattern: re.Pattern[str], value: Any) -> str | None:
    return value if isinstance(value, str) and pattern.fullmatch(value) else None


# --- What the alert identifies -------------------------------------------------------


def named_hosts(alert: dict[str, Any]) -> list[str]:
    """Every host AID the alert names, the one it is about first, in lower case."""
    device = alert.get("device")
    enriched = alert.get("enriched_entities")
    candidates = [
        device.get("device_id") if isinstance(device, dict) else None,
        alert.get("agent_id"),
        *((enriched.get("aids") or []) if isinstance(enriched, dict) else []),
        *(user.get("aid") for user in _records(alert.get("users"))),
    ]
    return _unique(c.lower() for c in candidates if _full_match(AID_RE, c))


def triage_hosts(alert: dict[str, Any]) -> list[str]:
    """`named_hosts`, plus the source endpoint that identity alerts name."""
    endpoint = _full_match(AID_RE, alert.get("source_endpoint_sensor_id"))
    return _unique([*named_hosts(alert), endpoint.lower() if endpoint else None])


def process_id_of(alert: dict[str, Any]) -> str | None:
    """Threat Graph id of the process behind the alert."""
    return _full_match(PROCESS_ID_RE, alert.get("triggering_process_graph_id"))


def sha256_of(alert: dict[str, Any]) -> str | None:
    """SHA256 of the file behind the alert, in lower case."""
    value = _full_match(SHA256_RE, alert.get("sha256"))
    return value.lower() if value else None


def _alert_time(alert: dict[str, Any]) -> datetime | None:
    for name in ("timestamp", "created_timestamp"):
        try:
            moment = datetime.fromisoformat(str(alert.get(name)))
        except ValueError:
            continue
        return moment if moment.tzinfo else moment.replace(tzinfo=timezone.utc)
    return None


def related_window(alert: dict[str, Any], days: int) -> dict[str, str] | None:
    """The span `days` either side of the alert, or None if it has no usable time."""
    moment = _alert_time(alert)
    if moment is None:
        return None
    moment = moment.astimezone(timezone.utc)
    span = timedelta(days=days)
    return {
        "from": (moment - span).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "to": (moment + span).strftime("%Y-%m-%dT%H:%M:%SZ"),
    }


def related_filters(
    alert: dict[str, Any], window: dict[str, str] | None
) -> dict[str, str | Lookup]:
    """One FQL filter per way another alert can relate to this one, or why not.

    Alert text can come from an attacker, so a value goes into a filter only when it
    has exactly the shape of its type. Falcon answers an unknown field with zero
    results rather than an error; every field used here was seen to match live.
    """
    exclude_self = f"composite_id:!'{alert['composite_id']}'"
    filters: dict[str, str | Lookup] = {}

    aggregate = _full_match(AGGREGATE_ID_RE, alert.get("aggregate_id"))
    filters["same_aggregate"] = (
        f"aggregate_id:'{aggregate}'+{exclude_self}"
        if aggregate
        else no_value(alert.get("aggregate_id"), "aggregate ID")
    )

    if window is None:
        no_time = skipped("The alert has no usable timestamp to search around.")
        return {**filters, "same_host": no_time, "same_file": no_time, "same_user": no_time}
    in_window = f"timestamp:>='{window['from']}'+timestamp:<='{window['to']}'+{exclude_self}"

    hosts = triage_hosts(alert)
    if hosts:
        fields = ("device.device_id", "agent_id", "enriched_entities.aids", "users.aid")
        same_host = ",".join(f"{name}:'{hosts[0]}'" for name in fields)
        filters["same_host"] = f"({same_host})+{in_window}"
    else:
        filters["same_host"] = skipped("The alert doesn't name a host with a sensor.")

    sha256 = sha256_of(alert)
    filters["same_file"] = (
        f"sha256:'{sha256}'+{in_window}" if sha256 else no_value(alert.get("sha256"), "SHA256")
    )

    sids = [alert.get("user_id"), alert.get("source_account_object_sid")]
    sid = next((s for s in sids if _full_match(ACCOUNT_SID_RE, s)), None)
    guid = _full_match(GUID_RE, alert.get("source_account_object_guid"))
    clauses = [f"{f}:'{sid}'" for f in ("user_id", "source_account_object_sid", "users.sid") if sid]
    if guid:
        clauses.append(f"source_account_object_guid:'{guid}'")
    filters["same_user"] = (
        f"({','.join(clauses)})+{in_window}"
        if clauses
        else skipped(
            "The alert names no account that identifies one user. Built-in accounts such "
            "as SYSTEM exist on every host."
        )
    )
    return filters


# --- Sections of the result ----------------------------------------------------------


def brief_alert(alert: dict[str, Any], max_text_chars: int) -> dict[str, Any]:
    """The alert's own facts, without the blocks other sections show."""
    result = pick(alert, SUMMARY_FIELDS)

    techniques = _unique(
        " ".join(str(t.get(k)) for k in ("technique_id", "technique") if t.get(k))
        + (f" ({t['tactic']})" if t.get("tactic") else "")
        for t in _records(alert.get("mitre_attack"))
    )
    if len(techniques) > 1:
        result["mitre_attack"] = techniques[:MAX_LIST_ITEMS]
        if len(techniques) > MAX_LIST_ITEMS:
            result["mitre_attack_total"] = len(techniques)

    known = {*SUMMARY_FIELDS, *_SHOWN_ELSEWHERE, *_BOOKKEEPING}
    other: dict[str, Any] = {}
    shortened: dict[str, str] = {}
    omitted: list[str] = []
    for name in sorted(pick(alert, alert)):
        if name in known:
            continue
        value = alert[name]
        if isinstance(value, list) and len(value) > MAX_LIST_ITEMS:
            shortened[name] = f"first {MAX_LIST_ITEMS} of {len(value)}"
            value = value[:MAX_LIST_ITEMS]
        # Measured as it will be shown. Stored whole, because the finished result is
        # clipped once at the end and clipping twice would miscount what was cut.
        shown = clip_long_strings(value, max_text_chars)
        if not isinstance(value, str) and len(json.dumps(shown, default=str)) > MAX_FIELD_CHARS:
            shortened.pop(name, None)
            omitted.append(name)
            continue
        other[name] = value
    if other:
        result["other_fields"] = other
    if shortened:
        result["shortened_fields"] = shortened
    if omitted:
        result["omitted_fields"] = omitted
    return result


def brief_comments(alert: dict[str, Any]) -> dict[str, Any] | None:
    """The newest comments and how many there are."""
    comments = _records(alert.get("comments"))
    if not comments:
        return None
    newest = sorted(comments, key=lambda c: str(c.get("timestamp") or ""), reverse=True)
    return {
        "total": len(comments),
        "newest": [pick(c, ("timestamp", "falcon_user_id", "value")) for c in newest[:MAX_COMMENTS]],
    }


def brief_user(alert: dict[str, Any]) -> dict[str, Any]:
    """The account behind the alert. Identity alerts name it in source_account_*."""
    return pick(
        alert,
        (
            "user_name",
            "user_id",
            "user_principal",
            "logon_domain",
            "source_account_name",
            "source_account_domain",
            "source_account_upn",
            "source_account_object_sid",
        ),
    )


def brief_host(alert: dict[str, Any], details: Lookup, online: Lookup) -> dict[str, Any]:
    """The host as it is now, or as the alert recorded it if that can't be read."""
    result = details.describe()
    record = next(iter(_records(details.resources)), None)
    if record:
        result.update(pick(record, HOST_FIELDS))
    elif details.state == OK:
        result["lookup"] = NOT_FOUND
    if result["lookup"] == NOT_FOUND:
        result["reason"] = (
            "Falcon has no host record for this ID. The host may have been removed, or the "
            "ID may belong to something other than a sensor."
        )

    device = alert.get("device")
    if not record and isinstance(device, dict):
        snapshot = pick(device, HOST_FIELDS)
        # The snapshot's containment status is from the time of the alert.
        snapshot.pop("status", None)
        if snapshot:
            result["as_recorded_in_alert"] = snapshot

    state = next(iter(_records(online.resources)), {}).get("state")
    if result["lookup"] == NOT_FOUND:
        pass  # Falcon calls an ID it doesn't know "offline", which would mislead here
    elif state:
        result["online_state"] = state
    elif online.state in (UNAVAILABLE, ERROR):
        result["online_state_lookup"] = online.describe()

    others = triage_hosts(alert)[1:]
    if others:
        result["other_hosts_in_alert"] = others[:MAX_LIST_ITEMS]
        result["other_hosts_total"] = len(others)
    return result


def brief_file(alert: dict[str, Any], count: Lookup) -> dict[str, Any]:
    """How common the file behind the alert is."""
    result = {
        **count.describe(),
        **pick(alert, ("filename", "sha256", "md5", "global_prevalence", "local_prevalence")),
    }
    if count.state == NOT_FOUND:
        result["reason"] = "Falcon has no record of any host in this tenant running this file."
    record = next(iter(_records(count.resources)), None)
    if record and record.get("device_count") is not None:
        result["hosts_that_ran_it"] = record["device_count"]
        if record.get("limit_exceeded"):
            result["hosts_that_ran_it_is_minimum"] = True
    elif count.state == OK:
        result.update({"lookup": ERROR, "reason": "Falcon returned no count."})
    return result


def _alert_process(block: Any) -> dict[str, Any] | None:
    if not isinstance(block, dict):
        return None
    result = pick(block, ("filename", "filepath", "cmdline", "sha256", "user_name", "timestamp"))
    graph_id = block.get("process_graph_id")
    return {**result, **({"process_graph_id": graph_id} if graph_id else {})} or None


def _graph_process(vertex: dict[str, Any]) -> dict[str, Any]:
    properties = vertex.get("properties") or {}
    named = {
        "process_graph_id": vertex.get("id"),
        "image": properties.get("ImageFileName"),
        "cmdline": properties.get("CommandLine"),
        "sha256": properties.get("SHA256HashData"),
        "started": properties.get("ProcessStartTime_formatted"),
        "ended": properties.get("ProcessEndTime_formatted"),
    }
    return pick(named, named)


def _activity_label(edge_type: str, edge: dict[str, Any]) -> str | None:
    """A readable name for one thing the process touched, if the edge gives one."""
    properties = edge.get("properties") or {}
    label: Any = None
    if edge_type == "dns":
        label = properties.get("DomainName")
    elif edge_type in ("ipv4", "ipv6"):
        address = properties.get("RemoteAddressIP4") or properties.get("RemoteAddressIP6")
        port = properties.get("RemotePort")
        label = f"{address} port {port}" if address and port else address
    elif edge_type.startswith("asep_"):
        parts = [properties.get("RegObjectName"), properties.get("RegValueName")]
        label = "\\".join(str(p) for p in parts if p)
    else:
        label = properties.get("TargetFileName")
    label = str(label or edge.get("object_id") or "")
    return None if _HASH_RE.fullmatch(label) else label or None


def _activity(vertex: dict[str, Any]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for edge_type, edges in sorted((vertex.get("edges") or {}).items()):
        items = _records(edges)
        if edge_type in _STRUCTURAL_EDGES or not items:
            continue
        entry: dict[str, Any] = {"count": len(items)}
        if len(items) >= GRAPH_EDGE_CAP:
            entry["count_is_minimum"] = True
        labels = _unique(_activity_label(edge_type, item) for item in items)
        if labels:
            entry["seen"] = labels[:MAX_LIST_ITEMS]
        result[edge_type] = entry
    return result


def child_process_ids(alert: dict[str, Any], graph: Lookup) -> tuple[list[str], bool]:
    """Child process ids from Threat Graph and the alert, and whether there may be more."""
    vertex = next(iter(_records(graph.resources)), {})
    edges = _records((vertex.get("edges") or {}).get("child_process"))
    recorded = alert.get("child_process_ids")
    candidates = [e.get("id") for e in edges] + (recorded if isinstance(recorded, list) else [])
    ids = _unique(c for c in candidates if _full_match(PROCESS_ID_RE, c))
    return ids, len(edges) >= GRAPH_EDGE_CAP


def brief_process(alert: dict[str, Any], graph: Lookup, children: Lookup) -> dict[str, Any]:
    """The process behind the alert, its ancestors, its children and what it did."""
    result = graph.describe()
    if graph.state == NOT_FOUND:
        result["reason"] = "Threat Graph no longer holds this process, or never did."

    own = pick(alert, ("filename", "filepath", "cmdline", "sha256", "user_name"))
    own.update(pick(alert, ("process_start_time", "process_end_time")))
    if alert.get("triggering_process_graph_id"):
        own["process_graph_id"] = alert["triggering_process_graph_id"]
    lineage = {
        "process": own or None,
        "parent": _alert_process(alert.get("parent_details")),
        "grandparent": _alert_process(alert.get("grandparent_details")),
    }
    result.update({name: block for name, block in lineage.items() if block})

    recorded = {
        name: _records(alert.get(name))[:MAX_LIST_ITEMS]
        for name in ("files_written", "dns_requests", "network_accesses")
        if _records(alert.get(name))
    }
    if recorded:
        result["recorded_in_alert"] = recorded

    ids, more = child_process_ids(alert, graph)
    if graph.state == OK or ids:
        # Nothing to look up means Threat Graph answered and there are no children.
        section: dict[str, Any] = children.describe() if ids else {"lookup": OK}
        section["count"] = len(ids)
        if more or graph.state != OK:
            section["count_is_minimum"] = True
        by_id = {v.get("id"): v for v in _records(children.resources)}
        section["shown"] = [
            _graph_process(by_id[i]) if i in by_id else {"process_graph_id": i}
            for i in ids[:MAX_LIST_ITEMS]
        ]
        result["children"] = section

    vertex = next(iter(_records(graph.resources)), None)
    if vertex:
        result["activity"] = _activity(vertex)
    return result


def merge_ids(found: dict[str, Lookup], limit: int) -> dict[str, list[str]]:
    """Pick up to `limit` alert ids, taking turns between groups so none crowds out others.

    Returns each id with the groups whose results held it.
    """
    lists = {
        name: [i for i in lookup.resources if isinstance(i, str)] for name, lookup in found.items()
    }
    chosen: dict[str, list[str]] = {}
    for position in range(max((len(ids) for ids in lists.values()), default=0)):
        for ids in lists.values():
            if position < len(ids) and len(chosen) < limit:
                chosen.setdefault(ids[position], [])
    for name, ids in lists.items():
        for alert_id in ids:
            if alert_id in chosen:
                chosen[alert_id].append(name)
    return chosen


def brief_related(
    filters: dict[str, str | Lookup],
    found: dict[str, Lookup],
    window: dict[str, str] | None,
    chosen: dict[str, list[str]],
    records: Lookup,
) -> dict[str, Any]:
    """Counts per kind of relation, and one short row for each alert chosen."""
    groups: dict[str, Any] = {}
    for name, entry in filters.items():
        if isinstance(entry, Lookup):
            groups[name] = entry.describe()
            continue
        groups[name] = found[name].describe()
        if found[name].state == OK:
            groups[name]["total"] = found[name].total
        groups[name]["filter"] = entry

    by_id = {r.get("composite_id"): r for r in _records(records.resources)}
    rows = []
    for alert_id, found_by in chosen.items():
        record = by_id.get(alert_id, {})
        row = pick(
            record,
            (
                "name",
                "severity_name",
                "status",
                "resolution",
                "timestamp",
                "product",
                "technique",
                "filename",
                "user_name",
                "source_account_name",
            ),
        )
        device = record.get("device")
        hostname = device.get("hostname") if isinstance(device, dict) else None
        if not hostname and isinstance(record.get("host_names"), list):
            hostname = ", ".join(str(h) for h in record["host_names"][:3])
        if hostname:
            row["hostname"] = hostname
        rows.append({"composite_id": alert_id, "found_by": found_by, **row})

    result: dict[str, Any] = {"window": window, "groups": groups, "alerts": rows}
    if rows and records.state != OK:
        result["alert_details_lookup"] = records.describe()
    return result


def list_gaps(result: dict[str, Any]) -> list[str]:
    """Every lookup in the result that failed, so its absence isn't read as a finding."""
    gaps: list[str] = []

    def walk(value: Any, path: str) -> None:
        if not isinstance(value, dict):
            return
        if value.get("lookup") in (UNAVAILABLE, ERROR):
            gaps.append(f"{path}: {value.get('reason') or value['lookup']}")
        for key, item in value.items():
            walk(item, f"{path}.{key}" if path else key)

    for section in ("host", "file", "process", "related"):
        walk(result.get(section), section)
    return gaps
