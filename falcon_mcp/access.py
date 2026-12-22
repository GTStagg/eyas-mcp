"""
Report which tenant the server is connected to and which API scopes work.

Falcon doesn't tell an API client its own scopes: neither the token nor the login
response lists them. The only way to find out is to try a call, so SCOPE_PROBES holds
one small read for each read scope the modules use. Write scopes can't be checked this
way without changing something, so they never are.
"""

import asyncio
from typing import Any, NamedTuple

import anyio

from falcon_mcp.client import FalconClient, _mask_cid
from falcon_mcp.common.errors import _has_no_gateway_route
from falcon_mcp.common.logging import get_logger

logger = get_logger(__name__)

# How many probes run at once. A full check is about 55 calls.
PROBE_CONCURRENCY = 8

_ONE: dict[str, Any] = {"limit": 1}


class ScopeProbe(NamedTuple):
    """One small read that succeeds only when the API client has `scope`."""

    scope: str
    modules: tuple[str, ...]
    operation: str
    parameters: dict[str, Any] = _ONE
    override: str | None = None


# Every operation here must be a plain read; tests/test_access.py enforces it, and also
# that each scope's modules match the code.
SCOPE_PROBES: tuple[ScopeProbe, ...] = (
    ScopeProbe(
        "AIDR:read", ("guardian",), "aidr_events_query", override="GET,/aidr/queries/agents/v1"
    ),
    ScopeProbe("Actors (Falcon Intelligence):read", ("intel",), "QueryIntelActorEntities"),
    ScopeProbe("Alerts:read", ("detections", "hosts", "idp"), "GetQueriesAlertsV2"),
    ScopeProbe("Assets:read", ("discover", "hosts"), "query_hosts"),
    ScopeProbe("CAO Hunting:read", ("hunting",), "SearchHuntingGuides"),
    ScopeProbe("Case Templates:read", ("cases",), "queries_templates_get_v1"),
    ScopeProbe("Cases:read", ("cases",), "queries_cases_get_v1"),
    ScopeProbe(
        "Charlotte AI Agent Definition:read",
        ("agentworks",),
        "QueryAgentsV2",
        override="GET,/agentic-studio/queries/agents/v2",
    ),
    ScopeProbe("Cloud Groups V2:read", ("cloud",), "ListCloudGroupsExternal"),
    ScopeProbe("Cloud Security API Assets:read", ("cloud",), "cloud_security_assets_queries"),
    ScopeProbe("Cloud Security API Detections:read", ("cloud",), "cspm_evaluations_iom_queries"),
    ScopeProbe("Cloud Security API Risks:read", ("cloud",), "combined_cloud_risks"),
    ScopeProbe("Cloud Security Policies:read", ("cloud",), "QueryComplianceFrameworks"),
    ScopeProbe("Content Update Policies:read", ("policies",), "queryContentUpdatePolicies"),
    ScopeProbe("Correlation Rules:read", ("correlationrules",), "combined_rules_get_v2"),
    ScopeProbe("Custom IOA Rules:read", ("customioa",), "query_platformsMixin0"),
    ScopeProbe("Data Protection:read", ("datasecurity",), "queries_classification_get_v2"),
    ScopeProbe("Device Control Policies:read", ("policies",), "queryDeviceControlPolicies"),
    ScopeProbe("Falcon Complete Dashboards:read", ("falconcomplete",), "QueryAlertIdsByFilter"),
    ScopeProbe("Falcon Container Image:read", ("cloud", "serverless"), "ReadContainerCount", {}),
    ScopeProbe("Firewall Management:read", ("firewall", "policies"), "query_rule_groups"),
    ScopeProbe("Host Groups:read", ("hostgroups",), "queryHostGroups"),
    ScopeProbe("Hosts:read", ("detections", "hostgroups", "hosts", "idp", "rtr"), "QueryDevicesByFilter"),
    ScopeProbe("IOA Exclusions:read", ("exclusions",), "ss_ioa_exclusions_search_v2"),
    ScopeProbe("IOC Management:read", ("detections", "ioc"), "indicator_search_v1"),
    ScopeProbe("Identity Protection Entities:read", ("idp",), "QuerySensorsByFilter"),
    ScopeProbe("Identity Protection Policy Rules:read", ("idp",), "get_policy_rules_query", {}),
    ScopeProbe("Indicators (Falcon Intelligence):read", ("intel",), "QueryIntelIndicatorEntities"),
    ScopeProbe("Machine Learning Exclusions:read", ("exclusions",), "exclusions_search_v2"),
    ScopeProbe("MalQuery:read", ("malquery",), "GetMalQueryQuotasV1", {}),
    ScopeProbe("Malware Families (Falcon Intelligence):read", ("intel",), "QueryMalwareEntities"),
    ScopeProbe("Message Center:read", ("falconcomplete",), "QueryCasesIdsByFilter"),
    ScopeProbe(
        "Monitoring rules (Falcon Intelligence Recon):read", ("recon",), "QueryRulesV1"
    ),
    ScopeProbe("NGSIEM:read", ("hosts", "ngsiem"), "ExternalListDataConnections"),
    ScopeProbe(
        "Network Containment Allowlist:read", ("hosts",), "QueryContainmentAllowlistRules", {}
    ),
    ScopeProbe("On-demand scans (ODS):read", ("ods",), "query_scans"),
    ScopeProbe("Prevention Policies:read", ("policies",), "queryPreventionPolicies"),
    ScopeProbe("Quarantined Files:read", ("hosts", "quarantine"), "QueryQuarantineFiles"),
    ScopeProbe("Real time response:read", ("rtr",), "RTR_ListAllSessions"),
    ScopeProbe("Reports (Falcon Intelligence):read", ("intel",), "QueryIntelReportEntities"),
    ScopeProbe("Response Policies:read", ("policies",), "queryRTResponsePolicies"),
    ScopeProbe(
        "Rules (Falcon Intelligence):read",
        ("intel",),
        "QueryIntelRuleIds",
        {"type": "yara-master", "limit": 1},
    ),
    ScopeProbe("SaaS Security:read", ("shield",), "GetSupportedSaasV3", {}),
    ScopeProbe("Sandbox (Falcon Intelligence):read", ("sandbox",), "QueryReports"),
    ScopeProbe("Scheduled Reports:read", ("scheduledreports",), "scheduled_reports_query"),
    ScopeProbe("Secure Access:read", ("browser",), "GetTenantSettings", {}),
    ScopeProbe("Sensor Update Policies:read", ("policies",), "querySensorUpdatePolicies"),
    ScopeProbe("Sensor Usage:read", ("sensorusage",), "GetSensorUsageWeekly", {}),
    ScopeProbe(
        "Sensor Visibility Exclusions:read", ("exclusions",), "querySensorVisibilityExclusionsV1"
    ),
    ScopeProbe("Threatgraph:read", ("detections", "threatgraph"), "queries_edgetypes_get", {}),
    ScopeProbe("User Management:read", ("users",), "queriesRolesV1", {}),
    ScopeProbe("Vulnerabilities (Falcon Intelligence):read", ("intel",), "QueryVulnerabilities"),
    ScopeProbe("Vulnerabilities:read", ("hosts", "spotlight"), "combinedQueryInstalledPatches"),
    ScopeProbe("Workflows:read", ("fusion",), "WorkflowDefinitionsCombined"),
    ScopeProbe(
        "Zero Trust Assessment:read",
        ("zerotrustassessment",),
        "getAssessmentsByScoreV1",
        {"filter": "score:>0", "limit": 1},
    ),
    ScopeProbe("real-time-response-audit:read", ("rtr",), "RTRAuditSessions"),
)

_SHARED_GRAPHQL = "Shares one endpoint with other Identity Protection scopes, so a call can't tell them apart."

# Read scopes with no safe or conclusive probe: scope -> (modules, why).
UNCHECKED_READ_SCOPES: dict[str, tuple[tuple[str, ...], str]] = {
    "Audit:read": (("audit",), "Checking it would start an audit log query job."),
    "Identity Protection Assessment:read": (("idp",), _SHARED_GRAPHQL),
    "Identity Protection Detections:read": (("idp",), _SHARED_GRAPHQL),
    "Identity Protection Timeline:read": (("idp",), _SHARED_GRAPHQL),
}


async def _login(client: FalconClient) -> dict[str, Any]:
    """Log in once without touching the shared token, as falcon_check_connectivity does."""
    try:
        response: dict[str, Any] = await anyio.to_thread.run_sync(
            lambda: client.client._login_handler(stateful=False)
        )
        return response
    except Exception:
        logger.warning("Connectivity probe failed", exc_info=True)
        return {}


async def _command(client: FalconClient, operation: str, **kwargs: Any) -> dict[str, Any]:
    """Run one read, turning an exception into a response without a status code."""
    try:
        return await client.command_async(operation, **kwargs)
    except Exception:
        logger.warning("Access check call failed: %s", operation, exc_info=True)
        return {}


def _region(response: dict[str, Any]) -> str | None:
    for name, value in (response.get("headers") or {}).items():
        if str(name).lower() == "x-cs-region":
            return str(value)
    return None


def _first_resource(response: dict[str, Any]) -> Any:
    if response.get("status_code") != 200:
        return None
    resources = (response.get("body") or {}).get("resources") or []
    return resources[0] if resources else None


async def _tenant(client: FalconClient) -> dict[str, Any]:
    """Identify the tenant by the end of its CID, or say why that isn't possible."""
    # The sensor installer's customer ID is the CID, a dash and a checksum.
    ccid = _first_resource(await _command(client, "GetSensorInstallersCCIDByQuery"))
    if isinstance(ccid, str) and ccid:
        return {"cid": _mask_cid(ccid.split("-")[0].lower()), "source": "sensor installer ID"}

    host = _first_resource(
        await _command(
            client, "CombinedDevicesByFilter", parameters={"limit": 1, "fields": "cid"}
        )
    )
    if isinstance(host, dict) and host.get("cid"):
        return {
            "cid": _mask_cid(str(host["cid"])),
            "source": "host record",
            "note": (
                "Read from one host. In a Flight Control parent tenant, the host may "
                "belong to a child."
            ),
        }
    return {
        "cid": None,
        "note": (
            "Couldn't identify the tenant. The API client needs Sensor Download:read, or "
            "Hosts:read in a tenant that has hosts."
        ),
    }


async def describe_connection(client: FalconClient) -> dict[str, Any]:
    """Describe the API client, its region and its tenant. IDs are shortened."""
    login = await _login(client)
    connected = login.get("status_code") == 201
    result: dict[str, Any] = {
        "connected": connected,
        "api_url": client.client.base_url,
        "region": _region(login),
        "api_client_id_ends_with": (client.client_id or "")[-6:],
        "flight_control_child": bool(client.member_cid),
    }
    if connected:
        result["tenant"] = await _tenant(client)
    return result


async def check_scopes(client: FalconClient, modules: set[str]) -> dict[str, Any]:
    """Try one small read per read scope that `modules` use and sort the outcomes.

    Only a success or a 403 settles anything. Any other status, such as a rate limit or
    a server error, says nothing about the scope and is reported as unknown.
    """
    probes = [p for p in SCOPE_PROBES if modules.intersection(p.modules)]
    limiter = asyncio.Semaphore(PROBE_CONCURRENCY)
    rate_limited = False

    async def run(probe: ScopeProbe) -> dict[str, Any] | None:
        nonlocal rate_limited
        async with limiter:
            if rate_limited:
                return None
            kwargs: dict[str, Any] = {"parameters": dict(probe.parameters)}
            if probe.override:
                kwargs["override"] = probe.override
            response = await _command(client, probe.operation, **kwargs)
            if response.get("status_code") == 429:
                rate_limited = True
            return response

    responses = await asyncio.gather(*(run(probe) for probe in probes))

    working: list[str] = []
    denied: list[dict[str, Any]] = []
    unknown: list[dict[str, Any]] = []
    for probe, response in zip(probes, responses, strict=True):
        affected = sorted(modules.intersection(probe.modules))
        status = response.get("status_code") if response is not None else None
        if response is None:
            unknown.append(
                {"scope": probe.scope, "modules": affected, "reason": "Skipped: rate limited"}
            )
        elif status == 403:
            reason = (
                "Falcon has no route to this API for the tenant. The product may not be "
                "enabled, or a new scope hasn't taken effect yet."
                if _has_no_gateway_route(response)
                else "Scope not granted, or the product isn't enabled."
            )
            denied.append({"scope": probe.scope, "modules": affected, "reason": reason})
        elif isinstance(status, int) and 200 <= status < 300:
            working.append(probe.scope)
        else:
            unknown.append(
                {
                    "scope": probe.scope,
                    "modules": affected,
                    "reason": f"Falcon answered HTTP {status}" if status else "No answer",
                }
            )

    not_checked = [
        {"scope": scope, "modules": sorted(modules.intersection(owners)), "reason": reason}
        for scope, (owners, reason) in UNCHECKED_READ_SCOPES.items()
        if modules.intersection(owners)
    ]
    return {
        "working": working,
        "denied": denied,
        "unknown": unknown,
        "not_checked": not_checked,
        "note": (
            "Read scopes only. Write scopes can't be checked without changing something, "
            "so a write tool can still be refused."
        ),
    }
