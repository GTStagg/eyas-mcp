"""Compliance framework, control and posture tools mixin for the Cloud Security module."""

from typing import Any

from mcp.server import MCPServer
from mcp.server.mcpserver.resources import TextResource
from pydantic import Field

from falcon_mcp.modules.cloud.cloud_base import _CloudBase
from falcon_mcp.resources.cloud import (
    COMPLIANCE_CONTROLS_FQL_DOCUMENTATION,
    COMPLIANCE_FRAMEWORKS_FQL_DOCUMENTATION,
    COMPLIANCE_POSTURE_FQL_DOCUMENTATION,
)


def _score(record: dict[str, Any]) -> int | float | None:
    """Return a posture record's score, or None when nothing was scored."""
    return (record.get("posture") or {}).get("score")


def _summarize_section(section: dict[str, Any], include_requirements: bool) -> dict[str, Any]:
    """Condense one framework section to its score, requirement counts and, on request, scores."""
    requirements = section.get("requirements") or []
    scored: list[dict[str, Any]] = []
    below_100 = 0
    for requirement in requirements:
        score = _score(requirement)
        if score is None:
            continue
        if score < 100:
            below_100 += 1
        scored.append(
            {
                "id": requirement.get("id"),
                "requirement": requirement.get("version"),
                "name": requirement.get("name"),
                "score": score,
            }
        )
    summary: dict[str, Any] = {
        "name": section.get("name"),
        "score": _score(section),
        "requirements_scored": len(scored),
        "requirements_below_100": below_100,
        "requirements_not_scored": len(requirements) - len(scored),
    }
    if include_requirements:
        summary["requirements"] = scored
    return summary


class _CloudComplianceMixin(_CloudBase):
    """Tools for querying cloud compliance frameworks, controls and posture."""

    def register_tools(self, server: MCPServer) -> None:
        super().register_tools(server)
        self._add_tool(server=server, method=self.search_compliance_frameworks, name="search_compliance_frameworks")
        self._add_tool(server=server, method=self.search_compliance_controls, name="search_compliance_controls")
        self._add_tool(server=server, method=self.get_compliance_posture, name="get_compliance_posture")

    def register_resources(self, server: MCPServer) -> None:
        super().register_resources(server)
        self._add_resource(server, TextResource(
            uri="falcon://cloud/compliance-frameworks/fql-guide",
            name="falcon_search_compliance_frameworks_fql_guide",
            description="Contains the guide for the `filter` param of the `falcon_search_compliance_frameworks` tool.",
            text=COMPLIANCE_FRAMEWORKS_FQL_DOCUMENTATION,
        ))
        self._add_resource(server, TextResource(
            uri="falcon://cloud/compliance-controls/fql-guide",
            name="falcon_search_compliance_controls_fql_guide",
            description="Contains the guide for the `filter` param of the `falcon_search_compliance_controls` tool.",
            text=COMPLIANCE_CONTROLS_FQL_DOCUMENTATION,
        ))
        self._add_resource(server, TextResource(
            uri="falcon://cloud/compliance-posture/fql-guide",
            name="falcon_get_compliance_posture_fql_guide",
            description="Contains the guide for the `filter` param of the `falcon_get_compliance_posture` tool.",
            text=COMPLIANCE_POSTURE_FQL_DOCUMENTATION,
        ))

    def search_compliance_frameworks(
        self,
        filter: str | None = Field(
            default=None,
            description="FQL filter expression. See `falcon://cloud/compliance-frameworks/fql-guide` for syntax.",
            examples=["compliance_framework_name:*'*AWS*'", "compliance_framework_authority:'CIS'"],
        ),
        limit: int = Field(
            default=100,
            ge=1,
            le=500,
            description="Maximum number of frameworks to return (default: 100; max: 500).",
        ),
        offset: int | None = Field(
            default=None,
            ge=0,
            description="Starting index of overall result set from which to return frameworks. The `pagination.offset` in a response is where the next page starts.",
        ),
        sort: str | None = Field(
            default=None,
            description=(
                "Sort by compliance_framework_name, compliance_framework_version or "
                "compliance_framework_authority, with a .asc or .desc suffix."
            ),
            examples=["compliance_framework_name.asc"],
        ),
    ) -> list[dict[str, Any]] | dict[str, Any]:
        """List the cloud compliance frameworks and benchmarks Falcon assesses against.

        Use this to find a framework's ID for falcon_get_compliance_posture, for example
        CIS, NIST, PCI DSS, SOC 2, HIPAA or a custom framework. Each version is its own
        framework. Returns the name, version, authority and `uuid` of each. Consult
        falcon://cloud/compliance-frameworks/fql-guide before constructing filter expressions.
        Responses include `pagination.total` (the total number of records matching the filter, or null when the API does not report a count) — use it to answer "how many" questions.
        """
        ids, pagination = self._base_search_with_meta(
            operation="QueryComplianceFrameworks",
            search_params={"filter": filter, "limit": limit, "offset": offset, "sort": sort},
            error_message="Failed to search compliance frameworks",
        )
        if self._is_error(ids):
            return [ids]
        if not ids:
            return self._build_pagination_envelope([], pagination, filter)

        frameworks = self._base_get_by_ids(
            operation="GetComplianceFrameworks", ids=ids, use_params=True
        )
        if self._is_error(frameworks):
            return [frameworks]
        frameworks = self._reorder_by_ids(ids, frameworks, id_field="uuid")
        return self._build_pagination_envelope(frameworks, pagination, filter)

    def search_compliance_controls(
        self,
        filter: str | None = Field(
            default=None,
            description="FQL filter expression. See `falcon://cloud/compliance-controls/fql-guide` for syntax.",
            examples=[
                "compliance_control_benchmark_name:'CIS 5.0.0 AWS Foundations'",
                "compliance_control_name:*'*encrypt*'",
            ],
        ),
        limit: int = Field(
            default=50,
            ge=1,
            le=500,
            description="Maximum number of controls to return (default: 50; max: 500).",
        ),
        offset: int | None = Field(
            default=None,
            ge=0,
            description="Starting index of overall result set from which to return controls. The `pagination.offset` in a response is where the next page starts. When sorted values repeat, pages can overlap and skip controls, so page within one framework sorted by compliance_control_requirement, or raise limit.",
        ),
        sort: str | None = Field(
            default=None,
            description=(
                "Sort by compliance_control_name, compliance_control_section, "
                "compliance_control_requirement, compliance_control_authority, "
                "compliance_control_type, compliance_control_benchmark_name or "
                "compliance_control_benchmark_version, with a .asc or .desc suffix. "
                "Requirement numbers sort as text, so 1.10 comes before 1.2."
            ),
            examples=["compliance_control_requirement.asc"],
        ),
    ) -> list[dict[str, Any]] | dict[str, Any]:
        """Search the controls that make up cloud compliance frameworks.

        Use this to see what a framework requires, or which frameworks cover a topic such
        as encryption or logging. Returns each control's name, section, requirement number,
        authority and framework. For how well the environment meets them, use
        falcon_get_compliance_posture, where a requirement's `id` is the control's `uuid`.
        Consult falcon://cloud/compliance-controls/fql-guide before constructing filter
        expressions.
        Responses include `pagination.total` (the total number of records matching the filter, or null when the API does not report a count) — use it to answer "how many" questions.
        """
        ids, pagination = self._base_search_with_meta(
            operation="QueryComplianceControls",
            search_params={"filter": filter, "limit": limit, "offset": offset, "sort": sort},
            error_message="Failed to search compliance controls",
        )
        if self._is_error(ids):
            return [ids]
        if not ids:
            return self._build_pagination_envelope([], pagination, filter)

        controls = self._base_get_by_ids(
            operation="GetComplianceControls", ids=ids, use_params=True
        )
        if self._is_error(controls):
            return [controls]
        # The details come back in a different order from the IDs.
        controls = self._reorder_by_ids(ids, controls, id_field="uuid")
        return self._build_pagination_envelope(controls, pagination, filter)

    def get_compliance_posture(
        self,
        framework_ids: list[str] = Field(
            min_length=1,
            max_length=20,
            description="Compliance framework IDs to score (max: 20). Use the `uuid` values from falcon_search_compliance_frameworks.",
        ),
        filter: str | None = Field(
            default=None,
            description="FQL filter that limits which cloud resources are scored. See `falcon://cloud/compliance-posture/fql-guide` for syntax.",
            examples=["cloud_provider:'aws'", "account_id:'123456789012'+region:'us-east-1'"],
        ),
        include_requirements: bool = Field(
            default=False,
            description="Also list every scored requirement in each section. Large frameworks have over a thousand requirements, so request one framework at a time.",
        ),
    ) -> list[dict[str, Any]] | dict[str, Any]:
        """Get compliance scores for cloud frameworks, by section and requirement.

        Use this to answer how compliant the cloud environment is with a framework such as
        CIS or PCI DSS, and which sections or requirements score lowest. Scores run from 0
        to 100. A null score means nothing was scored, which is not the same as 0: the
        framework may not apply to the connected accounts, or the filter matched no
        resources. Each section reports how many requirements were scored, how many are
        below 100 and how many had no score. To find the failing resources, use
        falcon_search_iom_findings. Consult falcon://cloud/compliance-posture/fql-guide
        before constructing filter expressions.
        """
        result = self._base_get_by_ids(
            operation="cloud_compliance_framework_posture_summaries",
            ids=list(dict.fromkeys(framework_ids)),
            use_params=True,
            filter=filter,
        )
        if self._is_error(result):
            return [result]

        frameworks = [
            {
                "id": framework.get("id"),
                "name": framework.get("name"),
                "version": framework.get("version"),
                "authority": framework.get("authority"),
                "score": _score(framework),
                "sections": [
                    _summarize_section(section, include_requirements)
                    for section in framework.get("sections") or []
                ],
            }
            for framework in result
        ]
        response: dict[str, Any] = {"results": frameworks}
        if filter is not None:
            response["filter_used"] = filter
        return response
