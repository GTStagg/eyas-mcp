"""Live checks for falcon_check_access. Assert shapes only: never tenant values."""

import asyncio

import pytest

from falcon_mcp import registry
from falcon_mcp.access import SCOPE_PROBES, check_scopes, describe_connection


@pytest.mark.integration
def test_connection_names_the_tenant_without_exposing_it(falcon_client):
    result = asyncio.run(describe_connection(falcon_client))
    assert result["connected"] is True
    assert result["region"]
    cid = result["tenant"]["cid"]
    assert cid is None or (cid.startswith("****") and len(cid) == 8)


@pytest.mark.integration
def test_every_probe_settles_its_scope(falcon_client):
    """An unknown outcome means the probe itself is wrong, such as a bad parameter."""
    registry.discover_modules()
    result = asyncio.run(check_scopes(falcon_client, set(registry.AVAILABLE_MODULES)))
    assert result["unknown"] == []
    assert len(result["working"]) + len(result["denied"]) == len(SCOPE_PROBES)
