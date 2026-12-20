"""Tests for combining a tool's own FQL scope with the caller's filter."""

import pytest

from falcon_mcp.common.fql import scope_fql_filter

SCOPE = "entity_type:'unmanaged'"


@pytest.mark.parametrize("empty", [None, ""])
def test_no_filter_sends_the_scope_alone(empty):
    assert scope_fql_filter(SCOPE, empty) == SCOPE


@pytest.mark.parametrize(
    "fql",
    [
        "hostname:'a'",
        "hostname:'a',entity_type:'managed'",
        "(hostname:'a',hostname:'b')+platform_name:'Linux'",
        "hostname:'PC (1)'",
        "hostname:'smile :)'",
        r"name:'O\'Brien (admin'",
        r"path:'C:\\'",
    ],
)
def test_filter_is_grouped_inside_the_scope(fql):
    assert scope_fql_filter(SCOPE, fql) == f"{SCOPE}+({fql})"


@pytest.mark.parametrize(
    "fql",
    [
        "hostname:'a'),entity_type:'managed'+(hostname:'b'",
        "hostname:'a')",
        "(hostname:'a'",
        "hostname:'a",
        r"hostname:'a\'",
    ],
)
def test_filter_that_could_end_the_group_is_rejected(fql):
    with pytest.raises(ValueError, match="Invalid FQL filter"):
        scope_fql_filter(SCOPE, fql)
