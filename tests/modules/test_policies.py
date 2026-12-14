"""
Tests for the Policies module.
"""

from mcp.types import ToolAnnotations

from falcon_mcp.modules.base import READ_ONLY_ANNOTATIONS
from falcon_mcp.modules.policies import PoliciesModule
from tests.modules.utils.test_modules import TestModules

MUTATING_ANNOTATIONS = ToolAnnotations(
    read_only_hint=False,
    destructive_hint=False,
    idempotent_hint=False,
    open_world_hint=True,
)

DESTRUCTIVE_ANNOTATIONS = ToolAnnotations(
    read_only_hint=False,
    destructive_hint=True,
    idempotent_hint=True,
    open_world_hint=True,
)

DESTRUCTIVE_MUTATING_ANNOTATIONS = ToolAnnotations(
    read_only_hint=False,
    destructive_hint=True,
    idempotent_hint=False,
    open_world_hint=True,
)

# Maps policy_type -> (combined_op, query_op, get_op, members_op).
EXPECTED_OPS = {
    "prevention": (
        "queryCombinedPreventionPolicies",
        "queryPreventionPolicies",
        "getPreventionPolicies",
        "queryCombinedPreventionPolicyMembers",
    ),
    "sensor_update": (
        "queryCombinedSensorUpdatePoliciesV2",
        "querySensorUpdatePolicies",
        "getSensorUpdatePoliciesV2",
        "queryCombinedSensorUpdatePolicyMembers",
    ),
    "firewall": (
        "queryCombinedFirewallPolicies",
        "queryFirewallPolicies",
        "getFirewallPolicies",
        "queryCombinedFirewallPolicyMembers",
    ),
    "device_control": (
        "queryCombinedDeviceControlPolicies",
        "queryDeviceControlPolicies",
        "getDeviceControlPoliciesV2",
        "queryCombinedDeviceControlPolicyMembers",
    ),
    "response": (
        "queryCombinedRTResponsePolicies",
        "queryRTResponsePolicies",
        "getRTResponsePolicies",
        "queryCombinedRTResponsePolicyMembers",
    ),
    "content_update": (
        "queryCombinedContentUpdatePolicies",
        "queryContentUpdatePolicies",
        "getContentUpdatePolicies",
        "queryCombinedContentUpdatePolicyMembers",
    ),
}


class TestPoliciesModule(TestModules):
    """Test cases for the Policies module."""

    def setUp(self):
        """Set up test fixtures."""
        self.setup_module(PoliciesModule)

    # ---- Registration ----------------------------------------------------------

    def test_register_tools(self):
        """Test registering tools with the server."""
        expected_tools = [
            "falcon_search_policies",
            "falcon_get_policies",
            "falcon_search_policy_members",
            "falcon_get_prevention_posture",
            "falcon_create_policy",
            "falcon_update_policy",
            "falcon_delete_policies",
            "falcon_perform_policy_action",
            "falcon_set_policy_precedence",
        ]
        self.assert_tools_registered(expected_tools)

    def test_register_resources(self):
        """Test registering resources with the server."""
        expected_resources = [
            "falcon_search_policies_fql_guide",
        ]
        self.assert_resources_registered(expected_resources)

    def test_search_tool_is_read_only(self):
        """search_policies must carry read-only annotations."""
        self.module.register_tools(self.mock_server)
        self.assert_tool_annotations("falcon_search_policies", READ_ONLY_ANNOTATIONS)

    def test_tool_annotations(self):
        """Read and mutating tools must carry the correct annotations."""
        self.module.register_tools(self.mock_server)
        self.assert_tool_annotations("falcon_search_policies", READ_ONLY_ANNOTATIONS)
        self.assert_tool_annotations("falcon_get_policies", READ_ONLY_ANNOTATIONS)
        self.assert_tool_annotations(
            "falcon_search_policy_members", READ_ONLY_ANNOTATIONS
        )
        self.assert_tool_annotations("falcon_create_policy", MUTATING_ANNOTATIONS)
        self.assert_tool_annotations(
            "falcon_update_policy", DESTRUCTIVE_MUTATING_ANNOTATIONS
        )
        self.assert_tool_annotations(
            "falcon_delete_policies", DESTRUCTIVE_ANNOTATIONS
        )
        self.assert_tool_annotations(
            "falcon_perform_policy_action", DESTRUCTIVE_MUTATING_ANNOTATIONS
        )
        self.assert_tool_annotations(
            "falcon_set_policy_precedence", DESTRUCTIVE_MUTATING_ANNOTATIONS
        )

    # ---- Search ----------------------------------------------------------------

    def _combined_response(self):
        return {
            "status_code": 200,
            "body": {
                "meta": {"pagination": {"offset": 0, "limit": 50, "total": 2}},
                "resources": [
                    {"id": "pol-1", "name": "a", "platform_name": "Windows"},
                    {"id": "pol-2", "name": "b", "platform_name": "Windows"},
                ]
            },
        }

    def _query_then_get_responses(self):
        query_response = {
            "status_code": 200,
            "body": {
                "resources": ["pol-1", "pol-2"],
                "meta": {"pagination": {"offset": 0, "limit": 50, "total": 2}},
            },
        }
        get_response = {
            "status_code": 200,
            "body": {
                "resources": [
                    {"id": "pol-1", "name": "a", "usb_settings": {}},
                    {"id": "pol-2", "name": "b", "usb_settings": {}},
                ]
            },
        }
        return query_response, get_response

    def test_search_dispatches_to_correct_op_per_type(self):
        """Combined types do one call; device_control does query then getV2."""
        for policy_type, ops in EXPECTED_OPS.items():
            with self.subTest(policy_type=policy_type):
                self.mock_client.command.reset_mock()

                if policy_type == "device_control":
                    self.mock_client.command.side_effect = (
                        self._query_then_get_responses()
                    )
                else:
                    self.mock_client.command.return_value = self._combined_response()
                    self.mock_client.command.side_effect = None

                result = self.module.search_policies(
                    policy_type=policy_type,
                    filter="enabled:true",
                    limit=50,
                    offset=0,
                    sort=None,
                )

                calls = self.mock_client.command.call_args_list
                if policy_type == "device_control":
                    # Two-step: query op then get op (get uses params).
                    self.assertEqual(self.mock_client.command.call_count, 2)
                    self.assertEqual(calls[0][0][0], ops[1])  # query op
                    self.assertEqual(calls[1][0][0], ops[2])  # get op
                    self.assertIn("parameters", calls[1][1])
                    self.assertNotIn("body", calls[1][1])
                else:
                    # Single combined call.
                    self.assertEqual(self.mock_client.command.call_count, 1)
                    self.assertEqual(calls[0][0][0], ops[0])  # combined op

                self.assertIn("results", result)
                self.assertEqual(len(result["results"]), 2)
                self.assertEqual(result["results"][0]["id"], "pol-1")

    def test_search_device_control_reorders_to_match_sorted_ids(self):
        """When getDeviceControlPoliciesV2 returns policies out of order, the
        result is reordered to match the sorted ID order from the query step."""
        query_response = {
            "status_code": 200,
            "body": {"resources": ["pol-2", "pol-1"]},
        }
        get_response = {
            "status_code": 200,
            "body": {
                "resources": [
                    {"id": "pol-1", "name": "a", "usb_settings": {}},
                    {"id": "pol-2", "name": "b", "usb_settings": {}},
                ]
            },
        }
        self.mock_client.command.side_effect = [query_response, get_response]

        result = self.module.search_policies(
            policy_type="device_control",
            filter=None,
            limit=50,
            offset=0,
            sort="name.asc",
        )

        self.assertEqual(len(result["results"]), 2)
        self.assertEqual(result["results"][0]["id"], "pol-2")
        self.assertEqual(result["results"][1]["id"], "pol-1")

    def test_search_invalid_type(self):
        """An invalid policy_type returns an error and makes no API call."""
        result = self.module.search_policies(
            policy_type="bogus",
            filter=None,
            limit=10,
            offset=0,
            sort=None,
        )
        self.assertIsInstance(result, list)
        self.assertIn("error", result[0])
        self.assertEqual(self.mock_client.command.call_count, 0)

    def test_search_platform_name_sort_rejected(self):
        """Sorting by platform_name returns an error before any API call."""
        result = self.module.search_policies(
            policy_type="prevention",
            filter=None,
            limit=10,
            offset=0,
            sort="platform_name.asc",
        )
        self.assertIsInstance(result, list)
        self.assertIn("error", result[0])
        self.assertEqual(self.mock_client.command.call_count, 0)

    def test_search_unknown_sort_rejected(self):
        """An unknown sort field returns an error before any API call."""
        result = self.module.search_policies(
            policy_type="prevention",
            filter=None,
            limit=10,
            offset=0,
            sort="bogus_field.desc",
        )
        self.assertIn("error", result[0])
        self.assertEqual(self.mock_client.command.call_count, 0)

    def test_search_pipe_sort_separator_rejected(self):
        """The pipe direction separator is rejected before any API call.

        All six policy query endpoints answer HTTP 400 for `field|desc` (live-validated),
        so the guard catches it locally and the error names the dot form to use instead.
        """
        for policy_type in ("prevention", "device_control"):
            with self.subTest(policy_type=policy_type):
                self.mock_client.command.reset_mock()
                result = self.module.search_policies(
                    policy_type=policy_type,
                    filter=None,
                    limit=10,
                    offset=0,
                    sort="created_timestamp|desc",
                )
                self.assertIn("error", result[0])
                self.assertIn("created_timestamp.desc", result[0]["error"])
                self.assertEqual(self.mock_client.command.call_count, 0)

    def test_search_device_control_rejects_actor_sort_fields(self):
        """created_by/modified_by are rejected for device_control only.

        Both return HTTP 500 on device_control (live-validated, 12 of 12 attempts) while
        working normally on the other five types, so the guard is per-type rather than
        removing them from the shared safe-field set.
        """
        for field in ("created_by", "modified_by"):
            with self.subTest(field=field):
                self.mock_client.command.reset_mock()
                result = self.module.search_policies(
                    policy_type="device_control",
                    filter=None,
                    limit=10,
                    offset=0,
                    sort=f"{field}.desc",
                )
                self.assertIn("error", result[0])
                self.assertIn("device_control", result[0]["error"])
                self.assertEqual(self.mock_client.command.call_count, 0)

    def test_search_actor_sort_fields_allowed_for_other_types(self):
        """created_by sorting still reaches the API for non-device_control types."""
        self.mock_client.command.return_value = {
            "status_code": 200,
            "body": {"resources": [{"id": "pol-1"}]},
        }
        result = self.module.search_policies(
            policy_type="prevention",
            filter=None,
            limit=10,
            offset=0,
            sort="created_by.desc",
        )
        self.assertNotIn("error", result)
        self.assertGreater(self.mock_client.command.call_count, 0)

    def test_search_empty_returns_fql_guide(self):
        """Empty combined results include the FQL guide context."""
        self.mock_client.command.return_value = {
            "status_code": 200,
            "body": {"resources": []},
        }
        result = self.module.search_policies(
            policy_type="firewall",
            filter="name:'nothing'",
            limit=10,
            offset=0,
            sort=None,
        )
        self.assertIsInstance(result, dict)
        self.assertEqual(result["results"], [])
        self.assertIn("pagination", result)
        self.assertIsNone(result["pagination"]["total"])

    def test_search_device_control_empty_returns_fql_guide(self):
        """Empty device_control (two-step) results return a clean empty envelope.

        The two-step path has its own empty-result branch (after the query op
        returns no IDs); it must return the pagination envelope, not a bare list.
        """
        self.mock_client.command.return_value = {
            "status_code": 200,
            "body": {"resources": []},
        }
        result = self.module.search_policies(
            policy_type="device_control",
            filter="name:~'nothing'",
            limit=10,
            offset=0,
            sort=None,
        )
        # Only the query op should have been called (no get, since no IDs).
        self.assertEqual(self.mock_client.command.call_count, 1)
        self.assertIsInstance(result, dict)
        self.assertEqual(result["results"], [])
        self.assertIn("pagination", result)

    def test_search_policy_members_per_type(self):
        """Each type calls its members op and passes the policy id through."""
        for policy_type, ops in EXPECTED_OPS.items():
            with self.subTest(policy_type=policy_type):
                self.mock_client.command.reset_mock()
                self.mock_client.command.side_effect = None
                self.mock_client.command.return_value = {
                    "status_code": 200,
                    "body": {
                        "meta": {"pagination": {"offset": 0, "limit": 50, "total": 1}},
                        "resources": [
                            {"device_id": "h1", "hostname": "host-1"},
                        ]
                    },
                }
                result = self.module.search_policy_members(
                    policy_type=policy_type,
                    id="pol-123",
                    filter="platform_name:'Windows'",
                    limit=50,
                    offset=0,
                    sort=None,
                )
                call = self.mock_client.command.call_args_list[0]
                self.assertEqual(call[0][0], ops[3])  # members op
                self.assertEqual(call[1]["parameters"]["id"], "pol-123")
                self.assertEqual(result["results"][0]["device_id"], "h1")

    def test_search_policy_members_missing_id(self):
        """Members search without an id returns a guiding error, no API call."""
        result = self.module.search_policy_members(
            policy_type="firewall",
            id="",
            filter=None,
            limit=10,
            offset=0,
            sort=None,
        )
        self.assertIn("error", result[0])
        self.assertEqual(self.mock_client.command.call_count, 0)

    def test_search_policy_members_invalid_type(self):
        """Members search with an invalid type returns an error, no API call."""
        result = self.module.search_policy_members(
            policy_type="bogus",
            id="pol-1",
            filter=None,
            limit=10,
            offset=0,
            sort=None,
        )
        self.assertIn("error", result[0])
        self.assertEqual(self.mock_client.command.call_count, 0)

    # ---- Create / Update -------------------------------------------------------

    def _create_kwargs(self, **overrides):
        """Full create kwargs with everything None unless overridden."""
        base = dict(
            name=None,
            platform_name=None,
            description=None,
            settings=None,
            clone_id=None,
        )
        base.update(overrides)
        return base

    def _create_response(self, entity):
        return {"status_code": 201, "body": {"resources": [entity]}}

    def test_create_missing_name_per_type(self):
        """Create without a name returns a guiding error for every type."""
        for policy_type in EXPECTED_OPS:
            with self.subTest(policy_type=policy_type):
                self.mock_client.command.reset_mock()
                result = self.module.create_policy(
                    policy_type=policy_type,
                    **self._create_kwargs(platform_name="Windows"),
                )
                self.assertIn("error", result[0])
                self.assertEqual(self.mock_client.command.call_count, 0)

    def test_create_missing_platform_for_required_types(self):
        """Create without platform_name errors for every type except content_update."""
        for policy_type in EXPECTED_OPS:
            with self.subTest(policy_type=policy_type):
                self.mock_client.command.reset_mock()
                self.mock_client.command.return_value = self._create_response(
                    {"id": "pol-1", "name": "n"}
                )
                result = self.module.create_policy(
                    policy_type=policy_type,
                    **self._create_kwargs(name="my-policy"),
                )
                if policy_type == "content_update":
                    # No platform required — the call should go through.
                    self.assertEqual(self.mock_client.command.call_count, 1)
                else:
                    self.assertIn("error", result[0])
                    self.assertEqual(self.mock_client.command.call_count, 0)

    def test_create_content_update_omits_platform_name(self):
        """content_update create body must NOT contain platform_name."""
        self.mock_client.command.return_value = self._create_response(
            {"id": "cu-1", "name": "n"}
        )
        self.module.create_policy(
            policy_type="content_update",
            **self._create_kwargs(name="my-cu", platform_name="Windows"),
        )
        call = self.mock_client.command.call_args_list[0]
        self.assertEqual(call[0][0], "createContentUpdatePolicies")
        body = call[1]["body"]
        resource = body["resources"][0]
        self.assertNotIn("platform_name", resource)

    def test_create_device_control_uses_policies_wrapper(self):
        """device_control create uses the 'policies' wrapper, not 'resources'."""
        self.mock_client.command.return_value = self._create_response(
            {"id": "dc-1", "name": "n"}
        )
        self.module.create_policy(
            policy_type="device_control",
            **self._create_kwargs(name="my-dc", platform_name="Windows"),
        )
        call = self.mock_client.command.call_args_list[0]
        self.assertEqual(call[0][0], "postDeviceControlPoliciesV2")
        body = call[1]["body"]
        self.assertIn("policies", body)
        self.assertNotIn("resources", body)
        self.assertEqual(body["policies"][0]["platform_name"], "Windows")

    def test_create_non_device_control_uses_resources_wrapper(self):
        """Non-device_control create uses the 'resources' wrapper."""
        self.mock_client.command.return_value = self._create_response(
            {"id": "fw-1", "name": "n"}
        )
        self.module.create_policy(
            policy_type="firewall",
            **self._create_kwargs(name="my-fw", platform_name="Windows"),
        )
        call = self.mock_client.command.call_args_list[0]
        self.assertEqual(call[0][0], "createFirewallPolicies")
        body = call[1]["body"]
        self.assertIn("resources", body)
        self.assertNotIn("policies", body)

    def test_create_passes_clone_id_and_settings(self):
        """clone_id and settings pass through unchanged on create."""
        self.mock_client.command.return_value = self._create_response(
            {"id": "p-1", "name": "n"}
        )
        self.module.create_policy(
            policy_type="prevention",
            **self._create_kwargs(
                name="cloned",
                platform_name="Windows",
                clone_id="src-1",
                settings=[{"id": "x", "value": True}],
            ),
        )
        call = self.mock_client.command.call_args_list[0]
        resource = call[1]["body"]["resources"][0]
        self.assertEqual(resource["clone_id"], "src-1")
        self.assertEqual(resource["settings"], [{"id": "x", "value": True}])

    def test_create_invalid_type(self):
        """Create with an invalid type returns an error, no API call."""
        result = self.module.create_policy(
            policy_type="bogus", **self._create_kwargs(name="n", platform_name="Windows")
        )
        self.assertIn("error", result[0])
        self.assertEqual(self.mock_client.command.call_count, 0)

    def test_update_missing_id(self):
        """Update without an id returns a guiding error, no API call."""
        result = self.module.update_policy(
            policy_type="prevention",
            id=None,
            name="renamed",
            description=None,
            settings=None,
        )
        self.assertIn("error", result[0])
        self.assertEqual(self.mock_client.command.call_count, 0)

    def test_update_invalid_type(self):
        """Update with an invalid type returns an error, no API call."""
        result = self.module.update_policy(
            policy_type="bogus",
            id="p-1",
            name="renamed",
            description=None,
            settings=None,
        )
        self.assertIn("error", result[0])
        self.assertEqual(self.mock_client.command.call_count, 0)

    def test_update_firewall_rejects_settings(self):
        """Firewall update with settings is rejected — the endpoint has no
        settings field and would silently 200 without changing anything (#526)."""
        result = self.module.update_policy(
            policy_type="firewall",
            id="fw-1",
            name=None,
            description=None,
            settings={"rule_group_ids": ["rg-1"]},
        )
        self.assertIn("error", result[0])
        self.assertIn("settings", result[0]["error"])
        self.assertEqual(self.mock_client.command.call_count, 0)

    def test_create_firewall_rejects_settings(self):
        """Firewall create with settings is rejected for the same reason (#526)."""
        result = self.module.create_policy(
            policy_type="firewall",
            **self._create_kwargs(
                name="fw",
                platform_name="Windows",
                settings={"foo": "bar"},
            ),
        )
        self.assertIn("error", result[0])
        self.assertIn("settings", result[0]["error"])
        self.assertEqual(self.mock_client.command.call_count, 0)

    def test_update_firewall_name_and_description_still_work(self):
        """Firewall update without settings still works — only settings is barred."""
        self.mock_client.command.return_value = self._create_response(
            {"id": "fw-1", "name": "renamed"}
        )
        self.module.update_policy(
            policy_type="firewall",
            id="fw-1",
            name="renamed",
            description="desc",
            settings=None,
        )
        call = self.mock_client.command.call_args_list[0]
        self.assertEqual(call[0][0], "updateFirewallPolicies")
        resource = call[1]["body"]["resources"][0]
        self.assertEqual(resource["id"], "fw-1")
        self.assertEqual(resource["name"], "renamed")
        self.assertEqual(resource["description"], "desc")
        self.assertNotIn("settings", resource)

    def test_update_non_firewall_types_accept_settings(self):
        """Every non-firewall type still forwards settings into the body."""
        for policy_type in EXPECTED_OPS:
            if policy_type == "firewall":
                continue
            with self.subTest(policy_type=policy_type):
                self.mock_client.command.reset_mock()
                self.mock_client.command.side_effect = None
                self.mock_client.command.return_value = self._create_response(
                    {"id": "p-1"}
                )
                self.module.update_policy(
                    policy_type=policy_type,
                    id="p-1",
                    name=None,
                    description=None,
                    settings=[{"id": "x", "value": True}],
                )
                call = self.mock_client.command.call_args_list[0]
                wrapper = self.module._BODY_WRAPPER[policy_type]
                resource = call[1]["body"][wrapper][0]
                self.assertEqual(resource["settings"], [{"id": "x", "value": True}])

    def test_update_places_id_inside_resource(self):
        """Update body places id inside the resource object."""
        self.mock_client.command.return_value = self._create_response(
            {"id": "p-1", "name": "renamed"}
        )
        self.module.update_policy(
            policy_type="prevention",
            id="p-1",
            name="renamed",
            description=None,
            settings=None,
        )
        call = self.mock_client.command.call_args_list[0]
        self.assertEqual(call[0][0], "updatePreventionPolicies")
        resource = call[1]["body"]["resources"][0]
        self.assertEqual(resource["id"], "p-1")
        self.assertEqual(resource["name"], "renamed")
        self.assertNotIn("platform_name", resource)

    def test_update_device_control_uses_policies_wrapper(self):
        """device_control update uses the 'policies' wrapper with id inside."""
        self.mock_client.command.return_value = self._create_response(
            {"id": "dc-1", "name": "n"}
        )
        self.module.update_policy(
            policy_type="device_control",
            id="dc-1",
            name="renamed",
            description=None,
            settings=None,
        )
        call = self.mock_client.command.call_args_list[0]
        self.assertEqual(call[0][0], "patchDeviceControlPoliciesV2")
        body = call[1]["body"]
        self.assertIn("policies", body)
        self.assertEqual(body["policies"][0]["id"], "dc-1")

    def test_update_dispatches_to_correct_op_per_type(self):
        """update_policy dispatches to the correct update op for every type.

        Guards against a typo in any of the six update operation names — search,
        delete, and members already loop over every type, so update should too.
        """
        for policy_type in EXPECTED_OPS:
            with self.subTest(policy_type=policy_type):
                self.mock_client.command.reset_mock()
                self.mock_client.command.side_effect = None
                self.mock_client.command.return_value = self._create_response(
                    {"id": "p-1", "name": "renamed"}
                )
                self.module.update_policy(
                    policy_type=policy_type,
                    id="p-1",
                    name="renamed",
                    description=None,
                    settings=None,
                )
                call = self.mock_client.command.call_args_list[0]
                self.assertEqual(
                    call[0][0], self.module._OPERATIONS[policy_type]["update"]
                )
                wrapper = self.module._BODY_WRAPPER[policy_type]
                self.assertEqual(call[1]["body"][wrapper][0]["id"], "p-1")

    def test_update_minimal_body_contains_only_id(self):
        """An update with no optional fields produces a body with only the id."""
        self.mock_client.command.return_value = self._create_response(
            {"id": "p-1"}
        )
        self.module.update_policy(
            policy_type="prevention",
            id="p-1",
            name=None,
            description=None,
            settings=None,
        )
        call = self.mock_client.command.call_args_list[0]
        resource = call[1]["body"]["resources"][0]
        self.assertEqual(resource, {"id": "p-1"})

    # ---- Delete ----------------------------------------------------------------

    def test_delete_per_type(self):
        """Delete uses the right op and passes ids via query params, not body."""
        for policy_type in EXPECTED_OPS:
            with self.subTest(policy_type=policy_type):
                self.mock_client.command.reset_mock()
                self.mock_client.command.side_effect = None
                self.mock_client.command.return_value = {
                    "status_code": 200,
                    "body": {"resources": []},
                }
                self.module.delete_policies(
                    policy_type=policy_type, ids=["p-1", "p-2"]
                )
                call = self.mock_client.command.call_args_list[0]
                self.assertEqual(
                    call[0][0], self.module._OPERATIONS[policy_type]["delete"]
                )
                self.assertEqual(call[1]["parameters"]["ids"], ["p-1", "p-2"])
                self.assertNotIn("body", call[1])

    def test_delete_empty_ids(self):
        """Delete with no ids returns a guiding error, no API call."""
        result = self.module.delete_policies(policy_type="firewall", ids=None)
        self.assertIn("error", result[0])
        self.assertEqual(self.mock_client.command.call_count, 0)

    def test_delete_invalid_type(self):
        """Delete with an invalid type returns an error, no API call."""
        result = self.module.delete_policies(policy_type="bogus", ids=["p-1"])
        self.assertIn("error", result[0])
        self.assertEqual(self.mock_client.command.call_count, 0)

    # ---- Perform action --------------------------------------------------------

    def test_perform_action_rule_group_validity_per_type(self):
        """Rule-group actions are valid for prevention only, rejected for every other type."""
        for action_name in ("add-rule-group", "remove-rule-group"):
            with self.subTest(policy_type="prevention", action_name=action_name):
                self.mock_client.command.reset_mock()
                self.mock_client.command.return_value = {
                    "status_code": 200,
                    "body": {"resources": [{"id": "p-1"}]},
                }
                result = self.module.perform_policy_action(
                    policy_type="prevention",
                    action_name=action_name,
                    ids=["p-1"],
                    group_id="rg-1",
                )
                self.assertNotIn("error", result[0])
                self.assertEqual(self.mock_client.command.call_count, 1)
                call = self.mock_client.command.call_args_list[0]
                self.assertEqual(call[0][0], "performPreventionPoliciesAction")
                self.assertEqual(
                    call[1]["body"]["action_parameters"],
                    [{"name": "rule_group_id", "value": "rg-1"}],
                )

        # Every other type rejects rule-group actions before any API call. firewall
        # and device_control are rejected by the SDK; sensor_update and response
        # accept the action_name but have no rule-group support behind it — the API
        # returns 200 with zero affected resources and attaches nothing.
        for policy_type in ("sensor_update", "response", "firewall", "device_control"):
            with self.subTest(policy_type=policy_type, expect="rejected"):
                self.mock_client.command.reset_mock()
                result = self.module.perform_policy_action(
                    policy_type=policy_type,
                    action_name="add-rule-group",
                    ids=["p-1"],
                    group_id="rg-1",
                )
                self.assertIn("error", result[0])
                self.assertEqual(self.mock_client.command.call_count, 0)

    def test_perform_action_group_param_name_is_per_action(self):
        """Group actions use the action_parameters name their endpoint requires.

        Host-group actions take 'group_id'; rule-group actions take 'rule_group_id'.
        The names are not interchangeable — the wrong one returns HTTP 400 "Group
        action parameters must be provided" and changes nothing.
        """
        for action_name, expected_name in (
            ("add-host-group", "group_id"),
            ("remove-host-group", "group_id"),
            ("add-rule-group", "rule_group_id"),
            ("remove-rule-group", "rule_group_id"),
        ):
            with self.subTest(action_name=action_name):
                self.mock_client.command.reset_mock()
                self.mock_client.command.return_value = {
                    "status_code": 200,
                    "body": {"resources": [{"id": "p-1"}]},
                }
                self.module.perform_policy_action(
                    policy_type="prevention",
                    action_name=action_name,
                    ids=["p-1"],
                    group_id="g-1",
                )
                call = self.mock_client.command.call_args_list[0]
                self.assertEqual(
                    call[1]["body"]["action_parameters"],
                    [{"name": expected_name, "value": "g-1"}],
                )

    def test_perform_action_rule_group_requires_group_id(self):
        """add-rule-group without group_id returns a guiding error, no API call.

        Rule-group actions carry the group through action_parameters as host-group
        actions do, but under their own parameter name; either way an omitted
        group_id must be caught before the API call.
        """
        result = self.module.perform_policy_action(
            policy_type="prevention",
            action_name="add-rule-group",
            ids=["p-1"],
            group_id=None,
        )
        self.assertIn("error", result[0])
        self.assertEqual(self.mock_client.command.call_count, 0)

    def test_perform_action_content_update_override_accepted(self):
        """content_update override actions are accepted and send no action_parameters."""
        for action_name in ("override-allow", "override-pause", "override-revert"):
            with self.subTest(action_name=action_name):
                self.mock_client.command.reset_mock()
                self.mock_client.command.return_value = {
                    "status_code": 200,
                    "body": {"resources": [{"id": "cu-1"}]},
                }
                result = self.module.perform_policy_action(
                    policy_type="content_update",
                    action_name=action_name,
                    ids=["cu-1"],
                    group_id=None,
                )
                self.assertNotIn("error", result[0])
                call = self.mock_client.command.call_args_list[0]
                self.assertEqual(call[0][0], "performContentUpdatePoliciesAction")
                self.assertEqual(call[1]["parameters"]["action_name"], action_name)
                self.assertNotIn("action_parameters", call[1]["body"])

    def test_perform_action_content_update_pin_actions_rejected(self):
        """content_update pin actions are out of scope for v1 and must be rejected.

        set/remove-pinned-content-version require a content-version value the tool
        cannot pass, so they are not in _VALID_ACTIONS and must error with zero calls.
        """
        for action_name in (
            "set-pinned-content-version",
            "remove-pinned-content-version",
        ):
            with self.subTest(action_name=action_name):
                self.mock_client.command.reset_mock()
                result = self.module.perform_policy_action(
                    policy_type="content_update",
                    action_name=action_name,
                    ids=["cu-1"],
                    group_id=None,
                )
                self.assertIn("error", result[0])
                self.assertEqual(self.mock_client.command.call_count, 0)

    def test_perform_action_empty_ids(self):
        """perform_policy_action with empty ids returns a guiding error, no API call."""
        result = self.module.perform_policy_action(
            policy_type="prevention",
            action_name="enable",
            ids=[],
            group_id=None,
        )
        self.assertIn("error", result[0])
        self.assertEqual(self.mock_client.command.call_count, 0)

    def test_perform_action_invalid_action(self):
        """An unknown action_name returns a guiding error, no API call."""
        result = self.module.perform_policy_action(
            policy_type="prevention",
            action_name="bogus-action",
            ids=["p-1"],
            group_id=None,
        )
        self.assertIn("error", result[0])
        self.assertEqual(self.mock_client.command.call_count, 0)

    def test_perform_action_enable_omits_action_parameters(self):
        """enable builds a body with ids and no action_parameters."""
        self.mock_client.command.return_value = {
            "status_code": 200,
            "body": {"resources": []},
        }
        self.module.perform_policy_action(
            policy_type="prevention",
            action_name="enable",
            ids=["p-1"],
            group_id=None,
        )
        call = self.mock_client.command.call_args_list[0]
        self.assertEqual(call[0][0], "performPreventionPoliciesAction")
        self.assertEqual(call[1]["parameters"]["action_name"], "enable")
        body = call[1]["body"]
        self.assertEqual(body["ids"], ["p-1"])
        self.assertNotIn("action_parameters", body)

    def test_perform_action_add_host_group_requires_group_id(self):
        """add-host-group without group_id returns a guiding error, no API call."""
        result = self.module.perform_policy_action(
            policy_type="firewall",
            action_name="add-host-group",
            ids=["p-1"],
            group_id=None,
        )
        self.assertIn("error", result[0])
        self.assertEqual(self.mock_client.command.call_count, 0)

    def test_perform_action_add_host_group_builds_action_parameters(self):
        """add-host-group with group_id builds the group_id action_parameters."""
        self.mock_client.command.return_value = {
            "status_code": 200,
            "body": {"resources": []},
        }
        self.module.perform_policy_action(
            policy_type="firewall",
            action_name="add-host-group",
            ids=["p-1"],
            group_id="grp-1",
        )
        call = self.mock_client.command.call_args_list[0]
        body = call[1]["body"]
        self.assertEqual(
            body["action_parameters"], [{"name": "group_id", "value": "grp-1"}]
        )

    def test_perform_action_invalid_type(self):
        """perform_policy_action with an invalid type returns an error, no API call."""
        result = self.module.perform_policy_action(
            policy_type="bogus",
            action_name="enable",
            ids=["p-1"],
            group_id=None,
        )
        self.assertIn("error", result[0])
        self.assertEqual(self.mock_client.command.call_count, 0)

    # ---- Set precedence --------------------------------------------------------

    def test_precedence_requires_platform_for_non_content_update(self):
        """Non-content_update precedence requires platform_name (missing -> error)."""
        result = self.module.set_policy_precedence(
            policy_type="prevention",
            ids=["p-1", "p-2"],
            platform_name=None,
        )
        self.assertIn("error", result[0])
        self.assertEqual(self.mock_client.command.call_count, 0)

    def test_precedence_content_update_omits_platform_name(self):
        """content_update precedence body must NOT contain platform_name."""
        self.mock_client.command.return_value = {
            "status_code": 200,
            "body": {"resources": []},
        }
        self.module.set_policy_precedence(
            policy_type="content_update",
            ids=["p-1", "p-2"],
            platform_name=None,
        )
        call = self.mock_client.command.call_args_list[0]
        self.assertEqual(call[0][0], "setContentUpdatePoliciesPrecedence")
        body = call[1]["body"]
        self.assertEqual(body["ids"], ["p-1", "p-2"])
        self.assertNotIn("platform_name", body)

    def test_precedence_passes_ids_and_platform(self):
        """Non-content_update precedence passes ids and platform_name through."""
        self.mock_client.command.return_value = {
            "status_code": 200,
            "body": {"resources": []},
        }
        self.module.set_policy_precedence(
            policy_type="prevention",
            ids=["p-1", "p-2", "p-3"],
            platform_name="Windows",
        )
        call = self.mock_client.command.call_args_list[0]
        self.assertEqual(call[0][0], "setPreventionPoliciesPrecedence")
        body = call[1]["body"]
        self.assertEqual(body["ids"], ["p-1", "p-2", "p-3"])
        self.assertEqual(body["platform_name"], "Windows")

    def test_precedence_empty_ids(self):
        """Precedence with no ids returns a guiding error, no API call."""
        result = self.module.set_policy_precedence(
            policy_type="content_update",
            ids=[],
            platform_name=None,
        )
        self.assertIn("error", result[0])
        self.assertEqual(self.mock_client.command.call_count, 0)

    def test_precedence_invalid_type(self):
        """Precedence with an invalid type returns an error, no API call."""
        result = self.module.set_policy_precedence(
            policy_type="bogus",
            ids=["p-1"],
            platform_name="Windows",
        )
        self.assertIn("error", result[0])
        self.assertEqual(self.mock_client.command.call_count, 0)


def _prevention_policy(
    policy_id: str,
    name: str,
    platform: str = "Windows",
    enabled: bool = True,
    groups: list | None = None,
    detection: str = "AGGRESSIVE",
    prevention: str = "AGGRESSIVE",
) -> dict:
    return {
        "id": policy_id,
        "name": name,
        "platform_name": platform,
        "enabled": enabled,
        "groups": groups if groups is not None else [{"id": "g1", "name": "Servers"}],
        "prevention_settings": [
            {
                "name": "Machine Learning",
                "settings": [
                    {
                        "id": "CloudAntiMalware",
                        "type": "mlslider",
                        "value": {"detection": detection, "prevention": prevention},
                    },
                    {"id": "QuarantineOnWrite", "type": "toggle", "value": {"enabled": True}},
                    {"id": "ScriptBasedExecution", "type": "toggle", "value": {"enabled": False}},
                ],
            }
        ],
    }


class TestPreventionPosture(TestModules):
    """falcon_get_prevention_posture summarizes prevention policies."""

    def setUp(self):
        self.setup_module(PoliciesModule)

    def test_is_read_only(self):
        self.module.register_tools(self.mock_server)
        self.assert_tool_annotations("falcon_get_prevention_posture", READ_ONLY_ANNOTATIONS)

    def test_flags_and_summary(self):
        self.mock_client.command.return_value = {
            "status_code": 200,
            "body": {
                "resources": [
                    _prevention_policy("p1", "Blocking"),
                    _prevention_policy("p2", "Detect only", prevention="DISABLED"),
                    _prevention_policy("p3", "Off", platform="Mac", enabled=False, groups=[]),
                    _prevention_policy("p4", "platform_default", groups=[]),
                ]
            },
        }

        result = self.module.get_prevention_posture(platform=None, only_flagged=False)

        self.mock_client.command.assert_called_once_with(
            "queryCombinedPreventionPolicies",
            parameters={"filter": "enabled:true,enabled:false", "limit": 500, "offset": 0},
        )
        rows = {row["id"]: row for row in result["policies"]}
        self.assertEqual(rows["p1"]["flags"], [])
        self.assertEqual(rows["p2"]["flags"], ["detect_only_sliders"])
        self.assertEqual(rows["p2"]["detect_only_sliders"], ["CloudAntiMalware"])
        self.assertEqual(rows["p3"]["flags"], ["disabled", "no_host_groups"])
        self.assertEqual(rows["p4"]["flags"], [])
        self.assertEqual(rows["p1"]["toggles_enabled"], 1)
        self.assertEqual(rows["p1"]["toggles_total"], 2)
        self.assertEqual(
            rows["p1"]["ml_sliders"],
            {"CloudAntiMalware": {"detection": "AGGRESSIVE", "prevention": "AGGRESSIVE"}},
        )
        self.assertEqual(
            result["summary"],
            {
                "policies": 4,
                "by_platform": {"Windows": 3, "Mac": 1},
                "flagged": 2,
                "by_flag": {"disabled": 1, "no_host_groups": 1, "detect_only_sliders": 1},
            },
        )

    def test_platform_filter_and_only_flagged(self):
        self.mock_client.command.return_value = {
            "status_code": 200,
            "body": {
                "resources": [
                    _prevention_policy("p1", "Blocking", platform="Linux"),
                    _prevention_policy("p2", "Off", platform="Linux", enabled=False),
                ]
            },
        }

        result = self.module.get_prevention_posture(platform="linux", only_flagged=True)

        self.assertEqual(
            self.mock_client.command.call_args[1]["parameters"]["filter"],
            "platform_name:'Linux'",
        )
        self.assertEqual([row["id"] for row in result["policies"]], ["p2"])
        self.assertEqual(result["summary"]["policies"], 2)

    def test_pages_past_one_request(self):
        page = [_prevention_policy(f"p{i}", f"P{i}") for i in range(500)]
        self.mock_client.command.side_effect = [
            {"status_code": 200, "body": {"resources": page}},
            {"status_code": 200, "body": {"resources": [_prevention_policy("last", "Last")]}},
        ]

        result = self.module.get_prevention_posture(platform=None, only_flagged=False)

        self.assertEqual(self.mock_client.command.call_args[1]["parameters"]["offset"], 500)
        self.assertEqual(result["summary"]["policies"], 501)

    def test_rejects_unknown_platform(self):
        result = self.module.get_prevention_posture(platform="solaris", only_flagged=False)
        self.assertIn("error", result)
        self.mock_client.command.assert_not_called()

    def test_returns_api_errors(self):
        self.mock_client.command.return_value = {
            "status_code": 403,
            "body": {"errors": [{"code": 403, "message": "denied"}]},
        }
        result = self.module.get_prevention_posture(platform=None, only_flagged=False)
        self.assertIn("error", result)


ID_A = "a" * 32
ID_B = "b" * 32
ID_C = "c" * 32
ID_D = "d" * 32
ID_DEFAULT = "e" * 32


def _ok(resources: list | None = None) -> dict:
    return {"status_code": 200, "body": {"resources": resources or []}}


class TestGetPolicies(TestModules):
    """falcon_get_policies returns full records by ID, split into found and not_found."""

    def setUp(self):
        self.setup_module(PoliciesModule)

    def test_uses_get_op_per_type_and_keeps_input_order(self):
        for policy_type, (_, _, get_op, _) in EXPECTED_OPS.items():
            with self.subTest(policy_type=policy_type):
                self.mock_client.command.reset_mock()
                self.mock_client.command.return_value = _ok(
                    [{"id": ID_B, "name": "b"}, {"id": ID_A, "name": "a"}]
                )
                result = self.module.get_policies(policy_type=policy_type, ids=[ID_A, ID_B])
                call = self.mock_client.command.call_args
                self.assertEqual(call[0][0], get_op)
                self.assertEqual(call[1]["parameters"]["ids"], [ID_A, ID_B])
                self.assertEqual([p["id"] for p in result["found"]], [ID_A, ID_B])
                self.assertEqual(result["not_found"], [])

    def test_404_with_partial_resources_maps_missing_ids_to_not_found(self):
        self.mock_client.command.return_value = {
            "status_code": 404,
            "body": {
                "resources": [{"id": ID_A, "name": "a"}],
                "errors": [{"code": 404, "message": "Not Found", "id": ID_B}],
            },
        }
        result = self.module.get_policies(policy_type="prevention", ids=[ID_B, ID_A])
        self.assertEqual([p["id"] for p in result["found"]], [ID_A])
        self.assertEqual(result["not_found"], [ID_B])

    def test_200_with_fewer_resources_maps_missing_ids_to_not_found(self):
        self.mock_client.command.return_value = _ok([{"id": ID_A}])
        result = self.module.get_policies(policy_type="response", ids=[ID_A, ID_C])
        self.assertEqual(result["not_found"], [ID_C])

    def test_all_ids_unknown(self):
        self.mock_client.command.return_value = {
            "status_code": 404,
            "body": {
                "resources": None,
                "errors": [{"code": 404, "message": "Not Found", "id": ID_A}],
            },
        }
        result = self.module.get_policies(policy_type="prevention", ids=[ID_A])
        self.assertEqual(result, {"found": [], "not_found": [ID_A]})

    def test_other_errors_fail_the_call(self):
        self.mock_client.command.return_value = {
            "status_code": 404,
            "body": {
                "resources": [{"id": ID_A}],
                "errors": [
                    {"code": 404, "message": "Not Found", "id": ID_B},
                    {"code": 500, "message": "backend unavailable"},
                ],
            },
        }
        result = self.module.get_policies(policy_type="prevention", ids=[ID_A, ID_B])
        self.assertIn("error", result)

    def test_403_is_an_error(self):
        self.mock_client.command.return_value = {
            "status_code": 403,
            "body": {"errors": [{"code": 403, "message": "access denied"}]},
        }
        result = self.module.get_policies(policy_type="firewall", ids=[ID_A])
        self.assertIn("error", result)

    def test_404_without_errors_is_an_error(self):
        self.mock_client.command.return_value = {"status_code": 404, "body": {}}
        result = self.module.get_policies(policy_type="prevention", ids=[ID_A])
        self.assertIn("error", result)

    def test_dedupes_and_strips_ids(self):
        self.mock_client.command.return_value = _ok([{"id": ID_A}])
        self.module.get_policies(policy_type="prevention", ids=[f" {ID_A} ", ID_A, ""])
        self.assertEqual(self.mock_client.command.call_args[1]["parameters"]["ids"], [ID_A])

    def test_rejects_empty_and_too_many_ids(self):
        for ids in ([], ["", " "], [f"{i:032x}" for i in range(101)]):
            with self.subTest(count=len(ids)):
                result = self.module.get_policies(policy_type="prevention", ids=ids)
                self.assertIn("error", result)
        self.mock_client.command.assert_not_called()

    def test_invalid_type(self):
        result = self.module.get_policies(policy_type="bogus", ids=[ID_A])
        self.assertIn("error", result)
        self.mock_client.command.assert_not_called()


class TestPreventionSettingsShape(TestModules):
    """Prevention settings are flattened to the [{id, value}] shape the update API takes."""

    def setUp(self):
        self.setup_module(PoliciesModule)
        self.mock_client.command.return_value = _ok([{"id": ID_A}])

    def _update(self, policy_type, settings):
        return self.module.update_policy(
            policy_type=policy_type, id=ID_A, name=None, description=None, settings=settings
        )

    def _sent_settings(self, policy_type="prevention"):
        body = self.mock_client.command.call_args[1]["body"]
        return body[self.module._BODY_WRAPPER[policy_type]][0]["settings"]

    def test_grouped_settings_are_flattened(self):
        grouped = [
            {
                "name": "Machine Learning",
                "settings": [
                    {
                        "id": "CloudAntiMalware",
                        "name": "Cloud Machine Learning",
                        "type": "mlslider",
                        "description": "...",
                        "value": {"detection": "MODERATE", "prevention": "CAUTIOUS"},
                    }
                ],
            },
            {
                "name": "Execution Blocking",
                "settings": [
                    {"id": "QuarantineOnWrite", "type": "toggle", "value": {"enabled": True}},
                    {
                        "id": "ScriptBasedExecution",
                        "type": "toggle",
                        "value": {"configured": True, "enabled": False},
                    },
                ],
            },
        ]
        self._update("prevention", grouped)
        self.assertEqual(
            self._sent_settings(),
            [
                {
                    "id": "CloudAntiMalware",
                    "value": {"detection": "MODERATE", "prevention": "CAUTIOUS"},
                },
                {"id": "QuarantineOnWrite", "value": {"enabled": True}},
                {"id": "ScriptBasedExecution", "value": {"configured": True, "enabled": False}},
            ],
        )

    def test_flat_entries_lose_extra_keys(self):
        self._update(
            "prevention",
            [
                {
                    "id": "QuarantineOnWrite",
                    "name": "Quarantine",
                    "type": "toggle",
                    "value": {"enabled": False},
                }
            ],
        )
        self.assertEqual(
            self._sent_settings(), [{"id": "QuarantineOnWrite", "value": {"enabled": False}}]
        )

    def test_mixed_grouped_and_flat_entries(self):
        self._update(
            "prevention",
            [
                {"id": "First", "value": {"enabled": True}},
                {"name": "Group", "settings": [{"id": "Second", "value": {"enabled": False}}]},
            ],
        )
        self.assertEqual(
            self._sent_settings(),
            [
                {"id": "First", "value": {"enabled": True}},
                {"id": "Second", "value": {"enabled": False}},
            ],
        )

    def test_entry_without_id_or_value_is_rejected(self):
        for bad in (
            [{"value": {"enabled": True}}],
            [{"id": "QuarantineOnWrite"}],
            [{"name": "Group", "settings": [{"name": "no id", "value": {}}]}],
            ["QuarantineOnWrite"],
        ):
            with self.subTest(settings=bad):
                result = self._update("prevention", bad)
                self.assertIn("error", result[0])
                self.assertIn('"id"', result[0]["error"])
        self.mock_client.command.assert_not_called()

    def test_create_flattens_prevention_settings_too(self):
        self.module.create_policy(
            policy_type="prevention",
            name="n",
            platform_name="Windows",
            description=None,
            settings=[{"name": "G", "settings": [{"id": "X", "type": "toggle", "value": {}}]}],
            clone_id=None,
        )
        self.assertEqual(self._sent_settings(), [{"id": "X", "value": {}}])

    def test_other_types_are_left_untouched(self):
        grouped = [{"name": "G", "settings": [{"id": "X", "type": "t", "value": {}}]}]
        for policy_type in ("sensor_update", "device_control", "response", "content_update"):
            with self.subTest(policy_type=policy_type):
                self._update(policy_type, grouped)
                self.assertEqual(self._sent_settings(policy_type), grouped)

    def test_prevention_dict_settings_pass_through(self):
        self._update("prevention", {"id": "X", "value": {}})
        self.assertEqual(self._sent_settings(), {"id": "X", "value": {}})


class TestPlatformNameNormalization(TestModules):
    """platform_name is sent in the API's canonical case."""

    def setUp(self):
        self.setup_module(PoliciesModule)
        self.mock_client.command.return_value = _ok([{"id": ID_A}])

    def test_create_normalizes_case(self):
        for given, expected in (
            ("windows", "Windows"),
            ("MAC", "Mac"),
            (" linux ", "Linux"),
            ("Windows", "Windows"),
            ("all", "all"),
        ):
            with self.subTest(given=given):
                self.module.create_policy(
                    policy_type="prevention",
                    name="n",
                    platform_name=given,
                    description=None,
                    settings=None,
                    clone_id=None,
                )
                body = self.mock_client.command.call_args[1]["body"]
                self.assertEqual(body["resources"][0]["platform_name"], expected)

    def test_precedence_normalizes_case(self):
        self.module.set_policy_precedence(
            policy_type="firewall", ids=[ID_A, ID_B], platform_name="mac"
        )
        body = self.mock_client.command.call_args[1]["body"]
        self.assertEqual(body["platform_name"], "Mac")


class TestDeleteDisableFirst(TestModules):
    """disable_first disables the policies before deleting them."""

    def setUp(self):
        self.setup_module(PoliciesModule)

    def test_default_does_not_disable(self):
        self.mock_client.command.return_value = _ok()
        self.module.delete_policies(policy_type="prevention", ids=[ID_A])
        self.assertEqual(self.mock_client.command.call_count, 1)
        self.assertEqual(self.mock_client.command.call_args[0][0], "deletePreventionPolicies")

    def test_disables_then_deletes(self):
        for policy_type in EXPECTED_OPS:
            with self.subTest(policy_type=policy_type):
                self.mock_client.command.reset_mock()
                self.mock_client.command.side_effect = [_ok([{"id": ID_A}]), _ok()]
                self.module.delete_policies(
                    policy_type=policy_type, ids=[ID_A, ID_B], disable_first=True
                )
                first, second = self.mock_client.command.call_args_list
                ops = self.module._OPERATIONS[policy_type]
                self.assertEqual(first[0][0], ops["action"])
                self.assertEqual(first[1]["parameters"], {"action_name": "disable"})
                self.assertEqual(first[1]["body"], {"ids": [ID_A, ID_B]})
                self.assertEqual(second[0][0], ops["delete"])
                self.assertEqual(second[1]["parameters"]["ids"], [ID_A, ID_B])

    def test_disable_failure_stops_the_delete(self):
        self.mock_client.command.return_value = {
            "status_code": 400,
            "body": {"errors": [{"code": 400, "message": "bad request"}]},
        }
        result = self.module.delete_policies(
            policy_type="sensor_update", ids=[ID_A], disable_first=True
        )
        self.assertIn("error", result[0])
        self.assertIn("nothing was deleted", result[0]["error"])
        self.assertEqual(self.mock_client.command.call_count, 1)
        self.assertEqual(
            self.mock_client.command.call_args[0][0], "performSensorUpdatePoliciesAction"
        )


class TestRelativePrecedence(TestModules):
    """set_policy_precedence builds the complete order itself in relative mode."""

    def setUp(self):
        self.setup_module(PoliciesModule)

    def _call(self, **kwargs):
        args = {
            "policy_type": "prevention",
            "ids": None,
            "platform_name": "Windows",
            "move_id": None,
            "place_first": False,
            "place_after": None,
        }
        args.update(kwargs)
        return self.module.set_policy_precedence(**args)

    def _policies(self):
        # Listed out of order; the Default policy must be left out.
        return [
            {"id": ID_C, "name": "c", "precedence": 3},
            {"id": ID_DEFAULT, "name": "platform_default", "precedence": 4},
            {"id": ID_A, "name": "a", "precedence": 1},
            {"id": ID_B, "name": "b", "precedence": 2},
        ]

    def test_place_first(self):
        self.mock_client.command.side_effect = [_ok(self._policies()), _ok()]
        result = self._call(move_id=ID_C, place_first=True)
        listing, update = self.mock_client.command.call_args_list
        self.assertEqual(listing[0][0], "queryCombinedPreventionPolicies")
        self.assertEqual(listing[1]["parameters"]["filter"], "platform_name:'Windows'")
        self.assertEqual(listing[1]["parameters"]["sort"], "precedence.asc")
        self.assertEqual(update[0][0], "setPreventionPoliciesPrecedence")
        self.assertEqual(
            update[1]["body"], {"ids": [ID_C, ID_A, ID_B], "platform_name": "Windows"}
        )
        self.assertEqual(result["ids_sent"], [ID_C, ID_A, ID_B])
        self.assertEqual(result["result"], [])

    def test_place_after(self):
        self.mock_client.command.side_effect = [_ok(self._policies()), _ok()]
        result = self._call(move_id=ID_A, place_after=ID_B, platform_name="windows")
        self.assertEqual(result["ids_sent"], [ID_B, ID_A, ID_C])
        listing, update = self.mock_client.command.call_args_list
        self.assertEqual(listing[1]["parameters"]["filter"], "platform_name:'Windows'")
        self.assertEqual(update[1]["body"]["platform_name"], "Windows")

    def test_place_after_last(self):
        self.mock_client.command.side_effect = [_ok(self._policies()), _ok()]
        result = self._call(move_id=ID_A, place_after=ID_C)
        self.assertEqual(result["ids_sent"], [ID_B, ID_C, ID_A])

    def test_api_order_kept_when_precedence_missing(self):
        policies = [
            {"id": ID_B, "name": "b", "precedence": None},
            {"id": ID_A, "name": "a"},
            {"id": ID_DEFAULT, "name": "platform_default"},
        ]
        self.mock_client.command.side_effect = [_ok(policies), _ok()]
        result = self._call(move_id=ID_A, place_first=True)
        self.assertEqual(result["ids_sent"], [ID_A, ID_B])

    def test_pages_through_the_listing(self):
        first_page = [
            {"id": f"{i:032x}", "name": f"p{i}", "precedence": i + 2} for i in range(500)
        ]
        second_page = [
            {"id": ID_A, "name": "a", "precedence": 1},
            {"id": ID_DEFAULT, "name": "platform_default", "precedence": 600},
        ]
        self.mock_client.command.side_effect = [_ok(first_page), _ok(second_page), _ok()]
        result = self._call(move_id=ID_A, place_after=f"{0:032x}")
        second_listing = self.mock_client.command.call_args_list[1]
        self.assertEqual(second_listing[1]["parameters"]["offset"], 500)
        sent = result["ids_sent"]
        self.assertEqual(len(sent), 501)
        self.assertEqual(sent[:3], [f"{0:032x}", ID_A, f"{1:032x}"])
        self.assertNotIn(ID_DEFAULT, sent)

    def test_content_update_lists_without_platform_filter(self):
        policies = [
            {"id": ID_A, "name": "a", "precedence": 1},
            {"id": ID_B, "name": "b", "precedence": 2},
        ]
        self.mock_client.command.side_effect = [_ok(policies), _ok()]
        result = self._call(
            policy_type="content_update", platform_name=None, move_id=ID_B, place_first=True
        )
        listing, update = self.mock_client.command.call_args_list
        self.assertEqual(listing[0][0], "queryCombinedContentUpdatePolicies")
        self.assertNotIn("filter", listing[1]["parameters"])
        self.assertEqual(update[1]["body"], {"ids": [ID_B, ID_A]})
        self.assertEqual(result["ids_sent"], [ID_B, ID_A])

    def test_unknown_or_default_move_id_is_rejected(self):
        for move_id in (ID_D, ID_DEFAULT):
            with self.subTest(move_id=move_id):
                self.mock_client.command.reset_mock()
                self.mock_client.command.side_effect = [_ok(self._policies())]
                result = self._call(move_id=move_id, place_first=True)
                self.assertIn("error", result[0])
                self.assertIn(move_id, result[0]["error"])
                self.assertEqual(self.mock_client.command.call_count, 1)

    def test_unknown_anchor_is_rejected(self):
        self.mock_client.command.side_effect = [_ok(self._policies())]
        result = self._call(move_id=ID_A, place_after=ID_D)
        self.assertIn("error", result[0])
        self.assertIn(ID_D, result[0]["error"])
        self.assertEqual(self.mock_client.command.call_count, 1)

    def test_listing_error_is_returned(self):
        self.mock_client.command.return_value = {
            "status_code": 403,
            "body": {"errors": [{"code": 403, "message": "access denied"}]},
        }
        result = self._call(move_id=ID_A, place_first=True)
        self.assertIn("error", result[0])
        self.assertEqual(self.mock_client.command.call_count, 1)

    def test_invalid_mode_combinations_make_no_call(self):
        for kwargs in (
            {"ids": [ID_A], "move_id": ID_B, "place_first": True},
            {"move_id": ID_A},
            {"move_id": ID_A, "place_first": True, "place_after": ID_B},
            {"move_id": ID_A, "place_after": ID_A},
            {"place_first": True},
            {"move_id": ID_A, "place_first": True, "platform_name": None},
        ):
            with self.subTest(kwargs=kwargs):
                result = self._call(**kwargs)
                self.assertIn("error", result[0])
        self.mock_client.command.assert_not_called()

    def test_complete_mode_unchanged(self):
        self.mock_client.command.return_value = _ok()
        result = self._call(ids=[ID_B, ID_A])
        self.assertEqual(result, [])
        self.assertEqual(self.mock_client.command.call_count, 1)
        self.assertEqual(
            self.mock_client.command.call_args[1]["body"],
            {"ids": [ID_B, ID_A], "platform_name": "Windows"},
        )
