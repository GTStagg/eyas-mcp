"""
Tests for cloud containers tools (part of CloudModule).
"""

import unittest

from falcon_mcp.modules.cloud.cloud import CloudModule
from tests.modules.utils.test_modules import TestModules


class TestCloudContainersTools(TestModules):
    """Test cases for the cloud containers tools within CloudModule."""

    def setUp(self):
        self.setup_module(CloudModule)

    def test_search_kubernetes_containers(self):
        """Test searching for kubernetes containers."""
        mock_response = {
            "status_code": 200,
            "body": {
                "meta": {"pagination": {"offset": 0, "limit": 1, "total": 2}},
                "resources": ["container_1", "container_2"],
            },
        }
        self.mock_client.command.return_value = mock_response

        result = self.module.search_kubernetes_containers(filter="cloud_name:'AWS'", limit=1)

        self.assertEqual(self.mock_client.command.call_count, 1)
        first_call = self.mock_client.command.call_args_list[0]
        self.assertEqual(first_call[0][0], "ReadContainerCombined")
        self.assertEqual(first_call[1]["parameters"]["filter"], "cloud_name:'AWS'")
        self.assertEqual(first_call[1]["parameters"]["limit"], 1)
        self.assertIn("results", result)
        self.assertEqual(result["results"], ["container_1", "container_2"])
        self.assertEqual(result["pagination"]["total"], 2)

    def test_search_kubernetes_containers_error(self):
        """Test searching for kubernetes containers with API error."""
        self.mock_client.command.return_value = {
            "status_code": 400,
            "body": {"errors": [{"message": "Invalid filter"}]},
        }
        result = self.module.search_kubernetes_containers(filter="invalid_filter")
        self.assertIsInstance(result, list)
        self.assertIn("error", result[0])

    def test_count_kubernetes_containers(self):
        """Test count for kubernetes containers returns an int."""
        self.mock_client.command.return_value = {
            "status_code": 200,
            "body": {"resources": [{"count": 500}]},
        }
        result = self.module.count_kubernetes_containers(filter="cloud_region:'us-1'")

        self.assertEqual(self.mock_client.command.call_count, 1)
        first_call = self.mock_client.command.call_args_list[0]
        self.assertEqual(first_call[0][0], "ReadContainerCount")
        self.assertEqual(first_call[1]["parameters"]["filter"], "cloud_region:'us-1'")
        self.assertEqual(result, 500)
        self.assertIsInstance(result, int)

    def test_count_kubernetes_containers_error(self):
        """Test count for kubernetes containers with API error."""
        self.mock_client.command.return_value = {
            "status_code": 500,
            "body": {"errors": [{"message": "internal error"}]},
        }
        result = self.module.count_kubernetes_containers(filter="invalid_filter")
        self.assertIsInstance(result, dict)
        self.assertIn("error", result)
        self.assertIn("details", result)

    def test_search_images_vulnerabilities(self):
        """Test search for images vulnerabilities."""
        self.mock_client.command.return_value = {
            "status_code": 200,
            "body": {
                "meta": {"pagination": {"offset": 0, "limit": 1, "total": 1}},
                "resources": ["cve_id_1"],
            },
        }
        result = self.module.search_images_vulnerabilities(filter="cvss_score:>5", limit=1)

        self.assertEqual(self.mock_client.command.call_count, 1)
        first_call = self.mock_client.command.call_args_list[0]
        self.assertEqual(first_call[0][0], "ReadCombinedVulnerabilities")
        self.assertEqual(first_call[1]["parameters"]["filter"], "cvss_score:>5")
        self.assertEqual(first_call[1]["parameters"]["limit"], 1)
        self.assertIn("results", result)
        self.assertEqual(result["results"], ["cve_id_1"])
        self.assertEqual(result["pagination"]["total"], 1)

    def test_search_images_vulnerabilities_error(self):
        """Test search for images vulnerabilities with API error."""
        self.mock_client.command.return_value = {
            "status_code": 400,
            "body": {"errors": [{"message": "invalid sort"}]},
        }
        result = self.module.search_images_vulnerabilities(sort="1|1")
        self.assertIsInstance(result, list)
        self.assertIn("error", result[0])


class TestSearchContainerImages(TestModules):
    """Test cases for falcon_search_container_images."""

    def setUp(self):
        self.setup_module(CloudModule)

    def test_returns_images_with_pagination(self):
        image = {"registry": "https://registry.example.com", "repository": "my-app", "tag": "v1", "vulnerabilities": 3}
        self.mock_client.command.return_value = {
            "status_code": 200,
            "body": {"meta": {"pagination": {"offset": 20, "limit": 10, "total": 89}}, "resources": [image]},
        }

        result = self.module.search_container_images(
            filter="cve_id:'CVE-2021-44228'", limit=10, offset=20, sort="vulnerabilities.desc"
        )

        self.mock_client.command.assert_called_once_with(
            "GetCombinedImages",
            parameters={
                "filter": "cve_id:'CVE-2021-44228'",
                "limit": 10,
                "offset": 20,
                "sort": "vulnerabilities.desc",
            },
        )
        self.assertEqual(result["results"], [image])
        self.assertEqual(result["pagination"]["total"], 89)
        self.assertEqual(result["filter_used"], "cve_id:'CVE-2021-44228'")

    def test_no_matches_is_an_empty_envelope(self):
        self.mock_client.command.return_value = {
            "status_code": 200,
            "body": {"meta": {"pagination": {"offset": 0, "limit": 20, "total": 0}}, "resources": None},
        }
        result = self.module.search_container_images(filter="tag:'none'", limit=20, offset=0, sort=None)
        self.assertEqual(result["results"], [])
        self.assertEqual(result["pagination"]["total"], 0)

    def test_api_error_is_returned(self):
        self.mock_client.command.return_value = {
            "status_code": 400,
            "body": {"errors": [{"message": "found unknown filter values: nope"}]},
        }
        result = self.module.search_container_images(filter="nope:'x'", limit=20, offset=0, sort=None)
        self.assertIsInstance(result, list)
        self.assertIn("error", result[0])

    def test_page_past_the_api_window_is_rejected_before_the_call(self):
        result = self.module.search_container_images(filter=None, limit=100, offset=9901, sort=None)
        self.assertIn("10000", result[0]["error"])
        self.mock_client.command.assert_not_called()

    def test_last_page_inside_the_window_is_sent(self):
        self.mock_client.command.return_value = {"status_code": 200, "body": {"resources": []}}
        self.module.search_container_images(filter=None, limit=100, offset=9900, sort=None)
        self.mock_client.command.assert_called_once()


if __name__ == "__main__":
    unittest.main()
