# SPDX-License-Identifier: Apache-2.0
import unittest

from check_gateway_boundary import check_gateway


class GatewayBoundaryTests(unittest.TestCase):
    def test_resolves_package_ids_not_local_names(self):
        direct = {"name": "agent_bridge_missions", "pkg": "other"}
        graph = {
            "packages": [
                {"id": "wire", "name": "agent-bridge-gateway"},
                {"id": "db", "name": "agent-bridge-missions"},
                {"id": "other", "name": "unrelated"},
            ],
            "workspace_members": ["wire", "db"],
            "resolve": {
                "nodes": [
                    {"id": "wire", "deps": [direct]},
                    {"id": "other", "deps": [{"name": "job_api", "pkg": "db"}]},
                    {"id": "db", "deps": []},
                ]
            },
        }
        check_gateway(graph)  # The alias and the transitive edge are both legal.
        direct.update(name="job_api", pkg="db")
        with self.assertRaisesRegex(ValueError, "agent-bridge-missions"):
            check_gateway(graph)
