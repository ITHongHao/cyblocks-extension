"""A subnet that overlaps another Docker network used to fail deep inside `compose up` with
'Pool overlaps with other one on this address space' and a 300-line build log. Check first and say
which network is in the way."""
import json
import unittest

from backend.deploy import preflight

ENV = {"name": "Demo", "networks": [{"id": "office", "subnets": [
    {"name": "A", "cidr": "172.20.0.0/24", "hosts": []}, {"name": "B", "cidr": "172.21.0.0/24", "hosts": []}]}]}


class SubnetConflictTest(unittest.TestCase):
    def test_overlap_names_the_blocking_network(self):
        existing = [("final_pipeline_default", "172.20.0.0/16"), ("other", "10.0.0.0/8")]
        conflicts = preflight.subnet_conflicts(ENV, existing, project="demo")
        self.assertEqual(conflicts, [("172.20.0.0/24", "final_pipeline_default", "172.20.0.0/16")])

    def test_no_overlap_no_conflict(self):
        self.assertEqual(preflight.subnet_conflicts(ENV, [("x", "192.168.0.0/24")], project="demo"), [])

    def test_the_projects_own_networks_are_not_conflicts(self):
        # a redeploy replaces them; compose handles that itself
        own = [("cyblocks_demo_cyblocks_demo_office", "172.20.0.0/24")]
        self.assertEqual(preflight.subnet_conflicts(ENV, own, project="demo"), [])

    def test_parse_network_inspect_output(self):
        raw = json.dumps([
            {"Name": "bridge", "IPAM": {"Config": [{"Subnet": "172.17.0.0/16"}]}},
            {"Name": "none", "IPAM": {"Config": []}},
            {"Name": "v6", "IPAM": {"Config": [{"Subnet": "fd00::/64"}, {"Subnet": "10.1.0.0/24"}]}}])
        self.assertEqual(preflight.parse_networks(raw), [("bridge", "172.17.0.0/16"), ("v6", "10.1.0.0/24")])

    def test_message_tells_the_user_what_to_do(self):
        msg = preflight.conflict_message([("172.20.0.0/24", "final_pipeline_default", "172.20.0.0/16")])
        self.assertIn("172.20.0.0/24", msg)
        self.assertIn("final_pipeline_default", msg)
        self.assertIn("docker network rm", msg)
        self.assertIn("CIDR", msg)


if __name__ == "__main__":
    unittest.main()
