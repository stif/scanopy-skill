import sys
import unittest
from pathlib import Path
from unittest.mock import Mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import scanopy


class SwitchPortsTests(unittest.TestCase):
    def setUp(self):
        self.host = {
            "id": "switch-id", "name": "access-switch", "network_id": "network-id",
            "last_seen_at": "2026-01-01T00:00:00Z",
            "interfaces": [
                {"if_index": 24, "if_name": "Port24", "oper_status": "Up", "lldp_sys_name": "uplink",
                 "lldp_port_id": {"value": "Port1"}},
                {"if_index": 2, "if_name": "Port2", "oper_status": "Down", "native_vlan_id": "vlan-id",
                 "fdb_macs": ["02:00:00:00:00:01", "02:00:00:00:00:02"]},
            ],
        }
        self.client = Mock()
        self.client.uses_sites.return_value = False
        self.client.data.side_effect = lambda method, path, **kw: {
            "/api/v1/vlans": [{"id": "vlan-id", "vlan_number": 20}],
            "/api/v1/hosts": [{"id": "device-id", "name": "device"}],
            "/api/v1/ip-addresses": [{"host_id": "device-id", "ip_address": "192.0.2.2",
                                       "mac_address": "02-00-00-00-00-01"}],
        }[path]

    def test_snapshot_preserves_order_and_evidence(self):
        report = scanopy.switch_port_report(self.client, self.host, False)
        self.assertFalse(report["live"])
        port, uplink = report["ports"]
        self.assertEqual((port["port"], port["link"], port["native_vlan"]), ("Port2", "Down", 20))
        known, unknown = port["learned_macs"]
        self.assertEqual(known["inventory_matches"][0]["name"], "device")
        self.assertEqual(unknown["inventory_matches"], [])
        self.assertEqual(uplink["neighbor"]["port"], "Port1")
        for call in self.client.data.call_args_list:
            self.assertEqual(call.kwargs["params"]["network_id"], "network-id")

    def test_active_only_does_not_query_unneeded_tables(self):
        report = scanopy.switch_port_report(self.client, self.host, True)
        self.assertEqual([row["port"] for row in report["ports"]], ["Port24"])
        self.client.data.assert_not_called()

    def test_resolver_uses_exact_match_and_rejects_ambiguity(self):
        self.client.data.side_effect = [[{"name": "access-switch-spare"}, self.host], self.host]
        self.assertEqual(scanopy.resolve_switch(self.client, "ACCESS-SWITCH", None), self.host)
        self.client.data.side_effect = None
        self.client.data.return_value = [self.host, {**self.host, "id": "other"}]
        with self.assertRaisesRegex(scanopy.ScanopyError, "Ambiguous"):
            scanopy.resolve_switch(self.client, "access-switch", None)

    def test_current_schema_keeps_neighbor_evidence_and_scopes_requests(self):
        host = {**self.host, "network_id": None, "site_id": "site-id",
                "interfaces": [{**self.host["interfaces"][1], "id": "port-id"}]}
        previous = self.client.data.side_effect
        peers = {"neighbours": [{"neighbor": {"type": "Host", "id": "device-id"}}],
                 "candidates": [{"base": {"evidence": {"lldp_sys_name": "device"}}}]}
        path = "/api/v1/interfaces/port-id/neighbours"
        self.client.data.side_effect = lambda method, route, **kw: peers if route == path else previous(method, route, **kw)
        report = scanopy.switch_port_report(self.client, host, False)
        self.assertEqual(report["site_id"], "site-id")
        self.assertNotIn("network_id", report)
        self.assertEqual(report["ports"][0]["neighbor_details"], peers)
        self.client.data.assert_any_call("GET", "/api/v1/vlans", params={"limit": 0, "site_ids": ["site-id"]})
        self.client.data.assert_any_call("GET", "/api/v1/ip-addresses", params={"limit": 0, "site_id": "site-id"})
        self.client.data.assert_any_call("GET", path)

    def test_sites_alias_dispatches_to_versioned_endpoints(self):
        for version, path in (("0.17.8", "networks"), ("0.20.1", "sites")):
            with self.subTest(version=version):
                client = scanopy.Client("https://scanopy.example.org", "unused")
                client.data = Mock(side_effect=[{"server_version": version}, []])
                self.assertEqual(scanopy.list_networks(client), [])
                client.data.assert_called_with("GET", f"/api/v1/{path}", params={"limit": 0})
                self.assertIs(scanopy.build_parser().parse_args(["networks"]).func, scanopy.cmd_networks)

    def test_current_schema_blocks_legacy_write_helpers(self):
        self.client.uses_sites.return_value = True
        args = scanopy.build_parser().parse_args(["tag-unifi-aps", "role:ap", "--apply"])
        with self.assertRaisesRegex(scanopy.ScanopyError, "not verified"):
            args.func(args, self.client)
        self.client.data.assert_not_called()

    def test_redirect_not_followed(self):
        handler = scanopy.NoRedirect()
        self.assertIsNone(handler.redirect_request(None, None, 302, "", {}, "https://other.example.org/"))
