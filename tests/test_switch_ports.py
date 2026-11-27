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

    def test_redirect_not_followed(self):
        handler = scanopy.NoRedirect()
        self.assertIsNone(handler.redirect_request(None, None, 302, "", {}, "https://other.example.org/"))
