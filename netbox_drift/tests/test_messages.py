"""Brief deviation/fix wording, and how the problem is laid out on the page."""
from decimal import Decimal

from django.test import SimpleTestCase

from ..engine import messages as msg
from ..problem import render


class MessageTests(SimpleTestCase):
    def test_values(self):
        self.assertEqual(msg.format_value(None), "not set")
        self.assertEqual(msg.format_value(""), "not set")
        self.assertEqual(msg.format_value([]), "not set")
        self.assertEqual(msg.format_value(True), "enabled")
        self.assertEqual(msg.format_value(False, "enabled"), "disabled")
        self.assertEqual(msg.format_value(1_000_000, "speed"), "1 Gbps")
        self.assertEqual(msg.format_value(100_000, "speed"), "100 Mbps")
        self.assertEqual(msg.format_value(2_500_000, "speed"), "2.5 Gbps")
        self.assertEqual(msg.format_value(16384, "mb"), "16.384 GB")
        self.assertEqual(msg.format_value(512, "mb"), "512 MB")
        self.assertEqual(msg.format_value("tagged-all", "mode"), "tagged (all)")
        self.assertEqual(msg.format_value(10, "vlan", {10: "Production"}), "10 (Production)")
        self.assertEqual(msg.format_value(11, "vlan", {10: "Production"}), "11")
        self.assertEqual(msg.format_value([30, 10, 20], "vlans"), "10, 20, 30")
        self.assertEqual(msg.format_value(Decimal("6.00")), "6")  # vCPUs
        self.assertEqual(msg.format_value(Decimal("1.50")), "1.5")

    def test_texts(self):
        self.assertEqual(msg.change("MTU", 1532, 9216), "MTU: 1532 → 9216")
        self.assertEqual(msg.change("Untagged VLAN", None, 10, "vlan", {10: "Prod"}), "Untagged VLAN: not set → 10 (Prod)")
        text = msg.text
        self.assertEqual(text(msg.not_in_netbox("interface", "Gi1/0/9", "1 Gbps, up")),
                         "Not in NetBox: interface Gi1/0/9; Seen as: 1 Gbps, up")
        self.assertEqual(text(msg.not_in_netbox("VM", "app-01")), "Not in NetBox: VM app-01")
        self.assertEqual(text(msg.not_seen(2, "Active")), "Not seen for 2 snapshots; In NetBox: Active")
        self.assertEqual(text(msg.not_seen(1)), "Not seen for 1 snapshot")
        self.assertEqual(msg.brief("a  b\n c"), "a b c")
        self.assertEqual(len(msg.brief("x" * 600)), 500)

    def test_parts_as_text(self):
        """Each change is its own clause; the reason keeps the ' · no fix:' form Deviation.problem splits on."""
        vlans = msg.parts(lines=[msg.change_line("Tagged VLANs", [], [20, 10], "vlans"),
                                 msg.change_line("802.1Q mode", None, "tagged", "mode")])
        self.assertEqual(msg.text(vlans), "Tagged VLANs: not set → 10, 20; 802.1Q mode: not set → tagged")
        cable = msg.parts("No cable in NetBox", [msg.line("LLDP sees", "MAC aa:bb")], msg.no_fix("it matches nothing"))
        self.assertEqual(msg.text(cable), "No cable in NetBox; LLDP sees: MAC aa:bb · no fix: it matches nothing")
        meraki = msg.parts("Network X isn't mapped", [msg.sentence("Its devices aren't compared.")],
                           msg.next_step("map it on the data source page"))
        self.assertEqual(msg.text(meraki),
                         "Network X isn't mapped. Its devices aren't compared. · next: map it on the data source page")
        owned = msg.parts(lines=[msg.change_line("Description", "a", "b")], note=msg.info("NetBox-owned"))
        self.assertEqual(msg.text(owned), "Description: a → b (NetBox-owned)")
        self.assertEqual(msg.text(msg.parts("Config differs", [msg.counts_line("Lines", 9, 3)])),
                         "Config differs; Lines: +9 −3")
        self.assertEqual(msg.text(msg.parts("x", [msg.line("Empty", ""), None])), "x")  # empty facts are left out

    def test_vlan_diff(self):
        both = msg.change_line("Tagged VLANs", [10, 20, 40], [10, 20, 30, 70], "vlans")
        self.assertEqual((both["added"], both["removed"], both["now"]), (["30", "70"], ["40"], ["10", "20", "30", "70"]))
        self.assertEqual(msg.line_text(both), "Tagged VLANs: +30, +70, −40 (now 10, 20, 30, 70)")
        removed_only = msg.change_line("Tagged VLANs", [10, 20], [10], "vlans")
        self.assertEqual(msg.line_text(removed_only), "Tagged VLANs: −20 (now 10)")
        # One side empty: the full list says it all.
        self.assertNotIn("now", msg.change_line("Tagged VLANs", [], [10], "vlans"))
        self.assertEqual(msg.line_text(msg.change_line("Tagged VLANs", [10], [], "vlans")), "Tagged VLANs: 10 → not set")

    def test_render(self):
        html = str(render(msg.parts(lines=[msg.change_line("Tagged VLANs", None, [10], "vlans"),
                                           msg.change_line("802.1Q mode", None, "tagged", "mode")],
                                    note=msg.no_fix("VLAN 43 isn't available"))))
        self.assertEqual(html.count('<span class="fw-medium">'), 2)  # one line per changed field
        self.assertIn('<span class="text-secondary fst-italic">not set</span>', html)
        self.assertIn('<span class="fw-semibold text-warning">No fix:</span> <span class="text-secondary">'
                      'VLAN 43 isn&#x27;t available</span>', html)
        diff = str(render(msg.parts(lines=[msg.change_line("Tagged VLANs", [10, 40], [10, 30], "vlans")])))
        self.assertIn('<span class="fw-semibold text-success">+30</span>', diff)
        self.assertIn('<span class="fw-semibold text-danger">−40</span>', diff)
        self.assertIn('title="10, 30">now 2 VLANs', diff)
        nxt = str(render(msg.parts("Headline", [msg.line("Seen as", "x", "hint")], msg.next_step("do it"))))
        self.assertIn('<span class="fw-semibold">Headline</span>', nxt)  # bold only when lines follow
        self.assertIn('<span class="fw-semibold text-primary">Next:</span>', nxt)
        self.assertIn('x <span class="text-secondary">(hint)</span>', nxt)
        self.assertEqual(str(render(msg.parts("Only a headline"))), '<div class="drift-problem"><div>Only a headline</div></div>')
        # Escaped, compliance emphasis, info notes left to the badge, old rows, inline.
        self.assertIn("&lt;b&gt;", str(render(msg.parts("<b>"))))
        self.assertIn("<strong>100%</strong> utilised", str(render(msg.parts("100% utilised", emphasis="100%"))))
        self.assertNotIn("owned", str(render(msg.parts(lines=[msg.line("A", "b")], note=msg.info("owned")))))
        self.assertEqual(str(render({}, "plain <message>")), "plain &lt;message&gt;")
        inline = str(render(cable_parts(), inline=True))
        self.assertNotIn("<div", inline)
        self.assertIn(" · </span>", inline)


def cable_parts():
    return msg.parts("No cable in NetBox", [msg.line("LLDP sees", "sw2 e1")], msg.no_fix("why"))
