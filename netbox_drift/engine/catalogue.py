"""
Built-in CheckDefinition and ComplianceRule records, and the wording the Checks pages show for them.

The engine runs checks by slug (engine/checks.py), so this list is the whole catalogue: checks can be turned on or
off, re-graded, narrowed to some devices/VMs and have fields switched off, but not added.

Check specs:
  name, slug, object_type, kind, severity   identity and defaults
  area                                      group on the Checks page (AREAS)
  description                               one sentence: what it finds (shown in the list)
  explain                                   why it matters and when it fires
  example                                   a typical deviation message
  scope                                     what the scope filter applies to: "device", "vm", "device_or_vm", or
                                            None when the check has no device/VM to filter on (scope_reason says why)
  fix / no_fix                              what the one-click fix does, or why there is none
  fields                                    for field comparisons (below)

Field specs: "field" is the observed data key, "netbox" the attribute path read from the NetBox object, "comparator"
one of engine.comparators.COMPARATORS, "apply" the model field a fix writes (omitted when there is no
deterministic fix), "transform" the conversion from observed to NetBox value and "help" extra wording for the page.
"""

F = dict  # readability

AREAS = (
    ("devices", "Devices & hardware"),
    ("interfaces", "Interfaces & MACs"),
    ("vlans", "VLANs"),
    ("ip", "IP addressing"),
    ("cabling", "Cabling"),
    ("wireless", "Wireless"),
    ("services", "Services"),
    ("virtualisation", "Virtualisation"),
    ("config", "Config"),
)

KIND_HELP = {
    "undocumented": "On the network, not in NetBox.",
    "missing": "In NetBox, not seen on the network.",
    "mismatch": "Details differ between the network and NetBox.",
    "relationship": "Links differ: VLANs, LAGs, cables or where an IP is assigned.",
    "compliance": "A problem with the data itself, such as an address outside every prefix.",
    "config": "The running config differs from the config rendered from NetBox.",
}

SCOPE_LABELS = {"device": "devices", "vm": "virtual machines", "device_or_vm": "devices and virtual machines"}

NEW_OBJECT = "It finds things that aren't in NetBox yet, so there's no NetBox device or VM to filter on."
DNS_SCOPE = "It checks the addresses in the prefixes its data source picks: narrow those on the data source."

# Lines the config check always leaves out of the comparison; users add their own on top.
DEFAULT_CONFIG_IGNORE = [r"^!", r"^\s*$", r"^Building configuration", r"^Current configuration",
                         r"^! Last configuration change", r"^ntp clock-period", r"^end$"]

MISSING_RULES = ("Only raised from data sources marked authoritative whose snapshot was complete and finished without "
                 "errors, and only after the object is absent from several snapshots in a row (Drift settings: "
                 "missing grace snapshots).")

BUILTIN_CHECKS = [
    # Devices ------------------------------------------------------------------------------------------------------
    F(slug="device-undocumented", name="Undocumented device", object_type="device", kind="undocumented",
      severity="high", area="devices", scope=None, scope_reason=NEW_OBJECT,
      description="A device answers on the network but isn't in NetBox.",
      explain="Raised when a data source reports a device that can't be matched to any NetBox device by its "
              "Drift ID, serial, management IP, hostname or MAC. Usually a new device that was never documented, "
              "or one whose serial or name was changed in NetBox.",
      example="Not in NetBox: device sw-04; Seen as: C9300-48P, FOC1234X0YZ, 10.0.0.4",
      fix="Create the device (you choose its site and role)"),
    F(slug="device-missing", name="Documented device not seen", object_type="device", kind="missing",
      severity="high", area="devices", scope="device",
      description="An active NetBox device wasn't seen by a source that should have seen it.",
      explain=MISSING_RULES + " Devices that are planned, staged, offline, decommissioning or inventory, and devices "
                              "the collector couldn't reach, are never reported.",
      example="Not seen for 2 snapshots; In NetBox: Active",
      fix="Set the status to offline or decommissioning"),
    F(slug="device-fields", name="Device details differ", object_type="device", kind="mismatch", severity="medium",
      area="devices", scope="device",
      description="A device's hostname, serial, model, platform or OS version differs from NetBox.",
      explain="Compares what each device reports about itself with the matched NetBox device. Each difference is "
              "its own deviation, so you can fix or dismiss them one at a time.",
      example="Serial: FOC1111A1AA → FOC2222B2BB",
      fix="Update the device",
      fields=[
          F(field="hostname", netbox="name", comparator="hostname", apply="name", label="Hostname"),
          F(field="serial", netbox="serial", comparator="iexact", apply="serial", transform="upper",
            label="Serial"),
          F(field="model", netbox="device_type", comparator="device_type", apply="device_type",
            transform="device_type", label="Model / device type",
            help="The fix picks the NetBox device type whose model, part number or slug matches."),
          F(field="platform", netbox="platform", comparator="platform", apply="platform", transform="platform",
            label="Platform"),
          F(field="os_version", netbox="platform.name", comparator="version_in", label="OS version",
            skip_if_documented_blank=True,
            help="Only checked when the NetBox platform name contains a version number (e.g. Dell OS10 10.5.4)."),
          F(field="role", netbox="role.name", comparator="iexact", apply="role", transform="device_role", label="Role",
            help="Reported by Meraki data sources whose device roles are set (a role per kind of Meraki device). "
                 "Compared and fixed even though NetBox owns the role field by default, as it's your own choice."),
          F(field="availability", netbox="status", comparator="device_availability", apply="status",
            transform="availability", label="Status", status_exception=True,
            help="Reported by Meraki data sources. A device is only reported offline once it has been offline (or "
                 "dormant) for longer than the source's offline period."),
      ]),
    F(slug="device-oob-ip", name="Out-of-band IP not set", object_type="device", kind="mismatch", severity="low",
      area="devices", scope="device",
      description="A server's iDRAC answers on an address that isn't the device's out-of-band IP.",
      explain="Raised by Dell iDRAC data sources: the address the iDRAC answered on (its own network port) should be "
              "the device's OOB IP. The fix needs the IP in NetBox on one of the device's interfaces; when it isn't, "
              "apply the iDRAC interface's 'IP not in NetBox' fix first.",
      example="The iDRAC answers on 10.0.10.5, which isn't the out-of-band IP; iDRAC port: iDRAC9",
      fix="Set the device's out-of-band IP"),
    F(slug="device-primary-ip", name="Primary IP differs", object_type="device", kind="mismatch", severity="low",
      area="devices", scope="device",
      description="The address a device is managed on is in NetBox, on the right interface, but isn't its primary IP.",
      explain="Raised by Meraki data sources: a device's LAN IP is recorded on its management interface and should be "
              "its primary IP. When the address isn't in NetBox yet, or is on another interface, the 'IP not in "
              "NetBox' or 'IP on a different interface' deviation is raised instead, and its fix sets the primary IP "
              "too.",
      example="Primary IP: not set → 10.1.10.5/24",
      fix="Set the device's primary IP"),
    # Modules and inventory ----------------------------------------------------------------------------------------
    F(slug="module-undocumented", name="Undocumented module", object_type="module", kind="undocumented",
      severity="low", area="devices", scope="device",
      description="A line card, power supply, NIC card or controller is installed but isn't in NetBox.",
      explain="Raised for modules a device reports that aren't recorded in the matching NetBox module bay. A Dell "
              "iDRAC reports parts by kind of bay and slot (PSU 1, PCIe slot 2, the OCP/integrated NIC, the PERC or "
              "BOSS slot), found whatever the bay is called. With no such bay, the fix adds it, named like the same "
              "model's other servers (else PSU1, PCIe Slot 1, Integrated NIC, PERC Slot, BOSS Slot). When Drift "
              "can't tell which bay it is, you choose it, or the module already in it; the bay is renamed so it's "
              "found from then on. The fix suggests the module type (or lets you pick or create one), remembers the "
              "choice for that part, and removes an inventory item recorded for the same part.",
      example="Not in NetBox: module PWR SPLY,800W,RDNT,DELTA (PSU.Slot.1) in PSU1",
      fix="Install the module (adding or renaming its bay), choosing or creating its module type"),
    F(slug="module-fields", name="Module details differ", object_type="module", kind="mismatch", severity="low",
      area="devices", scope="device",
      description="A module's serial number or model differs from NetBox.",
      explain="Compares each installed module with the NetBox module in the same bay. The model matches the module "
              "type's model, its part number, or a name remembered for it. When an iDRAC names the same part "
              "differently, the fix remembers that name; a genuinely different part has no one-click fix: replace "
              "the module in NetBox by hand.",
      example="Serial: not set → FOC2233X1YZ",
      fix="Update the serial; remember an iDRAC model name for the module type",
      fields=[
          F(field="serial", netbox="serial", comparator="iexact", apply="serial", transform="upper", label="Serial"),
          F(field="model", netbox="module_type.model", comparator="iexact", label="Model"),
      ]),
    F(slug="inventoryitem-undocumented", name="Undocumented inventory item", object_type="inventory_item",
      kind="undocumented", severity="low", area="devices", scope="device",
      description="A PSU, fan, transceiver or other part is reported but isn't in NetBox.",
      explain="Raised for parts a device lists in its inventory that have no matching NetBox inventory item on "
              "that device.",
      example="Not in NetBox: inventory item PSU-1 (C9300-PWR-715WAC)",
      fix="Create the inventory item"),
    F(slug="inventoryitem-fields", name="Inventory item details differ", object_type="inventory_item",
      kind="mismatch", severity="low", area="devices", scope="device",
      description="A part's serial number or part ID differs from NetBox.",
      explain="Compares each reported part with the matching NetBox inventory item on the same device.",
      example="Part ID: not set → C9300-PWR-715WAC",
      fix="Update the inventory item",
      fields=[
          F(field="serial", netbox="serial", comparator="iexact", apply="serial", transform="upper", label="Serial"),
          F(field="part_id", netbox="part_id", comparator="iexact", apply="part_id", label="Part ID"),
      ]),
    # Interfaces ---------------------------------------------------------------------------------------------------
    F(slug="interface-undocumented", name="Undocumented interface", object_type="interface", kind="undocumented",
      severity="medium", area="interfaces", scope="device",
      description="A device has an interface that isn't in NetBox.",
      explain="Raised for each interface a device reports that has no NetBox interface of the same name. Names "
              "are normalised, so Gi1/0/1 matches GigabitEthernet1/0/1. The fix creates the interface, with its "
              "type guessed from the name and speed.",
      example="Not in NetBox: interface Gi1/0/9; Seen as: 1 Gbps, up",
      fix="Create the interface"),
    F(slug="host-nic-identity", name="Server NIC not tied to a NetBox port", object_type="interface",
      kind="undocumented", severity="low", area="interfaces", scope="device",
      description="A server's network adapter (ESXi vmnicN, or an iDRAC port such as NIC.Slot.1-1) isn't tied to a "
                  "physical port in NetBox.",
      explain="vCenter reports server NICs by their OS names. Drift ties each one to a physical NetBox port by its "
              "MAC address and label. This is raised when the port lacks them, or when the adapter is also recorded "
              "as a separate interface. iDRACs report ports by their Dell FQDD: those are tied by MAC, by the names "
              "the port may have in NetBox (NIC in Slot 1 Port 1, Ethernet Slot1/1, ...) or by cable, and only the "
              "MAC is recorded (labels are left to vCenter).",
      example="vmnic2 is NIC Slot3/1; Record on it: MAC 00:11:22:33:44:55 and label vmnic2",
      fix="Record the MAC (and, for vmnics, the label) on the physical port (chosen in a form when unknown) and "
          "delete the duplicate"),
    F(slug="interface-name-idrac", name="Interface named by ESXi, not the iDRAC", object_type="interface",
      kind="mismatch", severity="low", area="interfaces", scope="device",
      description="A server port is recorded under its ESXi name (vmnicN) and its iDRAC source renames ports.",
      explain="Only raised by Dell iDRAC data sources set to rename ESXi-named interfaces. The interface is renamed to "
              "the iDRAC's name in the style the source chooses (Dell description, device-type style or FQDD), and "
              "the ESXi name is kept as its label, which is how vCenter keeps matching it.",
      example="vmnic4 is the iDRAC's NIC in Slot 1 Port 1 (NIC.Slot.1-1); Rename to: NIC in Slot 1 Port 1",
      fix="Rename the interface and keep the ESXi name as its label"),
    F(slug="interface-missing", name="Documented interface not seen", object_type="interface", kind="missing",
      severity="low", area="interfaces", scope="device",
      description="An enabled NetBox interface wasn't reported by its device.",
      explain=MISSING_RULES + " Devices that could only be partly read are skipped.",
      example="Not seen for 2 snapshots; In NetBox: enabled",
      fix="Mark the interface disabled"),
    F(slug="interface-fields", name="Interface settings differ", object_type="interface", kind="mismatch",
      severity="low", area="interfaces", scope="device",
      description="An interface's admin state, speed, MTU, description or 802.1Q mode differs from NetBox.",
      explain="Compares each reported interface with the NetBox interface of the same name. Type is off by default "
              "because collectors rarely know the exact NetBox interface type.",
      example="MTU: 1532 → 9216",
      fix="Update the interface",
      fields=[
          F(field="enabled", netbox="enabled", comparator="exact", apply="enabled", transform="bool",
            label="Enabled"),
          F(field="speed_kbps", netbox="speed", comparator="numeric", apply="speed", transform="int",
            label="Speed", only_when_up=True, skip_if_documented_blank=True),
          F(field="mtu", netbox="mtu", comparator="numeric", apply="mtu", transform="int", label="MTU",
            skip_if_documented_blank=True),
          F(field="description", netbox="description", comparator="exact", apply="description", label="Description"),
          F(field="mode", netbox="mode", comparator="exact", apply="mode", transform="interface_mode",
            label="802.1Q mode", help="An access port on VLAN 1 with no mode in NetBox counts as the default. When "
                                      "a VLAN fix sets the mode too, the mode isn't reported separately."),
          F(field="type", netbox="type", comparator="exact", apply="type", label="Type", enabled=False),
      ]),
    F(slug="interface-vlans", name="Interface VLANs differ", object_type="interface", kind="relationship",
      severity="medium", area="interfaces", scope="device",
      description="An interface's untagged or tagged VLANs differ from NetBox.",
      explain="The fix sets the VLANs, and the 802.1Q mode too when NetBox has none. A fix is only offered when "
              "each VLAN exists exactly once among the VLANs available to the device in NetBox.",
      example="Untagged VLAN: not set → 10 (Production); 802.1Q mode: not set → access",
      fix="Update the interface's VLANs",
      fields=[
          F(field="untagged_vlan", netbox="untagged_vlan.vid", comparator="exact", apply="untagged_vlan",
            transform="vlan", label="Untagged VLAN"),
          F(field="tagged_vlans", netbox="tagged_vlans.vid", comparator="set", apply="tagged_vlans",
            transform="vlans", label="Tagged VLANs"),
      ]),
    F(slug="interface-lag", name="LAG membership differs", object_type="interface", kind="relationship",
      severity="medium", area="interfaces", scope="device",
      description="An interface's parent LAG (port-channel or bond) differs from NetBox.",
      explain="Compares the LAG each member interface belongs to. The fix sets the parent LAG when that LAG "
              "interface exists on the device in NetBox.",
      example="Parent LAG: not set → Po1",
      fix="Set the parent LAG",
      fields=[F(field="lag", netbox="lag.name", comparator="interface_name", apply="lag", transform="lag",
                label="Parent LAG")]),
    F(slug="mac-undocumented", name="Undocumented MAC address", object_type="mac_address", kind="undocumented",
      severity="low", area="interfaces", scope="device_or_vm",
      description="An interface reports a MAC address that isn't recorded on it in NetBox.",
      explain="The fix creates the MAC address and assigns it to the interface, as its primary MAC when it has "
              "none. When the MAC is already assigned elsewhere in NetBox no fix is offered.",
      example="Not in NetBox: MAC 00:11:22:33:44:55",
      fix="Create and assign the MAC address"),
    # VLANs --------------------------------------------------------------------------------------------------------
    F(slug="vlan-undocumented", name="VLAN on device not in NetBox", object_type="vlan", kind="undocumented",
      severity="low", area="vlans", scope="device",
      description="A device has a VLAN configured that isn't available to it in NetBox.",
      explain="Available means a NetBox VLAN with that ID in the device's site, in a VLAN group that covers it, or "
              "global. VLAN 1 is ignored.",
      example="Not in NetBox: VLAN 30 (Voice). No VLAN 30 is available to this device.",
      fix="Create the VLAN in the device's site or a group you choose"),
    F(slug="vlan-fields", name="VLAN name differs", object_type="vlan", kind="mismatch", severity="info",
      area="vlans", scope="device",
      description="A VLAN's name on a device differs from its name in NetBox.",
      explain="Names are compared ignoring case. Info by default because names often differ harmlessly between "
              "devices.",
      example="Name: Users → STAFF-WIFI",
      fix="Rename the VLAN",
      fields=[F(field="name", netbox="name", comparator="iexact", apply="name", label="Name")]),
    F(slug="vlan-missing", name="VLAN no longer seen", object_type="vlan", kind="missing", severity="low",
      area="vlans", scope=None, scope_reason="VLANs are reported per network, not per device.",
      description="A VLAN a Meraki appliance reported before isn't configured on it any more.",
      explain=MISSING_RULES + " Only Meraki data sources, and only VLANs this source matched in its earlier runs, so "
                              "VLANs that live only on switches at the same site are never reported. Nothing is "
                              "reported when a network's VLANs couldn't be read.",
      example="Not seen for 2 snapshots; In NetBox: Active",
      fix="Set the status to deprecated"),
    # IP addressing ------------------------------------------------------------------------------------------------
    F(slug="ip-undocumented", name="Undocumented IP address", object_type="ip_address", kind="undocumented",
      severity="medium", area="ip", scope="device_or_vm",
      description="An IP address configured on an interface isn't in NetBox.",
      explain="The fix creates the IP address and assigns it to the interface it was seen on.",
      example="Not in NetBox: IP 10.0.20.1/24; Seen on: Vlan20",
      fix="Create the IP address"),
    F(slug="ip-missing", name="Documented IP not seen", object_type="ip_address", kind="missing", severity="low",
      area="ip", scope="device_or_vm",
      description="An IP assigned to an interface in NetBox wasn't seen on that interface.",
      explain="Only checked on interfaces where the source reported at least one IP, after the missing grace "
              "period.",
      example="Not seen for 2 snapshots; In NetBox: on Vlan20",
      fix="", no_fix="Whether to unassign or delete the address is a judgement call, so change it in NetBox."),
    F(slug="ip-assignment", name="IP on a different interface", object_type="ip_address",
      kind="relationship", severity="medium", area="ip", scope="device_or_vm",
      description="The IP is in NetBox but assigned to a different interface from the one it was seen on.",
      explain="Usually an address moved to a new interface or device without NetBox being updated.",
      example="Interface: sw-01 Vlan10 → sw-02 Vlan10",
      fix="Reassign the IP to the interface it was seen on"),
    F(slug="ip-vrf", name="IP in wrong VRF", object_type="ip_address", kind="mismatch", severity="medium",
      area="ip", scope="device_or_vm",
      description="An IP's VRF on the device differs from its VRF in NetBox.",
      explain="The fix moves the IP to the NetBox VRF with the same name. If no single VRF has that name, no fix "
              "is offered.",
      example="VRF: global → MGMT",
      fix="Move the IP to the VRF it was seen in",
      fields=[F(field="vrf", netbox="vrf.name", comparator="iexact", apply="vrf", transform="vrf", label="VRF")]),
    F(slug="ip-dns-name", name="IP DNS name differs", object_type="ip_address", kind="mismatch", severity="low",
      area="ip", scope="device_or_vm",
      description="The DNS name reported for an IP address differs from NetBox.",
      explain="vCenter reports the guest's host name (from VMware Tools) for a VM's primary IP, when the source's "
              "'DNS name from the guest host name' option is on. Nothing is compared when no name is reported, "
              "and a short name (app-01) matches NetBox's full name for it (app-01.example.com).",
      example="DNS name: not set → app-01.example.com",
      fix="Set the DNS name",
      fields=[F(field="dns_name", netbox="dns_name", comparator="dns_name", apply="dns_name", label="DNS name")]),
    F(slug="ip-no-prefix", name="IP outside any documented prefix", object_type="ip_address", kind="compliance",
      severity="low", area="ip", scope="device_or_vm",
      description="An IP seen on an interface isn't inside any NetBox prefix.",
      explain="Link-local and loopback addresses and host routes (/32, /128) are ignored. The fix creates the "
              "containing prefix once you confirm it.",
      example="No NetBox prefix contains 10.9.0.5/24",
      fix="Create the containing prefix (you confirm it)"),
    F(slug="ip-duplicate", name="Duplicate IP observed", object_type="ip_address", kind="compliance",
      severity="high", area="ip", scope=None,
      scope_reason="It compares devices with each other, so it always looks at every device.",
      description="The same IP address was seen on more than one device.",
      explain="Usually a real address conflict, or a stale address left on an old device.",
      example="Seen on 2 devices; Devices: sw-01, sw-07",
      fix="", no_fix="Check both devices: Drift can't tell which one is right."),
    F(slug="arp-undocumented", name="IP seen in ARP but not in NetBox", object_type="arp_entry",
      kind="undocumented", severity="info", area="ip", scope=None, scope_reason=NEW_OBJECT,
      description="A host answered ARP but its IP isn't in NetBox.",
      explain="Off by default: ARP tables list every client on a subnet, so this can raise a very large number of "
              "deviations. Turn it on to find undocumented servers and appliances.",
      example="Not in NetBox: IP 10.0.20.57; Seen in: ARP, MAC 00:11:22:33:44:55",
      fix="Create the IP address", enabled=False),
    # DNS (IP addresses sources, DNS records ticked). DNS is taken as right: fixes change NetBox, never DNS.
    F(slug="ip-dns-missing", name="IP has no DNS name in NetBox", object_type="dns_record", kind="mismatch",
      severity="low", area="ip", scope=None, scope_reason=DNS_SCOPE,
      description="DNS has a name for an IP address that has no DNS name in NetBox.",
      explain="Raised when the address's PTR record (or, without one, the only name pointing at it) gives a name "
              "and NetBox's DNS name is empty. With several names you choose which one the fix sets.",
      example="DNS name: not set → app-01.corp.example.com",
      fix="Set the DNS name from DNS"),
    F(slug="ip-dns-mismatch", name="IP DNS name differs from DNS", object_type="dns_record", kind="mismatch",
      severity="medium", area="ip", scope=None, scope_reason=DNS_SCOPE,
      description="An IP address's DNS name in NetBox differs from its PTR record.",
      explain="Names are compared ignoring case and a trailing dot, and a short name (app-01) matches the full name "
              "(app-01.corp.example.com). The fix sets NetBox to the PTR record's name; with several PTR records "
              "you choose which one.",
      example="DNS name: app-01-old.corp.example.com → app-01.corp.example.com",
      fix="Set the DNS name from DNS"),
    F(slug="ip-dns-multiple", name="IP has several DNS records", object_type="dns_record", kind="compliance",
      severity="low", area="ip", scope=None, scope_reason=DNS_SCOPE,
      description="More than one PTR record, or more than one name, points at the same IP address.",
      explain="Usually stale records left behind when a server was rebuilt or renamed. Names pointing at the "
              "address without a PTR record are only found in zones the source can transfer (AXFR).",
      example="PTR records: app-01.corp.example.com, old-app.corp.example.com",
      fix="", no_fix="Remove the stale records on the DNS server: Drift never changes DNS."),
    F(slug="ip-dns-no-record", name="IP DNS name not in DNS", object_type="dns_record", kind="compliance",
      severity="low", area="ip", scope=None, scope_reason=DNS_SCOPE,
      description="NetBox has a DNS name for the address, but DNS has no record for it.",
      explain="Raised when the address has no PTR record and NetBox's name doesn't resolve to it. Either the "
              "record is missing on the DNS server, or the name in NetBox is out of date.",
      example="In NetBox: app-01.corp.example.com; DNS: no PTR record, name not found",
      fix="", no_fix="Create the record on the DNS server, or clear the name in NetBox."),
    F(slug="ip-dns-forward", name="DNS name points elsewhere", object_type="dns_record", kind="compliance",
      severity="low", area="ip", scope=None, scope_reason=DNS_SCOPE,
      description="The name in an address's PTR record resolves to a different address, or not at all.",
      explain="Forward and reverse records disagree: the PTR record says the address is app-01, but app-01 "
              "resolves elsewhere (or nowhere). Often a server that moved address with only one record updated.",
      example="app-01.corp.example.com resolves to: 10.0.5.9 (not 10.0.5.20)",
      fix="", no_fix="Correct the A or PTR record on the DNS server."),
    # Network sweep (IP addresses sources, hosts online ticked)
    F(slug="scan-undocumented", name="Host online but not in NetBox", object_type="scan_host",
      kind="undocumented", severity="medium", area="ip", scope=None, scope_reason=NEW_OBJECT,
      description="An address in a scanned prefix answered, but it isn't in NetBox.",
      explain="The network sweep pings every address its IP addresses source picks (and tries a few TCP ports "
              "for hosts that block ping). The deviation shows the address's DNS records when the source also "
              "checks DNS. Exclude DHCP pools on the data source so clients aren't reported.",
      example="Not in NetBox: IP 10.0.20.57; Answered: ping, ports 22, 443; PTR: app-07.corp.example.com",
      fix="Create the IP address (DNS name, status and description pre-filled; you can change them), optionally "
          "assigned to a device or VM interface and made its primary IP"),
    F(slug="scan-not-responding", name="Documented IP not responding", object_type="scan_host", kind="missing",
      severity="low", area="ip", scope=None, scope_reason=DNS_SCOPE,
      description="An active IP address in a scanned prefix didn't answer the scan.",
      explain="Off by default. Only raised from scans that could ping, after the address hasn't answered several "
              "scans in a row (the data source's setting, or Drift settings: missing grace snapshots). Addresses "
              "with status DHCP or SLAAC, and excluded ranges, aren't checked. Hosts that block ping and every "
              "scanned port look offline, so check before changing anything.",
      example="Not seen for 3 snapshots; In NetBox: Active",
      fix="Set the status to deprecated or reserved", enabled=False),
    F(slug="prefix-undocumented", name="Undocumented prefix", object_type="prefix", kind="undocumented",
      severity="low", area="ip", scope=None,
      scope_reason="Prefixes are reported per network, not per device.",
      description="A subnet configured on the network isn't in NetBox.",
      explain="Reported by Meraki (appliance VLAN subnets) and Azure (virtual networks: each address space as a "
              "container, and each subnet). The fix creates the prefix once you confirm it.",
      example="Not in NetBox: prefix 10.40.0.0/24",
      fix="Create the prefix (you confirm it)"),
    F(slug="prefix-missing", name="Prefix no longer seen", object_type="prefix", kind="missing", severity="low",
      area="ip", scope=None, scope_reason="Prefixes are reported per network, not per device.",
      description="A subnet that Meraki or Azure reported before isn't configured there any more.",
      explain=MISSING_RULES + " Only Meraki and Azure data sources, and only prefixes this source matched in its "
                              "earlier runs. Nothing is reported when a network's VLANs couldn't be read.",
      example="Not seen for 2 snapshots; In NetBox: Active",
      fix="Set the status to deprecated"),
    F(slug="prefix-fields", name="Prefix details differ", object_type="prefix", kind="mismatch", severity="low",
      area="ip", scope=None, scope_reason="Prefixes are reported per network, not per device.",
      description="A prefix's VLAN, site or description differs from what the network reports.",
      explain="Reported by Meraki (appliance VLAN subnets). The VLAN is the one with that ID available at the "
              "network's site (its own, its VLAN groups' or a global one). A prefix scoped to the site, one of its "
              "locations, or a region or site group containing it is at the right site.",
      example="VLAN: 10 → 20",
      fix="Update the prefix",
      fields=[
          F(field="vlan", netbox="vlan.vid", comparator="exact", apply="vlan", transform="site_vlan", label="VLAN"),
          F(field="site", netbox="_site.slug", comparator="iexact", label="Site scope",
            help="The fix scopes the prefix to the network's site."),
          F(field="description", netbox="description", comparator="exact", apply="description",
            label="Description", skip_if_documented_blank=True,
            help="Meraki reports the VLAN's name. NetBox owns descriptions by default, so this is information only "
                 "unless you change that in Drift settings."),
      ]),
    # Wireless -----------------------------------------------------------------------------------------------------
    F(slug="wlan-undocumented", name="SSID not in NetBox", object_type="wireless_lan", kind="undocumented",
      severity="medium", area="wireless", scope=None, scope_reason="SSIDs are reported per site, not per device.",
      description="A site broadcasts an SSID that isn't a NetBox Wireless LAN there.",
      explain="Reported by Meraki for each enabled SSID of a mapped network. A Wireless LAN matches when it has the "
              "same SSID and is scoped to the site (or one of its locations), else to a region or site group "
              "containing it, else to nothing. The fix creates it scoped to the site, with its security and VLAN.",
      example="Not in NetBox: Wireless LAN Corp; Seen as: VLAN 30, wpa-enterprise",
      fix="Create the Wireless LAN at the site"),
    F(slug="wlan-fields", name="SSID settings differ", object_type="wireless_lan", kind="mismatch", severity="low",
      area="wireless", scope=None, scope_reason="SSIDs are reported per site, not per device.",
      description="An SSID's VLAN, authentication or cipher differs from its NetBox Wireless LAN.",
      explain="The VLAN is the one with that ID available at the site, and is only compared on a Wireless LAN "
              "scoped to that site (a Wireless LAN shared by several sites may use different VLANs at each). "
              "Meraki's authentication maps to NetBox's: open, PSK/iPSK = WPA Personal, 802.1X = WPA Enterprise; "
              "WPA2/WPA3 = AES, WPA1 = TKIP, WPA1 and WPA2 = Auto.",
      example="VLAN: 30 → 40",
      fix="Update the Wireless LAN",
      fields=[
          F(field="vlan", netbox="vlan.vid", comparator="exact", apply="vlan", transform="site_vlan", label="VLAN"),
          F(field="auth_type", netbox="auth_type", comparator="exact", apply="auth_type", label="Authentication"),
          F(field="auth_cipher", netbox="auth_cipher", comparator="exact", apply="auth_cipher", label="Cipher"),
      ]),
    F(slug="wlan-missing", name="SSID no longer broadcast", object_type="wireless_lan", kind="missing",
      severity="low", area="wireless", scope=None, scope_reason="SSIDs are reported per site, not per device.",
      description="An SSID a site broadcast before has been turned off or removed.",
      explain=MISSING_RULES + " Only Wireless LANs this source matched in its earlier runs. Nothing is reported "
                              "when a network's SSIDs couldn't be read.",
      example="Not seen for 2 snapshots; In NetBox: Active",
      fix="Set the status to disabled or deprecated"),
    # Cabling ------------------------------------------------------------------------------------------------------
    F(slug="cable-missing", name="Uncabled interface with live neighbour", object_type="neighbor",
      kind="relationship", severity="medium", area="cabling", scope="device",
      description="LLDP/CDP sees a neighbour on an interface that has no cable in NetBox.",
      explain="Drift finds the neighbour's NetBox device and port from its advertised name, stack, chassis MAC or "
              "management IP. When both ends are found and free, the fix creates the cable with a suggested type. "
              "A link seen from both ends is one deviation.",
      example="No cable in NetBox; LLDP sees: core-01 Te1/0/1; Cable type: DAC (passive), 3 m (from the module)",
      fix="Create the cable between the two interfaces"),
    F(slug="cable-mismatch", name="Cable peer differs from neighbour", object_type="neighbor",
      kind="relationship", severity="high", area="cabling", scope="device",
      description="The NetBox cable goes to a different device or port from the one LLDP/CDP shows.",
      explain="Only raised when the neighbour can be identified in NetBox.",
      example="Cable doesn't match; NetBox cable: sw-02 Gi1/0/1; LLDP sees: sw-03 Gi1/0/1",
      fix="", no_fix="Either the cable record or the patching is wrong: check on site."),
    # Services -----------------------------------------------------------------------------------------------------
    F(slug="service-undocumented", name="Undocumented service", object_type="service", kind="undocumented",
      severity="low", area="services", scope="device_or_vm",
      description="A listening service has no NetBox service record.",
      explain="Raised for TCP/UDP services a source reports on a device or VM.",
      example="Not in NetBox: service https (tcp/443)",
      fix="Create the service"),
    # Virtualisation -----------------------------------------------------------------------------------------------
    F(slug="cluster-undocumented", name="Undocumented cluster", object_type="cluster", kind="undocumented",
      severity="medium", area="virtualisation", scope=None, scope_reason=NEW_OBJECT,
      description="A hypervisor cluster isn't in NetBox.",
      explain="Reported by vCenter, or by Azure, where each region is a cluster. The fix creates the cluster once "
              "you confirm its type.",
      example="Not in NetBox: cluster PROD-CL01",
      fix="Create the cluster"),
    F(slug="vm-undocumented", name="Undocumented virtual machine", object_type="virtual_machine",
      kind="undocumented", severity="medium", area="virtualisation", scope=None, scope_reason=NEW_OBJECT,
      description="A VM on a hypervisor isn't in NetBox.",
      explain="Reported by vCenter or Azure. Templates are skipped. The fix creates the VM with its vCPUs, memory, "
              "disk and power state, in the cluster you choose, with the site, tenant, role and platform from the "
              "source's relation rules filled in.",
      example="Not in NetBox: VM app-01; Seen as: powered on · Ubuntu Linux (64-bit)",
      fix="Create the VM"),
    F(slug="vm-missing", name="Documented VM not seen", object_type="virtual_machine", kind="missing",
      severity="medium", area="virtualisation", scope="vm",
      description="An active NetBox VM in a covered cluster wasn't reported.",
      explain=MISSING_RULES + " Only VMs in clusters the source covers are considered.",
      example="Not seen for 2 snapshots; In NetBox: Active",
      fix="Set the status to offline"),
    F(slug="vm-fields", name="VM details differ", object_type="virtual_machine", kind="mismatch",
      severity="low", area="virtualisation", scope="vm",
      description="A VM's vCPUs, memory, disk, power state, cluster, name, UUID, site, tenant, role, "
                  "platform or primary IP differs from NetBox.",
      explain="Compares each reported VM with the matched NetBox VM. Site, tenant, role and platform come from the "
              "source's relation rules (the platform also from a NetBox platform named like the guest OS), and are "
              "only compared where one applies. The primary IP is the address VMware Tools reports as the guest's "
              "own, or in Azure the main private address of the primary adapter; a NetBox primary IP that "
              "is still one of the VM's addresses is left alone, and the fix is offered once the "
              "address is assigned to one of the VM's interfaces.",
      example="Memory: 8 GB → 16 GB",
      fix="Update the VM",
      fields=[
          F(field="vcpus", netbox="vcpus", comparator="numeric", apply="vcpus", transform="int", label="vCPUs"),
          F(field="memory_mb", netbox="memory", comparator="numeric", apply="memory", transform="int",
            label="Memory"),
          F(field="disk_gb", netbox="disk", comparator="numeric", apply="disk", transform="gb_to_mb",
            label="Disk", tolerance_percent=1, skip_if_virtual_disks=True),
          F(field="power_state", netbox="status", comparator="power_state", apply="status", transform="power_status",
            label="Power state", status_exception=True),
          F(field="cluster", netbox="cluster.name", comparator="iexact", apply="cluster", transform="cluster",
            label="Cluster"),
          F(field="name", netbox="name", comparator="iexact", apply="name", label="Name"),
          F(field="vm_uuid", netbox="serial", comparator="iexact", apply="serial", label="VM UUID (serial)",
            skip_if_documented_blank=True),
          # From the vCenter or Azure source's relation rules (or reported by an external source).
          F(field="site", netbox="site.name", comparator="iexact", apply="site", transform="site", label="Site"),
          F(field="tenant", netbox="tenant.name", comparator="iexact", apply="tenant", transform="tenant",
            label="Tenant"),
          F(field="role", netbox="role.name", comparator="iexact", apply="role", transform="vm_role", label="Role"),
          F(field="platform", netbox="platform", comparator="platform", apply="platform", transform="platform",
            label="Platform"),
          F(field="primary_ip", netbox="primary_ip.address", comparator="ip", apply="primary_ip",
            transform="vm_primary_ip", label="Primary IP"),
      ]),
    F(slug="vminterface-undocumented", name="Undocumented VM interface", object_type="vm_interface",
      kind="undocumented", severity="low", area="virtualisation", scope="vm",
      description="A VM's network adapter isn't in NetBox.",
      explain="The fix creates the VM interface, with its MAC address when one is reported.",
      example="Not in NetBox: VM interface Network adapter 2",
      fix="Create the VM interface"),
    F(slug="vminterface-missing", name="Documented VM interface not seen", object_type="vm_interface",
      kind="missing", severity="low", area="virtualisation", scope="vm",
      description="A VM interface in NetBox wasn't reported.",
      explain=MISSING_RULES,
      example="Not seen for 2 snapshots; In NetBox: enabled",
      fix="", no_fix="Delete or rename the interface in NetBox once you've checked the VM."),
    F(slug="vminterface-fields", name="VM interface details differ", object_type="vm_interface", kind="mismatch",
      severity="low", area="virtualisation", scope="vm",
      description="A VM adapter's MAC address, connection state or VLAN differs from NetBox.",
      explain="Compares each reported adapter with the NetBox VM interface of the same name. The VLAN is the port "
              "group's, when it has a single one (not a trunk); the fix uses the NetBox VLAN with that ID available "
              "to the VM (the one named like the port group if there are several) and never creates a VLAN, so "
              "a VLAN NetBox doesn't have is reported without a fix.",
      example="MAC address: not set → 00:50:56:AA:BB:CC",
      fix="Update the VM interface",
      fields=[
          F(field="mac", netbox="primary_mac_address.mac_address", comparator="mac", apply="mac", transform="mac",
            label="MAC address"),
          F(field="enabled", netbox="enabled", comparator="exact", apply="enabled", transform="bool",
            label="Enabled"),
          F(field="untagged_vlan", netbox="untagged_vlan.vid", comparator="exact", apply="untagged_vlan",
            transform="vm_vlan", label="Untagged VLAN"),
      ]),
    F(slug="virtualdisk-undocumented", name="Undocumented virtual disk", object_type="virtual_disk",
      kind="undocumented", severity="low", area="virtualisation", scope="vm",
      description="A VM's disk isn't in NetBox.",
      explain="The fix creates the virtual disk with its size.",
      example="Not in NetBox: disk Hard disk 2; Size: 100 GB",
      fix="Create the virtual disk"),
    F(slug="virtualdisk-fields", name="Virtual disk size differs", object_type="virtual_disk", kind="mismatch",
      severity="low", area="virtualisation", scope="vm",
      description="A VM disk's size differs from NetBox.",
      explain="Sizes within 1% of each other are treated as equal.",
      example="Size: 80 GB → 100 GB",
      fix="Update the size",
      fields=[F(field="size_gb", netbox="size", comparator="numeric", apply="size", transform="gb_to_mb",
                label="Size", tolerance_percent=1)]),
    # Config -------------------------------------------------------------------------------------------------------
    F(slug="config-compliance", name="Running config differs from template", object_type="config", kind="config",
      severity="medium", area="config", scope="device",
      description="A device's running config differs from the config rendered from its NetBox template.",
      explain="Compared line by line, leaving out the lines listed under Ignored lines. The deviation shows a "
              "diff and the lines to paste on the device.",
      example="Running config differs from template; Lines: +9 −3",
      fix="", no_fix="Nothing changes in NetBox: copy the remediation lines to the device."),
]

CATALOGUE = {spec["slug"]: spec for spec in BUILTIN_CHECKS}

COMPARATOR_TEXT = {
    "exact": "must match exactly",
    "iexact": "ignoring case",
    "interface_name": "ignoring how the name is abbreviated (Gi1/0/1 = GigabitEthernet1/0/1)",
    "hostname": "ignoring case and domain",
    "numeric": "as numbers",
    "set": "in any order",
    "version": "as version numbers",
    "version_in": "the reported version must appear in the NetBox platform name",
    "mac": "in any MAC format",
    "ip": "as IP addresses",
    "device_type": "against the NetBox device type's model, part number or slug",
    "platform": "against the NetBox platform's name or slug",
    "power_state": "against the VM status: powered on = active; off = offline, planned, staged, decommissioning or "
                   "failed",
    "device_availability": "against the device status: online = active; offline = offline, failed or "
                           "decommissioning; planned, staged and inventory devices are left alone",
}


def describe_field(spec):
    """How one compared field is judged, in plain words."""
    parts = [COMPARATOR_TEXT.get(spec.get("comparator") or "exact", "must match")]
    if spec.get("tolerance_percent"):
        parts.append(f"within {spec['tolerance_percent']}%")
    elif spec.get("tolerance"):
        parts.append(f"within {spec['tolerance']}")
    if spec.get("transform") == "gb_to_mb":
        parts.append("reported in GB, NetBox stores MB")
    if spec.get("only_when_up"):
        parts.append("only while the link is up")
    if spec.get("skip_if_documented_blank"):
        parts.append("skipped when NetBox has no value")
    if spec.get("skip_if_virtual_disks"):
        parts.append("skipped when the VM has virtual disks in NetBox (those are compared instead)")
    text = "; ".join(parts)
    text = text[:1].upper() + text[1:] + "."
    if spec.get("help"):
        text += f" {spec['help']}"
    return text


def field_fix(spec):
    return "Updated by the fix" if spec.get("apply") else "No automatic fix"


# `message` is the rule's starting template (plain text, names the object). `short` is how the Deviations page
# words it while the template is unchanged: the object has its own column there. `emphasis` is shown in bold.
BUILTIN_COMPLIANCE_RULES = [
    F(name="Active device without primary IP", model="dcim.device", rule="device_no_primary_ip",
      severity="low", filter={"status": ["active"]}, message="{object} is active but has no primary IP.",
      short="Active but has no primary IP.",
      description="An active device or VM that has interfaces has no primary IP address."),
    F(name="Device in rack without position", model="dcim.device", rule="rack_without_position",
      severity="low", message="{object} is in a rack but has no position.", short="In a rack but has no position.",
      description="A device is in a rack but has no rack position."),
    F(name="Device without a contact", model="dcim.device", rule="no_contact", severity="low",
      message="{object} has no contact assigned.", short="No contact assigned.",
      description="A device has no contact assigned to it."),
    F(name="Orphaned IP address", model="ipam.ipaddress", rule="orphaned_ip", severity="info",
      message="{object} is not assigned to any interface.", enabled=False,
      short="Not assigned to any interface.",
      description="An IP address isn't assigned to any interface."),
    F(name="IP address recorded more than once", model="ipam.ipaddress", rule="duplicate_ip", severity="low",
      message="{object} is recorded more than once: {detail}.", short="Recorded more than once: {detail}",
      description="NetBox has the same IP address more than once in one VRF, for example with different masks. "
                  "Delete the copies that aren't needed."),
    F(name="Prefix over utilisation threshold", model="ipam.prefix", rule="prefix_utilisation", severity="medium",
      parameters={"threshold": 90}, message="{object} is {detail}% utilised.",
      short="{detail}% utilised (threshold {threshold}%).", emphasis="{detail}%",
      description="A prefix is at or above its utilisation threshold (point-to-point prefixes aren't counted)."),
    F(name="Device naming convention", model="dcim.device", rule="name_regex", severity="info",
      parameters={"regex": r"^[a-z0-9][a-z0-9-]*$"}, message="{object} does not match the naming convention.",
      short="Doesn't match the naming convention.",
      enabled=False, description="A device's name doesn't follow the naming convention."),
    F(name="Required custom fields empty", model="dcim.device", rule="required_custom_fields", severity="low",
      parameters={"fields": []}, message="{object} is missing: {detail}.", enabled=False,
      short="Missing: {detail}.", emphasis="{detail}",
      description="A device has no value in one of the required custom fields."),
]


# Built-in fields replaced by others: removed from existing checks on sync.
RETIRED_FIELDS = {"vm-fields": {"bios_uuid"}}  # vm_uuid: the serial holds the instance UUID or the BIOS UUID


def sync_builtin_checks():
    """
    Create or refresh built-in checks. Wording (name, description, fix) comes from the catalogue; admin choices
    (enabled, severity, scope, per-field on/off, extra ignored config lines) are kept.
    """
    from django.contrib.contenttypes.models import ContentType

    from ..models import CheckDefinition, ComplianceRule

    for spec in BUILTIN_CHECKS:
        defaults = dict(name=spec["name"], object_type=spec["object_type"], kind=spec["kind"],
                        default_severity=spec["severity"], description=spec["description"],
                        fields=spec.get("fields", []), enabled=spec.get("enabled", True), builtin=True,
                        parameters={}, fix_description=spec.get("fix", ""))
        # A renamed check may collide with an old name held by another row: free the name first.
        CheckDefinition.objects.filter(name=spec["name"]).exclude(slug=spec["slug"]).update(
            name=f"{spec['name']} (old)")
        check, created = CheckDefinition.objects.get_or_create(slug=spec["slug"], defaults=defaults)
        if created:
            continue
        changed = False
        retired = RETIRED_FIELDS.get(spec["slug"], set())
        if any(f.get("field") in retired for f in check.fields or []):
            check.fields = [f for f in check.fields if f.get("field") not in retired]
            changed = True
        known = {f["field"] for f in check.fields or []}
        # Add any new built-in fields, keep existing per-field choices.
        for field in spec.get("fields", []):
            if field["field"] not in known:
                check.fields = [*check.fields, field]
                changed = True
        # Carry built-in wording and behaviour flags onto existing field specs, keeping the admin's on/off choice.
        builtin = {f["field"]: f for f in spec.get("fields", [])}
        merged = []
        for current in check.fields:
            source = builtin.get(current.get("field"), {})
            flags = {k: v for k, v in source.items()
                     if (k.startswith(("skip_", "only_")) and k not in current)
                     or (k in ("label", "help") and current.get(k) != v)}
            merged.append({**current, **flags})
            changed = changed or bool(flags)
        check.fields = merged
        # The config check's built-in ignore lines now always apply: keep only the admin's own lines.
        params = dict(check.parameters or {})
        if "ignore_regex" in params:
            extras = [p for p in params["ignore_regex"] if p not in DEFAULT_CONFIG_IGNORE]
            if extras != params["ignore_regex"]:
                params["ignore_regex"] = extras
                check.parameters = params
                changed = True
        for attr, value in (("name", spec["name"]), ("description", spec["description"]),
                            ("fix_description", spec.get("fix", "")), ("builtin", True)):
            if getattr(check, attr) != value:
                setattr(check, attr, value)
                changed = True
        if changed:
            check.save()
    for spec in BUILTIN_COMPLIANCE_RULES:
        app_label, model = spec["model"].split(".")
        rule, created = ComplianceRule.objects.get_or_create(name=spec["name"], defaults=dict(
            object_type=ContentType.objects.get_by_natural_key(app_label, model), condition_type="library",
            rule=spec["rule"], severity=spec["severity"], filter=spec.get("filter", {}),
            parameters=spec.get("parameters", {}), message_template=spec.get("message", ""),
            description=spec.get("description", ""), enabled=spec.get("enabled", True), builtin=True))
        if not created and rule.builtin and not rule.description and spec.get("description"):
            rule.description = spec["description"]  # wording only: an admin's own description is kept
            rule.save()
