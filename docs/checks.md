# Checks, compliance rules and matching

A **check** compares one thing the network reports with NetBox (an interface's VLANs, a VM's memory, whether a
device is documented at all) and raises a deviation for every difference. **Compliance rules** do the same for NetBox
data on its own, with no network data involved. This guide covers both, plus how Drift matches what it sees to NetBox
objects and decides which source to believe.

* [The Checks page](#the-checks-page)
* [Changing a check](#changing-a-check)
* [Built-in catalogue](#built-in-catalogue)
* [Compliance rules](#compliance-rules)
* [Cabling (LLDP/CDP)](#cabling-lldpcdp)
* [Matching](#matching)
* [Sources of truth](#sources-of-truth)
* [Missing objects](#missing-objects)
* [NetBox-owned fields](#netbox-owned-fields)

## The Checks page

**Drift → Checks** groups the built-in checks by area (devices & hardware, interfaces & MACs, VLANs, IP addressing,
wireless, cabling, services, virtualisation, config). Each row has an on/off switch, its severity, how many fields it
compares and which devices it applies to, and how many deviations it has open. Search by name or field (e.g. `MTU`), or
filter by state, severity and area.

![Checks](images/checks-list.png)

A check's page explains it: what it finds, an example deviation, how each field is compared, what the one-click fix
does (or why there is none), which devices or VMs it applies to, and its open deviations.

![A check](images/check-detail.png)

## Changing a check

**Edit** on a check's page (or the switch on the list) changes:

- **On/off**, with the switch on the list or on the edit page.
- **Severity**, given to the check's deviations (open ones change at the next snapshot).
- **Compared fields**, for checks that compare details: untick a field to stop comparing it. At least one must stay;
  to stop the check altogether, turn it off.
- **Scope**: limit the check to devices/VMs by site, region, role, platform, manufacturer (devices only), tag, status
  or any other NetBox filter in URL form. Checks about things not in NetBox yet (undocumented devices, VMs, clusters,
  prefixes, ARP entries) and duplicate-IP detection have no device to filter on, so they can't be scoped. A scope must
  match at least one device or VM, and every filter must be a real NetBox filter with a valid value.
- **Ignored config lines** for the config check: your patterns are added to a built-in list (`^!`, blank lines, banner
  lines, `^ntp clock-period`, `^end$`) that always applies.

![Editing a check](images/check-edit.png)

Changes that stop the check finding something close the affected open deviations straight away, with a note saying
why (check turned off, field no longer compared, outside the new scope). The edit page lists them and asks you to
confirm first; the list's switch asks in a dialog; the REST API closes them on save. Turned back on, the check finds
them again at the next snapshot.

Checks can't be added, renamed or deleted, in the UI or the API: the engine only runs the built-in catalogue
(`engine/catalogue.py`). Names and wording are refreshed from the catalogue on `migrate` (or
`manage.py drift_sync_checks`), keeping your settings. For your own rules about NetBox data, use
[compliance rules](#compliance-rules).

## Built-in catalogue

| Check (slug) | Area | Kind | Default severity | Compares | Can be limited to | One-click fix |
| --- | --- | --- | --- | --- | --- | --- |
| Undocumented device (`device-undocumented`) | Devices & hardware | undocumented | high | - | no | Create the device (you choose its site and role) |
| Documented device not seen (`device-missing`) | Devices & hardware | missing | high | - | devices | Set the status to offline or decommissioning |
| Device details differ (`device-fields`) | Devices & hardware | mismatch | medium | Hostname, Serial, Model / device type, Platform, OS version, Role, Status | devices | Update the device |
| Primary IP differs (`device-primary-ip`) | Devices & hardware | mismatch | low | Primary IP | devices | Set the primary IPv4 to the management address, once it is on the device |
| Out-of-band IP not set (`device-oob-ip`) | Devices & hardware | mismatch | low | OOB IP | devices | Set the OOB IP to the address the iDRAC answered on, once it is in NetBox |
| Undocumented module (`module-undocumented`) | Devices & hardware | undocumented | low | - | devices | Install the module (adding or renaming its bay), choosing or creating its module type |
| Module details differ (`module-fields`) | Devices & hardware | mismatch | low | Serial, Model | devices | Update the serial; remember an iDRAC model name for the module type |
| Undocumented inventory item (`inventoryitem-undocumented`) | Devices & hardware | undocumented | low | - | devices | Create the inventory item |
| Inventory item details differ (`inventoryitem-fields`) | Devices & hardware | mismatch | low | Serial, Part ID | devices | Update the inventory item |
| Undocumented interface (`interface-undocumented`) | Interfaces & MACs | undocumented | medium | - | devices | Create the interface |
| Server NIC not tied to a NetBox port (`host-nic-identity`) | Interfaces & MACs | undocumented | low | - | devices | Record the MAC and label on the physical port (chosen in a form when unknown) and delete the duplicate; for iDRAC ports, the MAC only |
| Interface named by ESXi, not the iDRAC (`interface-name-idrac`) | Interfaces & MACs | mismatch | low | Name | devices | Rename the interface, keeping the vmnic name as its label |
| Documented interface not seen (`interface-missing`) | Interfaces & MACs | missing | low | - | devices | Mark the interface disabled |
| Interface settings differ (`interface-fields`) | Interfaces & MACs | mismatch | low | Enabled, Speed, MTU, Description, 802.1Q mode, Type (off) | devices | Update the interface |
| Interface VLANs differ (`interface-vlans`) | Interfaces & MACs | relationship | medium | Untagged VLAN, Tagged VLANs | devices | Update the interface's VLANs |
| LAG membership differs (`interface-lag`) | Interfaces & MACs | relationship | medium | Parent LAG | devices | Set the parent LAG |
| Undocumented MAC address (`mac-undocumented`) | Interfaces & MACs | undocumented | low | - | devices and VMs | Create and assign the MAC address |
| VLAN on device not in NetBox (`vlan-undocumented`) | VLANs | undocumented | low | - | devices | Create the VLAN in the device's site or a group you choose |
| VLAN name differs (`vlan-fields`) | VLANs | mismatch | info | Name | devices | Rename the VLAN |
| VLAN no longer seen (`vlan-missing`) | VLANs | missing | low | - | no (Meraki VLANs it reported before) | Set the status to deprecated |
| Undocumented IP address (`ip-undocumented`) | IP addressing | undocumented | medium | - | devices and VMs | Create the IP address |
| Documented IP not seen (`ip-missing`) | IP addressing | missing | low | - | devices and VMs | None |
| IP on a different interface (`ip-assignment`) | IP addressing | relationship | medium | - | devices and VMs | Reassign the IP to the interface it was seen on |
| IP in wrong VRF (`ip-vrf`) | IP addressing | mismatch | medium | VRF | devices and VMs | Move the IP to the VRF it was seen in |
| IP DNS name differs (`ip-dns-name`) | IP addressing | mismatch | low | DNS name | devices and VMs | Set the DNS name |
| IP outside any documented prefix (`ip-no-prefix`) | IP addressing | compliance | low | - | devices and VMs | Create the containing prefix (you confirm it) |
| Duplicate IP observed (`ip-duplicate`) | IP addressing | compliance | high | - | no | None |
| IP seen in ARP but not in NetBox (`arp-undocumented`) *(off by default)* | IP addressing | undocumented | info | - | no | Create the IP address |
| IP has no DNS name in NetBox (`ip-dns-missing`) | IP addressing | mismatch | low | - | no (the source's addresses) | Set the DNS name from DNS |
| IP DNS name differs from DNS (`ip-dns-mismatch`) | IP addressing | mismatch | medium | - | no (the source's addresses) | Set the DNS name from DNS |
| IP has several DNS records (`ip-dns-multiple`) | IP addressing | compliance | low | - | no (the source's addresses) | None |
| IP DNS name not in DNS (`ip-dns-no-record`) | IP addressing | compliance | low | - | no (the source's addresses) | None |
| DNS name points elsewhere (`ip-dns-forward`) | IP addressing | compliance | low | - | no (the source's addresses) | None |
| Host online but not in NetBox (`scan-undocumented`) | IP addressing | undocumented | medium | - | no | Create the IP address (DNS name, status, description and tag editable), optionally assigned to a device or VM interface and made its primary IP |
| Documented IP not responding (`scan-not-responding`) *(off by default)* | IP addressing | missing | low | - | no (the swept addresses) | Set the status to deprecated or reserved |
| Undocumented prefix (`prefix-undocumented`) | IP addressing | undocumented | low | - | no | Create the prefix (you confirm it) |
| Prefix details differ (`prefix-fields`) | IP addressing | mismatch | low | VLAN, Site scope, Description | no | Update the prefix |
| Prefix no longer seen (`prefix-missing`) | IP addressing | missing | low | - | no (Meraki or Azure prefixes the source reported before) | Set the status to deprecated |
| SSID not in NetBox (`wlan-undocumented`) | Wireless | undocumented | medium | - | no | Create the Wireless LAN at the site, with its VLAN and security |
| SSID settings differ (`wlan-fields`) | Wireless | mismatch | low | VLAN, Authentication, Cipher | no | Update the Wireless LAN |
| SSID no longer broadcast (`wlan-missing`) | Wireless | missing | low | - | no (Wireless LANs it reported before) | Set the status to disabled |
| Uncabled interface with live neighbour (`cable-missing`) | Cabling | relationship | medium | - | devices | Create the cable between the two interfaces |
| Cable peer differs from neighbour (`cable-mismatch`) | Cabling | relationship | high | - | devices | None |
| Undocumented service (`service-undocumented`) | Services | undocumented | low | - | devices and VMs | Create the service |
| Undocumented cluster (`cluster-undocumented`) | Virtualisation | undocumented | medium | - | no | Create the cluster |
| Undocumented virtual machine (`vm-undocumented`) | Virtualisation | undocumented | medium | - | no | Create the VM |
| Documented VM not seen (`vm-missing`) | Virtualisation | missing | medium | - | VMs | Set the status to offline |
| VM details differ (`vm-fields`) | Virtualisation | mismatch | low | vCPUs, Memory, Disk, Power state, Cluster, Name, VM UUID (serial), Site, Tenant, Role, Platform, Primary IP | VMs | Update the VM |
| Undocumented VM interface (`vminterface-undocumented`) | Virtualisation | undocumented | low | - | VMs | Create the VM interface |
| Documented VM interface not seen (`vminterface-missing`) | Virtualisation | missing | low | - | VMs | None |
| VM interface details differ (`vminterface-fields`) | Virtualisation | mismatch | low | MAC address, Enabled, Untagged VLAN | VMs | Update the VM interface |
| Undocumented virtual disk (`virtualdisk-undocumented`) | Virtualisation | undocumented | low | - | VMs | Create the virtual disk |
| Virtual disk size differs (`virtualdisk-fields`) | Virtualisation | mismatch | low | Size | VMs | Update the size |
| Running config differs from template (`config-compliance`) | Config | config | medium | - | devices | None |

Comparators are pluggable per field: `exact`, `iexact`, `interface_name` (`Gi0/1` = `GigabitEthernet0/1`,
`Eth 1/1/1` = `ethernet1/1/1`), `hostname` (lower-case, domain stripped, `hostname_regex`), `numeric` (with
`tolerance` or `tolerance_percent`), `set` (order-insensitive, e.g. tagged VLANs), `version` (semantic), `version_in`
(version contained in text, e.g. a platform name), `mac`, `ip`, and object-aware `device_type`, `platform` and
`power_state`.

## Compliance rules

A compliance rule finds NetBox objects that break a rule of yours: an active device with no primary IP, a prefix over
90% utilised, a device name that doesn't follow the naming convention. Each object that breaks it is a `compliance`
deviation, handled like any other. Rules run daily and on demand with **Evaluate now** on **Drift → Compliance
Rules**.

![Compliance rules](images/compliance-rules.png)

The built-in rules (enable the ones you want):

| Compliance rule | Model | Library rule | Severity | Enabled |
| --- | --- | --- | --- | --- |
| Active device without primary IP | `dcim.device` | `device_no_primary_ip` | low | yes |
| Device in rack without position | `dcim.device` | `rack_without_position` | low | yes |
| Device without a contact | `dcim.device` | `no_contact` | low | yes |
| Orphaned IP address | `ipam.ipaddress` | `orphaned_ip` | info | no |
| IP address recorded more than once | `ipam.ipaddress` | `duplicate_ip` | low | yes |
| Prefix over utilisation threshold | `ipam.prefix` | `prefix_utilisation` | medium | yes |
| Device naming convention | `dcim.device` | `name_regex` | info | no |
| Required custom fields empty | `dcim.device` | `required_custom_fields` | low | no |

*Device without a contact* finds devices with no contact on their own **Contacts** tab, whatever the contact's role. A
contact on the device's site or tenant doesn't count. It looks at every device; to narrow it, give the rule a filter
such as `status=active`. If you don't record contacts, turn the rule off: untick **Enabled** on it, and its open deviations
close the next time the rules run. You can add the same rule for virtual machines.

*IP address recorded more than once* finds an address that NetBox itself holds twice in the same VRF, whatever the masks
(`10.0.0.11/16` and `10.0.0.11/32`). It raises one deviation per address, on the copy that looks spare, and lists every
copy with where it's assigned and whether it's a primary or out-of-band IP. Addresses whose copies all have a shared
role (VIP, VRRP, anycast and so on) are left out. There is no fix: delete the copy you don't need in NetBox. To stop
new ones, turn on `ENFORCE_GLOBAL_UNIQUE`, or *Enforce unique space* on the VRF. The *Duplicate IP observed* check is
different: it finds one address in use on several devices.

Compliance rules use either a vetted rule library (no user Python is ever executed) or a NetBox filter set where
matching objects are violations. The filter is written the way it appears after `?` in the NetBox list URL (or the
whole URL pasted), e.g. object type *Device* with filter `status=active&tenant_id__n=3`. Library rules show their
own settings (utilisation threshold, name pattern, required custom fields).

A rule's message can contain `{object}`, `{detail}` and `{rule}`; no other placeholder is accepted. When a rule's
filter stops being valid (the site it names was deleted, say), the rule isn't evaluated: the job log says so and its
open deviations stay as they are until you correct the filter. A check whose scope filter is invalid is skipped in
the same way, with a warning on the snapshot.

Data quality fixes that are not deterministic link to a pre-filled NetBox edit form.

## Cabling (LLDP/CDP)

Neighbours come from the Dell, Meraki and Dell iDRAC collectors (and IOS via NAPALM). For each neighbour on a port with no
NetBox cable, Drift works out which NetBox device and port it is:

1. **Advertised name** (normalised like device hostnames; Meraki's `Meraki MS250-48FP - BR-SW-02` becomes
   `BR-SW-02`; OS10's `Not Advertised` counts as no name).
2. **Stack name**: a name matching a virtual chassis resolves to the member whose `vc_position` equals the port's
   unit number (`Gi2/0/5` → member 2).
3. **Chassis MAC**, via NetBox MAC addresses (iDRACs report only this, so the switches' chassis MACs must be in
   NetBox, e.g. on their management interfaces).
4. **Management IP**, only when no name was advertised. If a name is advertised but not in NetBox, the IP is
   ignored, because stale NetBox IPs would otherwise point at the wrong device.

The remote port is matched by name. When it doesn't match (access points report `0`), the device's single wired
data port is used if there is exactly one (management, LAG, virtual and wireless interfaces excluded).

When both ends resolve and are free, the deviation carries a **create cable** fix. A link reported from both ends is
one deviation (keyed on the port pair). A neighbour on the same device or stack is reported as a **loop** with no
fix, also once per pair of ports (`Loop on sw2` / `LLDP links: ethernet1/1/1 ↔ ethernet1/1/2`). Otherwise the
message says what LLDP/CDP sees, then why there's no fix and what to do first:
`LLDP sees: sw9 Gi1/0/1` / `No fix: There's no sw9 in NetBox: add it first`; `No fix: There's no port
called ethernet9/9/9 on sw2 in NetBox: add or rename the port`; `No fix: that port already has a cable in NetBox: check which
cable is right`; `LLDP sees: only a MAC address (...)` / `No fix: it matches nothing in NetBox`; or for a server NIC
that sends LLDP itself, `LLDP sees: ESX-02 adapter vmnic7 (MAC ...)` / `No fix: that adapter isn't tied to a
NetBox port yet…` (resolve its *Server NIC not tied to a NetBox port* deviation first).

## Matching

Top-level observations (devices, clusters, VMs) are matched in priority order, stopping at the first unique hit:

1. Explicit link: the object's identity in Drift's own *Object identities* table (recorded only when an approved fix
   creates the object; see below).
2. Serial number (for a VM, the vCenter instance UUID or BIOS UUID, or the Azure VM ID, recorded as its serial).
3. The plugin's own match from this source's previous snapshot.
4. Primary / management IP (any IP assigned to the device, primary IPv4/IPv6 or OOB IP).
5. Name: the full name first, then normalised (without its domain), so `sw1.london` and `sw1.paris` are two devices.
   A VM's name is not used when NetBox has it on a VM whose serial is the UUID of another reported VM.
6. MAC address.

### Object identities

When a fix creates a device, cluster or VM, Drift records the source's ID for it (a vCenter VM's instance UUID, or
the `external_id` a push source sends) in its own table, shown on each data source's *Identities* tab. This keeps the
object recognised across renames. The table is Drift's, not a NetBox custom field, so tidying custom fields can't wipe
it:

- Only applied fixes write it. There is no add, edit, import or bulk delete, and the API is read-only.
- An ID belongs to its source: another source with the same ID doesn't match through it.
- Device, VM and cluster pages show a *Drift identity* panel. *Unlink* (needs the *delete object identity*
  permission) removes one record after a confirmation; Drift then falls back to serial, name and MAC.
- Deleting the object in NetBox removes its identities. The daily maintenance job also removes any whose object is
  gone.
- A fix applied to a branch records the identity as *pending* until the branch is merged; it is dropped if the
  branch is reverted or deleted unmerged.

Upgrading from a version that used the `drift_external_id` custom field copies its values into the table once
(migration 0014), as identities any source may match. Drift no longer creates or writes the custom field; delete
it under *Customization → Custom Fields* whenever you like.

Child objects (interfaces, IPs, VLANs, modules, inventory, disks, services) are matched within their matched parent.
Children of an undocumented parent are covered by the parent's own deviation. Two or more candidates at one step raise
a `compliance` deviation of type *ambiguous identity* instead of guessing. Duplicate IP hosts are disambiguated by exact
mask, then the observed interface, then the global VRF. When the source names a VRF, the same address on another device
in another VRF is a different address: it isn't matched, and the deviation mentions it. When several VRFs, clusters or
module types have the reported name, Drift doesn't pick one.

**Values a source couldn't read.** A field that is absent or `null` is not compared and never written. An empty string
means the same, except where empty is a real answer: description, 802.1Q mode, LAG, VLANs, VRF and wireless security.

**Multiple sources.** When sources disagree on a field, the higher-priority source wins and the deviation lists each
source's value under *Sources disagree*. A source that hasn't reported the object for `source_stale_days` (7 by
default, under Sources of truth in Drift settings) no longer counts. To make one source the authority for a kind of data instead, use sources of
truth.

## Sources of truth

*Drift settings → Sources of truth* chooses, per **data area**, which data source Drift believes:

| Area | Covers | Built-in sources that provide it |
| --- | --- | --- |
| Network device hardware | serial, model, OS version, modules, inventory of network devices | network devices, Meraki |
| Network device ports | interfaces, MACs, VLANs of network devices | network devices, Meraki |
| Network device cabling | LLDP/CDP seen by network devices | network devices, Meraki |
| Server hardware | serial, model, vendor, version, modules (PSUs, NIC cards, controllers) and inventory of physical servers | vCenter, Dell iDRAC |
| Server network ports | physical NICs of servers and their MACs | vCenter |
| Server cabling | LLDP/CDP seen by servers' NICs | vCenter |
| Virtual machines | VMs, VM interfaces, disks, guest IPs | vCenter, Azure |
| Clusters | virtualisation clusters | vCenter, Azure |
| Wireless LANs | SSIDs at each site and their VLAN and security settings | Meraki |

External sources can provide any area. Their observations are placed by type (devices: network device hardware,
interfaces: network device ports, neighbours: network device cabling, VMs: virtual machines), or by an `area` field
on the observation, if that area suits its type (an interface can be a network device's or a server's port, but not a
cluster). An area that doesn't is ignored, with a warning on the snapshot.

For each area, pick:
- **Primary:** only this source raises deviations for the area, including *missing*.
- **Fallback (optional):** used for an object (device or VM) only while the primary has no recent data for it,
  meaning the object isn't in the primary's latest completed snapshot, or that snapshot is older than `source_stale_days` (7 by default).
  For example, a future iDRAC collector could be primary for server network ports, with vCenter as fallback for
  servers without iDRAC access.

Other sources' observations in the area are still collected and matched but raise no deviations, and their values
don't count in field comparisons. Deviations they raised earlier lose that source. If no other source still reports
a deviation, it is resolved with a note naming the source of truth. An area left on *Any source* behaves as
described above: every source is checked and priority breaks ties. Choices are listed read-only at
`/api/plugins/drift/sources-of-truth/`.

## Missing objects

`missing` ("not seen") is raised only when the snapshot came from a source with **Report what's missing** on
(`authoritative` in the API), its scope is **complete**, it finished **without errors**, and the object was absent for
`missing_grace_snapshots` consecutive qualifying snapshots (default 2).

What a source answers for follows from what it collects, so a stray setting can't make it report devices it never
looks at:

| Source | Devices it can report as not seen | VMs |
| --- | --- | --- |
| Network devices, Dell iDRAC | The devices it tried to collect (*Devices to collect*) | — |
| vCenter | ESXi hosts: NetBox devices assigned to a collected cluster | VMs in the collected clusters, less the source's VM filters. Hosts and VMs another vCenter source reported in the last `source_stale_days` (7) are left out |
| Azure | None. Address spaces and subnets it reported before | VMs in the clusters of the regions it collects, less the source's filters. VMs another Azure source reported in the last `source_stale_days` (7) are left out |
| Meraki | Devices of its Meraki manufacturers at the sites its networks are mapped to; also VLANs, prefixes and Wireless LANs it reported before | — |
| External | Its **Coverage** (sites, regions, device tags, prefixes), narrowed by the sites, devices or manufacturers a snapshot declares. With neither a coverage nor declared sites or devices, nothing | VMs in the clusters a snapshot declares that are inside the **Coverage** (site, VM tags, primary IP). Without a Coverage, nothing, and the snapshot has a warning |

The data source's form and page show what it answers for right now ("13 devices and 214 VMs", each a link to the
list), worked out by the same code as the checks. Check scopes (Checks) still apply on top. Devices and VMs with status planned, staged, offline, decommissioning or inventory are excluded, as are
devices a collector could not reach (`failed_targets`). Missing interfaces and IPs are evaluated only for devices whose
interfaces were reported. An object an ambiguous observation could be counts as seen. Clusters are the NetBox clusters
the snapshot's clusters were matched to; when several have the name and none was matched, nothing is reported missing.

Open deviations of a device the collector could not reach, or that couldn't be told apart from another, are left as
they are rather than resolved.

## NetBox-owned fields

Fields listed under **NetBox-owned fields** in Drift settings are never proposed for overwrite; differences on them are shown as
informational (or hidden). Status is NetBox-owned except for missing → offline/decommissioning and VM power state.

![NetBox-owned fields](images/settings-owned-fields.png)
