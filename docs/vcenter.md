# VMware vCenter

A **VMware vCenter** data source reads your clusters, ESXi hosts and virtual machines from vCenter and compares them
with NetBox: VMs that aren't documented (or are documented but gone), their vCPUs, memory, disks, power state,
network adapters, guest IP addresses and VLANs, and the ESXi hosts' hardware and physical NICs, including which switch
port each NIC is plugged into.

* [Set up a source](#set-up-a-source)
* [What is collected](#what-is-collected)
* [Filters](#filters)
* [Adding new VMs](#adding-new-vms)
* [Primary IP and DNS name](#primary-ip-and-dns-name)
* [Port group VLANs](#port-group-vlans)
* [VM relation rules](#vm-relation-rules)
* [Host network adapters](#host-network-adapters)

## Set up a source

1. Install the `vcenter` extra and run the [collector worker](setup.md#5-run-the-collector-worker).
2. In vCenter, create a read-only account: a read-only role at the vCenter root, propagated to children.
3. Add it in NetBox as a *vCenter account* [credential](credentials.md).
4. **Drift → Data Sources → Add**, type *VMware vCenter*. Enter the vCenter address, pick the credential, then save.
   To pick clusters, folders, resource pools and port groups from lists, click **Load lists** under the address
   (needs `change` on the credential). A saved source fills them in by itself when you open it.
5. **Test connection**, then **Run now**.

![vCenter source form](images/datasource-edit-vcenter.png)

Settings on the data source (shown when the type is vCenter) are grouped as on the form: *connection* (address,
port, verify TLS), *what to collect* (ESXi host adapters, guest IPs, templates, SRM placeholders), *clusters*,
*virtual machines*, *network adapters and addresses*, *comparing with NetBox* (size units, DNS name from the guest)
and *proposed changes* (statuses Drift leaves alone, powered-off VMs, the cluster type for new clusters). Set the *vCenter account*
credential on the data source itself. The data source page lists the same settings, by name.

## What is collected

- Bulk reads with the property collector: clusters, ESXi hosts (serial, model, vendor, version, management IP), VMs
  (power state, vCPU, memory, disks, NICs with MACs, port groups and their VLAN IDs, guest-reported IPs and host
  name, guest OS, BIOS UUID, folder and resource pool).
- Identity: VM instance UUID (Drift's object identity, recorded when a fix creates the VM), then name
  (within the cluster first), then the VM's serial (its instance UUID, or its BIOS UUID), then the MAC address of
  any of its adapters. The last two find a VM renamed in vCenter, which is then reported as a name change rather
  than a new VM plus a missing one. A VM Drift creates gets its instance UUID as serial. *vCenter UUID (serial)* is
  only compared on VMs whose NetBox serial is filled in, and either UUID counts as a match. Hosts and clusters carry
  the vCenter object ID.
- Power state maps to status: powered on → active, powered off/suspended → offline. Tick statuses under
  *Statuses Drift leaves alone* (e.g. Planned, Staged, Decommissioning) and Drift never proposes changing a VM in one
  of them, either for its power state or because it's gone from vCenter.
- Templates are excluded by default.
- **Units:** vSphere shows GiB as "GB". NetBox 4.x stores memory/disk in MB and displays decimal multiples, so a VM
  shown as "8 GB" is normally recorded as 8000. The default *Decimal* size units follows that convention; choose
  *Exact* to compare raw values.

**What vCenter doesn't give is unknown, not empty.** An inaccessible or orphaned VM, a disconnected host, or an object
the account can't read comes back without some of its details. Those are left out of the comparison, and the snapshot has
a warning naming the VM or host:

- The VM or host keeps the instance UUID or serial an earlier run read, so it still matches the same NetBox object. A VM
  never read before is matched by name.
- Its CPU, memory, disks, adapters and (while vCenter has lost touch with it) power state aren't compared, and it's never
  reported as gone.
- VMs on a host the account can't see are left alone. Give the account read-only access to every host.

## Filters

Most filters are lists to pick from: the clusters, VM folders, resource pools and port groups vCenter has, read
live when the form opens (cached for five minutes; the address field's help says how many were found). The lists
need the address and the credential first. When vCenter can't be read, the lists are greyed out, keep what was
picked, and the reason shows under the address. A folder or resource pool picked from the list includes everything
below it. A picked item vCenter no longer has stays picked and is marked *(not found in vCenter)*.

Beside each list, the *(advanced)* field takes patterns: regular expressions, one per line, found anywhere in the
value and ignoring case (anchor with `^` and `$`). VM names only have patterns. Both are stored together: a picked
name is saved as an anchored pattern (`^DC1/Prod$`, or `^Servers(/|$)` for a folder), so the collector treats them
alike. A *collect* list must match when it has entries; a *skip* list must not match.

| Setting | Matched against |
| --- | --- |
| Clusters to collect / skip | the cluster name, and `Datacenter/Cluster`. A cluster left out takes its hosts and VMs with it. A standalone host counts as a cluster with its own name. |
| VM name patterns | the VM name |
| VM folders to collect / skip | the folder path below the datacenter (`Servers/Linux`) and the folder's own name (`Linux`). VMs in the datacenter's top VM folder are in `vm`. |
| Resource pools to collect / skip | the pool path (`Prod/Web`) and the pool's own name. VMs in the cluster's root pool are in `Resources`. |
| Port groups / adapters to skip | the adapter name (`Network adapter 2`) and its port group. Its IP addresses are skipped too. |

- *Guest IP networks to collect / skip* (NetBox prefixes, shown when guest IPs are collected): only guest
  addresses inside the first are collected, and the second carves blocks out. *Other networks (advanced)* takes
  networks that aren't NetBox prefixes, `!10.23.42.0/24` to skip one. Addresses outside them on a NetBox VM are not reported as *not seen*.
- *Skip Site Recovery Manager placeholders* (on by default): placeholder VMs at the recovery site are copies of the
  protected VMs.
- *Don't propose adding powered-off VMs*: a powered-off VM missing from NetBox isn't reported; VMs already in NetBox
  are still compared.
- VMs, adapters and addresses a filter leaves out are never reported, and their NetBox records are never flagged as
  missing. Changing a filter doesn't restart the *missing* grace period.

## Adding new VMs

A VM that isn't in NetBox raises *Undocumented virtual machine*. Its fix creates, in one step:

- the VM: name, status from the power state, vCPUs, memory, serial (instance UUID), the cluster you confirm, and the
  site, tenant, role and platform from the relation rules below. Drift records its instance UUID as the VM's object
  identity (see *Object identities* in checks.md);
- each network adapter, with its MAC address (as primary MAC) and its port group's VLAN (see below);
- each guest IP address on its adapter. An address already in NetBox and unassigned is reused (keeping its DNS
  name); one assigned to something else is left alone and listed in the result, and the IP checks report it on the
  next run;
- each virtual disk (NetBox then adds up the VM's disk size);
- the primary IP: the address VMware Tools reports as the guest's own (else the first IPv4). With *DNS name from
  the guest host name* on, it gets the guest's host name as its DNS name.

The deviation lists what will be created (*With: 2 adapters, 1 disk, 3 IP addresses*), and so does the review page.
Choose *Only the VM* under *Create* to skip the rest; they are then reported separately on the next run. Everything is
written in one transaction: if any part fails, nothing is created. The next run matches it all, so nothing is left
over.

## Primary IP and DNS name

For VMs already in NetBox, *VM details differ* compares the primary IP with the address VMware Tools reports as the
guest's own. A NetBox primary IP that is still one of the VM's reported addresses (or sits on an adapter a filter
skips) is left as it is, so a deliberate choice isn't overridden; nothing is compared while Tools reports no address.
The fix is offered once the address is assigned to one of the VM's interfaces in NetBox (apply the IP's own fix
first). With *DNS name from the guest host name* on, the guest's host name is reported as the primary IP's DNS name:
*IP DNS name differs* compares it, and a new address is created with it.

## Port group VLANs

A network adapter on a port group with a single VLAN (not a trunk, a VLAN range or a private VLAN) is reported as an
access port on that VLAN. *VM interface details differ* compares it with the VM interface's untagged VLAN. The fix,
and the adapter created with a new VM, use the NetBox VLAN with that ID available to the VM: one in a VLAN group
scoped to its site, cluster or cluster group, or a global one, as NetBox only accepts a global VLAN or one at the
VM's site. When several qualify, the one named like the port group wins. Drift never creates a VLAN: if NetBox has
none (or can't tell which), the difference is reported without a fix, and a new VM's adapter is created without a
VLAN (the result lists it).

## VM relation rules

*VM relation rules* (the *VM relation rules* tab on the vCenter data source's page) say which site, tenant,
role and platform a VM should have in NetBox: *when the VM's* cluster name / VM name / folder / resource pool / guest
OS *matches* a regular expression, *set its* site / tenant / role / platform *to* an object you pick.

- For each of the four, the first matching rule wins, lowest weight first. Folders and pools match by path
  (`Servers/Linux`) or by their own name (`Linux`).
- Without a platform rule, a NetBox platform named exactly like the guest OS (e.g. *Microsoft Windows Server 2016
  (64-bit)*) is used for new VMs and for VMs with no platform. It never replaces a platform chosen in NetBox (e.g.
  *Windows Server 2016*); write a platform rule for that.
- **New VMs:** the fix that adds the VM has the site, tenant, role and platform filled in; you can change them before
  applying, and bulk apply uses them as they are. A VM in a cluster scoped to a site always takes the cluster's site.
- **Existing VMs:** *VM details differ* compares them wherever a rule applies, and proposes the change. Fields with
  no matching rule aren't compared. A rule applies even to a field marked NetBox-owned in Drift settings (tenant and
  role are by default), since writing the rule is your own decision. A site rule is skipped for a VM whose cluster
  is scoped to another site.
- **New clusters:** site rules on the cluster name fill in the new cluster's site scope.

![VM relation rules](images/datasource-vm-rules.png)

## Host network adapters

With *Check host network adapters* on (the default), each ESXi host's physical NICs (`vmnic0`…, not `vusb0`) are
collected with their MAC, link speed and state, along with the LLDP/CDP information the host hears on each one
(`QueryNetworkHint`).

- **Matching to NetBox ports.** In NetBox the host's ports are the physical ports from its device type (e.g.
  `Ethernet Slot1/1`, `Gig-E 1`), so each vmnic is tied to one of them, in this order:
  1. the port's MAC address;
  2. its label (`vmnic2`);
  3. the NetBox cable from the switch port that LLDP/CDP reports for the vmnic.

  Management-only, virtual, LAG and OS-named interfaces (`vmnic*`, `vmk*`, `vusb*`) are never candidates. A host
  documented only with vmnic names (no physical ports) is matched by name.
- **Check *Server NIC not tied to a NetBox port*:**
  - A vmnic tied to a port that lacks its MAC or label gets a fix that records both on the port. If the MAC sits
    on a separate `vmnicN` interface, the fix moves it to the port and deletes that duplicate.
  - A vmnic that can't be tied gets a fix asking which port it is. When there is exactly one free port of the same
    speed, that port is suggested. The fix is refused if the duplicate has a cable, IP addresses or other MACs.
  - If the port isn't in NetBox at all (e.g. a card the device type doesn't include), choose **Create new
    interface** in the Port list and enter its name in the *New interface name* field that appears.
  - If the adapter already has its own interface (e.g. `vmnic0`), **Use existing vmnic0** is pre-selected in the
    Port list (and is what bulk apply does when nothing is chosen). A *What happens* line under the choice says
    exactly what applying will do, and updates when you pick a physical port or *Create new interface*. Nothing is deleted: the interface gets its name as label, which marks
    it as the adapter's port on later runs, and switch-side LLDP and cable fixes use it. Once every adapter on the
    host is identified, a device-type port left unused is reported as *documented interface not seen*, for you to
    remove or disable. The fix then creates the port with a type matching the link speed, records the MAC and label,
    and deletes the duplicate. It refuses a name that already exists on the host or is used twice in one run.
  - The duplicate is the interface named like the adapter. ESXi gives `vmk0` the MAC of its uplink, so VMkernel,
    USB and virtual interfaces are never treated as duplicates and are never deleted.
- **Cabling.** Once a vmnic is tied to its port, the usual *cable missing* and *cable mismatch* checks run on the
  physical port, using the switch the host hears. A switch that hears the host advertise `vmnic2` is matched to the
  port labelled `vmnic2`.
- **Switch-side LLDP from the NIC itself.** Some NICs (e.g. Mellanox ConnectX) send LLDP even when ESXi doesn't, with
  only the adapter's MAC as port ID. A switch port hearing such a MAC is linked to the host port that has that MAC.
  The cable fix then proposes a cable to that port, with the type from the switch's module. Until the adapter is
  tied to a port, the deviation names the host and adapter to identify first. The same data also identifies ports:
  if the switch port hearing vmnic3's MAC is cabled in NetBox to one of the host's ports, vmnic3 is that port.
- **Missing ports.** A host's ports aren't reported as *not seen* until every vmnic is tied to a port. After that,
  only physical ports count, never `vmk*`, `vusb*`, virtual or duplicate interfaces.
- **LLDP.** vSphere hears LLDP only on distributed switches with *Discovery protocol* set to *LLDP* and operation
  *Listen* or *Both*; standard vSwitches only hear CDP. When an uplink that is up hears nothing, the snapshot warns
  once per host. If the vCenter account isn't allowed to read network hints, the warning names the missing
  privilege, and collection continues without host cabling.
- **Data areas:** hosts provide *server hardware*, NICs *server network ports*, and LLDP/CDP *server cabling* (see
  [sources of truth](checks.md#sources-of-truth)).
