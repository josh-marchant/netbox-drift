# Dell iDRAC

Reads each Dell PowerEdge server's hardware straight from its iDRAC: service tag and model, the NIC ports with
their MACs and link state, the iDRAC's own port and IP, which switch port each NIC is plugged into, and a hardware
inventory. Firmware versions are never collected. There is no OpenManage Enterprise dependency: Drift talks to each
iDRAC directly.

* [Set up a source](#set-up-a-source)
* [Connecting](#connecting)
* [What is read](#what-is-read)
* [Ports and cabling](#ports-and-cabling)
* [Modules and inventory](#modules-and-inventory)
* [Interfaces named by ESXi](#interfaces-named-by-esxi)
* [Sources of truth with vCenter](#sources-of-truth-with-vcenter)

## Set up a source

1. Install the `idrac` extra and run the [collector worker](setup.md#5-run-the-collector-worker).
2. On each iDRAC, create a local user with the *Read Only* role, and enable Redfish (*iDRAC Settings → Services →
   Redfish*, or `racadm set iDRAC.Redfish.Enable 1`).
3. Add an *HTTP basic* [credential](credentials.md) for that user and assign it, for example with a *Devices matching a
   filter* assignment for role *Server* and manufacturer *Dell*, which also covers servers added later. Optionally
   assign an SNMP credential too, as a fallback.
4. Make sure each server has its iDRAC address in NetBox: the device's out-of-band IP, or an IP on its `iDRAC`
   management interface.
5. **Drift → Data Sources → Add**, type *Dell iDRAC*, and choose the servers under **Devices to collect**.
6. **Test connection**, then **Run now**.

![Dell iDRAC source form](images/datasource-edit-idrac.png)

Settings on the data source (shown when the type is Dell iDRAC): *Verify TLS certificate* (off by default), *Hardware
inventory*, *LLDP neighbours*, and what to do with interfaces named by ESXi (below). *Devices to collect*,
concurrency and the two timeouts work as for network devices. Choose the servers there, e.g. *Devices matching
filters* with role *Server*, manufacturer *Dell* and other filter `has_oob_ip=true`.

## Connecting

- **Address.** The device's out-of-band IP, then IPs on its management-only or `iDRAC*` interfaces, up to three
  (an address that doesn't answer HTTPS moves on to the next). Never the primary IP, which is the operating system's.
  A server with none is a failed target with a warning saying what to set.
- **Credentials** come from credential assignments, as for network devices. A device filter assignment with role
  *Server* and manufacturer *Dell* covers every Dell server, including ones added later:
  - **HTTP basic** (Redfish, tried first): a local iDRAC user with the *Read Only* role (Login privilege). Redfish is
    switched off by default on some iDRACs: enable *iDRAC Settings → Services → Redfish* (or
    `racadm set iDRAC.Redfish.Enable 1`); Drift's error says so when it's off. The credential's *port* option sets a
    non-standard HTTPS port. Drift uses basic authentication on each request and never opens a Redfish session, so it
    never uses up the iDRAC's session slots.
  - **SNMPv2c/v3** (fallback): used when Redfish fails or no HTTP basic credential is assigned. The snapshot warns
    that SNMP was used and why.
- **TLS.** iDRACs ship with self-signed certificates, so verification is off by default: the connection is still
  encrypted, but the iDRAC's identity isn't checked. Tick *Verify TLS certificate* once they have certificates the
  NetBox server trusts. Environment proxy settings are ignored, since iDRACs sit on the out-of-band network.

- **Links and limits.** Drift only requests Redfish paths on the iDRAC's own address: links to anywhere else and
  redirects aren't followed. Very large answers and endless lists are refused too; the snapshot's warnings say so.

## What is read

| | Redfish | SNMP (IDRAC-MIB) |
| --- | --- | --- |
| Service tag, model | yes | yes |
| NIC ports: MAC, link state | yes | yes |
| Link speed | yes | no |
| iDRAC port: MAC, IP | yes | yes |
| LLDP neighbours (NIC ports and the iDRAC port) | yes | no |
| CPUs, memory, disks, power supplies, RAID controller | yes, with serials | yes; no serials for PSUs and controllers |
| NIC cards | yes | no |

About 20 HTTPS requests per server (Redfish `$expand` reads each collection in one), roughly 10 s; SNMP takes a few
seconds.

## Ports and cabling

- **Identity:** the service tag. If NetBox records that service tag on a different device, the snapshot warns and
  the server is matched by its iDRAC address instead.
- **Ports** are reported by Dell FQDD (`NIC.Slot.1-1`; a port split into partitions is one port) and tied to NetBox
  ports in this order:
  1. the MAC address;
  2. the names the port goes by: Dell's description (`NIC in Slot 1 Port 1`), the device-type library's name
     (`Ethernet Slot1/1`, `Ethernet Int/1`, `Gig-E 1`), the FQDD, and common variants;
  3. the NetBox cable on the switch port LLDP reports for it;
  4. a switch that hears the port's MAC, cabled in NetBox to one of the host's ports.

  A port that can't be tied raises *Server NIC not tied to a NetBox port*, asking which port it is (or creating one).
  Applying it records the MAC on the chosen port; it never sets a label. Labels belong to vCenter (`vmnicN`), and
  the iDRAC collector never reads or writes them.
- **The iDRAC port** is matched to the device's management-only or `iDRAC*` interface (`iDRAC9`), or a fix creates
  one. Its MAC and IP are compared like any port's. *Out-of-band IP not set* proposes making that IP the device's OOB
  IP once it exists in NetBox (apply the IP's own fix first).
- **MACs recorded on a vmnic.** When a port's MAC is recorded only on the host's `vmnicN` interface (ESXi's record of
  the same adapter), the MAC fix adds a copy on the physical port. vCenter's *Server NIC not tied* fix then removes
  the vmnic duplicate as usual.
- **Cabling.** iDRAC LLDP reports the switch's chassis MAC and port, not its name, so the switch is found by that MAC
  on one of its NetBox interfaces (the OS10 management interface carries it once the switches have been collected).
  The usual *cable missing* and *cable mismatch* checks then run on the physical port, and on the iDRAC port too.
  On the iDRAC this is the *Switch Connection View*; Drift reads it when a NIC's own LLDP data is empty.

## Modules and inventory

- **Modules:** power supplies, NIC cards and RAID/BOSS controllers go in the server's **module bays**, as NetBox
  models replaceable parts. Bays are found by kind and slot number, whatever they're called:

  | Part (FQDD) | Bay it goes in | e.g. |
  | --- | --- | --- |
  | `PSU.Slot.N` | a PSU/power bay numbered N | `PSU1`, `PSU-1`, position `PSU-1` |
  | `NIC.Slot.N`, `RAID.Slot.N-1` | a PCIe/slot/expansion/riser bay numbered N (position digits first, then label, then name) | `PCIe-Gen4 1` (`Slot1`), `PCIe Slot 1` (`PCIe-1`), `NUMA 0 - PCIe slot 1 - LP`, `Expansion Slot 1` |
  | `NIC.Integrated.N` | the integrated/LOM bay, else the OCP bay | `Integrated NIC`, `OCP 3.0` |
  | `RAID.SL/Integrated/Front.*` | the PERC/RAID/storage bay | `PERC Slot` |
  | `BOSS.*` | the BOSS bay | `BOSS Slot`, `BOSS-2` |

  Onboard NICs (`NIC.Embedded`), CPUs, memory and disks are inventory items.
- **No bay for the part:** the fix adds the bay, then installs the module in it. The bay is named as other servers of
  the same device type name that slot (the most common), else `PSU1`/position `1`, `PCIe Slot 1`/`1`,
  `Integrated NIC`/`1`, `PERC Slot`/`PERC` or `BOSS Slot`/`BOSS`. The name and position are filled in and can be
  edited in the fix (*Create new bay* is pre-selected), or you can choose an existing bay instead. A bay of that kind
  numbered for other slots only (`PSU1` when PSU 2 is reported) counts as missing too.
- **Drift can't tell which bay:** several bays could be it, or the server has a module the iDRAC doesn't report in a
  bay Drift doesn't recognise (a Broadcom NIC the iDRAC reports as `NIC.Slot.1`, which NetBox has in
  `OCP 3.0 Slot`). The fix lists them and asks you to choose the bay, suggesting the one module that may be this part.
  The chosen bay is **renamed** to Drift's name for the slot (`PCIe Slot 1`, position `1`), so the next collection finds
  it by itself. If the chosen bay already holds a module, that module *is* the part: nothing new is installed, its
  serial is filled in when NetBox has none, and the iDRAC's names are remembered for its module type. A rename or new
  bay that would clash with another bay's name stops with an error.
- **Installing a module:** the *Undocumented module* fix installs it in the bay. It suggests the module type by part
  number, model, or a type chosen before for the same part. Otherwise you pick one, or choose *Create new module type*
  (manufacturer, model and Dell part number filled in from the iDRAC). Drift remembers the choice for that part
  (Drift's own table, not NetBox data), so the same part on the next server is suggested at once. Parts are documented
  once, as modules: an inventory item for the same part on that server (its FQDD name, or the same serial), for
  example from an earlier fix, is removed. Components are adopted: a module type with a power port template named
  like the server's own `PSU1` takes that port over instead of duplicating it.
- **Installed modules:** the serial is filled in or compared (Redfish only; SNMP has no PSU, NIC or controller
  serials). The iDRAC's model name is compared with the module type's model, part number and remembered names. The
  iDRAC usually names a part differently from your module type (`MLNX 25GbE 2P ConnectX5 OCP3 NIC` vs `ConnectX-5 EN
  25GbE Dual-port SFP28 Adapter`). The *Module details differ* fix then remembers that name for the type, which clears
  it on every server. A genuinely different part is replaced in NetBox by hand.
- **SNMP vs Redfish:** over SNMP, PSUs have no model, part or serial and controllers no serial, so their installs
  need the type chosen by hand. Use Redfish for complete details.
- **Inventory items** are named by FQDD (`CPU.Socket.1`, `DIMM.Socket.A1`,
  `Disk.Bay.0:Enclosure.Internal.0-1:RAID.SL.3-1`, under its controller), with serial, part number, manufacturer and a
  description (model, size, cores).
- **Missing ports:** only physical ports count. `vmk*`, `vusb*`, `vmnic*` and virtual interfaces are never reported
  as not seen.

## Interfaces named by ESXi

Some servers are documented with ESXi's names (`vmnic0`, `vmnic1`, …) instead of physical ports. The source's
*Interfaces named by ESXi* setting decides what happens to them:

- **Keep the vCenter names** (default): an iDRAC port is matched to the `vmnicN` interface holding its MAC, and the
  checks run on it. Nothing is renamed.
- **Rename them to the iDRAC's names:** *Interface named by ESXi, not the iDRAC* proposes renaming `vmnic0` to the chosen
  *iDRAC name style* (Dell description, device-type style or FQDD) and keeps `vmnic0` as the label, unless a label is
  already set. vCenter matches ports by MAC and label, so it keeps working after the rename, and cables, IPs and MACs
  stay on the interface. A name that already exists on the device gets no fix. The style is also used for ports a fix
  creates.

## Sources of truth with vCenter

The iDRAC provides *server hardware*, *server network ports* and *server cabling*. Recommended in Drift settings →
*Sources of truth*:

- *Server network ports* and *server cabling*: the iDRAC source primary, vCenter fallback. vCenter's port checks
  then defer to the iDRAC for hosts the iDRAC reports, but tying `vmnicN` to its port (*Server NIC not tied*) always
  runs from vCenter, since only vCenter knows vmnic names.
- *Server hardware*: leave unset. Making the iDRAC primary there would silence vCenter's host name and ESXi version
  checks.
