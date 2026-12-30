# Data sources and snapshots

A **data source** is one place Drift learns what the network looks like: a set of switches, a vCenter, Azure, the iDRACs,
a Meraki organisation, a block of IP addresses, or an external tool that pushes data. Each run of a source produces a
**snapshot**: a list of **observations** (a device, a port, an IP address, a neighbour, a VM...) that Drift matches to
NetBox objects and compares, raising a [deviation](deviations.md) for each difference.

* [Source types](#source-types)
* [Adding a source](#adding-a-source)
* [Scheduling, Run now and Test connection](#scheduling-run-now-and-test-connection)
* [What a source answers for](#what-a-source-answers-for)
* [When sources disagree](#when-sources-disagree)
* [Snapshots](#snapshots)
* [Least privilege](#least-privilege)
* [Where collectors run](#where-collectors-run)
* [Writing a built-in collector](#writing-a-built-in-collector)

## Source types

| Type | Collects | Guide |
|---|---|---|
| Network devices | Switches, routers and firewalls: Cisco IOS/IOS-XE, Dell OS6, Dell OS10 over SSH; any device over SNMP | [Network devices](network-devices.md) |
| VMware vCenter | Clusters, ESXi hosts and their NICs, VMs, adapters, disks, guest IPs | [VMware vCenter](vcenter.md) |
| Microsoft Azure | VMs with their adapters, disks and IPs; virtual networks and subnets | [Microsoft Azure](azure.md) |
| Dell iDRAC | PowerEdge service tag, NIC ports, cabling, PSUs, NIC cards, controllers, inventory | [Dell iDRAC](idrac.md) |
| Cisco Meraki | Organisation devices and status, switch ports, MX VLANs and subnets, SSIDs | [Cisco Meraki](meraki.md) |
| IP addresses | DNS records for NetBox addresses; a sweep for hosts that answer but aren't documented | [IP addresses](ip-addresses.md) |
| External API | Anything a script or tool sends | [Ingestion API](ingestion-api.md) |

The first six are **built-in**: Drift runs them itself on the `netbox_drift.collect` queue. They produce the same
snapshot format an external tool would send, so everything after collection works the same way.

![Data sources list](images/datasource-list.png)

## Adding a source

**Drift → Data Sources → Add.** Choose the **Type** first: the form then shows only that type's settings.

![Adding a data source](images/datasource-add.png)

Every source has:

| Field | Purpose |
|---|---|
| **Name**, **Description** | Labels for lists and emails. |
| **Enabled** | Untick to stop collection and ingestion without deleting anything. |
| **Schedule** | *Manual only*, *Every N minutes* (at least 5) or a *Cron expression*. Built-in types only. |
| **Report what's missing** | Whether the source may report NetBox objects it no longer sees as *not seen*. See [below](#what-a-source-answers-for). |
| **Priority** | Breaks ties when two sources report different values for the same field. Higher wins. |
| **Credential** | vCenter, Meraki and Azure only (for Azure it can be empty). Lists only the types the source can use. Network devices and iDRACs use [credential assignments](credentials.md). |

Each type then adds its own section, described in its guide: devices to collect, vCenter and Azure filters, the iDRAC
connection, Meraki organisation and roles, or the prefixes and DNS servers to check.

The source's page shows those settings in words, its health (last run, last success, consecutive failures, last
error), what it answers for and its recent snapshots. Tabs add per-type settings: **Site mappings** (Meraki),
**VM relation rules** (vCenter, Azure), **DNS domains** (IP addresses) and **Identities**.

![Data source page](images/datasource-detail.png)

## Scheduling, Run now and Test connection

* **Schedules** are checked by the plugin's scheduler job every 5 minutes, so a source runs within 5 minutes of its
  due time. The page shows the next run.
* **Run now** queues a collection straight away. It runs in the background; the snapshot appears under **Snapshots**
  and on the source's page.
* **Test connection** connects once and reports success or the reason it failed (unreachable, authentication failed,
  no credential assigned...). It never shows a secret. For network devices and iDRACs it uses the first device a
  collection would log in to. It runs in the web request, so with long timeouts it can take a while.
* A collection that fails is recorded with its error and counted in *consecutive failures*. A device that can't be
  reached is listed as a **failed target** and is never reported as missing. Repeated failures can email you: see
  [System alerts](alerting.md#system-alerts-credential-reminders-and-data-source-errors).

To collect one device or VM now, without a full run, press **Collect now** on its page (see
[Adding a new device or VM](adding-devices.md)).

## What a source answers for

With **Report what's missing** on, a source can raise *not seen* deviations (a documented device, VM, port or IP that
it no longer reports). It only does so for what it actually looks at, so a stray setting can't make it report devices
it never collects. The form and page say what that is right now, for example *As saved, it answers for: 6 devices*,
with a link to the list.

| Source | Devices it can report as not seen | VMs |
|---|---|---|
| Network devices, Dell iDRAC | The devices under *Devices to collect* | — |
| vCenter | ESXi hosts in the collected clusters | VMs in the collected clusters, less the VM filters |
| Azure | None. Address spaces and subnets it reported before | VMs in the clusters of the regions it collects, less its filters |
| Meraki | Devices of its Meraki manufacturers at mapped sites; also VLANs, prefixes and Wireless LANs it reported before | — |
| External | Its **Coverage** (sites, regions, device tags, prefixes), narrowed by what a snapshot declares | VMs in the clusters a snapshot declares that are inside the Coverage; without a Coverage, none |

An object is reported only after it's been absent from a number of complete, error-free snapshots in a row (2 by
default). Devices and VMs that are planned, staged, offline, decommissioning or inventory are never reported. See
[Missing objects](checks.md#missing-objects).

## When sources disagree

When two sources report different values for the same field (say, vCenter and an external CMDB disagree about a VM's
memory), the source with the higher **priority** wins and the deviation lists each source's value under *Sources
disagree*. A source that hasn't reported the object for 7 days no longer counts; change that under **Drift Settings →
Sources of truth → Ignore a source's data after (days)**.

To make one source *the* authority for a kind of data instead, use **Drift → Drift Settings → Sources of truth**.
It picks, per data area (network device hardware, server network ports, virtual machines...), a primary source and an
optional fallback. See [Sources of truth](checks.md#sources-of-truth).

![Sources of truth](images/settings-sources-of-truth.png)

## Snapshots

**Drift → Snapshots** lists every run of every source: status, whether it was complete, the number of observations,
and how many deviations it created, resolved or updated.

![Snapshots](images/snapshot-list.png)

A snapshot's page shows its scope, counts, warnings and errors, what it matched in NetBox and every observation. Two
features help with troubleshooting:

* **Compare with** shows what changed between two snapshots of the same source: observations added, removed and
  changed, field by field.
* **Reprocess** runs the comparison again, for example after you change a check or NetBox data.

![Snapshot page](images/snapshot-detail.png)

Warnings explain anything a run couldn't do fully: a command that timed out, SNMP used instead of SSH, an address
that worked when the primary IP didn't. Snapshots older than 30 days are pruned daily, always keeping the latest one
per source (see [Operations](operations.md#housekeeping)).

## Least privilege

Use read-only accounts everywhere:

- Cisco: a privilege level that allows `show` commands only (or a role with read-only command authorisation).
- Dell OS6: a `privilege 1` user with read access; Dell OS10: a `netoperator` role user.
- SNMPv3 `authPriv` with a read-only view.
- Meraki: a read-only organisation administrator API key.
- vCenter: a read-only role at the vCenter root (propagated).
- Azure: the Reader role on each subscription to collect.
- Dell iDRAC: a local user with the *Read Only* role; SNMP read-only community or an SNMPv3 user.
- DNS: no account. Zone transfers only need the DNS server to allow them to the NetBox worker's address.

Drift never writes to the network: it only reads, and fixes are written to NetBox.

## Where collectors run

The `netbox_drift.collect` worker can run alongside NetBox or on a separate host inside the management network that has
the NetBox code, database and Redis access. That gives external-collector reachability without a separate tool. See
[Setup](setup.md#5-run-the-collector-worker).

## Writing a built-in collector

A built-in collector:

1. subclasses `collectors.base.Collector` (plus `DeviceTargetsMixin` when its targets are NetBox devices chosen by
   the source's targets filter, as for the network device and iDRAC collectors);
2. declares `DATA_AREAS` (observation type → data area; override `area_for()` when it depends on the object);
3. is registered with `collectors.register_collector("<type>", "dotted.path.Class")`, plus a
   `DataSourceTypeChoices` entry (and `TARGETED` when it uses targets and credential assignments);
4. optionally defines a `time_limit(source)` classmethod to size the collect job's time limit from its timeouts.

It then appears as a choice for the areas it provides in *Sources of truth*. Physical servers' ports reported by
their real names need no `alias`. Ports reported under an OS name set `alias: true`, so they are matched to the
physical port by MAC, label or cable. Ports reported under a hardware name NetBox may spell differently set `names`
(alternative names, best first), as the iDRAC collector does.

For tools you don't want to build into the plugin, push snapshots through the [ingestion API](ingestion-api.md).
