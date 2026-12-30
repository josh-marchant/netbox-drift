# Network devices

A **Network devices** data source logs in to your switches, routers and firewalls, over SSH or SNMP, and reports
what it finds: the device's serial, model and software, every port with its state, speed, MTU, VLANs and LAG, IP
addresses, VLANs, LLDP/CDP neighbours, ARP and the running configuration. Drift then compares that with NetBox.

* [Supported platforms](#supported-platforms)
* [Set up a source](#set-up-a-source)
* [Choosing devices](#choosing-devices)
* [Drivers and credentials](#drivers-and-credentials)
* [SNMP](#snmp)
* [Stacks](#stacks)
* [How a device is reached and matched](#how-a-device-is-reached-and-matched)
* [Concurrency and timeouts](#concurrency-and-timeouts)
* [Read-only accounts](#read-only-accounts)
* [SSH session log](#ssh-session-log)

## Supported platforms

| Platform | Library | Commands / getters |
| --- | --- | --- |
| Cisco IOS / IOS-XE | NAPALM `ios` | facts, interfaces, interface IPs, VLANs, LLDP detail, ARP, running config; `show cdp neighbors detail`, `show inventory`, `show interfaces switchport` via TextFSM |
| Cisco NX-OS | NAPALM `nxos_ssh` | the same getters; `show cdp neighbors detail`, `show inventory`; port VLANs and LAGs from the running config |
| Arista EOS | NAPALM `eos` | the same getters; `show inventory`; port VLANs and LAGs from the running config |
| Cisco IOS-XR, Juniper Junos | NAPALM `iosxr`, `junos` | the same getters where the driver has them; no port VLANs or LAGs |
| Dell OS6 (N-series) | Netmiko `dell_os6` + plugin parsers | `show version`, `show system`, `show running-config`, `show interfaces status`, `show lldp remote-device all`, `show arp` |
| Dell OS10 | Netmiko `dell_os10` + plugin parsers | `show version`, `show inventory`, `show running-configuration` (optional), `show interface status`, `show interface`, `show vlan`, `show lldp neighbors`, `show ip arp` |
| Any (SNMP) | pysnmp | IF-MIB, IP-MIB, ENTITY-MIB, LLDP-MIB, BRIDGE/Q-BRIDGE-MIB, IEEE8023-LAG-MIB; plus Dell-Vendor-MIB and DNOS-SWITCHING/ROUTING (OS6), DELLEMC-OS10-CHASSIS-MIB (OS10), CISCO-VTP/VLAN-MEMBERSHIP/PAGP/CDP-MIB (Cisco) |

NX-OS, IOS-XR, EOS and Junos have no default mapping: map your platforms to them in Drift settings. They are tested
with simulated devices only. Each is reported as the platform `cisco_nxos`, `cisco_iosxr`, `arista_eos` or
`juniper_junos`, which agrees with a NetBox platform named with or without the vendor (*Juniper Junos*, *junos*,
*NX-OS 10.3*). The same goes for `cisco_ios` (*ios*, *IOS-XE*).

Other platforms can be collected over SNMP, or pushed through the [ingestion API](ingestion-api.md).

## Set up a source

1. Install the `napalm` extra (and `snmp` for SNMP), and run the [collector worker](setup.md#5-run-the-collector-worker).
2. Add a read-only SSH (or SNMP) [credential](credentials.md) and **assign** it to the sites, roles, platforms or
   devices it covers.
3. Check **Drift → Drift Settings → Network device drivers** maps your NetBox platforms to a driver (Cisco IOS,
   Dell OS6 and Dell OS10 are mapped by default).
4. **Drift → Data Sources → Add**, type *Network devices*. Choose the **Devices to collect**, a schedule, and
   whether to **Report what's missing**.
5. Save, then **Test connection** and **Run now** on the source's page.

![Network devices source form](images/datasource-edit-devices.png)

The source's page shows its settings in words, its health, how many devices it answers for and its recent snapshots:

![Data source page](images/datasource-detail.png)

## Choosing devices

**Devices to collect**, one section on the data source:
- *Devices matching filters*: sites (plus every site in the chosen regions), roles, manufacturers, platforms, device
  tags (any of them), statuses, prefixes (the device's primary or out-of-band IP is inside one) and any other NetBox
  device filter in URL form. A device must match every filter filled in; with none, every device in NetBox.
- *Specific devices*, picked by name. The filters don't apply, and are cleared when the source is saved.

These devices are also exactly what the source answers for: with *Report what's missing* on, one it doesn't hear
from can be reported as not seen (see [Missing objects](checks.md#missing-objects)). There is no separate scope.
Each device is reached on its primary IPv4, primary IPv6, OOB IP, or name.

## Drivers and credentials

**Driver** comes from *Network device drivers* in Drift settings (NetBox platform or platform pattern →
driver; `driver_map` in configuration.py is the default). Unmapped platforms go straight to SNMP.

**Credentials**: only credentials assigned to the device are tried, never any other. An assignment covers a device
directly or through its virtual chassis, tag, platform, role, site or region, or through a device filter (e.g. role
Server and manufacturer Dell); the most specific wins (device > virtual chassis > tag > device filter > platform >
role > site > region), then priority. There is no data-source-wide credential for
network devices: a device with no assigned credential is not logged in to and is listed as a failed target.
*Test connection* uses the first device a collection would log in to (one per stack) that has one. An
authentication failure tries the next assigned credential; any other
failure (including an unreachable key vault) stops for that device. Nothing falls back silently.

See [Credentials](credentials.md) for assignments, and the device page's *Drift credentials* panel to see which
credentials a device will be collected with, in order.

## SNMP

**SNMP** runs when CLI collection fails and an SNMPv2c/v3 credential is assigned, or on its own for a device that
has only an SNMP credential (or no driver mapped). It reports the same things, named the same way, as the CLI
collector for that platform, so a device read over SNMP one run and SSH the next doesn't change what Drift reports:
facts (service tag, per-unit service tags on OS6 stacks, model, OS version), interfaces (state, description,
speed, MTU and MAC where the CLI reports them, detached ports as not present), 802.1Q mode and untagged/tagged
VLANs, LAG membership, IPv4 and IPv6 addresses, VLANs, LLDP (and CDP on Cisco) neighbours, ARP and inventory
(OS10 PSUs and fan trays under the names `show inventory` uses). The platform is detected from sysDescr /
sysObjectID, and only that vendor's MIBs are walked. A Cisco device is reported as IOS, NX-OS or IOS-XR when its
sysDescr says so, and otherwise with no platform. Each address the device has is tried in turn (as for SSH),
and the snapshot warns that SNMP was used and why.
- **Not available over SNMP:** the running configuration (so no config compliance), addresses in VRFs other than the
  global table, OS10 transceiver types, and OS10's `null0` interface.
- **Partial data is never reported as complete:** a column that fails part-way is left out as a whole (with a
  snapshot warning naming it), as are the VLANs of ports that depend on it, and collection fails if the interface table itself can't be read in full. Dell OS10
  stops answering requests that reach the LLDP capability objects, so LLDP is read one entry at a time; any other
  column that times out is retried that way once.
- Verified against Dell N3248P-ON (OS6 6.8) stacks and S4148F/S5224F/S4128T (OS10 10.5/10.6): run through the
  checks, SNMP and SSH collections raise the same deviations apart from where SNMP reads the switch more
  accurately. The Cisco mapping follows the Cisco MIBs and is unit-tested, but hasn't been run against a live
  device yet.

## Stacks

**Stacks (virtual chassis)** are logged in to once, through the master when it has a management address, otherwise
the first member (by position) that has one. Only that switch's credentials are tried; the other members' ports
are read in the same session. Assign the credential to the virtual chassis so it follows the stack whichever member
is logged in to. A member's device page shows which switch the stack is collected through.

## How a device is reached and matched

Target address: primary IPv4/IPv6, OOB IP, then an IP on a management/VLAN interface, any assigned IP, then the
device name. If an address refuses SSH or is unreachable (both fail quickly), the next one is tried, up to three
addresses. The snapshot then warns which address worked and suggests making it the primary IP. An address that
doesn't answer at all is not retried elsewhere, because each attempt would wait the full login timeout.

Identity key: serial (Dell service tag on OS6/OS10), else management IP, else hostname.

A device that cannot be collected is listed in the snapshot's `failed_targets` and is never reported as missing.

## Concurrency and timeouts

Concurrency (default 20 devices in parallel) and two timeouts are set per data source:
- **Login timeout** (default 30 s, up to 300): everything up to the first CLI prompt on each device: SSH
  connection, banner, authentication, and the wait for the prompt after logging in (Netmiko's own fixed 20 s
  wait is replaced by this).
- **Command timeout** (default 60 s, up to 900): each command's complete output, e.g. `show running-config`.
  NAPALM (Cisco) devices get it for every command their getters send.
A command that runs out of time leaves its output empty and adds a snapshot warning naming the command and the
timeout to raise. A failed login names the address and the reason: connection refused, host unreachable, no
answer within the login timeout, or "logged in, but the CLI prompt did not appear". With the SSH session log on,
the session shows which command timed out, and replies such as `% Error: Unrecognized command.` are marked as
failed commands.
The collect job's time limit is sized from these settings (devices run in waves of *concurrency*), so long
timeouts aren't cut off by RQ's default 300 s job limit. **Test connection** runs in the web request, so with
long timeouts the page can take minutes and a reverse proxy in front of NetBox may give up first; **Run now**
runs in the background and isn't affected.

## Read-only accounts

**Least-privilege accounts.** A privilege-1 OS10 account cannot see the running configuration; the collector then
uses `show interface` and `show vlan` (state, description, MAC, MTU, speed, IP, access/tagged VLANs) and skips
config compliance and VLAN names. A Dell OS6 account without an enable secret is collected in user EXEC mode; add
the enable secret to the credential for running-config detail and service tags. These limits appear as snapshot
warnings.

Recommended accounts:

- Cisco: a privilege level that allows `show` commands only (or a role with read-only command authorisation).
- Dell OS6: a `privilege 1` user with read access; Dell OS10: a `netoperator` role user.
- SNMPv3 `authPriv` with a read-only view.

## SSH session log

Switched on under *SSH session log* in Drift settings (off by default; `ssh_log_enabled`). Every SSH connection the
device collector makes, for a collection run or **Test connection**, is recorded under **Drift → SSH Session Log**
and linked from the snapshot page and the device's Drift tab.

- **What is kept:** the device, address and port, driver, credential and username, start and finish time, the
  outcome (success, authentication failed, connection failed, error), and each command in order with its response,
  duration and any error. Every credential tried is its own session, so a fallback to a second credential shows as
  two sessions. For NAPALM devices, the commands the getters send are recorded too.
- **Masking:** responses are masked before they are saved. This removes the credential's own password, enable
  secret and key passphrase wherever they appear, plus these values on config lines:
  - after `password`, `secret`, `key`, `key-string`, `community`, `passphrase` or `pre-shared-key`, including forms
    with a type number, key number, privilege level or algorithm first (`password 7 ...`, `secret sha512 ...`,
    `authentication-key 1 md5 7 ...`)
  - after an algorithm and a type number (`authentication md5 7 ...`)
  - SNMPv3 users' authentication and privacy keys (`snmp-server user ... auth sha ... priv aes 128 ...`, and OS6's
    `auth-sha ... priv-aes128 ...`)
  - the community of `snmp-server host`

  Other parts of the running configuration are stored as-is, as they are in snapshots.
- **Who can see it:** users with the *View SSH session* permission (NetBox object permissions apply). The log can
  be read but not edited; it can be deleted.
- **Size:** a response longer than 1 MB is cut and marked *truncated*. A full OS10 collection is roughly 50–200 KB
  per device, mostly the running configuration. 100 switches collected hourly for the default 7 days is about
  2–3 GB, so keep retention short or collect less often if you leave logging on.
- **Retention:** the daily maintenance job deletes sessions older than `ssh_log_retention_days` (default 7), even
  while logging is off.
- **API:** `GET /api/plugins/drift/ssh-sessions/` lists sessions; the detail endpoint includes the commands and
  responses.
