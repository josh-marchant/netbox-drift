# Onboarding: bringing a new device or VM into NetBox

Drift finds what a device is missing from NetBox (interfaces, modules, inventory, VLANs, IPs, MACs, LAGs, cabling)
on every run. For a new device, waiting for scheduled runs is slow: the device waits for its source's next full run,
dozens of deviations land in the queue and set off alerts, and objects that hang off new objects (the IPs on a new
interface) only appear on the run after that. **Onboarding** collects one device or VM now and takes you through its
fixes, round by round, with its alerts held. It works for any device a source can read: switches, routers and
firewalls (SSH/SNMP), Dell servers (iDRAC), Meraki devices, ESXi hosts and VMs (vCenter).

* [Discovered, not in NetBox](#discovered-not-in-netbox)
* [Onboard by address](#onboard-by-address)
* [The session page](#the-session-page)
* [Rounds](#rounds)
* [Alerts](#alerts)
* [API](#api)

There are three ways in, all under **Drift → Onboarding**:

| Starting point | Use it for |
| --- | --- |
| **Onboard** on a device or VM page | Something already in NetBox, however bare: collect it now and fill in the rest. The button shows until the object is onboarded (a session finished) or a scheduled run collects it |
| **Discovered, not in NetBox** | Something a source reported that NetBox doesn't have: create it, then onboard it |
| **Onboard by address** | A device not in NetBox that no source lists: Drift logs in to its address and creates it |

## Discovered, not in NetBox

![Onboarding: discovered, not in NetBox](images/onboarding-discovered.png)

A view of open "undocumented" deviations. Nothing is stored separately, and dismissed or suppressed deviations don't
show. Rows disappear once the fix is applied or the deviation resolves.

| Section | Check | Raised by | Action |
| --- | --- | --- | --- |
| Devices | Undocumented device | Meraki (organisation devices), vCenter (ESXi hosts) | **Onboard**: the create-device fix (device type from the model; site and role guessed), then a session |
| Virtual machines | Undocumented VM | vCenter | **Onboard**: the create-VM fix, then a session |
| Clusters | Undocumented cluster | vCenter | **Create**: a cluster's VMs are only checked once it exists |
| Answering hosts | Host online but not in NetBox | IP address sources with the network sweep | **Onboard by address**, prefilled with the IP and the PTR name |
| Reported by a device Drift logged in to | Undocumented device | Network devices, iDRAC | **View**: Drift logged in to a NetBox device but couldn't match what it reported. Usually that device's serial or name is wrong in NetBox: correct it rather than adding a duplicate |

The Undocumented VM deviation and its fix work as before: **Onboard** is a second way to apply that fix, followed by
collecting the VM.

## Onboard by address

For a new switch, router, firewall or Dell server, choose **Onboard by address** on the Onboarding page:

![Onboard by address](images/onboarding-address.png)

1. **Connect.** Give the management IP (the iDRAC IP for a server), the data source to collect with (a network
   devices source, or a Dell iDRAC source), a credential and, for SSH, the platform (it picks the driver; see
   *Network device drivers* in Drift settings). The credential is tried only against that address.
2. **Probe.** A background job logs in the way the source collects and reads the hostname, model, serial, software
   version, interfaces and management interface. Nothing is written to NetBox. If it fails, the error says why
   (unreachable, authentication failed, no driver for the platform) and **Try again** keeps the address.
3. **Confirm.** The name (from the hostname), serial and device type (matched from the model) are proposed. If no
   device type matches, choose one, or give a manufacturer and model to create a basic one. A basic type has no
   interface templates, so the first round lists every interface as a fix. Choose site, role and status. Drift
   refuses to create a device whose serial, name or management IP is already in NetBox, and links to the
   existing device.
4. **Create.** In one change: the device, its management interface (the interface the address is on, or `iDRAC` for
   a server), the IP (primary IP on a network device, out-of-band IP on a server) and, unless unticked, a credential
   assignment for the device, so scheduled runs keep using that credential.
5. **Onboard.** A session starts at once and collects the device with the chosen source, even if the source's
   targets filter or scope would leave it out. If it does, the session page lists the source as **Chosen** with the
   reason: scheduled runs will skip the device until the source's filter or scope includes it.

Onboard by address needs `add_onboarding`, `run_datasource`, `add_credentialassignment`, and NetBox's
`add_device`, `change_device`, `add_interface` and `add_ipaddress`. The probe sends a stored credential to an
address the user types, so the credential must be one the user can change (as with testing it), and the source one
the user can view. A probe is visible only to the person who started it.

## The session page

- **Data sources:** every enabled source of a kind that could collect the object, with the credential and address
  it would use, or why it can't (outside its sites, tags or prefixes; targets filter; no credential; no address; no
  serial for Meraki). Sources chosen for the session (onboard by address) show as **Chosen**.
- **Fixes to apply:** this object's open fixes, grouped by area as on the Checks page, all ticked. Applying opens the
  usual review page (inputs, preview, live or branch, dry run) and returns to the session.
- **Also open, without a fix to apply:** the object's other open deviations, each with the reason.
- **Rounds:** what each collection found.

If many reported interfaces aren't in the device's type, the page suggests correcting the device type first. NetBox
creates a device's interfaces from its type, which saves adding them one by one.

## Rounds

A round collects the object from each source, then processes the snapshots straight away. A live apply starts the next
round automatically, because the objects it created can have their own fixes: IPs and VLANs on new interfaces, LAG
members, primary IP. **Collect again** starts one by hand. A round that leaves nothing to apply finishes the session.
**Close** ends it early.

Fixes are applied parents first (modules, then interfaces, then IPs and so on). A create that an earlier fix in the
same run already made counts as done.

Applying into a branch doesn't start another round: Drift compares against main, so collect again once the branch is
merged.

### What a round never does

A round's snapshot covers one object, so it's marked incomplete (onboarding). It never resolves another device's
deviations, never raises "not seen" deviations, and is ignored wherever Drift reads a source's last full run: matching
history, retention, the source's run status, system alerts and widgets. It doesn't block or delay the source's
scheduled runs either.

## Alerts

While a session is active, alerts about the object's deviations are held for **Onboarding alert hold** hours (Drift
settings, 24 by default; 0 turns the hold off). Each round extends the hold. Closing or finishing the session releases
it. Deviations still open afterwards show in digests as usual. Their "detected" events are older than the alert
cursor, so they don't trigger immediate emails. The Undocumented device/VM deviation has no device yet, so it still
alerts: that's how new things get noticed.

## API

`/api/plugins/drift/onboarding/` lists sessions (filters `status`, `active`, `device_id`, `virtual_machine_id`).
Actions:

| Method and path | Body | Permission |
| --- | --- | --- |
| `POST onboarding/start/` | `{"device": 12}` or `{"virtual_machine": 7}` | `add_onboarding` |
| `POST onboarding/{id}/collect/` | | `change_onboarding` |
| `POST onboarding/{id}/close/` | | `change_onboarding` |

Apply a session's fixes with the deviation endpoints (`deviations/bulk-apply/`), filtering deviations by
`device_id` or `virtual_machine_id`. Onboard by address is UI-only, because it needs a person to confirm what the
device reported. GraphQL: `drift_onboarding` / `drift_onboarding_list`.
