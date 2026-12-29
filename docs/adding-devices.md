# Adding a new device or VM

Drift finds what a device is missing from NetBox (interfaces, modules, inventory, VLANs, IPs, MACs, LAGs, cabling)
on every run. For a new device you don't have to wait for its source's next scheduled run, or work through the fixes
level by level: **one collection finds everything, and one apply writes it all.** This works for anything a source
can read: switches, routers and firewalls (SSH/SNMP), Dell servers (iDRAC), Meraki devices, ESXi hosts and VMs
(vCenter).

* [The steps](#the-steps)
* [Three ways to add it](#three-ways-to-add-it)
* [The Drift card](#the-drift-card)
* [Dependent fixes](#dependent-fixes)
* [The check after applying](#the-check-after-applying)
* [Quiet period](#quiet-period)
* [What a one-object collection never does](#what-a-one-object-collection-never-does)
* [API](#api)

## The steps

1. **Add the device** to NetBox: by hand, with **Add by address**, or from **Drift → Discovered**
   ([below](#three-ways-to-add-it)). A bare device is enough: name, type, site, role and an address Drift can reach.
2. **Check the Drift card** on the device page says a source collects it.
3. Press **Collect now**. The card says "Collecting now" and refreshes itself when the collection is done.
4. Press **Review and apply N fixes**. The review page lists every fix for the device, including the ones that build
   on other new objects: the interfaces, then their VLANs, LAG and MAC, the IPs on them, modules, inventory, cables to
   neighbours already in NetBox, and the primary IP. Apply them all at once.
5. **Read the check.** With **Check the result after applying** ticked (the default when the fixes create anything),
   Drift collects the device once more and the card shows "No fixes left", or what couldn't be applied and why.

## Three ways to add it

| Starting point | Use it for |
| --- | --- |
| **By hand**, then **Collect now** on its page | A device you've created in NetBox, however bare |
| **Drift → Discovered → Add to NetBox** | Something a source reported that NetBox doesn't have (Meraki devices, ESXi hosts, VMs) |
| **Drift → Discovered → Add by address** | A device no source lists: Drift logs in to its address and creates it |

### Discovered

A list of open "undocumented" deviations, one tab per kind. Nothing is stored separately. Rows disappear once the fix
is applied, the deviation resolves, or you dismiss or suppress it.

![Discovered page](images/discovered.png)

| Tab | Check | Raised by | Action |
| --- | --- | --- | --- |
| Devices | Undocumented device | Meraki (organisation devices), vCenter (ESXi hosts) | **Add to NetBox**: the create-device fix (device type from the model; site and role guessed) together with every fix found under it |
| Virtual machines | Undocumented VM | vCenter | **Add to NetBox**, as for devices |
| Clusters | Undocumented cluster | vCenter | **Create**: a cluster's VMs are only checked once it exists |
| Answering hosts | Host online but not in NetBox | IP address sources with the network sweep | **Add IP address** records just the address, for a PC, printer or server Drift can't log in to. **Add by address** creates the device, prefilled with the IP and the PTR name |
| Mismatched | Undocumented device | Network devices, iDRAC | **View**: Drift logged in to a NetBox device but couldn't match what it reported. Usually that device's serial or name is wrong in NetBox: correct it rather than adding a duplicate |

The number on each tab is what needs attention. The page opens on the first tab with any. Clusters and Mismatched
appear only when they have something.

* **Add to NetBox** opens the review page with one fix for the new object and all its dependent fixes, so one apply
  builds the whole device or VM. The line under the button says what comes with it ("with 8 interfaces, 4 IP
  addresses, 2 cables"). Afterwards you land on its page, where the card shows the check of the result.
* **Several at once:** tick rows, or select everything matching the filters, and use the buttons under the table to
  add, acknowledge, dismiss or suppress them. One review holds at most `bulk_apply_limit` fixes (200 by default),
  counting the dependent ones.
* **Not adding it?** The row's ⋯ menu acknowledges, dismisses or suppresses it. Acknowledged rows move behind the
  **Acknowledged** button, with who they're assigned to and the latest note.
* **Not reported lately** marks a row none of its sources has reported for more than two scheduled runs (plus 30
  minutes), or for 7 days if a source has no schedule. It may be gone: check before adding it. **Source removed**
  means the data source that reported it no longer exists.

### Add by address

For a new switch, router, firewall or Dell server, choose **Add by address** on the Discovered page.

![Add by address](images/add-by-address.png)

1. **Connect.** Give the management IP (the iDRAC IP for a server), the data source to collect with (a network
   devices source, or a Dell iDRAC source), a credential and, for SSH, the platform (it picks the driver; see
   *Network device drivers* in Drift settings). The credential is tried only against that address.
2. **Probe.** A background job logs in the way the source collects and reads the hostname, model, serial, software
   version, interfaces and management interface. Nothing is written to NetBox. If it fails, the error says why
   (unreachable, authentication failed, no driver for the platform) and **Try again** keeps the address.
3. **Confirm.** The name (from the hostname), serial and device type (matched from the model) are proposed. If no
   device type matches, choose one, or give a manufacturer and model to create a basic one. A basic type has no
   interface templates, so the review lists every interface as a fix. Choose site, role and status. Drift refuses to
   create a device whose serial, name or management IP is already in NetBox, and links to the existing device.
4. **Create and collect.** In one change: the device, its management interface (the interface the address is on, or
   `iDRAC` for a server), the IP (primary IP on a network device, out-of-band IP on a server) and, unless unticked, a
   credential assignment, so scheduled runs keep using that credential. Drift then collects the device with the
   chosen source, even if the source's targets filter or scope would leave it out, and takes you to the device page.
   The card says when scheduled runs would skip the device.

Add by address needs `run_datasource` and `add_credentialassignment`, plus NetBox's `add_device`, `change_device`,
`add_interface` and `add_ipaddress`. The probe sends a stored credential to an address the user types, so the
credential must be one the user can change (as with testing it), and the source one the user can view. A probe is
visible only to the person who started it.

## The Drift card

Device and VM pages have a **Drift** card in the right-hand column:

![The Drift card on a device](images/device-drift-card.png)

- **Sources:** every enabled source of a kind that could collect the object. For each one it shows whether it
  collects it (or why not: outside its sites, tags or prefixes, targets filter, no credential, no address, no serial
  for Meraki) and when it last did.
- **Status:** "N fixes ready" and "M open without a fix". Each opens the Deviations list filtered to the object.
- **Device type warning:** when the device reports many interfaces its type doesn't define, correct the type first.
  NetBox creates a device's interfaces from its type, which saves adding them one by one.
- **Collect now** (`run_datasource`): collects just this object from each source that can, and processes the result
  straight away. It only uses sources you may both view and run
  (object permissions with constraints count) and says which it leaves out. It's disabled, with the reason, when no
  source covers the object or you can't run any that do.
- **Review and apply N fixes** (`apply_deviation`): the review page with every fix for the object, which returns to
  the device page afterwards.

## Dependent fixes

A fix for something on a new object (an IP on a new interface, a VLAN on it, a cable from it) can't point at that
object yet, so it refers to it by name and depends on the fix that creates it. When the run is applied, objects are
created parents first: the device, then LAG interfaces, then their members, then IPs, MACs and cables.

![Review page with dependent fixes](images/review-dependent-fixes.png)

- **Deviations list:** dependent fixes are hidden by default. Their parent row shows "+N dependent", which lists them.
  The **Dependent fixes** quick filter can show them alongside the rest, or on their own.
- **Review page:** dependent fixes are listed indented under the fix they build on ("after ethernet1/1/5 is
  created"). Opening the review with a fix adds the fixes that depend on it, and the fixes it needs. A dependent
  whose parent is neither in the run nor in NetBox is left out, with the reason.
- **Apply:** if the parent's fix fails, its dependents fail too, with "ethernet1/1/5 isn't in NetBox: the fix that
  creates it failed or isn't in this run".
- **Alerts:** dependent fixes don't alert on their own: the parent does.

## The check after applying

Under **Write to** on the review page, **Check the result after applying** is ticked by default when the fixes create
something. After a live, non-dry-run apply, Drift collects each device or VM the run touched once more (up to 10),
including ones the run created. This confirms the result; it isn't another round to work through. The card shows
"Checking the result", then what's left.

Applying into a branch doesn't check the result, because Drift compares against main: press **Collect now** once the
branch is merged.

## Quiet period

No alert emails are sent about a device or VM until **Quiet period for new devices and VMs** hours (Drift settings,
24 by default, 0 for none) after Drift first collects it. That leaves time to review and apply its fixes. The
Undocumented device/VM deviation has no device yet, so it still alerts: that's how new things get noticed.

## What a one-object collection never does

A Collect now snapshot covers one object, so it's marked incomplete (purpose "One object"). It never resolves another
device's deviations, never raises "not seen" deviations, and is ignored wherever Drift reads a source's last full
run: matching history, retention, the source's run status, system alerts and widgets. It doesn't block or delay the
source's scheduled runs either.

## API

Collect now and Add by address are UI-only. To apply an object's fixes, use the deviation endpoints
(`deviations/bulk-apply/`), filtering by `device_id` or `virtual_machine_id`. The `depends_on_id` and `dependents`
(`hide`, `include`, `only`) filters find dependent fixes.
