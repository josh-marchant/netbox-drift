# Cisco Meraki

A **Cisco Meraki** data source reads a Meraki organisation through the dashboard API: its networks, devices and their
status, switch ports, MX VLANs and subnets, SSIDs and LLDP/CDP neighbours, and compares them with NetBox.

* [Set up a source](#set-up-a-source)
* [Site mappings](#site-mappings)
* [What it checks](#what-it-checks)

## Set up a source

1. Install the `meraki` extra and run the [collector worker](setup.md#5-run-the-collector-worker).
2. In the Meraki dashboard, create an API key for a **read-only organisation administrator**.
3. Add it in NetBox as a *Meraki API key* [credential](credentials.md).
4. **Drift → Data Sources → Add**, type *Cisco Meraki*. Pick the credential, then click **Load lists** to choose the
   organisation from a list (needs `change` on the credential), or enter its ID. Choose a device role for each product type you want compared.
5. Save, then map each Meraki network to a NetBox site on the source's **Site mappings** tab.
6. **Test connection**, then **Run now**.

![Meraki source form](images/datasource-edit-meraki.png)

Settings on the data source (shown when the type is Meraki): organisation ID, collect LLDP/CDP neighbours, Meraki
hardware manufacturer names (default `meraki`), the offline period (default 60 minutes), a device role per product
type (switch, appliance, wireless, camera, sensor, cellular gateway) and, for regional dashboards, the API base URL
(https only, on meraki.com, meraki.ca, meraki.cn, meraki.in or gov-meraki.com).
Set the *Meraki API key* credential on the data source itself (credential assignments are for network devices).

It reads organisation-wide endpoints (networks, devices, availabilities and their change history, switch ports by switch,
appliance uplinks), plus appliance VLANs per appliance network, SSIDs per wireless network and LLDP/CDP per
switch/appliance. The SDK honours HTTP 429 and `Retry-After`. The job's time limit grows with the mapped networks and
devices.

**When a call fails**, what it would have read is unknown, not gone. If the networks or devices can't be read, the run
fails and nothing is compared. If anything else can't be read (after the SDK's retries), the snapshot has a warning, the
values are left out of the comparison, nothing of that kind is reported as not seen, and open deviations about it stay
open until the next run that reads it.

## Site mappings

Meraki networks map to NetBox sites only through the **Site mappings** tab on the data source's page. New networks are added to
the table automatically with no site; until mapped, their devices are not compared and a low-severity compliance
deviation lists the network.

The source answers only for devices whose manufacturer name contains one of those manufacturer names at mapped
sites, so other vendors' devices at the same site are never reported missing.

## What it checks

Besides each device's serial, model and ports:

- **Management interface:** the device's LAN IP and MAC go on its mgmt-only interface (or one named `Management` or
  `mgmt`), and the LAN IP should be the device's primary IPv4. If the interface is missing, the fix creates a mgmt-only
  `Management` interface with the MAC and IP and makes the IP primary. The mask comes from the MX VLAN containing the
  address, then the cellular gateway LAN settings (MG only), then the static `wan1`/`wan2` settings, otherwise `/32`.
  If one of those couldn't be read, the address isn't reported in that run.
- **Status:** a device offline or dormant in the dashboard for at least the offline period is reported when NetBox
  says active, and one back online when NetBox says offline. Planned, staged and inventory devices are left alone.
  The period can't be longer than 31 days, the length of Meraki's change history.
- **Role:** when a role is set for a product type, devices of that type should have it (also the default role when
  creating an undocumented device). Product types with no role set aren't compared.
- **Prefixes:** each MX VLAN subnet's VLAN (the VLAN with that VID available at the site), site scope (the site, or
  a region, site group or location containing it) and description.
- **SSIDs:** each enabled SSID of a mapped wireless network is a Wireless LAN scoped to that site (or to a region or
  site group containing it), with its VLAN, authentication type and cipher. Undocumented SSIDs get a fix that creates
  the Wireless LAN at the site.
- **Not seen:** a VLAN, prefix or Wireless LAN this source matched in earlier runs and no longer reports is reported
  (the fix sets it deprecated, or disabled for a Wireless LAN). Objects it never reported, such as switch-only VLANs at
  the same site, never are, and nothing is reported for a network whose VLANs or SSIDs couldn't be read.
- Switch port names are the Meraki port IDs (`1`, `2`, …), matching NetBox device type templates. A port's
  description is compared only when the port has a name in the dashboard.
- Only switches report all their ports: an MX's LAN ports, or an AP's, are never reported as not seen.
