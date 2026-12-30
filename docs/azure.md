# Microsoft Azure

A **Microsoft Azure** data source reads your virtual machines and virtual networks from Azure and compares them with
NetBox. VMs, address spaces and subnets that aren't in NetBox are reported, with a fix that adds them. Ones already in
NetBox are compared, and reported when they are gone from Azure. Drift only reads from Azure.

* [Set up a source](#set-up-a-source)
* [How Azure maps to NetBox](#how-azure-maps-to-netbox)
* [Adding new VMs and networks](#adding-new-vms-and-networks)
* [Virtual networks that use the same addresses](#virtual-networks-that-use-the-same-addresses)
* [Filters and settings](#filters-and-settings)
* [When something can't be read](#when-something-cant-be-read)
* [Not covered](#not-covered)

## Set up a source

1. Install the `azure` extra and run the [collector worker](setup.md#5-run-the-collector-worker). The worker needs
   HTTPS access to `management.azure.com` and `login.microsoftonline.com`, directly or through NetBox's `HTTP_PROXIES`.
2. Choose how Drift signs in:
   - **A service principal.** In Entra ID, create an app registration with a client secret. In NetBox, add an *Azure
     service principal* [credential](credentials.md) with the app's *Application (client) ID* and the client secret's
     **Value** (not its *Secret ID*). Azure only shows the value when you create the secret.
   - **NetBox's own Azure identity.** The managed identity or `AZURE_` settings used for
     [Key Vault](credentials.md#backends). Leave the data source's credential empty.
3. In Azure, give that account the **Reader** role on each subscription to collect, or on a management group above them.
   It needs no other role.
4. **Drift → Data Sources → Add**, type *Microsoft Azure*. Pick the credential, enter the *Directory (tenant) ID* (or a
   domain such as `example.onmicrosoft.com`), then save. To pick subscriptions, regions and resource groups from lists,
   click **Load lists** first.
5. **Test connection** lists the subscriptions it will collect. Then **Run now**.

## How Azure maps to NetBox

| Azure | NetBox |
| --- | --- |
| Region | Cluster, named as Azure shows it (*UK South*), of the type *Azure* unless you choose another |
| Virtual machine | Virtual machine in its region's cluster. Its VM ID is the serial, so a renamed VM is still recognised |
| VM size | vCPUs and memory |
| Power state | Running: active. Stopped or deallocated: offline. While it changes, it isn't compared |
| Network interface | VM interface, with its MAC address |
| Private IP address | IP address with its subnet's mask. The primary adapter's main IPv4 address is the VM's primary IP |
| Public IP address | IP address (/32) on the same interface, never the primary IP |
| Managed disk | Virtual disk |
| Marketplace image, or else Windows or Linux | Guest OS, for the platform |
| Virtual network address space | Prefix with status *Container* |
| Subnet | Prefix with status *Active*, described as `vnet / subnet` |

- Memory and disk sizes follow NetBox's usual convention: 8 GiB in Azure is 8000 MB in NetBox. Choose *Exact* to compare
  8192 MB instead.
- Prefixes and addresses are added to the global table, unless you
  [choose a VRF](#virtual-networks-that-use-the-same-addresses) for their virtual network.
- The status of a prefix already in NetBox isn't compared, so an address space recorded as *Active* is left alone.
- A subnet that takes up a whole address space is one prefix, with status *Active*.

## Adding new VMs and networks

Add a missing region's cluster first (*Undocumented cluster*). Its VMs are listed on the next run.

The fix for *Undocumented virtual machine* creates the VM with its interfaces, MAC addresses, IP addresses, disks and
primary IP in one step. The review shows everything it will create. The fix for *Undocumented prefix* creates the
address space or subnet once you confirm it.

To fill in a VM's site, tenant, role or platform, use the source's **VM relation rules**. For Azure, the *cluster* is the
region and the *folder* is `Subscription/resource-group`. For example, *folder* matching `rg-web$` can set the tenant to
*Web team*. See [VM relation rules](vcenter.md#vm-relation-rules).

## Virtual networks that use the same addresses

Azure lets separate virtual networks use the same ranges. NetBox can only hold both if they are in different VRFs. Until
you choose VRFs, a shared range is reported once, and the snapshot has a warning that names the networks. Two VMs with
the same private address then keep *Duplicate IP observed* open, because NetBox can give the address to only one of
them.

1. Run the source once. Its **Virtual networks** tab lists what it found, and which ones overlap in the same VRF.
2. In NetBox, add a VRF for each network that overlaps another. Give each VRF a unique name: Drift goes by the name.
3. On the tab, edit each network and choose its VRF. To put several in one VRF, select them and use **Edit Selected**.
   One of the overlapping networks can stay without a VRF, in the global table.
4. Run the source again. Prefixes and private addresses are now matched in, and added to, those VRFs.

Networks that don't overlap don't need a VRF. Public IP addresses never get one.

If you already added the prefixes or VMs before choosing a VRF:

- A VM's address that isn't in the VRF is reported as *IP in wrong VRF*, with a fix.
- A prefix is reported as not in the VRF, with a note that it exists without one. Either set the VRF on the existing
  prefix, or apply the fix to add another.

## Filters and settings

| Setting | What it does |
| --- | --- |
| Subscriptions | The ones to collect. Empty collects every subscription the account can see, including later ones |
| Virtual machines, Virtual networks | Turn either off to leave it out |
| Public IP addresses of VMs | On by default |
| VMs in scale sets | Off by default: scale sets add and remove VMs by themselves. Only for scale sets with *Flexible* orchestration |
| Regions to collect / skip | Picked from Azure's regions. For VMs and virtual networks |
| Resource groups to collect / skip | Picked from a list of `Subscription/group`. For VMs and virtual networks |
| VM names to collect / skip | Matched against the VM's name |
| Statuses Drift leaves alone | VMs with these statuses in NetBox get no power state or *not seen* deviations |
| Don't propose adding stopped VMs | Stopped VMs already in NetBox are still compared |

What a filter leaves out isn't reported as missing from Azure.

Under each region and resource group list, **advanced** takes regular expressions as well, one per line. They are found
anywhere in the name, ignoring case: regions as *UK South* or `uksouth`, resource groups by name or as
`Subscription/group`. Use one to cover groups created later, such as `^databricks-rg-`. VM names are always patterns.

The lists show what the account can see now. A pick that Azure no longer has stays picked and is marked *(not found in
Azure)*. While Azure can't be read the lists are locked and keep their picks.

## When something can't be read

Something Drift couldn't read is never reported as gone:

- If a subscription's VMs or virtual networks can't be read, the run fails and nothing changes.
- If a subscription that was collected before is no longer visible, the run fails: a removed role looks the same as a
  deleted subscription. If it is gone for good, pick the subscriptions to collect on the data source.
- If network interfaces, disks, public IP addresses, power states or VM sizes can't be read, those details aren't
  compared, and the snapshot has a warning.

| Message | What to check |
| --- | --- |
| Azure sign-in failed (AADSTS7000215) | The client secret is wrong. Use its value, not its ID |
| Azure sign-in failed (AADSTS7000222) | The client secret has expired |
| Azure sign-in failed (AADSTS700016) | The client ID or the tenant is wrong |
| No subscriptions are visible | The account doesn't have the Reader role on any subscription |

## Not covered

- Instances of scale sets with *Uniform* orchestration, such as many AKS nodes.
- Peerings, network security groups, route tables, load balancers and gateways.
- Azure SQL, App Service and Arc machines.
- Rules based on Azure tags.
- The Azure Government and China clouds.
