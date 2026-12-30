# netbox-drift

Drift detection for [NetBox Community](https://github.com/netbox-community/netbox). netbox-drift compares what your
network actually looks like with what NetBox says, records each difference as a reviewable **deviation**, emails the
right people, and lets an authorised user apply the proposed fix to NetBox with one click.

NetBox stays the source of truth and the network is the evidence. Drift never changes a device, and never writes to
NetBox without a person approving it: every fix is previewed first and recorded in the NetBox change log.

![Drift overview in NetBox](docs/images/overview.png)

## Features

| Feature | What it does |
|---|---|
| [Data sources](docs/data-sources.md) | Define where Drift collects from, how often, and which source wins when two disagree. |
| [Network devices](docs/network-devices.md) | Log in to switches and routers (Cisco IOS/IOS-XE, Dell OS6/OS10, SNMP fallback) and compare interfaces, VLANs, IPs, LAGs, neighbours, hardware and running config. |
| [VMware vCenter](docs/vcenter.md) | Compare clusters, ESXi hosts, VMs, disks, interfaces and IPs with NetBox. |
| [Microsoft Azure](docs/azure.md) | Compare Azure VMs, virtual networks and subnets with NetBox. |
| [Dell iDRAC](docs/idrac.md) | Read server hardware over Redfish: serials, PSUs, NICs, RAID controllers, disks and firmware. |
| [Cisco Meraki](docs/meraki.md) | Compare Meraki networks, devices, ports and VLANs through the Dashboard API. |
| [IP addresses](docs/ip-addresses.md) | Check DNS names against NetBox and sweep prefixes for addresses that answer but aren't documented. |
| [External collectors](docs/ingestion-api.md) | Push data from any tool or script (Ansible, config backups, Proxmox, scanners) through a token-protected API. |
| [Checks and matching](docs/checks.md) | Choose what is compared, how strictly and how important each difference is, plus NetBox-only compliance rules. |
| [Deviations](docs/deviations.md) | Review differences by issue, by device or row by row; acknowledge, dismiss, suppress or fix them. |
| [Applying fixes](docs/remediation.md) | Review a before/after of every change, fill in anything Drift can't guess, and apply in one transaction. |
| [Suppressions](docs/suppressions.md) | Hide known, accepted differences for a time or for good, with a reason. |
| [Adding devices](docs/adding-devices.md) | Bring a new switch, server or VM into NetBox in one collection and one apply, from what Drift discovered or from just its address. |
| [Alerting](docs/alerting.md) | Immediate and digest emails to users, groups or NetBox contacts, plus system alerts about Drift itself. |
| [Credentials](docs/credentials.md) | Write-only, encrypted device credentials, or references to Azure Key Vault or 1Password. |
| [NetBox Branching](docs/branching.md) | Apply fixes into a branch for review before they reach main. |
| [Operations](docs/operations.md) | Dashboard widgets, background jobs, health, retention, management commands and troubleshooting. |

## Compatibility

| Component | Version |
|---|---|
| NetBox | **4.5.5** or later. Tested on 4.5.5, 4.6 and 4.7. |
| Python | 3.12 or later |
| NetBox Branching (optional) | 1.1.3 on NetBox 4.5 and 4.6, 1.2 on NetBox 4.7. See [NetBox Branching](docs/branching.md). |

The plugin uses NetBox background jobs, so the NetBox RQ worker must be running. Built-in collectors run on their own
queue, `netbox_drift.collect`, which needs one more worker (see [setup step 5](docs/setup.md#5-run-the-collector-worker)).

> **Status:** 2.0.0. Try it on a non-production NetBox first, and back up the database before upgrading.

## Quick start

```bash
source /opt/netbox/venv/bin/activate
pip install "netbox-drift[napalm,snmp,vcenter]"     # pick the extras for the collectors you need
echo "netbox-drift[napalm,snmp,vcenter]" >> /opt/netbox/local_requirements.txt
```

Generate a key-encryption key (KEK) for stored credentials:

```bash
cd /opt/netbox/netbox
python manage.py drift_generate_kek                 # prints 1=<key>
```

Set `DRIFT_KEK=1=<key>` in the environment of NetBox, its RQ worker **and** the collector worker. See
[setup step 2](docs/setup.md#2-create-a-key-encryption-key) for systemd and Docker examples. Keep the key safe and
outside the database backups: without it, stored credentials can't be read.

Add the plugin to `configuration.py` (or `configuration/plugins.py` for netbox-docker):

```python
PLUGINS = ["netbox_drift"]
PLUGINS_CONFIG = {
    "netbox_drift": {
        "public_url": "https://netbox.example.com",  # used for links in emails
    },
}
```

```bash
python manage.py migrate
python manage.py collectstatic --no-input
sudo systemctl restart netbox netbox-rq
```

Then follow the [setup guide](docs/setup.md) to start the collector worker, add a credential and a data source, and
run the first collection.

## Documentation

* [Setup, upgrading and uninstalling](docs/setup.md)
* [Configuration reference](docs/configuration.md)
* [Data sources](docs/data-sources.md)
  * [Network devices](docs/network-devices.md)
  * [VMware vCenter](docs/vcenter.md)
  * [Microsoft Azure](docs/azure.md)
  * [Dell iDRAC](docs/idrac.md)
  * [Cisco Meraki](docs/meraki.md)
  * [IP addresses: DNS and network sweeps](docs/ip-addresses.md)
  * [External collectors (ingestion API)](docs/ingestion-api.md)
* [Checks, compliance rules and matching](docs/checks.md)
* [Deviations](docs/deviations.md)
* [Applying fixes](docs/remediation.md)
* [Suppressions](docs/suppressions.md)
* [Adding devices](docs/adding-devices.md)
* [Alerting](docs/alerting.md)
* [Credentials](docs/credentials.md)
* [NetBox Branching](docs/branching.md)
* [Operations and troubleshooting](docs/operations.md)
* [REST, GraphQL, metrics and permissions](docs/api.md)

## Security

* Secrets are write-only: the UI and API show only whether one is set. Locally stored secrets use AES-256-GCM
  envelope encryption with a key kept outside the database, and are decrypted only in the worker, just before
  connecting.
* Drift reads from devices and never changes their configuration.
* Fixes are applied only from the UI or API by a user with the right NetBox permissions, after a review page, and are
  recorded in the change log under that user.
* Pages, actions and API endpoints honour NetBox object permissions.

## Development

[development/](development/README.md) contains a Docker Compose environment for NetBox 4.5.5 with the plugin mounted
from the working copy. Run the tests with:

```bash
python manage.py test netbox_drift --keepdb
```

## Licence

Apache 2.0. See [LICENSE](LICENSE).
