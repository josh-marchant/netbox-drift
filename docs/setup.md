# Setup and installation

This guide takes you from a NetBox server without the plugin to a first data source, its first snapshot and a list
of deviations to review. Each feature guide covers its own settings in more detail.

* [Requirements](#requirements)
* [1. Install the package](#1-install-the-package)
* [2. Create a key-encryption key](#2-create-a-key-encryption-key)
* [3. Configure NetBox](#3-configure-netbox)
* [4. Run migrations and restart](#4-run-migrations-and-restart)
* [5. Run the collector worker](#5-run-the-collector-worker)
* [6. Add a credential](#6-add-a-credential)
* [7. Add a data source](#7-add-a-data-source)
* [8. Run the first collection](#8-run-the-first-collection)
* [9. Set up alerts](#9-set-up-alerts)
* [Finding your way around](#finding-your-way-around)
* [Permissions](#permissions)
* [Upgrading](#upgrading)
* [Uninstalling](#uninstalling)

## Requirements

* NetBox **4.5.5** or later (tested on 4.5.5). The plugin declares `min_version` 4.5.5 with no upper limit.
* Python 3.12 or later. The NetBox 4.5 virtual environment already meets this.
* Redis and the NetBox RQ worker (`manage.py rqworker`, usually the `netbox-rq` service). Snapshot processing,
  alerts, fixes and the plugin's scheduler all run as NetBox background jobs.
* For built-in collectors, a second worker for the plugin's own `netbox_drift.collect` queue (step 5), with network
  access to the things it collects from: switch management addresses (SSH/SNMP), vCenter, iDRACs, the Meraki
  dashboard API, your DNS servers.
* Optional: [netbox-branching](https://github.com/netboxlabs/netbox-branching) (1.1.3 on NetBox 4.5 and 4.6, 1.2 on 4.7), to apply fixes to a branch
  instead of live data. See [NetBox Branching](branching.md).

## 1. Install the package

Install into the NetBox virtual environment. The collector libraries are optional **extras**, so install only what you
use:

```bash
source /opt/netbox/venv/bin/activate
pip install "/path/to/netbox-drift[napalm,snmp,vcenter,meraki,dns,scan]"   # source checkout, Git URL or built wheel
```

| Extra | Installs | Needed for |
|---|---|---|
| `napalm` | NAPALM, Netmiko, ntc-templates | [Network devices](network-devices.md) over SSH (Cisco IOS/IOS-XE, Dell OS6, Dell OS10) |
| `snmp` | pysnmp | SNMP collection and fallback; [Dell iDRAC](idrac.md) SNMP fallback |
| `idrac` | pysnmp (Redfish uses `requests`, already in NetBox) | [Dell iDRAC](idrac.md) |
| `vcenter` | pyVmomi | [VMware vCenter](vcenter.md) |
| `meraki` | Meraki SDK | [Cisco Meraki](meraki.md) |
| `dns` | dnspython | [IP addresses](ip-addresses.md) sources: DNS records |
| `scan` | icmplib, dnspython | [IP addresses](ip-addresses.md) sources: network sweep |
| `azure` | azure-identity, Key Vault secrets and keys | [Microsoft Azure](azure.md) sources; [Azure Key Vault](credentials.md#backends) credentials or key-wrap |
| `onepassword` | onepassword-sdk | [1Password](credentials.md#1password) credentials |
| `all` | all of the above | |

A source that only receives data through the [ingestion API](ingestion-api.md) needs no extras.

Add the same reference to `local_requirements.txt` so that NetBox's `upgrade.sh` reinstalls it:

```bash
echo "/path/to/netbox-drift[napalm,snmp,vcenter,meraki,dns,scan]" >> /opt/netbox/local_requirements.txt
```

**Docker (netbox-docker):** build a custom image as netbox-docker documents. `plugin_requirements.txt`:

```text
/opt/netbox-drift[napalm,snmp,vcenter,meraki,dns,scan,azure]
netboxlabs-netbox-branching==1.1.3   # optional; 1.2.5 on NetBox 4.7
```

`Dockerfile-Plugins`:

```dockerfile
FROM netboxcommunity/netbox:v4.5.5
COPY netbox-drift /opt/netbox-drift
COPY plugin_requirements.txt /opt/netbox/
RUN /usr/local/bin/uv pip install -r /opt/netbox/plugin_requirements.txt
```

Use the same image for the `netbox`, `netbox-worker` and collector containers (step 5).

## 2. Create a key-encryption key

Credentials stored in NetBox (switch passwords, SNMP communities, API keys) are encrypted with a random data key per
credential, and that data key is wrapped by a **key-encryption key (KEK)** that never goes in the database. A
database backup alone therefore can't decrypt anything. You need a KEK even if every credential will live in a
vault, because the form accepts local secrets. See [Credentials](credentials.md#encryption) for the design.

Generate it **once**:

```bash
source /opt/netbox/venv/bin/activate
cd /opt/netbox/netbox
python manage.py drift_generate_kek          # prints 1=<base64 key>
```

Copy the whole output, including the `1=` version prefix. In the examples below, replace `PASTE_GENERATED_KEK_HERE`
with it.

Give it to **both the NetBox web service and every worker** (including the collector worker), in one of two ways:

* the `DRIFT_KEK` environment variable (recommended), or
* a root-readable file, named by the `kek_file` setting in step 3, holding the same `1=<key>` text.

### Linux services (systemd)

Create a protected environment file. **Only create it if it doesn't exist yet:** the `install` command empties an
existing file, including a saved key.

```bash
sudo install -d -m 750 -o root -g root /etc/netbox
sudo install -m 600 -o root -g root /dev/null /etc/netbox/drift.env
sudoedit /etc/netbox/drift.env
```

Add this line (no `export` prefix):

```dotenv
DRIFT_KEK=PASTE_GENERATED_KEK_HERE
```

Run `sudo systemctl edit netbox` and add:

```ini
[Service]
EnvironmentFile=/etc/netbox/drift.env
```

Repeat with `sudo systemctl edit netbox-rq` and for the collector worker service you create in step 5. Restart them
after step 3.

### Docker Compose

Create a private `drift.env` beside your Compose file:

```dotenv
DRIFT_KEK=PASTE_GENERATED_KEK_HERE
```

Add it to the `env_file` list of the `netbox`, `netbox-worker` and collector services (step 5), keeping their other
environment files. A Compose `.env` file is only used for variable substitution and is **not** passed into
containers. Recreate the containers to apply it (`docker compose restart` keeps the old environment):

```bash
docker compose up -d --force-recreate netbox netbox-worker netbox-drift-collector
```

Docker secrets work too: mount the file and set `kek_file` to its path.

**Protect and back up the KEK.** Keep it out of source control and support logs, and back it up separately from the
database. Without it, locally stored secrets can't be read and must be entered again. Don't generate a new one on each
restart. To replace it later, see [Rotating the KEK](credentials.md#rotating-the-kek).

## 3. Configure NetBox

Edit `configuration.py` (or `configuration/plugins.py` for netbox-docker). Add to your existing settings, keeping
other plugins:

```python
PLUGINS = ["netbox_drift"]            # add "netbox_branching" last if you use it

PLUGINS_CONFIG = {
    "netbox_drift": {
        "public_url": "https://netbox.example.com",    # used for links in emails
        # "kek_file": "/run/secrets/drift_kek",         # only if you didn't set DRIFT_KEK
    },
}
```

`DRIFT_KEK` is read automatically; there's nothing to add for it. Most behaviour (grace periods, retention, alert
defaults, drivers) is set later in the UI under **Drift → Drift Settings**. Every setting, including vault endpoints
and ingestion limits, is listed in [Configuration](configuration.md).

**Using netbox-branching?** Follow its documentation, which also changes `DATABASES` and adds a database router.
`netbox_branching` must be the **last** entry in `PLUGINS`:

```python
PLUGINS = ["netbox_drift", "netbox_branching"]
from netbox_branching.utilities import DynamicSchemaDict
DATABASES = DynamicSchemaDict({"default": DATABASE})
DATABASE_ROUTERS = ["netbox_branching.database.BranchAwareRouter"]
```

**Azure Key Vault:** if credentials will use Key Vault, give both the NetBox and worker services `AZURE_TENANT_ID`, `AZURE_CLIENT_ID` and
`AZURE_CLIENT_CERTIFICATE_PATH` (or `AZURE_CLIENT_SECRET`), or run them with a managed identity. See
[Credentials](credentials.md#backends).

**1Password:** give both services the service account token, in `OP_SERVICE_ACCOUNT_TOKEN` or a file. See
[1Password](credentials.md#1password).

## 4. Run migrations and restart

```bash
source /opt/netbox/venv/bin/activate
cd /opt/netbox/netbox
python manage.py migrate
python manage.py collectstatic --no-input
sudo systemctl restart netbox netbox-rq
```

On netbox-docker, migrations run when the `netbox` container starts: rebuild and recreate it
(`docker compose build --no-cache && docker compose up -d`).

Migrations also seed the built-in checks and compliance rules. Sign in to NetBox: the **Drift** menu appears in the
sidebar.

## 5. Run the collector worker

Built-in collectors (network devices, vCenter, Azure, iDRAC, Meraki, IP addresses) run on their own RQ queue,
`netbox_drift.collect`, so a slow switch never delays NetBox's own jobs. Run one worker for it. Skip this step if every
source will push through the ingestion API.

**systemd:** copy your `netbox-rq` unit to `netbox-drift-collect.service`, change the command to

```ini
ExecStart=/opt/netbox/venv/bin/python3 /opt/netbox/netbox/manage.py rqworker netbox_drift.collect
```

keep `EnvironmentFile=/etc/netbox/drift.env`, then `sudo systemctl enable --now netbox-drift-collect`.

**netbox-docker:** add to `docker-compose.override.yml`:

```yaml
services:
  netbox:
    image: netbox:drift
    pull_policy: never
    build:
      context: .
      dockerfile: Dockerfile-Plugins
  netbox-worker:
    image: netbox:drift
    pull_policy: never
  netbox-drift-collector:
    image: netbox:drift
    pull_policy: never
    depends_on: [netbox]
    env_file: [env/netbox.env, drift.env]
    user: "unit:root"
    command: /opt/netbox/venv/bin/python /opt/netbox/netbox/manage.py rqworker netbox_drift.collect
    volumes:
      - ./configuration:/etc/netbox/config:z,ro
    healthcheck:
      test: ps -aux | grep -v grep | grep -q rqworker || exit 1
      interval: 15s
```

The collector worker needs the NetBox code, configuration, database and Redis, plus network reach to what it
collects. It can run on a separate host inside the management network, which gives you the reach of an external
collector without a separate tool.

The standard `netbox-worker` (queues high, default, low) processes snapshots, sends alerts, applies fixes and runs the
plugin's system jobs: a scheduler every 5 minutes and daily maintenance. NetBox schedules them when the worker starts.

## 6. Add a credential

Go to **Drift → Credentials → Add**. For switches, choose *SSH password* (or *SSH private key*), enter the read-only
account and its password, and save. The secret is encrypted when saved and never shown again.

![Credential form](images/credential-edit.png)

Credentials for switches and iDRACs are used only where they are **assigned**: on the **Assignments** tab, add an
assignment to the site, region, role, platform, tag or devices it covers. A device with no assigned credential is
never logged in to. vCenter, Meraki and Azure credentials are picked on the data source instead. See
[Credentials](credentials.md).

Use read-only accounts everywhere; [Data sources](data-sources.md#least-privilege) lists what each kind needs.

## 7. Add a data source

Go to **Drift → Data Sources → Add** and choose a **type**. The form then shows that type's settings.

![Adding a data source](images/datasource-add.png)

| Type | Collects from | Guide |
|---|---|---|
| Network devices | Switches, routers and firewalls over SSH or SNMP | [Network devices](network-devices.md) |
| VMware vCenter | Clusters, ESXi hosts, VMs and host NICs | [VMware vCenter](vcenter.md) |
| Microsoft Azure | VMs, virtual networks and subnets | [Microsoft Azure](azure.md) |
| Dell iDRAC | PowerEdge hardware, NIC ports and cabling | [Dell iDRAC](idrac.md) |
| Cisco Meraki | Meraki organisation devices, VLANs, SSIDs | [Cisco Meraki](meraki.md) |
| IP addresses | DNS records and a network sweep of NetBox prefixes | [IP addresses](ip-addresses.md) |
| External API | Anything you push yourself | [Ingestion API](ingestion-api.md) |

For a first source, pick *Network devices* and, under **Devices to collect**, filter to one site and status *Active*.
Leave **Report what's missing** ticked so a device that stops answering is reported. Choose a schedule (an interval in
minutes or a cron expression) or leave it *Manual only* for now.

## 8. Run the first collection

On the data source's page, click **Test connection**. It logs in to one device and reports success or the reason it
failed, never a secret. Then click **Run now**. The collector worker collects every device, stores a **snapshot**, and
the main worker compares it with NetBox.

When the run finishes, open **Drift → Deviations**. Each difference is a deviation, grouped by kind of problem:

![Deviations grouped by issue](images/deviations-issues.png)

From here:

1. Open a deviation to see what's wrong and the proposed fix. See [Working with deviations](deviations.md).
2. Choose **Review fix** to apply it to NetBox, or acknowledge, dismiss or suppress it. See [Applying fixes](remediation.md).
3. Add the next data sources, one at a time.

A source that collects for the first time often finds a lot. Work through it by issue: **Review 14 fixes** on one row
fixes the same problem everywhere in one step. Turn off checks you don't care about on the [Checks](checks.md) page.

## 9. Set up alerts

Go to **Drift → Alert Rules → Add**. New rules default to a digest at 08:00 on weekdays. Add recipients (users,
groups, contacts, contact roles on the affected object, or addresses) and save. Mail goes through NetBox's own
`EMAIL` settings unless you set up SMTP under **Drift → Email Settings**; use **Send test email to me** there first.
See [Alerting](alerting.md).

## Finding your way around

The **Drift** sidebar menu has five groups:

| Group | Links |
|---|---|
| Drift | Overview, Deviations, Discovered, Remediation Runs |
| Collection | Data Sources, Snapshots, Credentials, SSH Session Log |
| Rules | Checks, Compliance Rules, Suppressions |
| Alerting | Alert Rules, Notification Log, System Alert Issues, Email Settings |
| Settings | Drift Settings |

**Overview** sums up what Drift has found, with a 30-day trend, each data source's health and the sites and devices
with the most open deviations.

![Drift overview](images/overview.png)

Elsewhere in NetBox:

* Devices, VMs, interfaces, IP addresses, VLANs and sites get a **Drift** tab listing their deviations, with a count.
* Device and VM pages have a **Drift** card: which sources collect the object, its open fixes, **Collect now** and
  **Review and apply** (see [Adding a new device or VM](adding-devices.md)).
* Device pages show which **Drift credentials** the device is collected with, with an **Assign credential** button.
* Devices, VMs and clusters show their **Drift identity** when a fix created them.
* Four **dashboard widgets**: open deviations, newest deviations, source health and a 30-day trend. Add them with
  **Add widget** on the NetBox home page.

![Drift tab on a device](images/device-drift-tab.png)

## Permissions

The plugin uses standard NetBox permissions (**Admin → Authentication → Permissions**), including object
constraints. Menu items appear only when the user can view the page behind them.

| Purpose | Permission |
|---|---|
| See deviations, Drift tabs, widgets and metrics | `view` on *Deviation*. Constrain by site or tenant, e.g. `{"site__slug": "hq"}`. Metrics about sources, snapshots and notifications also need `view` on those |
| Acknowledge, assign, dismiss, comment | `change` on *Deviation* |
| Apply fixes | `apply` on *Deviation*, **plus** add/change on each NetBox object the fix writes |
| Create suppressions | `add` on *Suppression* |
| Manage data sources and tokens | `add`/`change` on *Data source* |
| Run collectors, Test connection | `view` and `run` on *Data source* |
| Manage credentials | `view`/`add`/`change` on *Credential* (separate from data sources) |
| Choose where a credential is used: a data source's credential, address or TLS setting, a credential assignment, the SMTP server and account | `change` on that *Credential*, plus `add`/`change` on what is being edited |
| Collect now on a device or VM | `run` on *Data source* |
| Add by address | `run` on *Data source*, `add` on *Credential assignment*, and NetBox's device, interface and IP permissions |
| Alert rules; send tests | `add`/`change` on *Alert rule*; `view` and `test` on *Alert rule* |
| Email settings; test email | `change` and `test` on *Email settings* |
| Drift settings | `change` on *Drift settings* |

A page lists only the related records (snapshots, observations, deviations, assignments) the user may view.

Users who can run a collector can't see or export the credentials it uses. The full list is in
[API and permissions](api.md#permissions).

## Upgrading

An upgrade replaces the plugin code, applies new database migrations and restarts every process that runs the plugin.
Your data sources, credentials, deviations and history are kept. Allow about 15 minutes, plus time for a backup.

### Before you start

1. **Check compatibility.** Confirm the new version supports your NetBox version. Upgrade NetBox first if needed.
2. **Read what changed** in `CHANGELOG.md`: new settings, changed defaults, anything to review after upgrading.
3. **Back up** the PostgreSQL database (including branch schemas if you use netbox-branching), your NetBox
   configuration and the **KEK**. A database backup can't decrypt stored credentials without it.
4. **Let running work finish.** Wait until **Drift → Snapshots** shows nothing *queued* or *processing* and
   **Remediation Runs** shows nothing running. Pausing schedules isn't required: a collection queued during the
   upgrade simply runs afterwards.

### Upgrade a Linux (systemd) installation

1. Install the new version into the NetBox virtual environment, from the same source as before:

   ```bash
   source /opt/netbox/venv/bin/activate
   pip install --upgrade "/path/to/netbox-drift[napalm,snmp,vcenter,meraki,dns,scan]"
   pip show netbox-drift                    # confirm the version and location
   ```

   A source checkout or Git URL whose version number hasn't changed may be skipped by pip. Force it, without touching
   dependencies:

   ```bash
   pip install --upgrade --force-reinstall --no-deps /path/to/netbox-drift
   ```

   If the install reference changed, update `/opt/netbox/local_requirements.txt` too.

2. Review and apply the migrations:

   ```bash
   cd /opt/netbox/netbox
   python manage.py showmigrations netbox_drift     # [ ] marks migrations that will run
   python manage.py migrate
   python manage.py collectstatic --no-input
   ```

   `migrate` also refreshes the built-in check catalogue (names, wording, new checks) while keeping your choices:
   on/off, severity, compared fields, scope.

3. Restart **every** process that runs the plugin. A worker that isn't restarted keeps the old code:

   ```bash
   sudo systemctl restart netbox netbox-rq netbox-drift-collect
   ```

### Upgrade a Docker (netbox-docker) installation

1. Update the plugin source your image copies in, then rebuild:

   ```bash
   docker compose build --no-cache netbox
   ```

   `--no-cache` makes sure the new plugin code is copied in rather than reused from an earlier layer.

2. Recreate the containers. `netbox`, `netbox-worker` and the collector must all use the new image:

   ```bash
   docker compose up -d --force-recreate netbox netbox-worker netbox-drift-collector
   ```

   The `netbox` container applies migrations when it starts; follow it with `docker compose logs -f netbox`.

3. Confirm the migrations ran:

   ```bash
   docker compose exec netbox /opt/netbox/venv/bin/python /opt/netbox/netbox/manage.py \
     showmigrations netbox_drift
   ```

   Every line should show `[X]`. If any show `[ ]`, run the same command with `migrate`, then recreate the containers
   again.

### After upgrading

1. Open **Drift → Overview**. Each scheduled source's *last success* should move on at its next run.
2. Open each data source and click **Test connection**.
3. Check **Drift → System Alert Issues** for new problems, and **Drift → Drift Settings** for any new settings the
   release notes mention. New settings start at a safe default.
4. Run one source with **Run now** and confirm its snapshot completes under **Snapshots**.

### NetBox Branching

Open branches aren't migrated automatically. After the upgrade netbox-branching lists any branch with unapplied
migrations; migrate each from the branch page. Drift's own tables always live in main, so only NetBox's tables are
affected. See [NetBox Branching](branching.md).

### Rolling back

1. Stop the web service and all workers.
2. Reinstall the previous version (systemd) or redeploy the previous image (Docker).
3. If the new version applied migrations, restore the database backup taken before the upgrade: the old code can't use
   the newer schema. Restore the configuration and KEK from the same point.
4. Start the services and check **Overview** and **Snapshots**. Emails that were already sent can't be recalled.

## Uninstalling

1. Disable every data source and wait for running jobs to finish.
2. Remove the plugin's tables: `python manage.py migrate netbox_drift zero`.
3. Remove `netbox_drift` from `PLUGINS` and `local_requirements.txt`, then `pip uninstall netbox-drift`.
4. Remove the collector worker, then restart NetBox and its worker.

Objects created by applied fixes (devices, interfaces, cables, IP addresses and so on) are ordinary NetBox objects and
stay. So does anything an older version stored in the `drift_external_id` custom field.
