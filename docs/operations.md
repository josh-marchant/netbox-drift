# Running Drift day to day

This guide is for whoever looks after the NetBox server: what runs in the background, how to tell Drift is healthy,
how long it keeps data, and what to do when something looks wrong.

* [Overview and dashboard widgets](#overview-and-dashboard-widgets)
* [Background jobs](#background-jobs)
* [Checking health](#checking-health)
* [Housekeeping](#housekeeping)
* [Management commands](#management-commands)
* [Backups](#backups)
* [Troubleshooting](#troubleshooting)

## Overview and dashboard widgets

**Drift → Overview** is the place to start: open deviations by severity and kind, the trend over time, the newest
deviations and the health of every data source.

![Drift overview](images/overview.png)

The same information is available as NetBox dashboard widgets. On the NetBox home page choose **Add a widget** and
pick *Drift: open deviations*, *Drift: 30-day trend*, *Drift: newest deviations* or *Drift: source health*.

![Dashboard widgets](images/dashboard-widgets.png)

## Background jobs

Drift needs two kinds of worker (see [Setup, step 5](setup.md#5-run-the-collector-worker)):

| Worker | Queues | Runs |
| --- | --- | --- |
| NetBox's normal `rqworker` | high, default, low | Snapshot processing, compliance, alerts, background fix runs, and the two system jobs below |
| Drift collector worker | `netbox_drift.collect` | Built-in collectors (switches, vCenter, iDRAC, Meraki, address sweeps) |

NetBox schedules two system jobs automatically when the worker starts. They appear under **Admin → Jobs**:

| Job | Every | What it does |
| --- | --- | --- |
| Drift: scheduler | 5 minutes | Starts data sources that are due, starts and ends suppressions, sends immediate alerts and due digests, retries failed emails, sends system alerts |
| Drift: maintenance | day | Prunes old data (below), refreshes flapping flags, tracks merged branches, tidies object identities, re-runs compliance rules |

A data source never runs twice at once: if its last collection is still pending or running, the scheduler skips it.

## Checking health

- **Data sources list**: the *Last success* and *Failures* columns show which sources are behind. A source's page
  lists its snapshots and the error from the last failure.
- **System alerts** (**Drift → Drift settings → System alerts**) email you when a source keeps failing or a
  credential is due for rotation. See [Alerting](alerting.md#system-alerts-credential-reminders-and-data-source-errors).
- **Admin → Jobs** shows every Drift job with its log. A *Drift: scheduler* job that hasn't run for more than a few
  minutes means the NetBox worker is down.
- **Prometheus**: `GET /api/plugins/drift/metrics/` with an API token. The useful alerts are
  `netbox_drift_source_consecutive_failures > 0` and an old `netbox_drift_source_last_success_timestamp_seconds`. The
  token's user needs `view` on *Data source* as well as *Deviation* for these; without it they are missing. The
  full list is in [API](api.md#prometheus).

## Housekeeping

The daily maintenance job deletes old data. Change the periods in **Drift → Drift settings** or `PLUGINS_CONFIG`.

| Data | Kept for | Setting |
| --- | --- | --- |
| Snapshots and their observations | 30 days (the newest full snapshot of each source is always kept) | `retention_days` |
| Resolved deviations | 90 days | `deviation_retention_days` |
| Notification log, resolved system alerts | the longer of `retention_days` and 90 days | |
| SSH session logs | 7 days | `ssh_log_retention_days` |

Open, acknowledged and suppressed deviations are never pruned. Remediation runs are kept, because they are the record
of what Drift changed.

## Management commands

Run these from the NetBox directory (`/opt/netbox/netbox`) with NetBox's Python. In Docker, prefix them with
`docker compose exec netbox`.

| Command | Use |
| --- | --- |
| `manage.py drift_generate_kek [--version N]` | Print a new key-encryption key as `N=<key>` |
| `manage.py drift_rotate_kek [--dry-run]` | Re-wrap every credential's data key under the newest KEK (see [Credentials](credentials.md#rotating-the-kek)) |
| `manage.py drift_sync_checks` | Create or refresh the built-in checks and compliance rules. Migrations run it; your own choices (enabled, severity, auto-fix) are kept |

## Backups

Drift keeps everything in the NetBox database, so NetBox's normal database backup covers it. The one exception is the
**KEK**: it must live outside the database, and without it the stored credentials can't be decrypted. Back it up
separately (for example in your password manager or vault), never next to the database dump.

After restoring a backup to a different server, set the same `DRIFT_KEK` there before starting the workers.

## Troubleshooting

| Symptom | Check |
| --- | --- |
| Sources never run on schedule | Is NetBox's `rqworker` running? Does **Admin → Jobs** show recent *Drift: scheduler* jobs? |
| *Run now* stays pending | The collector worker (`rqworker netbox_drift.collect`) isn't running |
| A credential can't be decrypted | `DRIFT_KEK` isn't set for that process, or is missing the key version the credential was saved with. The web, worker and collector processes all need it |
| Test connection works but collections time out | The collector worker runs somewhere else: check it can reach the devices, not only the NetBox server |
| Many deviations after the first run | Expected. Work through them by issue on the Deviations page, suppress what you accept, and turn off checks you don't need |
| A deviation keeps coming back | It may be *flapping* (two sources disagree). See [Deviations](deviations.md) and [sources of truth](checks.md#sources-of-truth) |
| No emails | **Drift → Email Settings → Send test email to me**, then the **Notification log** for the error |
| Links in emails point to the wrong host | Set `public_url` |
