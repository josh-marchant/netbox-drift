# Configuration

Settings come from two places:

- **Drift → Drift settings** (in NetBox): day-to-day behaviour. Each setting marked *UI* below can be changed there,
  and a value saved there wins.
- **`PLUGINS_CONFIG["netbox_drift"]`** in NetBox's `configuration.py`: everything else, and the defaults for the UI
  settings. A UI setting left at its default (or saved with the same value as the default) keeps following
  `configuration.py`, so existing deployments behave as before. Encryption keys, vault endpoints and ingestion
  security are only ever set here.

Saved UI settings reach every NetBox and worker process within 30 seconds.

![Drift settings](images/drift-settings.png)

## Secrets

| Setting | Default | Meaning |
| --- | --- | --- |
| `kek` | `{}` | Versioned key-encryption keys `{version: base64 AES-256 key}`. Prefer the env var or file below. |
| `kek_current` | latest | Version used to wrap new data keys when `kek` is a mapping. |
| `kek_env` | `DRIFT_KEK` | Environment variable holding `"2=<key>,1=<key>"` (first entry is current). |
| `kek_file` | `None` | Root-readable file with the same format. |
| `azure_vault_url_template` | `https://{vault}.vault.azure.net` | URL for a credential's vault name. |
| `azure_keywrap_key_id` | `None` | Key Vault key ID used for key-wrap mode, e.g. `https://<vault>.vault.azure.net/keys/<key>`; the version is optional. |
| `onepassword_token_env` | `OP_SERVICE_ACCOUNT_TOKEN` | Environment variable with the 1Password service account token. |
| `onepassword_token_file` | `None` | File with the token instead, e.g. a Docker secret. Used first when set. |
| `vault_cache_seconds` | `0` | Optional in-memory cache of vault reads inside the worker. Never written to disk, Redis or the database. |

## Detection

| Setting | Default | Meaning |
| --- | --- | --- |
| `missing_grace_snapshots` (UI) | `2` | Consecutive complete, error-free, authoritative snapshots an object must be absent from before `missing` is raised. An IP addresses source that sweeps can set its own number (*Sweeps before 'not responding'*). |
| `missing_excluded_statuses` (UI) | planned, staged, offline, decommissioning, inventory | Device/VM statuses never reported as missing. |
| `hostname_regex` (UI) | `^(?P<name>[^.]+)` | Hostname normalisation for matching (the `name` group is used). |
| `report_lower_speed` (UI) | `False` | Report a port that negotiated a lower speed than NetBox documents (with a fix that records it). Off: only higher speeds are reported and NetBox keeps the intended speed. |
| `ignored_vm_name_patterns` (UI) | `["^\\[DECOM\\]"]` | Regular expressions, matched anywhere in the name and ignoring case. Undocumented VMs that vCenter reports powered off and whose name matches one aren't reported. Powered-on VMs, and VMs with an unknown power state, always are. `[]` reports every VM. |
| `new_object_quiet_hours` (UI) | `24` | No alert emails about a device or VM until this many hours after Drift first collects it, while its fixes are reviewed and applied. `0` turns it off. Undocumented device/VM deviations still alert. |
| `source_stale_days` (UI) | `7` | How long what a source last reported still outweighs other sources. After this a higher priority no longer wins, a fallback takes over from its primary source of truth, and the source no longer keeps a deviation open or claims a shared vCenter cluster's VMs. Make it longer than the gap between runs of your least frequent source. |
| `flap_threshold` (UI) / `flap_window_hours` | `3` / `24` | Reopens within the window that mark a deviation as flapping. |
| `retention_days` (UI) | `30` | Snapshots and observations older than this are pruned daily (the latest per source is kept). |
| `deviation_retention_days` (UI) | `90` | Resolved deviations, with their history, are deleted this many days after they were resolved. Open, acknowledged, applied, dismissed and suppressed deviations are kept. |

## Remediation

| Setting | Default | Meaning |
| --- | --- | --- |
| `bulk_apply_limit` (UI) | `200` | Maximum deviations per run. |
| `background_apply_threshold` (UI) | `25` | Runs larger than this (and runs that provision a new branch) execute as a background job. |

## Alerting

| Setting | Default | Meaning |
| --- | --- | --- |
| `immediate_throttle_minutes` (UI) | `5` | Default throttle window (each rule has its own). |
| `immediate_item_cap` (UI) | `50` | Default item cap before an email switches to a summary. |
| `public_url` (UI) | `""` | Base URL for links in emails (falls back to `BASE_URL`). |

## Ingestion

| Setting | Default | Meaning |
| --- | --- | --- |
| `ingest_max_bytes` | 10 MiB | Largest request body, applied to the decompressed body as well (HTTP 413 beyond). It replaces Django's `DATA_UPLOAD_MAX_MEMORY_SIZE` for ingestion, so that needs no change. The reverse proxy has its own limit: see below. |
| `ingest_batch_max` | `5000` | Observations per chunked batch. |
| `ingest_rate_per_minute` | `60` | Requests per source per minute (HTTP 429 beyond). |
| `ingest_require_https` | `True` | Reject plain-HTTP ingestion. Only disable for local development. |

**Behind a reverse proxy:**

- *Request size.* The proxy must allow bodies of at least `ingest_max_bytes`, or it answers with its own 413 before
  NetBox sees the request. With nginx: `client_max_body_size 10m;` or more (nginx's own default is 1 MB).
- *Allowed source networks.* A token's address check uses the client address the way NetBox's own API tokens do: the
  `X-Real-IP` header, then the first address in `X-Forwarded-For`, then the connection's address. NetBox can't tell
  who set those headers, so the proxy must set them itself, replacing whatever the client sent, and NetBox must not be
  reachable except through the proxy. With nginx: `proxy_set_header X-Real-IP $remote_addr;`.

## Collectors

| Setting | Default | Meaning |
| --- | --- | --- |
| `driver_map` (UI) | IOS → `napalm:ios`, Dell OS6 → `netmiko:dell_os6`, Dell OS10 → `netmiko:dell_os10` | Platform slug/name regex to driver. NetBox 4.x no longer stores NAPALM drivers on platforms. |
| `collector_concurrency` / `collector_timeout` | `20` / `60` | Not used: each data source sets its own concurrency and timeout. |
| `ssh_log_enabled` (UI) | `False` | Record each SSH session of the device collector (collections and Test connection) with its commands and masked responses. See [SSH session log](network-devices.md#ssh-session-log). |
| `ssh_log_retention_days` (UI) | `7` | SSH session logs older than this are pruned daily, even while logging is switched off. |
| `cable_copper_type` / `cable_multimode_type` / `cable_singlemode_type` (UI) | `cat6` / `mmf-om4` / `smf-os2` | Cable type for cables added by fixes when the port's module only says copper, multimode or single-mode. 10GBASE-T copper always gets at least Cat6a. See [Cable type](remediation.md#cable-type-for-added-cables). |

## UI-managed settings

- **Drift → Drift settings:**
  - *NetBox-owned fields*: fields Drift never proposes changing from network data, for all object types and per
    type (defaults: description, comments, tenant, role, tags, contacts, custom fields), and whether differences on
    them are listed as information.
  - *Detection*, *Applying fixes*, *Alerts*, *Housekeeping*: the settings marked UI above.
  - *New devices: suggested role*: rows of hostname pattern → role, used to pre-select the role when a fix adds a
    device.
  - *Network device drivers*: rows mapping a NetBox platform (or a platform name pattern) to the CLI driver that logs
    in to it, first match wins, with a preview of the driver each platform in NetBox gets. It doesn't choose which
    devices are collected (that is each data source's scope); unmapped platforms are collected over SNMP only.

  ![Detection settings](images/settings-detection.png)

  ![Network device drivers](images/settings-drivers.png)

- **Drift → Email settings:** NetBox default email or custom SMTP (password held in a Credential), sender, timeout,
  and a **Send test email** button.
