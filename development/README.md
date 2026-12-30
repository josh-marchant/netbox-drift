# Development and testing

## Local stack

The development stack runs NetBox 4.7.8 with netbox-drift and netbox-branching 1.2.5 against a **copy** of the
existing local development database, so drift testing never changes the original.

```powershell
# One-off: copy the existing local database into "netbox_drift" on the same Postgres container.
docker exec netbox-nable-ncentral-dev-postgres-1 sh -c "createdb -U netbox netbox_drift && pg_dump -U netbox -d netbox | psql -q -U netbox -d netbox_drift"

# Local KEK for stored secrets (git-ignored)
"DRIFT_KEK=1=$(python -c 'import base64,os;print(base64.b64encode(os.urandom(32)).decode())')" | Out-File development/.env -Encoding ascii

docker compose -f development/docker-compose.yml build
docker compose -f development/docker-compose.yml up -d --wait
```

NetBox is on http://127.0.0.1:8010. The stack reuses the existing stack's `.env` by path (database password, secret
key, token pepper) and never copies it. The working copy is mounted read-only, so code changes apply after
`docker compose -f development/docker-compose.yml restart`.

Services: `drift-netbox` (web), `drift-worker` (queues high/default/low: processing, alerts, applies, system jobs) and
`drift-collect` (queue `netbox_drift.collect`: built-in collectors).

Generate migrations (the mount is read-only, so print them and copy them in):

```powershell
docker compose -f development/docker-compose.yml run --rm --no-deps -e DRIFT_DEVELOPER=true --entrypoint /opt/netbox/venv/bin/python drift-netbox /opt/netbox/netbox/manage.py makemigrations netbox_drift --dry-run -v 3
```

## Test suite

```powershell
docker exec netbox-drift-dev-drift-netbox-1 sh -c "cd /opt/netbox/netbox && /opt/netbox/venv/bin/python manage.py test netbox_drift --keepdb --noinput"
```

| Module | Covers |
| --- | --- |
| `test_units` | Normalisers, comparators, Dell OS6/OS10 and IOS parsers (captured-format samples), JSON Schema, config diff |
| `test_snmp` | SNMP mapping for Dell OS6 (DNOS switchports, stack service tags), Dell OS10 (Q-BRIDGE membership, LAG keys, inventory names) and Cisco (VTP, CDP, PAgP); column walking: GETNEXT for LLDP, bulk retry, partial columns dropped, required columns |
| `test_secrets` | Envelope encryption, tamper detection, KEK rotation command, Azure reference/key-wrap (mocked), 1Password items and Environments (fake SDK client), cache, log masking, export-template guard |
| `test_processing` | Every check family, matching (serial, hostname, management IP, ambiguous, duplicate IP hosts), missing grace, resolve/reopen/flapping, suppression expiry, instance-only dismissal, scope filters, NetBox-owned fields, multi-source priority, cabling, config compliance, virtualisation, compliance rules |
| `test_remediation` | Permissions and object constraints, change-log attribution, stale rollback of a whole run, dry run, required inputs, cable creation, status changes, review view |
| `test_alerts` | Rule filters, recipient routing and de-duplication, throttling, acknowledged/flapping exclusion, item cap, quiet hours, digest schedule and content, escalation, retries, custom SMTP, template overrides and sandbox |
| `test_system_alerts` | Credential rotation reminders (thresholds once each, late checks, overdue repeats, rotation resets, send time), data source errors (threshold, gap batching, reminders, recovery, partial-failure persistence, overdue and silent sources, rejected ingestion and failed processing, ignored sources), recipients and skipped logs, settings form, test buttons, issue pages |
| `test_api` | Ingestion auth/scope, idempotency, validation pointers, warnings, gzip, size limits, chunked flow, rate limit, IP restriction, HTTPS, real job enqueue; REST lists, write-only secrets, token rotation, actions, apply/bulk-apply, permissions, metrics, GraphQL |
| `test_views` | Every list/detail/changelog page with data, object tabs, actions and bulk actions, diffs, token shown once, settings and test emails, credential forms, widgets |
| `test_collectors` | Driver mapping, credential specificity, CLI collection with auth fallback, credential health deviation, what each NAPALM driver reports, SNMP fallback, failure recording, vCenter observations and units, Meraki collection and site mapping |
| `test_azure` | Microsoft Azure against a fake Resource Manager: paging, retries, where the token may go, mapping, filters, unreadable lists, fixes for VMs and prefixes then a clean run, missing after grace, networks with the same addresses in different VRFs, form and pick-lists |
| `test_idrac` | Dell iDRAC: Redfish and SNMP parsing from scrubbed captures (ports, partitions, LLDP hex port IDs, switch connection view, inventory, no firmware), Redfish client errors and paging, port names, addresses and credential fallback, hardware-port matching (MAC, names, cable via chassis MAC), MAC copy from vmnic records, OOB IP, ESXi keep/rename, sources of truth, form |
| `test_dns` | DNS sources: prefix scope (filters, picks, excluded ranges and roles, size cap), lookups and zone transfers against a fake server, timeouts skipped, each DNS check, resolve after a fix, choosing between several names, form |
| `test_scan` | Network scans (ping and TCP mocked): observations and scope, no ping permission, undocumented host with DNS lines and the editable create fix (cleared inputs stay empty, tag), not responding after N scans and resolving, form |
| `test_branching` | Plugin models exempt from branching, apply to a new branch, merge → Applied, unmerged branch → Open, permissions inside a branch |
| `test_alerts_safety` | One bad rule or template doesn't stop the others, test sends, interrupted and concurrent sends, quiet hours, backlog, schedule changes |
| `test_perms_safety` | Object permissions on run, test and send-test, related records, metrics, retry, redirects, query counts |
| `test_creds_safety` | Credentials from templates, bulk REST creates, re-pointing a credential, Load lists, key versions, imports, redrawn forms |
| `test_apply_*` | Fixes applied as reviewed and once, dry and failed runs, permission constraints, branch permissions, action statuses and assignees |
| `test_engine_safety` | Matching strength, same-named objects, invalid filters, unjudged deviations, blank values, data areas, Collect now permissions |
| `test_pipeline_*` | Ingestion limits and unusable values, one failure per warning, several sources on one deviation, late snapshots, lost jobs |
| `test_devcol_*` | Redfish link and size limits, log masking, zone transfers, partial SNMP and sweeps, trunks with no VLANs |
| `test_vmcol_*` | Meraki failures and time limit, vCenter objects without details, hidden hosts, timeouts |
| `test_source_limits` | How long a source's data counts, external sources and missing VMs, 30 minute jobs |
| `test_job_limit` | A job's time limit ends the job, wherever it is raised |

CI runs the suite on NetBox 4.5.5, 4.6 and the latest release, each with the netbox-branching version that supports it,
and on 4.5.5 and latest without netbox-branching. `ENABLE_BRANCHING=true` makes the suite fail, rather than skip the
branching tests, when NetBox didn't load the plugin. To build another pair locally:

```powershell
docker build -f development/Dockerfile --build-arg NETBOX_VERSION=latest --build-arg BRANCHING_VERSION=latest -t drift-latest .
```

## Integration and load tests (local copy only)

Both scripts refuse to run unless the database is `netbox_drift`.

```powershell
docker cp development/live_check.py netbox-drift-dev-drift-netbox-1:/tmp/live_check.py
docker exec netbox-drift-dev-drift-netbox-1 sh -c "/opt/netbox/venv/bin/python /opt/netbox/netbox/manage.py shell < /tmp/live_check.py"
```

`live_check.py` builds a snapshot from NetBox's own data for the busiest site, pushes it through the HTTP ingestion API
and the worker, verifies the baseline raises nothing, mutates it to confirm detections, the missing grace period and
auto-resolve, evaluates compliance rules, applies one fix and renders the UI. It prints counts only.

`load_test.py` pushes 10,000 synthetic devices (60,000 observations) through the chunked API and the worker, repeats
the run in-process, and removes everything it created.

## Real collectors

Collector parsers are tested against captured command formats. Real device, vCenter, Azure and Meraki runs need read-only
credentials; keep any captured output out of the repository (`captures/` is git-ignored).
