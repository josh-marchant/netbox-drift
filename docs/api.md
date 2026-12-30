# REST, GraphQL, metrics and permissions

## REST

Every model has standard NetBox endpoints under `/api/plugins/drift/` with filtering, brief mode, tags and custom
fields: `data-sources`, `site-mappings`, `virtual-networks`, `credentials`, `credential-assignments`, `snapshots`
(read-only), `observations` (read-only), `checks`, `compliance-rules`, `deviations`, `deviation-events` (read-only),
`suppressions`, `alert-rules`, `alert-recipients`, `notifications` (read-only), `remediation-runs` (read-only),
`email-settings`, `settings`.

Credential secret fields (`password`, `enable_secret`, `private_key`, `key_passphrase`, `community`, `auth_key`,
`priv_key`, `api_key`) are write-only; responses carry `secret_set` and `secret_fields_set` only.

### Actions

| Method and path | Body | Permission |
| --- | --- | --- |
| `POST deviations/{id}/acknowledge/` | `{"note": "...", "assigned_to": <user id>}` | `change_deviation` |
| `POST deviations/{id}/dismiss/` | `{"note": "reason"}` | `change_deviation` |
| `POST deviations/{id}/apply/` | `{"target": "live" \| "branch", "branch_id": 3, "branch_name": "new", "dry_run": false, "inputs": {"site": 4}}` | `apply_deviation` + target model |
| `POST deviations/bulk-apply/` | `{"deviations": [1, 2], "target": "live", "inputs": {"1": {...}}}` | `apply_deviation` + target models |
| `POST data-sources/{id}/run/` | | `run_datasource` |
| `POST data-sources/{id}/test-connection/` | | `run_datasource` |
| `POST data-sources/{id}/rotate-token/` | | `change_datasource` (token returned once) |
| `POST credentials/{id}/test-access/` | | `change_credential` |
| `POST alert-rules/{id}/send-test/` | | `test_alertrule` |

When netbox-branching is installed, `target` is required. Apply responses are the remediation run: 200 with
`status: completed` or `dry_run`, 409 with `status: failed` and `error` (nothing written), or 202 when queued as a
background job. Read-only API tokens cannot use write actions.

To be sure the fix applied is the one you read, send back the deviation's `proposal_digest`: `"digest": "..."` for one,
or `"digests": {"1": "...", "2": "..."}` for `bulk-apply` (one for every deviation listed). If a fix has changed since,
the request is refused with 400. Both are optional.

In a run's `results`, `ok` is true only for fixes that were written (or, in a dry run, would be). When a run fails, the
fixes written before the failure have `ok: false` and `rolled_back: true`.

Deviations are created only by processing; their status changes through the actions above so the event trail is
kept.

## Ingestion

See [ingestion-api.md](ingestion-api.md). Ingestion uses per-source tokens, not NetBox user tokens.

## GraphQL

Types for all models, prefixed `drift_` (NetBox core already has `data_source`), with filters and pagination:

```graphql
{
  drift_deviation_list(filters: {status: {exact: "open"}, severity: {exact: "high"}}) {
    id kind field message field_diffs
    check_definition { slug }
    device { name } site { name }
    events { event time note }
  }
}
```

Secret columns are not part of the schema.

## Prometheus

`GET /api/plugins/drift/metrics/` (any NetBox API token whose user has `view_deviation`) returns what
the user may view:

- `netbox_drift_deviations{status, kind, severity}`
- `netbox_drift_deviations_flapping`
- `netbox_drift_snapshots{source, status}` (needs `view_snapshot` and `view_datasource`)
- `netbox_drift_source_last_success_timestamp_seconds{source, type}` (needs `view_datasource`)
- `netbox_drift_source_consecutive_failures{source, type}` (needs `view_datasource`)
- `netbox_drift_notifications{status}` (needs `view_notificationlog`)

Metrics the user has no permission for are left out without an error, so give the monitoring user all four
permissions if you alert on them.

## Permissions

| Permission | Allows |
| --- | --- |
| `view_deviation` | See deviations, the Drift tabs, widgets and metrics (source, snapshot and notification metrics also need `view` on those). Constrain by site/tenant with object permission constraints, e.g. `{"site__slug": "lon-hq"}` |
| `change_deviation` | Acknowledge, assign, dismiss, comment, reopen |
| `apply_deviation` (custom action `apply`) | Apply proposed changes; target-model permissions are still checked |
| `add_suppression` / `change_suppression` | Create or change suppressions, and preview what they would silence |
| `add_alertrule` / `change_alertrule`, `test_alertrule` | Manage alert rules, send tests |
| `add_datasource` / `change_datasource` | Manage sources and tokens |
| `run_datasource` | Run collectors and test connections, on sources the user may also view. Object constraints apply |
| `view_credential` / `add_credential` / `change_credential` | Manage credentials (separate from data sources) |
| `change_emailsettings`, `test_emailsettings` | Mail delivery settings and test sends |
| `change_driftsettings` | NetBox-owned fields and role guesses |
| Source token | Submit snapshots for that source; nothing else |
