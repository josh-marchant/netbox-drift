# Alerting: immediate and digest email

Alert rules decide which deviations reach which people and whether they arrive straight away or in a scheduled
digest. Mail is sent from background jobs, so web requests never wait on SMTP. Separately, **system alerts** email
you about Drift itself: credentials due for rotation and data sources that keep failing.

* [Set up email alerts](#set-up-email-alerts)
* [Mail delivery](#mail-delivery)
* [Rules](#rules)
* [Immediate mode](#immediate-mode)
* [Digest mode](#digest-mode)
* [Quiet period for new devices and VMs](#quiet-period-for-new-devices-and-vms)
* [Delivery log and retries](#delivery-log-and-retries)
* [System alerts](#system-alerts-credential-reminders-and-data-source-errors)
* [Other channels: webhooks, Teams, Slack](#other-channels)

## Set up email alerts

1. **Drift → Email Settings.** Keep *NetBox default email settings* or set up custom SMTP, then **Send test email to
   me**.
2. **Drift → Alert Rules → Add.** Name the rule, choose what it matches (minimum severity, kinds, checks, sources,
   sites...), the delivery mode (*Immediate* or *Digest*) and the recipients.
3. Save, then **Send test to me** on the rule's page to see the email with the deviations it matches today.

A common pattern is two rules: high severity, immediately, to the on-call address; and everything, in a weekday
digest, to the owners of each site through a contact role.

![Alert rules](images/alert-rules.png)

![Alert rule form](images/alert-rule-edit.png)

The rule's page shows its schedule, what it matches right now, its recipients, a warning when a recipient resolves to
nobody, and its recent emails. **Send digest now** sends a digest straight away.

![An alert rule](images/alert-rule-detail.png)

## Mail delivery

**Drift → Email settings** offers two modes, following the netbox-nable-ncentral plugin:

- **NetBox default:** uses the `EMAIL` settings in NetBox's configuration.
- **Custom SMTP:** host, port, security (none, STARTTLS, TLS), username, from address and timeout. The password is a
  Credential, so it can live in Azure Key Vault like any other secret.

**Send test email to me** sends to the current user through whichever mode is active.

![Email settings](images/email-settings.png)

## Rules

| Setting | Meaning |
| --- | --- |
| Filters | Minimum severity, kinds, checks, sources, sites/regions, tenants, device roles, object tags. Empty means all. Informational deviations never alert. |
| Triggers | New deviation, reopened, severity raised, still open after N hours (escalation), resolved |
| Mode | Immediate or Digest. A deviation can match several rules: immediate criticals plus a daily digest of everything else is a common pattern |
| Recipients | Any mix of the recipient types below |
| Quiet hours | Immediate mode: hold non-critical alerts until the end of the window, in the rule's time zone |
| Templates | Optional Jinja2 overrides for subject, plain text and HTML (sandboxed), set through the API. See [Custom wording](#custom-wording) |

| Recipient type | Resolves to |
| --- | --- |
| NetBox user | The user's email address |
| NetBox group | Every active user in the group |
| NetBox contact | The contact's email |
| Contact role on affected object | Contacts with that role assigned to the deviation's object, its device/VM, site, the site's regions or tenant. One rule routes each site's drift to its own owners |
| Email address | A free-text address or distribution list |

Addresses are de-duplicated per send, so a person matched twice gets one email.

### Custom wording

A rule's `subject_template`, `text_template` and `html_template` replace the standard wording. Each is tried with
sample values when it is saved, so a misspelt name is refused. Immediate and digest emails have different values:

- both: `rule`, `rule_url`, `list_url`, `base_url`;
- immediate: `count`, `summary_only`, `deviations`, `severity_summary`, `by_severity`, `by_kind`;
- digest: `since`, `now`, `tz_name`, `total_open`, `groups`, `new`, `new_count`, `still_open`, `still_open_count`,
  `closed`, `closed_count`, `reopened_count`, `raised_count`, `severity_rows`, `kind_rows`, `has_previous`,
  `top_devices`, `top_sites`, `rotation_due`, `new_url`.

`rule` holds the rule's own settings (`rule.name`, `rule.description`, `rule.min_severity`...), not its filters,
recipients or any other object. `by_severity` and `by_kind` only have entries for what is in the email, so use
`by_severity.get('Critical', 0)`.

If a template still fails when an email is sent, that part uses the standard wording, and the reason is a *Failed* row
to *nobody* in the notification log.

## Immediate mode

After each snapshot an alert job is scheduled after the shortest throttle window. Events are batched over the rule's
throttle window (default 5 minutes) and sent as one email per recipient listing every matching deviation. Above the
item cap (default 50) the email becomes a summary with counts and a link. Acknowledged, suppressed and dismissed
deviations do not re-alert; flapping deviations are held to the digest. The 5-minute scheduler job also dispatches as a
safety net. A rule that is enabled, or switched from digest, starts from that moment: earlier changes are not sent.

## Digest mode

Schedules: hourly, daily at a time, weekdays at a time, weekly on a day, or a cron expression, in the rule's time zone.
New rules default to **weekdays at 08:00** in NetBox's configured time zone. Each digest contains:

- counts by severity and kind with the change since the last digest,
- new deviations since the last digest,
- still-open deviations, oldest first, with age,
- deviations resolved or applied since the last digest,
- top 5 devices and sites by open deviations,
- credentials due for rotation within the largest reminder day in Drift settings (30 by default),
- links to the filtered deviation list in NetBox.

Rules can skip sending when there is nothing new. **Send digest now** on a rule sends immediately.

## Quiet period for new devices and VMs

A new device or VM's deviations aren't sent, either immediately or in digests, until **Quiet period for new devices
and VMs** hours (Drift settings, default 24, 0 for none) after Drift first collects it, leaving time to review and
apply its fixes. Undocumented device/VM deviations still alert. Dependent fixes (an IP on an interface that isn't in
NetBox yet) never alert on their own: the fix they depend on does. See [Adding a new device or
VM](adding-devices.md#quiet-period).

## Delivery log and retries

Every send is written to the **Notification log** with status and error (credentials are scrubbed).

![Notification log](images/notification-log.png)

Failed sends retry with backoff (1, 5 and 15 minutes; 3 attempts). An email cut off by a worker restart is sent about
15 minutes later. A rule that fails is logged as a *Failed* row to *nobody*, and the other rules still run.
**Send test to me** on a rule previews it with current matching deviations. Emails contain links and summaries only, never credentials or full configs. The *Source health* dashboard
widget warns about failed sends.

## System alerts: credential reminders and data source errors

These are about Drift itself, not deviations, so they aren't alert rules. **Drift → Drift settings → System alerts**
sets both, each with its own recipients (NetBox users, user groups and other addresses). Every problem is a row in
**Drift → System Alert Issues**: open until it clears, with when it was first seen and last emailed.

![System alerts settings](images/settings-system-alerts.png)

**Credential rotation reminders** use each credential's *Rotation due / expires* date. Once a day, at the first check
after *Send at* (08:00 by default, in NetBox's time zone; just after midnight for a time like 23:59), one email lists
the credentials that need a reminder today:

- one reminder as each *Remind this many days before* threshold is reached (default 30, 14, 7 and 1 days). If several
  are passed at once (a date set close in), only one email goes out;
- once due or overdue, a reminder every *Once overdue, remind every* days (default 7);
- moving the date forward (after rotating) closes the issue, and the reminders start again for the new date.

**Data source errors** are checked every 5 minutes:

| Problem | Raised when | Clears when |
| --- | --- | --- |
| Collection failed | A built-in source has failed this many runs in a row (default 1): login refused, API unreachable, invalid data | A run succeeds |
| Target keeps failing | A device failed in each of the last N runs (default 3) while the rest collected. One-off timeouts never alert | It collects again |
| Overdue / no data | A scheduled source hasn't run for two intervals plus 30 minutes (collect worker down or a run stuck); an external source with *Alert if no data for (hours)* set has pushed nothing for that long | It runs or pushes again |
| Data rejected | The ingestion API rejected a push (validation, bad JSON, too large), or a snapshot failed processing | A later snapshot completes |

To stop these flooding inboxes but still not be one-off:

- at most one email per *At most one email every* minutes (default 60). Problems found meanwhile wait and go
  together in the next email, under *New problems*, with the rest under *Still failing*;
- while anything is still failing, a reminder of everything open every *While still failing, remind every* hours
  (default 24);
- one *Data sources recovered* email when everything that was emailed about has cleared (can be turned off);
- *Never alert for* lists sources that are never checked or emailed about. Adding a source to it, or disabling the
  source, closes its issues without a recovered email.

With alerts turned off, issues are still tracked; turning them back on sends everything open as new. The settings
page warns when a recipient has no email address, and an email nobody could receive is logged as *Skipped*. **Send
test ... to me** buttons render the real email from current data and send it to your own address, changing no alert
state.

<a id="other-channels"></a>
## Other channels

The plugin registers NetBox event types, so existing **Event Rules** can drive webhooks (Teams, Slack, ticketing),
scripts and in-app notifications without extra code:

| Event type | When |
| --- | --- |
| `netbox_drift.deviation_detected` | A new deviation |
| `netbox_drift.deviation_reopened` | Reopened, or released from an expired suppression |
| `netbox_drift.deviation_resolved` | Auto-resolved |
| `netbox_drift.deviation_applied` | A fix was applied (live or to a branch) |
| `netbox_drift.deviation_acknowledged` | Acknowledged by a user |
