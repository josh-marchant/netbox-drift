# Changelog

## 2.1.0 (unreleased)

Adds migration 0030.

- **Microsoft Azure data source:** reports Azure VMs, virtual network address spaces and subnets that aren't in NetBox,
  with fixes that add them, compares the ones that are, and reports those gone from Azure. It signs in with a service
  principal (new credential type) or NetBox's own Azure identity, and needs only the Reader role. Uses the existing
  `azure` extra. See `docs/azure.md`. Subscriptions, regions and resource groups to collect or skip are picked from
  lists read from Azure.
  The credential form uses Azure's own field names, and catches a Secret ID entered instead of the secret's Value.
- **Azure networks that use the same addresses:** the source's new **Virtual networks** tab can give each virtual
  network its own VRF, so NetBox can hold the same prefixes and addresses more than once.
- **New compliance rule, on by default:** *Device without a contact* reports devices with no contact assigned. If you
  don't record contacts, turn it off under **Drift → Compliance Rules**.
- **Changed:** credential pickers list only the types that can be used there: an Azure source offers Azure service
  principals, a credential assignment offers SSH, SNMP and HTTP basic. Forms, imports and the REST API refuse the others,
  which never worked. Saving a source or assignment that has one asks for another.
- **Changed:** an IP address no longer raises *IP outside any documented prefix* when the same run already reports its
  subnet as an *Undocumented prefix*.
- Fixed: the fix for an undocumented prefix ignored the VRF an external source reported, and added the prefix without
  one. If NetBox has no such VRF, the deviation now says so instead of offering a fix.
- **Changed:** in *VM details differ*, the field *vCenter UUID (serial)* is now called *VM UUID (serial)*.

## 2.0.0 (2026-12-30)

A major version because it removes features and changes the permissions some actions need: read **Before upgrading**
first. It adds migrations 0024 to 0029.

New:

- **Collect now:** a Drift card on every device and VM page shows which sources collect it and what is open, collects it
  on request, and reviews and applies its fixes. After an apply, Drift can collect the object again to check the result.
- **New devices in one go:** one collection lists every fix for a new device (its interfaces, LAGs, IP addresses, cables
  and modules), and one review applies them in the right order. The Deviations list shows them under the device's fix.
- **Discovered page:** what the sources found that isn't in NetBox, in tabs with search, filters and bulk actions. **Add
  by address** is there too. It replaces the Onboarding menu.
- **Deviations list:** opens on *Needs attention*, which leaves out acknowledged deviations, and shows the status,
  assignee and latest note.
- New compliance rule, on by default: **IP address recorded more than once** in the same VRF, for example as both a /16
  and a /32.
- No alert emails about a new device or VM for its first 24 hours, while its fixes are reviewed
  (`new_object_quiet_hours`). That it isn't in NetBox is still reported.
- Works on NetBox 4.6 and 4.7 as well as 4.5. To apply fixes to a branch, use netbox-branching 1.1.3 on NetBox 4.5 and
  4.6, and 1.2 on NetBox 4.7.
- **1Password:** credentials can be read from a 1Password vault item or Environment through a service account, picked
  from lists on the form. Read only. The username can come from 1Password too. Needs the new `onepassword` extra.
- SSH private keys in PKCS#8 format ("BEGIN PRIVATE KEY") now work.

Credentials and platforms:

- Fixed: Azure Key Vault key-wrap didn't work with real keys. Secrets now also stay readable after the key is rotated.
- Fixed: changing one field of an Azure Key Vault secret lost its other fields. Vault, secret and version names are now
  checked, as a crafted vault name could point NetBox at another host.
- Fixed: SSH private key credentials never logged in to network devices, over NAPALM (Cisco, Juniper) or
  Netmiko (Dell).
- Fixed: the Junos driver also tried SSH keys from the worker's own `~/.ssh`, and a refused Junos login did not move on
  to the next assigned credential.
- Fixed: devices collected with the NX-OS, IOS-XR, EOS and Junos drivers were reported as platform `cisco_ios`, which
  raised false platform mismatches whose fix could set the wrong platform. The platform and the config format now follow
  the driver, and match NetBox platforms named with or without the vendor ("Juniper Junos" or "junos"). Cisco IOS
  commands and config parsing are no longer used on platforms that don't have them.
- Fixed: SNMP collection reported every Cisco device as platform `cisco_ios`. NX-OS and IOS-XR are now reported as
  `cisco_nxos` and `cisco_iosxr`, as over SSH, and other Cisco devices (such as an ASA) report no platform.
- Fixed: Cisco IOS devices whose NetBox platform is named without the vendor ("ios", "IOS-XE") were reported as a
  platform mismatch.
- Fixed: a Cisco IOS device documented with an IOS-XR platform ("cisco-ios-xr") wasn't reported as a mismatch.

**Before upgrading**, check these changes of behaviour:

- **Removed:** the HashiCorp Vault and AWS Secrets Manager credential backends, their settings (`hashicorp_*`,
  `aws_region`) and the `aws` extra. Move any credential that uses them to another backend before upgrading.
- **Removed:** onboarding sessions, with `/api/plugins/drift/onboarding/` and the GraphQL `drift_onboarding` fields.
  Existing sessions are deleted. The setting `onboarding_alert_hold_hours` is now `new_object_quiet_hours`: a value
  saved in Drift settings carries over, but one in configuration.py must be renamed.
- **Changed:** Azure Key Vault only signs in with a managed identity or a service principal, no longer with a developer
  sign-in on the server (`az login`, PowerShell).
- **Changed:** `/metrics` only counts what the account may view. A monitoring account now needs `view` on data
  sources, snapshots and notification logs as well as deviations, or those metrics disappear.
- **Changed:** choosing or changing where a stored credential is sent (a data source's address or credential, the mail
  server, a credential assignment) needs `change` permission on that credential, in the UI, imports and the REST API.
- **Changed:** applying fixes to a branch needs netbox-branching's own permissions: `view_branch` to use a branch,
  `add_branch` to create one. Only branches you can view are listed.
- **Changed:** Run, Test connection, Collect now and Send test follow object permissions (`view` plus `run` or `test`
  on that object). `send-test` and `test-access` refuse read-only API tokens.
- **Changed:** the Meraki API base URL must be https on one of Meraki's own domains, and a vCenter address must be a
  plain host name or IP address.
- **Changed:** in alert templates `rule` holds only the rule's own settings. Compliance messages accept only
  `{object}`, `{detail}` and `{rule}`, and compliance rules only NetBox's public object types.
- **Changed:** an external source needs a Coverage (sites, regions, tags or prefixes) to report VMs missing. Without
  one, its open "not seen" VM deviations close at its next complete run, and the snapshot has a warning.
- **Changed:** what a source last reported stops outweighing other sources after `source_stale_days` (7 by default,
  under Sources of truth in Drift settings). A higher priority used to win however old its data was. Set it longer
  than the gap between runs of your least frequent source.
- **Changed:** with several `kek` versions and no `kek_current`, the highest version by number is used (10 before 9).
  Set `kek_current` to choose another.
- **Re-enter** any credentials that were created several at a time over the REST API: each one was saved with the last
  one's secret.
- Open duplicate-IP deviations for addresses in a VRF close and are raised again once.

Security:

- Templates could read or change credentials through related objects.
- A link to the data source form could send a stored vCenter or Meraki credential to another address. Pick-lists for a
  new address or credential are now read with a **Load lists** button.
- iDRAC: Redfish links are only followed on the iDRAC itself, and endless or oversized answers are refused.
- Secrets are masked in every Drift log record, traceback and collector error, and SNMPv3 keys, trap communities and
  keys behind a number or algorithm in the SSH session log. The SMTP password could appear in the notification log.
- Pages, counts and the REST API leave out related records you may not view, and object permission constraints are
  checked on everything a fix writes, on suppressions made from a deviation and on every credential assignment.
- Suppression previews need permission to add or change suppressions, and have a size and time limit.
- Links back from the review and compliance pages only lead to NetBox, and connection errors are escaped in forms.

Applying fixes:

- Fixes are applied as reviewed: if one changes after you opened the review page, nothing is applied and the page shows
  it again. Queued runs leave out fixes that changed or were closed. The REST API has `proposal_digest` on deviations
  and optional `digest`/`digests` on apply and bulk-apply.
- Fixed: a run could be applied twice, and a queued run didn't check that its user was still active and permitted.
- Fixed: a dry run marked changed fixes stale and could create a branch. It now only writes its own record.
- Fixed: a failed run showed the fixes written before the failure as ok. They now show as rolled back.
- Fixed: applied and resolved deviations could be dismissed, and deviations assigned to any user ID. Bulk actions skip
  the ones they can't change and say how many.

Pages and upgrading (found by testing every page on NetBox 4.7.8: see `development/ui-testing-2026-12-30.md`):

- Fixed: NetBox's API schema and API docs page returned a server error while Drift was installed.
- Fixed: upgrading NetBox stopped at `remove_stale_contenttypes` with a `ProtectedError` if onboarding had ever been
  used. Migration 0029 deletes the change log entries of the removed onboarding sessions.
- Fixed: server errors when sorting the SSH session log by Snapshot, following the empty heading of a list's row menu
  column, and adding an alert recipient without a type.
- Fixed: pressing Enter in the Deviations search box did nothing. There is now a Search button too.
- Fixed: "Send test to me" on a digest rule counted at most 500 deviations.
- The menu highlights only the page you are on. For this the overview moved to `/plugins/drift/overview/` and Email
  Settings to `/plugins/drift/email-settings/`; the old addresses redirect.
- Deviations and Drift settings fit on a phone, card headings no longer run into their counts and buttons, a snapshot's
  scope and counts are readable, and the selects in Drift settings are labelled for screen readers.

Detection:

- Fixed: open deviations were resolved when their device was unreachable, their check failed, their match was ambiguous
  or another source still reported them.
- Fixed: an object counts as missing only after runs that could have seen it.
- Fixed: a rule or check scope with an invalid filter, such as a deleted tag, matched every object. It is now skipped.
- Fixed: wrong matches: a new VM with an old VM's name, devices with the same short name in different domains, VRF
  addresses, same-named clusters in two vCenters, and interface names that only look alike. Where several VRFs,
  clusters, platforms, roles or module types share a name, none is picked.
- Fixed: a blank or null value could clear a NetBox field, and loopback, link-local and other-VRF addresses were
  reported as duplicates.
- Fixed: a yes/no filter under a source's *Other filters* failed its runs and broke device pages.
- Fixed: external observations could name any data area and so avoid its source of truth.
- A trunk known to have no untagged VLAN is now compared with NetBox; one that couldn't be read is left alone.
- Fixed: an address recorded twice in NetBox, with another mask or in another VRF, was reported as not responding
  although it had answered the sweep.

Collectors:

- Fixed: on Dell OS10, a documented `vlan4094` (which OS10 reserves for VLT) was reported as not seen, and the fix
  would have disabled it.
- Fixed: a failed Meraki API call was read as an empty answer, which reported everything as missing.
- Fixed: vCenter objects without details were reported with no disk or the wrong UUID, and VMs on hidden hosts as
  missing. Connections now time out.
- Fixed: DNS zone transfers never worked, and delegated reverse zones weren't looked up.
- Fixed: a network sweep that couldn't probe every address counted as complete.
- Fixed: SNMP columns that couldn't be read gave wrong VLANs, Cisco trunks that were down were read as access ports, and
  refused SNMPv3 logins weren't counted as failures.
- Fixed: Dell and Cisco trunks allowing no VLANs, and OS6 general mode with no tagged VLANs, were read as allowing all.

Ingestion and background jobs:

- Fixed: uploads over 2.5 MB failed whatever `ingest_max_bytes` said. Values that can't be stored (NaN, NUL characters,
  very deep nesting) get a 400 instead of a server error.
- Fixed: one unusable value or failing check failed the whole snapshot. It is now a warning on the snapshot.
- Snapshots of one source are processed one at a time, and an older one processed late doesn't undo newer results.
- Fixed: overlapping chunked uploads lost counts or added to a committed snapshot.
- Collections, uploads and snapshots whose worker stopped are closed or queued again, instead of blocking their source.
  Jobs now end at their time limit, and one failing part of the scheduler doesn't stop the others.
- vCenter collections and snapshot processing may run for 30 minutes instead of 5.

Alerts and forms:

- Fixed: one broken alert template stopped every alert. Templates are tried when saved, and a rule that still fails is
  sent with the standard wording and recorded as failed.
- Fixed: a test email or "Send digest now" could stop the real alert, and an interrupted email was never sent.
- Fixed: quiet hours queued another job every 5 minutes. Enabling a rule sent its whole backlog. Schedule changes made
  over the API kept the old send time.
- Fixed: turning off a failing source sent "recovered", and reminders set for late in the day never went out.
- Fixed: Retry could send a message again that had already gone.
- Fixed: emptied lists came back when a form redrew. vCenter and Meraki sources can now be imported, with the new
  columns `vcenter_host` and `meraki_organization_id`.
- Fixed: REST lists failed once a linked object had been deleted, and invalid IDs gave a server error.
- Lists of sources, snapshots and rules no longer run a query for every row.

## 1.0.0 (2026-11-23)

First release, covering delivery phases 1 to 3 of the design plan (v1.0) and most of phases 4 and 5.

- Data model: data sources, site mappings, credentials and assignments, snapshots, observations, checks, compliance
  rules, deviations and events, suppressions, alert rules and recipients, notification log, email settings,
  remediation runs, drift settings.
- Credential store: AES-256-GCM envelope encryption with versioned KEK and rotation command; Azure Key Vault
  reference and key-wrap; HashiCorp Vault and AWS Secrets Manager references.
- Built-in collectors: Cisco IOS/IOS-XE (NAPALM), Dell OS6 and OS10 (Netmiko + plugin parsers), SNMP fallback,
  VMware vCenter, Cisco Meraki; dedicated `netbox_drift.collect` queue; schedules; Run now / Test connection.
- External ingestion API: single-shot (gzip) and chunked, idempotent, rate-limited, per-source tokens; JSON Schema 1.0.
- Detection: devices, modules, inventory, interfaces, VLANs, LAGs, IPs, prefixes, MACs, cabling (LLDP/CDP), services,
  virtualisation, config compliance, data quality rules; identity matching; multi-source priority.
- Lifecycle: idempotent fingerprints, auto-resolve, grace periods for missing, suppressions, instance-only dismissal,
  stale protection, flap detection, retention pruning.
- Remediation: review and apply (single and bulk), dry run, pre-flight permission and stale checks, one transaction
  per run, change log attribution, netbox-branching targets with merge tracking.
- Alerting: immediate (throttle, item cap, quiet hours, escalation) and digest email, contact-role routing, retries,
  NetBox event types.
- UI: deviation list and detail, review page, drift tabs, overview, dashboard widgets, snapshot and config diffs.
- REST API with actions, GraphQL, Prometheus metrics.

Not included: 1Password backend and the future built-in collectors (Proxmox, Hyper-V, public cloud, Mist, Aruba,
Catalyst Center, CloudVision, FortiManager, Panorama, Oxidized/RANCID), which use the ingestion API until built;
BGP-peer checks against a routing plugin.
