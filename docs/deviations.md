# Working with deviations

A **deviation** is one difference between the network and NetBox: a port on the wrong VLAN, a VM that isn't
documented, a switch that stopped answering. Drift raises one for each difference a [check](checks.md) finds, keeps
it up to date on every snapshot, and resolves it by itself once the network and NetBox agree again.

* [The Deviations page](#the-deviations-page)
* [A deviation's page](#a-deviations-page)
* [What you can do with a deviation](#what-you-can-do-with-a-deviation)
* [Statuses](#statuses)
* [How a deviation is worded](#how-a-deviation-is-worded)
* [Deviations on NetBox objects](#deviations-on-netbox-objects)
* [Overview and dashboard widgets](#overview-and-dashboard-widgets)

## The Deviations page

**Drift → Deviations.** Hundreds of deviations are usually a handful of kinds of problem ("Untagged VLAN differs" on
100 ports), so the page has three views of the same filtered deviations. The choice is remembered.

**Issues** (default): one row per kind of problem, i.e. per check and field (or compliance rule). Each shows the
check's description, an example, the highest severity, how many deviations on how many devices, and how many have a
fix. **Review N fixes** opens the fix review for the whole issue (at most `bulk_apply_limit` at once: narrow by site or
device beyond that), **Show** lists its rows, and **⋯** acknowledges, dismisses or suppresses all of them.

![Issues view](images/deviations-issues.png)

**By device**: one row per device or VM (plus one for deviations on neither, such as undocumented devices), with its
kinds of problem and the same actions. The header counts devices and VMs apart from the deviations on neither.

![By device view](images/deviations-by-device.png)

**All rows**: the table. Columns: severity, device/VM, object, problem, status, assigned to, note, check, age and fix;
more columns are under *Configure table*. **Note** is an icon when someone has written one (acknowledging,
commenting, dismissing or reopening): hover over it for the latest note, shortened, with who wrote it and when, or
click it for the deviation's page, which shows it in full. Each row's **Fix** button opens the fix in a
pop-up, and its **⋯** menu acknowledges, dismisses, suppresses or comments and comes back to the list. Tick rows, or
*select all matching*, for the bulk buttons at the bottom.

![All rows view](images/deviations-all-rows.png)

The filter bar is shared: **Show** (Needs attention · Acknowledged · Applied & resolved · All, with counts), minimum
severity, kind, site, device, check, **Has a fix**, and info-only differences when there are any. On narrow screens
the dropdowns fold behind a **Filters (n)** button. **Needs attention**, the default, means open and stale: once
acknowledged, a deviation moves to **Acknowledged**, and applied, resolved, dismissed and suppressed ones drop off.
Links whose count includes acknowledged ones (a check's "N open", **Related** on a deviation's page) use
`state=open`, which lights both buttons. An explicit status filter in the Filters tab replaces Show.
On the Issues and By device views, a group with acknowledged or assigned deviations says so under its size
("2 acknowledged · alex, sam"); the count links to them. Following an issue or device leaves a removable *Showing: ...* chip.

**Dependent fixes** (an IP, VLAN or cable on an object another fix creates, found when a new device is collected)
are hidden by default: the row they build on shows "+N dependent", which lists them, and the dependent-fixes
select shows them with the rest or on their own. Reviewing a fix brings its dependents with it. See
[Adding a new device or VM](adding-devices.md#dependent-fixes).

## A deviation's page

A deviation's page leads with the problem itself (its first sentence when long), then what's wrong (network vs NetBox, sources that disagree, about
the check; for a compliance rule, the rule and what it checks), the fix in plain words or why there is none (with a
link to the deviation to fix first, such as a server adapter to tie to its port), details, and **Related**: the same problem elsewhere and
other open problems on the same device. **Review fix** and **Acknowledge** are the main actions; the rest are under
**More**. The fingerprint, raw observation and proposal JSON are under *Technical details*.

![A deviation](images/deviation-detail.png)

**Latest note**, under *Assigned to* in the details, shows the newest note someone wrote, in full. The **History**
table records every event: detected, acknowledged, applied, resolved, reopened, with who and when.
**Journal** and **Changelog** tabs work as everywhere in NetBox.

## What you can do with a deviation

| Action | What it does | Where |
|---|---|---|
| **Review fix** | Shows the proposed change to NetBox and applies it when you confirm. See [Applying fixes](remediation.md). | Deviation page, **Fix** on a row, **Review N fixes** on an issue or device |
| **Acknowledge** | Marks it as being dealt with, optionally assigned to someone with a note. Stops repeat immediate alerts. | Deviation page, row and issue menus, bulk |
| **Dismiss** | Accepts *this instance* as not a problem, with a reason. It reopens if the observed values change. | **More**, row and issue menus, bulk |
| **Suppress** | Creates a rule that silences matching deviations, now and in future, until it expires. See [Suppressions](suppressions.md). | **More**, row and issue menus, bulk |
| **Comment** | Adds a note to its history. | **More**, row menu |

Acknowledge, dismiss and suppress pages, for one deviation or many, say in one line what the action does.

Acknowledge works on open, acknowledged and stale deviations, dismiss on those and suppressed ones, and reopen on
dismissed, acknowledged and stale ones. Applied and resolved deviations are closed by the next snapshot, not by hand. A
bulk action leaves out the ones it can't change and says how many. Deviations can be assigned to active users you have
permission to view, or to yourself.

Deviations can't be edited or deleted, in the UI or the REST API: they're detected, and a deleted one comes back at
the next snapshot without its history. Dismiss (this instance, with a reason) or suppress (a rule, with an expiry)
instead.

**Fixing it on the network instead.** NetBox is the source of truth, so sometimes the network is what's wrong. Fix the
device; the next snapshot sees the two agree and resolves the deviation.

## Statuses

| Status | Meaning | How it changes |
| --- | --- | --- |
| Open | Detected and unhandled | On detection, or on reopen |
| Acknowledged | Someone is on it; stops repeat immediate alerts and leaves the default (Needs attention) list | User action, optional assignee and note |
| Applied | Proposed change written to NetBox | Remediation run; the next snapshot resolves it or reopens it |
| Applied (pending merge) | Written to a netbox-branching branch | Becomes Applied on merge; Open if the branch is reverted, archived or deleted |
| Resolved | No longer observed | Automatic, when a snapshot that evaluated the object agrees with NetBox |
| Dismissed | Accepted as not a problem, this instance only | User action with reason; reopens if the observed values change |
| Suppressed | Matches an active suppression | Automatic; returns to Open when the suppression expires or is disabled |
| Stale | Proposal no longer valid because NetBox changed | Automatic at pre-flight; recalculated on the next snapshot |

The **fingerprint** (hash of kind, object type, identity and field) makes detection idempotent: a re-run updates
*last seen* and *occurrences* on the existing deviation instead of creating a duplicate. Mismatches on a matched
object use the NetBox object's identity, so several sources share one deviation.

**Flap detection.** A deviation that reopens `flap_threshold` times within `flap_window_hours` (defaults 3 in 24) is
flagged as flapping; immediate alerts for it are held to the digest. The flag clears when it stays stable.

## How a deviation is worded

Messages are brief and always read **NetBox → network**, i.e. what applying the fix would write. On the Deviations
page each problem is laid out in rows: a short headline when there is one, one `Label: value` row per changed field
or fact, then a small **No fix:** or **Next:** row when there's no fix or something to do first. Old values are
muted; added VLANs are green and removed ones red. The plain message (email, CSV, API) is built from the same parts,
with the rows separated by `; `:

| Kind | On the page | Plain message |
|---|---|---|
| Mismatch / relationship | `MTU: 1532 → 9216` | same |
| VLANs + mode set by the fix | `Untagged VLAN: not set → 10 (Production)` / `802.1Q mode: not set → access` | `Untagged VLAN: not set → 10 (Production); 802.1Q mode: not set → access` |
| Tagged VLANs, both sides set | `Tagged VLANs: +30 +70 −40  now 7 VLANs` (full list on hover) | `Tagged VLANs: +30, +70, −40 (now 10, 20, …)` |
| Undocumented | `Not in NetBox: interface Gi1/0/9` / `Seen as: 1 Gbps, up` | `Not in NetBox: interface Gi1/0/9; Seen as: 1 Gbps, up` |
| Missing | `Not seen for 2 snapshots` / `In NetBox: Active` | `Not seen for 2 snapshots; In NetBox: Active` |
| Cabling | `No cable in NetBox` / `LLDP sees: core-01 Te1/0/1` / `Cable type: …`; `Cable doesn't match` / `NetBox cable: X` / `LLDP sees: Y`; `Loop on sw2` / `LLDP links: Gi1/0/47 ↔ Gi1/0/48` | rows joined with `; ` |
| Ambiguous identity | `Matches 2 NetBox objects by serial` / `Candidates: …` / `Next: remove the duplicate …` | rows joined with `; ` |
| Compliance (built-in rules) | `Active but has no primary IP.`, `**100%** utilised (threshold 90%).` | `sw1 is active but has no primary IP.` |

Built-in compliance rules drop the object's name on the page, since it has its own column. A rule whose message
template has been edited is shown exactly as written.

A VLAN fix on a port with no 802.1Q mode in NetBox sets the mode too (its own `802.1Q mode: not set → access` row),
so the mode isn't reported as a separate deviation; an earlier one closes with *Included in the Untagged VLAN fix*.
A mode difference on its own is still reported.

Switch defaults aren't drift: an access port on VLAN 1, and a trunk whose native (untagged) VLAN is 1, aren't reported
when NetBox records no VLAN for them. A trunk with another native VLAN is. A port that negotiated a lower speed than
NetBox's (100 Mbps on a 1 Gbps port) is only reported when `report_lower_speed` is on in Drift settings; a higher
speed always is. Powered-off VMs whose name matches a regex in `ignored_vm_name_patterns` (default `^\[DECOM\]`) aren't reported as
undocumented. A documented interface that's never seen offers **enabled → disabled** as its fix, for ports the
hardware doesn't have in its current setup (e.g. OS10 ports removed by a breakout port group).

Empty values show as `not set`, speeds as `1 Gbps`, memory/disk as `16 GB`, VLANs with their NetBox name. When no fix
can be proposed the reason gets its own row (`No fix: VLAN 43 isn't available to sw1 in NetBox`; in the plain
message `· no fix: …`). The deviation's
**Object** is the object alone (`Gi2/0/31`); the device or VM is its own column. Existing deviations pick up new
wording on their next snapshot.

## Deviations on NetBox objects

Devices, VMs, interfaces, IP addresses, VLANs and sites have a **Drift** tab with their deviations and a count badge.
**Include closed** adds applied, resolved and dismissed ones, and **SSH sessions** (devices) opens the
[SSH session log](network-devices.md#ssh-session-log) for that device. Each row has the same **Fix** and **⋯** actions
as the Deviations page.

![Drift tab on a device](images/device-drift-tab.png)

Device pages also show a **Drift credentials** panel: the credentials the device will be collected with, in the order
they're tried, and where each assignment comes from.

![Drift card and Drift credentials panel on a device](images/device-drift-panels.png)

## Overview and dashboard widgets

**Drift → Overview** sums everything up: active deviations by severity, kind and status, a 30-day trend, each data
source's last success, failures and open deviations, and the sites and devices with the most open deviations. Every
number links to the matching list.

![Drift overview](images/overview.png)

Four widgets put the same on NetBox's home page (**Add widget** on the dashboard): *Drift: open deviations*, *Drift:
newest deviations*, *Drift: source health* (failed or overdue sources and failed alert emails) and *Drift: 30-day
trend*.

![Drift dashboard widgets](images/dashboard-widgets.png)
