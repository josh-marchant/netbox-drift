# Applying fixes

Most deviations come with a **fix**: the exact change to NetBox that would make it match the network, such as setting
a port's untagged VLAN, creating a VM with its adapters and disks, or adding a cable. Nothing is ever applied
automatically. A person reviews the change and applies it, every write goes through NetBox's own validation and
change log, and Drift checks permissions and staleness first.

* [Applying fixes, step by step](#applying-fixes-step-by-step)
* [Remediation runs](#remediation-runs)
* [Cable type for added cables](#cable-type-for-added-cables)
* [Safety rules](#safety-rules)
* [How a fix is stored](#how-a-fix-is-stored)

The quickest route through a large backlog is the **Issues** view of [Deviations](deviations.md): **Review 14 fixes**
on one row fixes the same problem on every device in one step.

## Applying fixes, step by step

1. Choose what to fix:
   - **One row:** click **Fix** on the row in **Drift → Deviations**. A pop-up shows the change (now → after), any
     required inputs, the target (live/branch) and dry run. Other open fixes on the same object (for example an
     interface's untagged VLAN, tagged VLANs and description) are listed under **Fixes** and ticked by default so
     the object is fixed in one go. **Changes** then lists each change once, however many fixes make it: the
     802.1Q mode that both VLAN fixes set is one line, greyed only when every fix making it is unticked. Two fixes
     wanting different values for one field are shown as a conflict before anything is applied. Applying reloads
     the list; failures, stale targets and dry-run results stay in the pop-up.

     ![Applying one fix](images/deviation-fix-dialog.png)

   - **Several:** tick rows (or use NetBox's **Select all N matching query** to take every deviation matching the
     current filters) and click **Review fixes**. More than `bulk_apply_limit` applicable matches is refused with the
     count: narrow the filter (the quick filters help).
   - **From a deviation:** open it and click **Review fix**.
2. The review page is a confirmation table, one row per object (device/VM, object and its fixes, before → after
   with each change once, inputs), headed by a summary such as *Applying 38 fixes to 36 objects on 3 devices
   (36 × untagged VLAN, 2 × MTU)*. Selected
   deviations that cannot be applied are listed under **Not included** with the reason (config change, information
   only, status, no deterministic fix).

   ![Reviewing 14 fixes](images/fix-review.png)

3. If netbox-branching is installed, choose **Live data** or **Branch** (existing or new). There is no default. See
   [NetBox Branching](branching.md).
4. Optionally tick **Dry run** to see exactly what would be written without writing it.
   A dry run changes nothing but its own run record: it doesn't mark fixes stale either.
5. On **Apply**, pre-flight checks run for every item:
   - the fix is still the one you reviewed. If a collection changed it, or added one, since the page was opened,
     nothing is applied and the page shows it as it is now. A queued run checks again when it starts, and leaves out
     (and reports) a fix that changed or was closed meanwhile,
   - you are still active and still allowed to apply it when a queued run starts,
   - the user holds `netbox_drift.apply_deviation` (object permissions on deviations are honoured),
   - the user holds add/change permission on the target model, including object permission constraints; the
     result is re-checked after the change so a fix can never move an object outside the user's permitted set,
   - the target is unchanged since detection, checked **per field** against the values recorded at detection
     (`original`). A field that already holds the proposed value is not a conflict. A fix whose fields were
     changed to something else, or a create whose object now exists, is **skipped** and marked **Stale** (it is
     recalculated on the next snapshot). The rest of the run still applies, and the run reports what was skipped,
   - a fix whose every value is already in NetBox (fixed separately, or by another fix) is closed as **Applied**
     without a write,
   - the object passes `full_clean()`.
6. All changes in the run execute inside one database transaction. Any failure other than a skipped stale item
   (permission, validation, conflicting values) rolls back the whole run and reports which item failed; fixes written
   before it are shown as **rolled back**. A run is executed once, even if its background job is delivered twice. Every update target is checked for staleness before anything is written. Several fixes
   to the same object (for example an interface's 802.1Q mode and its untagged VLAN) are merged into one save, so
   one cannot make the other stale; two fixes setting the same field to different values fail the run with both
   deviation IDs.
   Fixes are applied parents first, in the order snapshots are processed: clusters, devices, VMs, modules,
   inventory items, interfaces, then IPs, VLANs, cables and the rest (detection order breaks ties). So a module is
   installed before the ports it brings are created, and an interface exists before an IP is assigned to it. A
   "create" fix whose object an earlier fix in the same run already made (a module install creating its ports) is
   closed as **Applied** without a write, rather than failing the run; if it carries more (VLANs, a MAC, an IP),
   that is filled in on the object the earlier fix made.
   A fix can depend on another fix that creates the object it needs (an IP on an interface that isn't in NetBox
   yet). It refers to that object by name, which is looked up when it's applied, after its parent: dependency depth
   comes before the order above, so a LAG is created before its members. If the parent's fix failed or isn't in the
   run, the dependent fails with the reason. See [dependent fixes](adding-devices.md#dependent-fixes).
7. Changes are made under the user's request context, so they appear in NetBox's change log attributed to that user;
   the run links to the change log by request ID.
8. The deviation moves to **Applied**; the next snapshot confirms it as Resolved or reopens it. Other open fixes
   on the objects the run changed are re-checked straight away: any NetBox now satisfies are closed as Applied,
   and the rest are re-anchored on the new values so they don't show as stale.

Runs larger than `background_apply_threshold` (default 25), and runs that provision a new branch, execute as a
background job (still started by a click) with a self-refreshing progress page. At most `bulk_apply_limit` (200)
deviations per run.

The API offers the same flow: `POST /api/plugins/drift/deviations/{id}/apply/` and
`POST /api/plugins/drift/deviations/bulk-apply/` (see [api.md](api.md)).

## Remediation runs

Every apply (one fix or many, live, branch or dry run) is a **remediation run** under **Drift → Remediation Runs**. Its
page shows who ran it, the target, the result of each fix and a link to every NetBox change it made (**Changes in this
run**, the change log filtered by the run's request ID).

![A remediation run](images/remediation-run.png)

## Cable type for added cables

The *cable missing* fix (a live LLDP/CDP neighbour on two uncabled interfaces) creates the cable with a type:

- **From the module (set automatically).** The module in either port identifies the cable. Dell OS10 reports it in
  `show interface` and Cisco IOS in `show inventory`; external collectors can send it as the interface's `media`.
  - `CR`/`DAC`/`CU` modules give a passive DAC (active when the name says `ACU`/`active`), with the length taken
    from the name (e.g. `25GBASE-CR-5.0M` gives 5 m).
  - `AOC` gives an active optical cable.
  - `SR`/`SX` give the multimode setting; `LR`/`LX`/`ER`/`ZR`/`BX` give the single-mode setting.
  - `BASE-T`/RJ45 give the copper setting (at least Cat6a for 10GBASE-T).

  The type is pre-filled in the fix popup and can still be changed. Bulk apply uses it without asking. One end is
  enough, so an OS6 port (which doesn't report its module) cabled to an OS10 port is still identified.
- **Best guess (must be confirmed).** If neither end reported a module but one is an RJ45 port in NetBox, the copper
  setting is suggested. The two ends' modules disagreeing also gives only a suggestion. The fix popup pre-selects
  it and says it's a best guess. A run without a confirmed type stops with "'Cable type' is required: confirm or
  change the suggested …".
- **Unknown.** SFP ports with no module information could be DAC or fibre, so there's no guess and the type must be
  chosen when applying.

The copper category and fibre grades come from *Cables added by fixes* in Drift settings (default Cat6, OM4, OS2),
since modules don't report them. Open cable deviations pick up the type at their next collection.

## Safety rules

- Deletes are never proposed. A missing device becomes "set status to offline" or "decommissioning"; hard deletes
  stay manual.
- Cables are proposed only when both endpoints exist and are free. A neighbour that contradicts an existing cable is
  reported without a fix.
- NetBox-owned fields are never overwritten from network data.
- `config` deviations are never applied to NetBox. The config diff page offers a copyable remediation snippet; the
  plugin never pushes configuration to devices.
- MAC fixes create (or assign an unassigned) `MACAddress` and set it as primary only when the interface has none.

## How a fix is stored

Stored on the deviation as JSON:

```json
{"action": "update", "model": "dcim.interface", "pk": 812,
 "fields": {"mtu": 9000}, "hash_fields": ["mtu"], "target_hash": "…",
 "summary": "sw1 ethernet1/1/2: MTU: 1500 → 9000"}
```

Actions are `create`, `update`, `status` (the only "delete-like" change: set offline or decommissioning) and
`connect` (cable). Creates that need a human choice declare `required_inputs`, pre-filled with best guesses: site from
the source's scope or site mapping, role from hostname pattern rules (Drift settings), device type from the observed
model.
