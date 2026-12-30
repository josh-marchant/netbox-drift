# NetBox Branching

[netbox-branching](https://github.com/netboxlabs/netbox-branching) lets you stage changes to NetBox in a branch and
merge them later. Drift supports it, optionally: fixes can be written to a branch instead of live data, so someone can
review the whole change set in NetBox before it goes live.

Use the netbox-branching version made for your NetBox:

| NetBox | netboxlabs-netbox-branching | Tested with |
| --- | --- | --- |
| 4.5, 4.6 | 1.1.3 | NetBox 4.5.5 and 4.6 |
| 4.7 | 1.2 | 1.2.5 on NetBox 4.7.8 |

NetBox only logs a warning (*Unable to load plugin netbox_branching*) when the versions don't fit, and then runs without
it: Drift doesn't offer **Branch** under **Write to**. When you upgrade NetBox to 4.7, upgrade netbox-branching too.

## Set up

Install and configure netbox-branching as its documentation says, with `netbox_branching` **last** in `PLUGINS`
(see [Setup](setup.md#3-configure-netbox)). Nothing in Drift needs configuring.

## How it works with Drift

Supported from v1 and optional:

- Every apply dialog asks whether to write to live data or to a branch (existing or new).
- Deviations applied to a branch move to **Applied (pending merge)**, become **Applied** when the branch is merged, and
  return to **Open** if the branch is reverted, archived or deleted unmerged (signals, plus a daily safety-net sync).
- Pre-flight checks run against the branch's state; target-model permissions still apply.
- netbox-branching's own object permissions apply as well: `netbox_branching.view_branch` to write to an existing
  branch (only those are listed), and `netbox_branching.add_branch` to name a new one.
- A dry run against a new branch name checks the fixes against live data and doesn't create the branch.
- Drift detection always compares against main. The plugin's own models are exempt from branching: the plugin
  registers a resolver with `netbox_branching.utilities.register_branching_resolver` that returns `False` for every
  `netbox_drift` model, so the branch-aware router always sends them to main.

## Applying to a branch

1. Choose fixes as usual (a row's **Fix**, **Review N fixes**, or **Review fixes** on ticked rows).
2. Under **Write to**, choose **Branch**, then an existing branch or a new branch name.
3. Apply. A run that provisions a new branch runs in the background with a progress page.
4. Review and merge the branch in netbox-branching. Drift's deviations move from **Applied (pending merge)** to
   **Applied**, and the next snapshot resolves them.

**Check the result after applying** does nothing for a branch, because Drift compares against main: press **Collect
now** on the device once the branch is merged (see [Adding a new device or VM](adding-devices.md)).

## Upgrading

Open branches aren't migrated automatically when you upgrade Drift or NetBox. netbox-branching lists branches with
unapplied migrations; migrate each from its page. Drift's own tables always live in main, so only NetBox's tables are
affected.
