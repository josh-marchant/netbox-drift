# UI test: netbox-drift 2.0.0 on NetBox 4.7.8

30 December 2026. NetBox 4.7.8, netbox-branching 1.2.5, Chromium.

## What was tested

- An upgrade from NetBox 4.5.5 and netbox-branching 1.1.3, on a copy of a database in daily use and then on the
  development instance itself.
- A crawl of every kind of plugin page (about 650 pages on each of two instances): HTTP status, JavaScript errors,
  failed requests, broken markup, unlabelled controls. Main pages again at 1400 px (light) and 390 px (dark).
- Every list: each column sorted, all columns shown, odd filters and page numbers, exports.
- Every form: each option of each select, submitted empty, then create, edit and delete.
- Actions, on a disposable copy: acknowledge, comment, dismiss, reopen, suppress, bulk actions, the Fix pop-up,
  review, dry run, apply to live data, to a new branch and as a background job, merging the branch, checks, settings,
  test emails and digests (to a local mail catcher), snapshot diff and reprocess, CSV import, dashboard widgets.
- All pages with a branch active, and as a user with only view permission.
- Every REST API endpoint and the API schema.

Not tested: browsers other than Chromium. Collection from real devices was tested afterwards: see the end.

## Findings

All 13 are fixed, and checked again in the browser. For 7, only Drift's lists are fixed: NetBox's own need a fix in NetBox.
Tests are in `netbox_drift/tests/test_ui_pages.py`, except for 9 and 10, which were checked by eye.

| # | Severity | Problem |
|---|---|---|
| 1 | High | `/api/schema/` (and so the API docs page) returns a server error for the whole of NetBox while Drift is installed. Four of Drift's API views have no description, and NetBox fails when it tries to make one up. Also on NetBox 4.5. |
| 2 | High | Upgrading a database that ever had an onboarding session stops at NetBox's `remove_stale_contenttypes` step with a `ProtectedError`: change log entries still refer to the removed model. With netbox-docker the container exits once. |
| 3 | Medium | Sorting the SSH session log by Snapshot, a default column, is a server error. NetBox remembers the sort, so the page stays broken for that user. |
| 4 | Medium | Pressing Enter in the Deviations search box does nothing (Issues and By device views). |
| 5 | Medium | Adding an alert recipient without choosing a type is a server error. |
| 6 | Medium | "Send test to me" on a digest rule reads at most 500 deviations and gives that as the total. The real digest is right. |
| 7 | Low | The row menu's empty column heading is a sort link that gives a server error, remembered as in 3. NetBox's own lists have the same bug (e.g. `/dcim/sites/?sort=actions`). |
| 8 | Low | The menu highlights Overview on every Drift page, and Drift Settings on Email Settings: NetBox highlights every link whose address the current one starts with. |
| 9 | Low | Card headings run into their counts ("severity675"), and buttons sit against the title instead of at the right. |
| 10 | Low | On a phone, Deviations and Drift settings are wider than the screen. |
| 11 | Low | A compliance rule with no library rule chosen shows a second error that lists internal names. |
| 12 | Low | The tables of selects in Drift settings, and "Compare with" on a snapshot, have no labels for screen readers. |
| 13 | Low | A snapshot shows its scope as raw Python, and an empty grey box before errors and warnings that have no pointer. |

## Collection from real devices

Run from the browser on a disposable copy of the database, against real equipment. Drift only reads from devices.

| Source | What was read | Result |
|---|---|---|
| Network devices | 7 Dell switches (OS10 and OS6) over SSH | Read without errors |
| Dell iDRAC | 13 servers over SNMP; 1 also over Redfish, by Add by address | Read without errors |
| vCenter | vCenter 8.0.3 | Read without errors |
| Meraki | One organisation | Read without errors |
| IP addresses | 6 ranges swept, with DNS checks | Read without errors |

- Test connection and Run now on every source. After the fixes below, running again changed nothing that hadn't changed
  on the network.
- Collect now from the page of a switch, an ESXi host and a VM.
- Add by address: a switch over SSH, and iDRACs over SNMP and Redfish. One switch was deleted from the copy and added
  back: its 40 fixes were applied in one review, and collecting it again closed them all.
- Applying fixes with "Check the result after applying": the switch was collected again and the deviations closed.

Not tested, for want of equipment: Cisco, Juniper and Arista devices, network devices over SNMP, and DNS zone transfers.

Three problems were found. All are fixed, with tests:

| # | Severity | Problem |
|---|---|---|
| 14 | Medium | On OS10, a documented `vlan4094` (reserved for VLT) is reported as not seen although it is up, and the fix would disable it in NetBox. |
| 15 | Medium | An address recorded twice in NetBox, with different masks, is reported as not responding although it answers: only one of the records was counted as seen. |
| 16 | Low | A "no fix" note that starts with a device's name changes the case of its first letter ("dell EMC ..."). |

Slow, but not a fault: Test connection on a network devices source reads one switch in full, which takes from half a
minute to over a minute on a large one.
