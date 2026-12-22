# Suppressions

A **suppression** is a rule that silences deviations you expect: a lab where jumbo frames are deliberately off, a
temporary VLAN during a migration, a vendor quirk. Silenced deviations stay recorded (as *Suppressed*), but leave the
open list and send no alerts until the suppression expires, is turned off or is deleted. Then they return to open.

Use a suppression for a *rule* ("this check, at this site, until March"). To accept one deviation as it is, **dismiss**
it instead; see [Working with deviations](deviations.md#what-you-can-do-with-a-deviation).

* [Suppressing from a deviation](#suppressing-from-a-deviation)
* [Adding a suppression directly](#adding-a-suppression-directly)
* [What a suppression matches](#what-a-suppression-matches)
* [Managing suppressions](#managing-suppressions)

## Suppressing from a deviation

Choose **More → Suppress** on a deviation, or **Suppress** from a row's, device's or issue's **⋯** menu. Each option
says what it covers and how many deviations that is now:

![Suppressing from a deviation](images/deviation-suppress.png)

For example *Only this: MTU from the Interface settings differ check on sw1 › ethernet1/1/2 (1 deviation)*, *...
at Head Office (12 deviations)*, *... (37 deviations)*, and *Everything from the ... check* when the check compares
several fields. Deviations from a compliance rule are matched by that rule. The name follows the option you pick until
you type your own. Give a **reason** (shown on every deviation it silences) and an **expiry**, 30 days by default.

**Suppressing a whole issue** from the Deviations page creates one suppression for that problem (everywhere, or at its
site when it's all at one site) instead of one per deviation. Ticked rows from different problems get one suppression
each, or one for everything from their check when they share it.

## Adding a suppression directly

**Drift → Suppressions → Add.** Fill in only what you need under *What to silence*. A **What this would silence**
panel under the fields updates as you type: the suppression in one sentence, how many open deviations it would
silence, the first few, and a link to the rest on Deviations. It warns when the suppression is off, already expired
or covers over 100 deviations.

![Adding a suppression](images/suppression-add.png)

## What a suppression matches

Any of: check, compared field, compliance rule, site, object tag, one NetBox object, and (under *advanced*) kind,
observation type and a regular expression on the object's name and key. A deviation is silenced only when it matches
**every** field filled in, so each one narrows it down.

Adding, changing, turning off or deleting a suppression (form, bulk edit, import or REST API) updates its deviations
when saved. A job also re-checks every 5 minutes, for expiries.

## Managing suppressions

The list says what each one silences, its status (*Active*, *Expires in 3 days*, *Expired*, *Off*) and how many
deviations it is silencing now (linked).

![Suppressions](images/suppressions-list.png)

Its page has **Turn off** / **Turn on** and **Extend 30 days**, and lists the deviations it is silencing. A silenced
deviation's page names the suppression, its expiry and reason, with **Turn off suppression**.

![A suppression](images/suppression-detail.png)
