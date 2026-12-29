# IP addresses: DNS and network sweep

An IP addresses data source looks at the NetBox IP addresses in one scope and, under *What to check*, does either or
both of:

- **DNS records**: checks the DNS names of documented addresses against your DNS servers. DNS is taken as right: fixes
  only ever change NetBox, and Drift never writes to DNS.
- **Hosts online but not in NetBox**: sweeps the addresses for hosts that answer, to find ones that are online but
  not in NetBox (*Host online but not in NetBox*) and, optionally, active addresses that stopped answering
  (*Documented IP not responding*, off by default).

Both use the same scope and the same DNS servers, and run on the same schedule. To DNS-check a whole /16 but sweep
only some ranges inside it, make two sources. Older DNS and Network scan sources were converted to this type when
upgrading (a scan source's linked DNS source's servers and zones were copied into it).

* [Set up a source](#set-up-a-source)
* [Addresses to check](#addresses-to-check)
* [DNS](#dns)
* [Network sweep](#network-sweep)

## Set up a source

1. Install the `dns` extra (and `scan` for the sweep) and run the
   [collector worker](setup.md#5-run-the-collector-worker).
2. **Drift → Data Sources → Add**, type *IP addresses*. Tick what to check, choose the addresses (whole prefixes or IP
   ranges), and list your DNS servers and zones.
3. Save. The form then says in words what is covered.
4. **Test connection**, then **Run now**.

![IP addresses source form](images/datasource-edit-addresses.png)

No account is needed. Zone transfers only need the DNS servers to allow them to the NetBox worker's address.

## Addresses to check

*Check by* chooses one of two ways:
- *Whole prefixes*: pick prefixes, filter them (sites, prefix roles, VRFs, tags, statuses or any other NetBox prefix
  filter), or both.
- *IP ranges*: only the addresses inside NetBox IP ranges, for a large prefix (a /16) where only some parts are in
  use. Pick ranges, filter them (*Inside these prefixes*, range roles, statuses, tags or any other NetBox IP range
  filter), or both. A range is *inside* a prefix when both its ends are.

Either way, everything matching all the filters filled in counts, plus anything picked; nothing picked and no filter
means nothing is checked. Only the chosen way's fields show, and saving drops the other way's choices. Skip prefixes,
IP ranges, or every IP range with a role (e.g. a *DHCP pool* role): this applies inside chosen ranges too, and keeps
DHCP clients out of the sweep. The edit form (once saved), the data source page and Test connection say in words what
is covered and what is done with it.

## DNS

- **Servers.** Ask your own DNS servers (e.g. the domain controllers) by listing them; empty uses the NetBox worker's
  resolver. They're used for the DNS check and to name the hosts a sweep finds.
- **Lookups.** For each address: its PTR records, then a forward (A/AAAA) lookup of each PTR name. An address whose
  lookup times out is skipped (a warning counts them, naming what each server answered), so a DNS outage never raises
  deviations.
- **Zone transfers.** List the forward and reverse zones (`corp.example.com`, `20.10.in-addr.arpa`). Each run
  transfers them (AXFR) once, from the first listed server that allows it, which finds names pointing at an address
  without a PTR record, the only way to see every record for an IP. On Windows DNS, allow transfers to the NetBox
  worker's address under the zone's *Zone Transfers* tab. A refused zone becomes a warning and its records are looked
  up one by one. So are addresses in a reverse zone delegated out of a transferred one.
- **Domain for short names.** A PTR record can hold just a host name (`app01`) where NetBox documents names in full
  (`app01.example.com`). Set *Domain for short names* and fixes propose `app01.example.com`.
  - The deviation still shows what DNS holds (*PTR records: app01*), with a *Proposed as* line.
  - For addresses that use another domain, add rules on the source's **DNS domains** tab. A rule picks prefixes, IP
    ranges and/or sites; a site matches addresses inside a NetBox prefix at that site. Rules are tried by weight
    (lowest first) and the first match wins; otherwise the default applies.
  - *Don't add a domain to names matching* (advanced) leaves names matching a regex as they are.
  - Comparisons don't need any of this: `app01` in DNS and `app01.example.com` in NetBox already count as the same
    name.
- **Checks** (*DNS records* ticked; *IP addressing* on the Checks page). Every NetBox address in scope with one of the
  chosen statuses (default Active and Reserved) is looked up; an address's mask doesn't matter.
  - *IP has no DNS name in NetBox* and *IP DNS name differs from DNS*: the fix sets NetBox's name from DNS. With
    several names, you choose.
  - *IP has several DNS records*, *IP DNS name not in DNS* and *DNS name points elsewhere*: no fix; correct DNS.

  A short name in NetBox (`app-01`) matches its full name.
- **Test connection** asks the servers for the listed zones and a few addresses in scope. Any answer counts. It
  doesn't ask about `localhost`, which Windows DNS can answer with SERVFAIL.

The vCenter option *DNS name from the guest host name* feeds the older *IP DNS name differs* check from VMware Tools.
Where an IP addresses source checks DNS for the same addresses, turn that option off so the two don't propose
different names.

## Network sweep

These settings show when *Hosts online but not in NetBox* is ticked.

- **Size limit.** A prefix or range with more addresses than *Largest block to sweep* (default /22, 1,024 addresses)
  isn't swept, and a warning says so. DNS records are still checked across all of it. Pick smaller ranges inside it,
  or raise the limit. For a /16 with ranges for the parts in use, check by IP range with *Inside these prefixes* set
  to the /16 and, say, the *LAN* role.
- **What's swept.**
  - A container and its children are swept once.
  - IPv6 is never swept.
  - Network and broadcast addresses are skipped unless the prefix is a pool. A range is swept from its first address
    to its last.
  - *Documented IP not responding* only considers addresses inside what was swept.
- **How a host is found.** Every address is pinged (ICMP echo) and the listed TCP ports are tried (default 22, 80, 443,
  445, 3389), so hosts that block ping are found too and the deviation lists their open ports. *Addresses at once*
  limits how many are probed in parallel. Each host that answers is named from DNS: the deviation lists its PTR records
  and any other names pointing at the address.
- **The fix.** *Host online but not in NetBox* creates the IP address with its DNS name, status, description and tag
  pre-filled. *Assign to* (Nothing, Device or Virtual machine) optionally assigns it to an interface: choose the device
  or VM, then one of its interfaces (the list shows only that device's or VM's interfaces). Tick *Make it the primary
  IP* to set it as that device's or VM's primary IPv4/IPv6 address.
- **Ping without root.** Pings go through an unprivileged ICMP socket, which Linux allows when
  `net.ipv4.ping_group_range` includes the worker's group.
  - Docker sets it for every group by default, so netbox-docker needs nothing.
  - Elsewhere, set it with sysctl: `net.ipv4.ping_group_range = 0 2147483647` in `/etc/sysctl.d/`, or in Kubernetes
    the pod's `securityContext.sysctls`.

  Without it, the sweep uses the TCP ports alone and warns on every run and on Test connection. It doesn't report *not
  responding*, because hosts that only answer ping would all look offline.
- **Incomplete sweeps.** If some addresses couldn't be probed (a ping failed to leave the server, or it ran out of
  sockets), a warning says so and the snapshot isn't complete: *not responding* isn't judged from it, and hosts found
  earlier stay open.
- **The fix** creates the IP address:
  - with the prefix length of the smallest NetBox prefix containing it, and that prefix's VRF
  - with status Active
  - with the DNS name from its PTR record
  - with the description *Seen by network scan &lt;date&gt; (ports …)*.

  Each of these, and an optional tag, can be changed in the fix pop-up.
- **Not responding** needs *Report documented IPs that stop answering* ticked (under *Network sweep*; it's this type's
  *Report what's missing*, which on other types is about devices and VMs) and the *Documented IP not responding* check
  turned on under Checks (off by default). It's raised for an active address after it misses *Sweeps before 'not
  responding'* sweeps in a row (empty: Drift settings' *missing grace snapshots*). Addresses with status DHCP or SLAAC
  aren't checked. The fix sets the status to deprecated or reserved. The form and the data source page say how many
  addresses it covers, and whether the check is off. The DNS checks never report anything missing.

Unticking one of the two leaves its open deviations as they are: they aren't resolved until it is checked again.

Tell your security team before scheduling sweeps: they look like reconnaissance to an IDS.
