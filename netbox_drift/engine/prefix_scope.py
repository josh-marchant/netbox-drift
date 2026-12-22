"""
Which addresses an IP addresses data source looks at: either whole NetBox prefixes or NetBox IP ranges (the
source's "Check by"), minus excluded prefixes and IP ranges (e.g. DHCP pools).

Stored on the data source:
  parameters["scope_by"]         "prefixes" (default, also for sources saved before IP ranges were possible) or "ranges"
  targets_filter                 prefixes: NetBox prefix filter parameters (PrefixFilterSet), e.g. {"site_id": [3]}
                                 ranges:   NetBox IP range filter parameters (IPRangeFilterSet), e.g. {"role_id": [2]}
  parameters["prefixes"]         prefixes: pks of prefixes always included
  parameters["ranges"]           ranges: pks of IP ranges always included
  parameters["ranges_within"]    ranges: pks of prefixes; filtered ranges must lie inside one of them
  parameters["exclude_prefixes"] pks of prefixes left out
  parameters["exclude_ranges"]   pks of IP ranges left out
  parameters["exclude_range_roles"]  pks of IPAM roles: every IP range with one of them is left out
  parameters["max_prefix_length"]    scan only: prefixes or ranges with more addresses than a /N are skipped (default 22)

Nothing chosen means nothing in scope: a source never sweeps or checks every prefix by accident.
"""
import ipaddress
from dataclasses import dataclass, field

DEFAULT_MAX_PREFIX_LENGTH = 22
BY_PREFIXES, BY_RANGES = "prefixes", "ranges"


def scope_by(source):
    return BY_RANGES if (source.parameters or {}).get("scope_by") == BY_RANGES else BY_PREFIXES


@dataclass
class PrefixScope:
    networks: list = field(default_factory=list)  # ip_network, in scope (deduplicated, nested ones dropped)
    pools: set = field(default_factory=set)  # networks whose prefix is a pool (network/broadcast are usable)
    ranges: list = field(default_factory=list)  # (first ip_address, last ip_address, label), in scope
    excluded_networks: list = field(default_factory=list)  # ip_network
    excluded_ranges: list = field(default_factory=list)  # (first ip_address, last ip_address)
    too_large: list = field(default_factory=list)  # labels of prefixes/ranges skipped by the size cap
    warnings: list = field(default_factory=list)

    @property
    def empty(self):
        return not self.networks and not self.ranges

    def range_networks(self):
        """The ranges as the CIDR blocks that cover them exactly (for database lookups)."""
        return [n for first, last, _ in self.ranges for n in ipaddress.summarize_address_range(first, last)]

    def excluded(self, ip):
        ip = ipaddress.ip_address(ip)
        if any(ip.version == n.version and ip in n for n in self.excluded_networks):
            return True
        return any(ip.version == first.version and first <= ip <= last for first, last in self.excluded_ranges)

    def contains(self, ip):
        """In a scoped network or range, and not excluded."""
        ip = ipaddress.ip_address(ip)
        inside = any(ip.version == n.version and ip in n for n in self.networks) or \
            any(ip.version == first.version and first <= ip <= last for first, last, _ in self.ranges)
        return inside and not self.excluded(ip)

    def hosts(self):
        """
        Every address to sweep: IPv4 only, minus exclusions. Prefixes leave out their network and broadcast addresses
        (except pools); ranges include both their ends.
        """
        seen = set()

        def candidates():
            for network in self.networks:
                if network.version == 4:
                    yield from (network if network in self.pools or network.prefixlen >= 31 else network.hosts())
            for first, last, _ in self.ranges:
                if first.version == 4:
                    for number in range(int(first), int(last) + 1):
                        yield ipaddress.IPv4Address(number)

        for ip in candidates():
            if ip in seen or self.excluded(ip):
                continue
            seen.add(ip)
            yield ip

    def exclusion_labels(self):
        return [str(n) for n in self.excluded_networks] + [f"{a}-{b}" for a, b in self.excluded_ranges]

    def describe(self):
        """For the snapshot scope: stable while the configuration (and the prefixes/ranges) stay the same."""
        described = {"prefixes": [str(n) for n in self.networks], "excluded": self.exclusion_labels()}
        if self.ranges:
            described["ranges"] = [f"{a}-{b}" for a, b, _ in self.ranges]
        return described


def _ids(values):
    return [int(v) for v in values or [] if str(v).isdigit()]


def _filtered(filterset_class, model, query, what):
    filterset = filterset_class(query, model.objects.all())
    if not filterset.is_valid():
        from ..collectors.base import CollectorError

        raise CollectorError(f"Invalid {what} filter: {filterset.errors.as_text()}")
    return set(filterset.qs.values_list("pk", flat=True))


def selected_prefixes(source):
    """The NetBox prefixes the source's filter and picks select (a queryset). Empty when checking by IP range."""
    from ipam.filtersets import PrefixFilterSet
    from ipam.models import Prefix

    if scope_by(source) != BY_PREFIXES:
        return Prefix.objects.none()
    params = source.parameters or {}
    pks = set(_ids(params.get("prefixes")))
    query = dict(source.targets_filter or {})
    if query:
        pks |= _filtered(PrefixFilterSet, Prefix, query, "prefix")
    return Prefix.objects.filter(pk__in=pks).order_by("prefix")


def _range_bounds(ip_range):
    return ipaddress.ip_address(str(ip_range.start_address.ip)), ipaddress.ip_address(str(ip_range.end_address.ip))


def selected_ranges(source):
    """
    The NetBox IP ranges the source selects: those matching every filter filled in (inside one of the chosen prefixes,
    with one of the roles, ...), plus the ranges picked one by one. A list, ordered by start address.
    """
    from ipam.filtersets import IPRangeFilterSet
    from ipam.models import IPRange, Prefix

    if scope_by(source) != BY_RANGES:
        return []
    params = source.parameters or {}
    picked = set(_ids(params.get("ranges")))
    query = dict(source.targets_filter or {})
    within = [ipaddress.ip_network(str(p.prefix), strict=False)
              for p in Prefix.objects.filter(pk__in=_ids(params.get("ranges_within")))]
    filtered = set()
    if query or within:
        filtered = _filtered(IPRangeFilterSet, IPRange, query, "IP range") if query else \
            set(IPRange.objects.values_list("pk", flat=True))
    chosen = []
    for ip_range in IPRange.objects.filter(pk__in=picked | filtered).select_related("role"):
        if ip_range.pk not in picked and within:
            first, last = _range_bounds(ip_range)
            if not any(first.version == n.version and first in n and last in n for n in within):
                continue
        chosen.append(ip_range)
    return sorted(chosen, key=lambda r: _range_bounds(r)[0].packed.rjust(16, b"\0"))


def _collapse(networks):
    """Drop networks inside another chosen network (a /16 container and its /24s are swept once)."""
    ordered = sorted(set(networks), key=lambda n: (n.version, n.prefixlen, n.network_address))
    kept = []
    for network in ordered:
        if not any(k.version == network.version and network.subnet_of(k) for k in kept):
            kept.append(network)
    return kept


def range_label(ip_range):
    first, last = _range_bounds(ip_range)
    name = ip_range.description or (str(ip_range.role) if ip_range.role_id else "")
    return f"{first}–{last}" + (f" ({name})" if name else "")


def build(source, sweep=False):
    """
    The source's PrefixScope. With sweep=True (the network sweep), prefixes and ranges larger than the size cap are
    skipped with a warning, and IPv6 is left out (far too large to sweep; documented addresses still get DNS checks).
    """
    from django.db.models import Q
    from ipam.models import IPRange, Prefix

    params = source.parameters or {}
    scope = PrefixScope()
    max_length = int(params.get("max_prefix_length") or DEFAULT_MAX_PREFIX_LENGTH)
    cap = 2 ** (32 - max_length)
    chosen, pools = [], set()
    for prefix in selected_prefixes(source):
        network = ipaddress.ip_network(str(prefix.prefix), strict=False)
        if sweep and network.version == 6:
            continue
        if sweep and network.prefixlen < max_length:
            scope.too_large.append(str(network))
            continue
        chosen.append(network)
        if prefix.is_pool:
            pools.add(network)
    scope.networks = _collapse(chosen)
    scope.pools = {n for n in pools if n in scope.networks}
    for ip_range in selected_ranges(source):
        first, last = _range_bounds(ip_range)
        if sweep and first.version == 6:
            continue
        if sweep and int(last) - int(first) + 1 > cap:
            scope.too_large.append(range_label(ip_range))
            continue
        scope.ranges.append((first, last, range_label(ip_range)))
    if sweep and scope.too_large:
        what = "IP range(s)" if scope_by(source) == BY_RANGES else "prefix(es)"
        names = ", ".join(scope.too_large[:10])
        more = f" and {len(scope.too_large) - 10} more" if len(scope.too_large) > 10 else ""
        hint = "Pick smaller ranges inside them" if scope_by(source) == BY_RANGES else \
            "Pick their smaller child prefixes"
        scope.warnings.append(f"Skipped {len(scope.too_large)} {what} larger than /{max_length} ({cap:,} addresses): "
                              f"{names}{more}. {hint}, or raise the size limit.")
    for prefix in Prefix.objects.filter(pk__in=_ids(params.get("exclude_prefixes"))):
        scope.excluded_networks.append(ipaddress.ip_network(str(prefix.prefix), strict=False))
    ranges = IPRange.objects.filter(Q(pk__in=_ids(params.get("exclude_ranges"))) |
                                    Q(role_id__in=_ids(params.get("exclude_range_roles"))))
    for ip_range in ranges:
        scope.excluded_ranges.append(_range_bounds(ip_range))
    scope.excluded_networks.sort(key=lambda n: (n.version, n.network_address, n.prefixlen))
    scope.excluded_ranges.sort(key=lambda r: (r[0].version, r[0]))
    return scope


def from_snapshot(scope):
    """A PrefixScope rebuilt from a snapshot's scope (describe()), for the checks."""
    rebuilt = PrefixScope()
    for entry in scope.get("prefixes") or []:
        rebuilt.networks.append(ipaddress.ip_network(entry, strict=False))
    for entry in scope.get("ranges") or []:
        first, last = entry.split("-", 1)
        rebuilt.ranges.append((ipaddress.ip_address(first), ipaddress.ip_address(last), entry))
    for entry in scope.get("excluded") or []:
        if "-" in entry:
            first, last = entry.split("-", 1)
            rebuilt.excluded_ranges.append((ipaddress.ip_address(first), ipaddress.ip_address(last)))
        else:
            rebuilt.excluded_networks.append(ipaddress.ip_network(entry, strict=False))
    return rebuilt


def documented_ips(source, scope, statuses=None):
    """NetBox IP addresses inside the scope (not excluded), optionally only with these statuses."""
    from django.db.models import Q
    from ipam.models import IPAddress

    blocks = list(scope.networks) + scope.range_networks()
    if not blocks:
        return []
    query = Q()
    for network in blocks:
        query |= Q(address__net_host_contained=str(network))
    qs = IPAddress.objects.filter(query)
    if statuses:
        qs = qs.filter(status__in=list(statuses))
    return [ip for ip in qs.select_related("vrf").order_by("address") if not scope.excluded(ip.address.ip)]


def _count(n, one, many=None):
    return f"{n:,} {one if n == 1 else (many or one + 's')}"


def describe_text(source):
    """
    What an IP address source covers and does with it, in words, for the form, the data source page and Test
    connection: '4 IP ranges: 10.61.1.10–10.61.1.200 (Printers), …. Checks the DNS records of 57 documented
    addresses. Sweeps 380 addresses; too large to sweep: ….'
    """
    params = source.parameters or {}
    scope = build(source)
    by_ranges = scope_by(source) == BY_RANGES
    items = [label for _, _, label in scope.ranges] if by_ranges else [str(n) for n in scope.networks]
    if not items:
        return "Nothing yet: no " + ("IP ranges" if by_ranges else "prefixes") + " match what's chosen."
    what = _count(len(items), "IP range") if by_ranges else _count(len(items), "prefix", "prefixes")
    text = f"{what}: " + ", ".join(items[:8]) + (f" and {len(items) - 8} more." if len(items) > 8 else ".")
    if params.get("check_dns", True) is not False:
        documented = len(documented_ips(source, scope, params.get("ip_statuses") or ["active", "reserved"]))
        text += f" Checks the DNS records of {_count(documented, 'documented address', 'documented addresses')}."
    if params.get("sweep"):
        swept = build(source, sweep=True)
        text += f" Sweeps {_count(sum(1 for _ in swept.hosts()), 'address', 'addresses')}"
        if swept.too_large:
            text += "; too large to sweep: " + ", ".join(swept.too_large[:5]) +                 (f" and {len(swept.too_large) - 5} more" if len(swept.too_large) > 5 else "")
        text += "."
    if scope.excluded_networks or scope.excluded_ranges:
        text += f" Leaves out {_count(len(scope.excluded_networks) + len(scope.excluded_ranges), 'skipped block')}."
    return text


def short_span(first, last):
    """'10.61.1.1–254' when both ends share the first three octets, else '10.61.1.1–10.61.2.254'."""
    first, last = str(first), str(last)
    if "." in first and first.rsplit(".", 1)[0] == last.rsplit(".", 1)[0]:
        return f"{first}–{last.rsplit('.', 1)[1]}"
    return f"{first}–{last}"


def summary(source, limit=10):
    """
    What an IP addresses source covers and does with it, for the form and the data source page
    (templates/netbox_drift/inc/address_summary.html):
    {"by_ranges", "what" ('6 IP ranges'), "items": [{"span", "name", "url", "size"}], "more", "dns", "sweep",
     "too_large", "skipped", "empty"}.
    """
    params = source.parameters or {}
    by_ranges = scope_by(source) == BY_RANGES
    scope = build(source)
    items = []
    if by_ranges:
        for ip_range in selected_ranges(source):
            first, last = _range_bounds(ip_range)
            items.append({"span": short_span(first, last), "url": ip_range.get_absolute_url(),
                          "name": ip_range.description or (str(ip_range.role) if ip_range.role_id else ""),
                          "size": int(last) - int(first) + 1})
        what = _count(len(items), "IP range")
    else:
        for prefix in selected_prefixes(source):
            items.append({"span": str(prefix.prefix), "url": prefix.get_absolute_url(), "name": prefix.description,
                          "size": prefix.prefix.size})
        what = _count(len(items), "prefix", "prefixes")
    result = {"by_ranges": by_ranges, "what": what, "items": items[:limit], "more": max(len(items) - limit, 0),
              "dns": None, "sweep": None, "too_large": [], "empty": not items,
              "skipped": len(scope.excluded_networks) + len(scope.excluded_ranges)}
    if items and params.get("check_dns", True) is not False:
        result["dns"] = len(documented_ips(source, scope, params.get("ip_statuses") or ["active", "reserved"]))
    if items and params.get("sweep"):
        swept = build(source, sweep=True)
        result["sweep"] = sum(1 for _ in swept.hosts())
        result["too_large"] = swept.too_large
    return result
