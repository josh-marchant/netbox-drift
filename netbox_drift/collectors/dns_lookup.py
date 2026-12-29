"""
DNS lookups for the IP addresses collector (dnspython): reverse (PTR) and forward (A/AAAA) lookups, and zone
transfers (AXFR) that list every record of a zone, so names pointing at an address without a PTR record are found too.

The plugin only reads DNS; it never writes to it.
"""
import ipaddress
import logging
from concurrent.futures import ThreadPoolExecutor

from .base import Collector, CollectorError

logger = logging.getLogger("netbox_drift.collectors.dns")

EXTRA = "dns"


class LookupFailed(Exception):
    """The server didn't answer (timeout, refused, SERVFAIL): unlike NXDOMAIN, nothing is known about the name."""


def clean_name(name):
    return str(name or "").strip().lower().rstrip(".")


def same_host(a, b):
    """Same DNS name ignoring case and a trailing dot; a short name equals an FQDN that starts with it."""
    a, b = clean_name(a), clean_name(b)
    if not a or not b:
        return False
    if a == b:
        return True
    if "." not in a:
        return b.split(".", 1)[0] == a
    if "." not in b:
        return a.split(".", 1)[0] == b
    return False


class DnsIndex:
    """What zone transfers returned: address -> names (A/AAAA) and address -> PTR names."""

    def __init__(self):
        self.a_names = {}  # ip str -> set(names)
        self.ptr = {}  # ip str -> set(names)
        self.reverse_zones = []  # ip_network covered by a transferred reverse zone
        self.forward_zones = []  # names of transferred forward zones
        self.gaps = {}  # reverse zone -> networks inside it whose PTR records are held elsewhere (see transfer())

    def covers_reverse(self, ip):
        """Whether the transferred zones hold every PTR record of the address, so finding none means there is none."""
        ip = ipaddress.ip_address(ip)
        zones = [n for n in self.reverse_zones if ip.version == n.version and ip in n]
        if not zones:
            return False
        closest = max(zones, key=lambda n: n.prefixlen)  # a delegated zone that was transferred too answers for itself
        return not any(ip in gap for gap in self.gaps.get(closest, ()))


def reverse_zone_network(zone):
    """'20.10.in-addr.arpa' -> 10.20.0.0/16; None for forward zones or classless delegations."""
    try:
        return _zone_network(clean_name(zone))
    except ValueError:  # e.g. '300.10.in-addr.arpa'
        return None


def _zone_network(zone):
    if zone.endswith(".in-addr.arpa"):
        labels = zone[: -len(".in-addr.arpa")].split(".")[::-1]
        if not all(label.isdigit() for label in labels) or not 1 <= len(labels) <= 4:
            return None
        octets = labels + ["0"] * (4 - len(labels))
        return ipaddress.ip_network(f"{'.'.join(octets)}/{8 * len(labels)}")
    if zone.endswith(".ip6.arpa"):
        nibbles = zone[: -len(".ip6.arpa")].split(".")[::-1]
        if not all(len(n) == 1 for n in nibbles) or len(nibbles) > 32:
            return None
        digits = "".join(nibbles).ljust(32, "0")
        address = ":".join(digits[i:i + 4] for i in range(0, 32, 4))
        return ipaddress.ip_network(f"{address}/{4 * len(nibbles)}")
    return None


def _reason(exc):
    """Why a lookup failed: what each server answered (SERVFAIL, REFUSED, ...) when dnspython says."""
    import dns.resolver

    if isinstance(exc, dns.resolver.NoNameservers):
        answers = []
        for error in exc.kwargs.get("errors") or []:  # (server, tcp, port, error or rcode text, response)
            server = str(error[0]).removeprefix("Do53:").removesuffix("@53")
            problem = error[3] if len(error) > 3 else error[-1]
            answers.append(f"{server} answered {problem}" if isinstance(problem, str) else
                           f"{server}: {type(problem).__name__}")
        if answers:
            return "; ".join(answers)
    return type(exc).__name__


class Resolver:
    """A resolver set up from an IP addresses source's parameters (servers, timeout)."""

    def __init__(self, servers=None, timeout=5):
        Collector.require("dns.resolver", EXTRA)
        import dns.resolver

        self.servers = [str(s).strip() for s in servers or [] if str(s).strip()]
        self.timeout = max(float(timeout or 5), 1.0)
        self.resolver = dns.resolver.Resolver(configure=not self.servers)
        if self.servers:
            self.resolver.nameservers = self.servers
        self.resolver.timeout = min(self.timeout, 5.0)
        self.resolver.lifetime = self.timeout
        self.resolver.cache = dns.resolver.LRUCache()

    @classmethod
    def for_source(cls, source):
        params = source.parameters or {}
        return cls(params.get("servers"), params.get("lookup_timeout") or 5)

    def _query(self, name, rdtype):
        import dns.exception
        import dns.resolver

        try:
            answer = self.resolver.resolve(name, rdtype, search=False, raise_on_no_answer=False)
        except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
            return []
        except dns.exception.DNSException as exc:
            raise LookupFailed(f"{name} {rdtype}: {_reason(exc)}") from None
        return [r.to_text() for r in answer] if answer.rrset is not None else []

    def ptr(self, ip):
        import dns.reversename

        return sorted({clean_name(n) for n in self._query(dns.reversename.from_address(str(ip)), "PTR")} - {""})

    def forward(self, name):
        """Addresses a name resolves to (A and AAAA); [] when it doesn't exist."""
        name = clean_name(name)
        if not name:
            return []
        addresses = set()
        for rdtype in ("A", "AAAA"):
            addresses.update(self._query(name + ".", rdtype) if "." in name else self._short(name, rdtype))
        return sorted(addresses, key=lambda a: (":" in a, ipaddress.ip_address(a)))

    def _short(self, name, rdtype):
        """A name without a domain: try the resolver's search domains (system resolver only)."""
        import dns.exception
        import dns.resolver

        try:
            answer = self.resolver.resolve(name, rdtype, search=True, raise_on_no_answer=False)
        except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
            return []
        except dns.exception.DNSException as exc:
            raise LookupFailed(f"{name} {rdtype}: {type(exc).__name__}") from None
        return [r.to_text() for r in answer] if answer.rrset is not None else []

    def transfer(self, zone):
        """
        Every A/AAAA and PTR record of a zone: [(name, type, value)], plus the names whose records are held elsewhere:
        NS records below the zone's own name (a delegated child zone) and CNAMEs (how parts of a /24 are delegated).
        Raises LookupFailed when the transfer is refused or can't be read.
        """
        import dns.exception
        import dns.query
        import dns.rdatatype
        import dns.zone

        if not self.servers:
            raise LookupFailed("zone transfers need a DNS server address")
        zone = clean_name(zone)
        last = None
        for server in self.servers:
            try:
                transferred = dns.zone.from_xfr(dns.query.xfr(server, zone, relativize=False,
                                                              lifetime=max(self.timeout * 6, 30)),
                                                relativize=False)
            except (dns.exception.DNSException, OSError, EOFError, ValueError, LookupError) as exc:
                last = f"{type(exc).__name__}: {exc}".rstrip(": ")
                continue
            records = []
            for rdtype in (dns.rdatatype.A, dns.rdatatype.AAAA, dns.rdatatype.PTR, dns.rdatatype.NS,
                           dns.rdatatype.CNAME):
                for name, _ttl, rdata in transferred.iterate_rdatas(rdtype):
                    if rdtype == dns.rdatatype.NS and name == transferred.origin:
                        continue  # the zone's own servers
                    records.append((clean_name(name.to_text()), dns.rdatatype.to_text(rdtype),
                                    clean_name(rdata.to_text())))
            return records
        raise LookupFailed(f"zone transfer of {zone} refused or failed ({last})")

    def build_index(self, zones, warnings):
        """Transfer each zone into a DnsIndex; a refused zone becomes a warning and is looked up record by record."""
        import dns.name
        import dns.reversename

        index = DnsIndex()
        for zone in zones or []:
            zone = clean_name(zone)
            if not zone:
                continue
            try:
                records = self.transfer(zone)
            except LookupFailed as exc:
                warnings.append(f"DNS: {exc}. Its records are looked up one by one instead, so names pointing at an "
                                f"address without a PTR record aren't found.")
                continue
            network = reverse_zone_network(zone)
            gaps = []
            if network is not None:
                index.reverse_zones.append(network)
                # Looked up one by one: delegated blocks, aliases, and anything a wildcard record answers for.
                elsewhere = {name.removeprefix("*.") for name, rdtype, _ in records
                             if rdtype in ("NS", "CNAME") or name.startswith("*.")}
                gaps = index.gaps[network] = [n for n in map(reverse_zone_network, elsewhere) if n is not None]
            else:
                index.forward_zones.append(zone)
            for name, rdtype, value in records:
                if rdtype in ("A", "AAAA"):
                    try:
                        address = str(ipaddress.ip_address(value))
                    except ValueError:
                        continue
                    index.a_names.setdefault(address, set()).add(name)
                elif rdtype == "PTR":
                    try:
                        address = str(dns.reversename.to_address(dns.name.from_text(name)))
                    except Exception:
                        continue
                    if any(ipaddress.ip_address(address) in gap for gap in gaps):
                        continue  # left behind under a delegation: the child zone's records are the ones that count
                    index.ptr.setdefault(address, set()).add(value)
        return index


def lookup_records(resolver, addresses, index=None, netbox_names=None, concurrency=10, warnings=None):
    """
    DNS records for each address: {ip: {"ptr": [...], "a_names": [...], "forward": {name: [ips]}, "axfr": bool}}.
    `netbox_names` (ip -> NetBox DNS name) are looked up forward too. Addresses whose lookups fail are left out (and
    counted in a warning), so nothing is concluded from a server that didn't answer.
    """
    index = index or DnsIndex()
    netbox_names = netbox_names or {}
    failures = []

    def one(ip):
        ip = str(ip)
        try:
            if index.covers_reverse(ip):
                ptr = sorted(index.ptr.get(ip, set()))
            else:
                ptr = resolver.ptr(ip)
            names = set(ptr)
            nb_name = clean_name(netbox_names.get(ip))
            if nb_name:
                names.add(nb_name)
            forward = {}
            for name in sorted(names):
                if "." not in name:
                    # A short NetBox name: look up the PTR's full name for it instead, if there is one.
                    fqdn = next((p for p in ptr if same_host(p, name)), None)
                    if fqdn:
                        continue
                forward[name] = resolver.forward(name)
            a_names = set(index.a_names.get(ip, set()))
            a_names.update(name for name, resolved in forward.items() if ip in resolved)
            return ip, {"ptr": ptr, "a_names": sorted(a_names), "forward": forward,
                        "axfr": bool(index.forward_zones)}
        except LookupFailed as exc:
            failures.append(str(exc))
            return ip, None

    results = {}
    with ThreadPoolExecutor(max_workers=max(1, min(int(concurrency or 10), 50))) as pool:
        for ip, record in pool.map(one, list(addresses)):
            if record is not None:
                results[ip] = record
    if failures and warnings is not None:
        warnings.append(f"DNS: {len(failures)} address(es) skipped because the server didn't answer "
                        f"(e.g. {failures[0]}).")
    return results


def check_server(resolver, zones=(), addresses=()):
    """
    For Test connection: (ok, message). Asks for things the server should hold (the SOA of up to three listed zones,
    the PTR records of up to three addresses in scope), or the root zone's servers when there's nothing to ask about.
    Not 'localhost': Windows DNS answers SERVFAIL for its AAAA record. Any answer, even 'no such name', means the server
    works; it fails only when nothing was answered.
    """
    import dns.reversename

    probes = [(f"{clean_name(z)}.", "SOA") for z in list(zones)[:3] if clean_name(z)]
    probes += [(dns.reversename.from_address(str(a)).to_text(), "PTR") for a in list(addresses)[:3]]
    probes = probes or [(".", "NS")]
    answered, failed = [], []
    for name, rdtype in probes:
        try:
            records = resolver._query(name, rdtype)
        except LookupFailed as exc:
            failed.append(str(exc))
        else:
            answered.append((name, rdtype, records))
    servers = ", ".join(resolver.servers) or "the system resolver"
    if not answered:
        raise CollectorError(f"The DNS server didn't answer: {' | '.join(failed)}")
    message = f"DNS lookups through {servers} work."
    missing = [name.rstrip(".") for name, rdtype, records in answered if rdtype == "SOA" and not records]
    if missing:
        message += f" Not found there: zone {', '.join(missing)}."
    if failed:
        message += f" Some lookups failed: {' | '.join(failed)}."
    return True, message
