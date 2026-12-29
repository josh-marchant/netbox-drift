"""
IP addresses collector: one scope of NetBox addresses (prefixes or IP ranges, engine/prefix_scope.py), and up to two
things done with it, each ticked on the data source:

- check_dns: look up the DNS records of every documented IP address in scope and report them as dns_record
  observations. The checks (engine/checks.py eval_dns_record) compare them with each address's DNS name in NetBox: DNS
  is taken as right, and fixes only ever change NetBox.
- sweep: probe every address in scope (up to the size cap) and report each host that answers as a scan_host
  observation, with its DNS records from the same servers. The checks (eval_scan_host, _missing_scan_ips) raise
  "online but not in NetBox" and, after several sweeps in a row, "documented but not responding".

A host answers if it replies to ping (ICMP echo, sent without root through an unprivileged ICMP socket, which Linux
allows when net.ipv4.ping_group_range includes the worker's group: Docker's default) or accepts a TCP connection on
one of the source's ports. Without ping permission the sweep uses TCP alone and says so in a warning.
"""
import asyncio
import errno
import ipaddress
import time

from ..engine import prefix_scope
from .base import Collector, CollectorError
from .dns_lookup import EXTRA, Resolver, check_server, clean_name, lookup_records

DEFAULT_STATUSES = ["active", "reserved"]
DEFAULT_PORTS = [22, 80, 443, 445, 3389]
DEFAULT_PROBE_TIMEOUT = 1.0
DEFAULT_LOOKUP_CONCURRENCY = 10
DEFAULT_SWEEP_CONCURRENCY = 50
SWEEP_EXTRA = "scan"
PING_UNAVAILABLE = ("Ping isn't permitted for the NetBox worker, so only the TCP ports were tried: hosts that block "
                    "them aren't found, and 'not responding' isn't reported. Allow unprivileged ping with the sysctl "
                    "net.ipv4.ping_group_range = 0 2147483647 (in Docker: sysctls on the worker container).")
SWEEP_INCOMPLETE = ("Some addresses couldn't be probed, so this sweep counts as incomplete: 'not responding' isn't judged "
                    "from it.")
# Connection errors that are this server's own shortage of sockets, not an answer about the host.
LOCAL_ERRORS = (errno.EMFILE, errno.ENFILE, errno.ENOBUFS)
NOTHING_IN_SCOPE = "Nothing is in scope: choose IP ranges or prefixes under Addresses to check on the data source."


def ports_from(value):
    ports = []
    for entry in value or []:
        try:
            port = int(str(entry).strip())
        except ValueError:
            continue
        if 1 <= port <= 65535 and port not in ports:
            ports.append(port)
    return ports


def checks_dns(source):
    return (source.parameters or {}).get("check_dns", True) is not False


def sweeps(source):
    return bool((source.parameters or {}).get("sweep"))


class IpAddressCollector(Collector):
    extra = EXTRA
    DATA_AREAS = {"dns_record": "dns_names"}

    def __init__(self, data_source, logger=None):
        super().__init__(data_source, logger)
        params = data_source.parameters or {}
        self.check_dns = checks_dns(data_source)
        self.sweep = sweeps(data_source)
        self.resolver = None
        self.dns_scope = None  # every documented address in scope (no size cap)
        self.sweep_scope = None  # the addresses swept (size cap, IPv4 only)
        self.icmp_ok = False
        self.sweep_incomplete = False  # some addresses in scope couldn't be probed
        self.ip_statuses = params.get("ip_statuses") or DEFAULT_STATUSES
        self.zones = (params.get("zones") or []) if params.get("use_axfr", True) else []
        self.lookup_concurrency = int(params.get("lookup_concurrency") or DEFAULT_LOOKUP_CONCURRENCY)
        self.use_icmp = params.get("icmp", True) is not False
        self.ports = ports_from(params.get("tcp_ports")) if "tcp_ports" in params else list(DEFAULT_PORTS)
        self.probe_timeout = float(params.get("probe_timeout") or DEFAULT_PROBE_TIMEOUT)
        self.concurrency = max(1, int(params.get("sweep_concurrency") or DEFAULT_SWEEP_CONCURRENCY))

    @staticmethod
    def time_limit(source):
        """Seconds the collect job may run: the DNS lookups and zone transfers, then the sweep, each when ticked."""
        collector = IpAddressCollector(source)
        params = source.parameters or {}
        timeout = float(params.get("lookup_timeout") or 5)
        seconds = len(collector.zones) * 120 + 300
        try:
            if collector.check_dns:
                addresses = len(prefix_scope.documented_ips(source, prefix_scope.build(source), collector.ip_statuses))
                seconds += -(-addresses // collector.lookup_concurrency) * timeout * 3
            if collector.sweep:
                hosts = sum(1 for _ in prefix_scope.build(source, sweep=True).hosts())
                seconds += -(-hosts // collector.concurrency) * collector.probe_timeout * 4 * 2 + 300
        except CollectorError:
            pass
        return int(max(600, seconds))

    # Connection -----------------------------------------------------------------------------------------------------
    def connect(self):
        if not (self.check_dns or self.sweep):
            raise CollectorError("Nothing to do: tick DNS records, hosts online, or both under What to check.")
        self.resolver = Resolver.for_source(self.source)
        if self.check_dns:
            self.dns_scope = prefix_scope.build(self.source)
        if self.sweep:
            self.sweep_scope = prefix_scope.build(self.source, sweep=True)
            if not self.use_icmp and not self.ports:
                raise CollectorError("Nothing to probe with: turn on ping or list at least one TCP port.")
            self.icmp_ok = self.use_icmp and self._icmp_permitted()

    @staticmethod
    def _icmp_permitted():
        icmplib = Collector.require("icmplib", SWEEP_EXTRA)
        try:
            icmplib.ping("127.0.0.1", count=1, timeout=1, privileged=False)
        except icmplib.SocketPermissionError:
            return False
        except icmplib.ICMPLibError:
            return True  # permitted, but no reply: not a permission problem
        return True

    def test_connection(self):
        try:
            self.connect()
            sample = []
            if self.check_dns:
                try:
                    sample = [ip.address.ip for ip in
                              prefix_scope.documented_ips(self.source, self.dns_scope, self.ip_statuses)[:3]]
                except Exception:  # a bad filter: the summary below says so
                    sample = []
            _, message = check_server(self.resolver, self.zones, sample)
            parts = [message, prefix_scope.describe_text(self.source)]
            if self.sweep and self.use_icmp:
                parts.append("Ping works." if self.icmp_ok else PING_UNAVAILABLE)
            return True, " ".join(parts)
        except CollectorError as exc:
            return False, str(exc)

    # Collection -----------------------------------------------------------------------------------------------------
    def _warn(self, messages):
        self.warnings.extend({"pointer": "", "message": m} for m in messages)

    def collect(self):
        nothing_to_check = not self.check_dns or self.dns_scope.empty
        nothing_to_sweep = not self.sweep or self.sweep_scope.empty
        if nothing_to_check and nothing_to_sweep:
            warnings = self.sweep_scope.warnings if self.sweep else []
            raise CollectorError(" ".join([NOTHING_IN_SCOPE] + warnings))
        notes = []
        index = self.resolver.build_index(self.zones, notes)  # one zone transfer each, shared by both parts
        raw = {"records": {}, "netbox_names": {}, "alive": {}}
        if self.check_dns:
            addresses = {}
            for ip in prefix_scope.documented_ips(self.source, self.dns_scope, self.ip_statuses):
                host = str(ip.address.ip)
                # The same address in several VRFs: any DNS name recorded on one of them is the one checked.
                if host not in addresses or (ip.dns_name and not addresses[host]):
                    addresses[host] = ip.dns_name or ""
            raw["records"] = lookup_records(self.resolver, list(addresses), index=index, netbox_names=addresses,
                                            concurrency=self.lookup_concurrency, warnings=notes)
            raw["netbox_names"] = addresses
            self.logger.info("DNS: looked up %d of %d address(es)", len(raw["records"]), len(addresses))
        if self.sweep:
            self._warn(self.sweep_scope.warnings)
            if self.use_icmp and not self.icmp_ok:
                self._warn([PING_UNAVAILABLE])
            hosts = [str(ip) for ip in self.sweep_scope.hosts()]
            started = time.monotonic()
            alive = asyncio.run(self._sweep(hosts)) if hosts else {}
            self.logger.info("Sweep: %d of %d address(es) answered in %.1fs", len(alive), len(hosts),
                             time.monotonic() - started)
            if self.sweep_incomplete:
                self._warn([SWEEP_INCOMPLETE])
            # Name the hosts found: records already looked up for the DNS check are reused.
            unknown = [h for h in alive if h not in raw["records"]]
            records = dict(raw["records"])
            if unknown:
                records.update(lookup_records(self.resolver, unknown, index=index,
                                              concurrency=self.lookup_concurrency, warnings=notes))
            for host, entry in alive.items():
                if host in records:
                    entry.update({k: records[host][k] for k in ("ptr", "a_names", "forward")})
            raw["alive"] = alive
        self._warn(notes)
        return raw

    async def _sweep(self, addresses):
        limit = asyncio.Semaphore(self.concurrency)
        alive = {}
        if self.icmp_ok:
            alive.update(await self._ping_all(addresses))
        if self.ports:
            async def probe(host):
                async with limit:
                    return host, await self._open_ports(host, self.ports)

            for host, (open_ports, rtt) in await asyncio.gather(*(probe(h) for h in addresses)):
                if open_ports:
                    entry = alive.setdefault(host, {"via": f"tcp:{open_ports[0]}", "rtt_ms": rtt})
                    entry["open_ports"] = open_ports
        return alive

    async def _ping_all(self, addresses):
        import icmplib

        results = {}
        concurrency = self.concurrency
        batch = max(concurrency * 10, 100)
        for start in range(0, len(addresses), batch):
            chunk = addresses[start:start + batch]
            try:
                hosts = await icmplib.async_multiping(chunk, count=2, interval=0.2, timeout=self.probe_timeout,
                                                      concurrent_tasks=concurrency, privileged=False)
            except icmplib.ICMPLibError as exc:
                self.warnings.append({"pointer": "", "message": f"Ping failed for {chunk[0]}…: {exc}"})
                self.sweep_incomplete = True
                continue
            for host in hosts:
                if not host.packets_sent:
                    self.sweep_incomplete = True  # no ping left this server, e.g. no route: nothing known
                if host.is_alive:
                    results[host.address] = {"via": "icmp", "rtt_ms": round(host.avg_rtt, 1), "open_ports": []}
        return results

    async def _open_ports(self, host, ports):
        """The ports accepting a connection (tried together) and the quickest connect time in ms."""
        async def connect(port):
            started = time.monotonic()
            try:
                _, writer = await asyncio.wait_for(asyncio.open_connection(host, port), timeout=self.probe_timeout)
            except (OSError, asyncio.TimeoutError) as exc:
                if getattr(exc, "errno", None) in LOCAL_ERRORS:
                    self.sweep_incomplete = True
                return None
            rtt = round((time.monotonic() - started) * 1000, 1)
            writer.close()
            try:
                await asyncio.wait_for(writer.wait_closed(), timeout=self.probe_timeout)
            except (OSError, asyncio.TimeoutError):
                pass
            return port, rtt

        results = [r for r in await asyncio.gather(*(connect(p) for p in ports)) if r]
        return [port for port, _ in results], (min(rtt for _, rtt in results) if results else None)

    # Output ---------------------------------------------------------------------------------------------------------
    def to_observations(self, raw):
        observations = []
        if self.check_dns:
            for host, record in sorted(raw["records"].items()):
                if host not in raw["netbox_names"]:
                    continue  # looked up only to name a host the sweep found
                data = dict(record)
                data["netbox_name"] = clean_name(raw["netbox_names"].get(host))
                observations.append({"type": "dns_record", "key": {"address": host}, "data": data})
        for host in sorted(raw["alive"], key=ipaddress.ip_address):
            # PTR/name lists stay even when empty: they say DNS was looked up and found nothing.
            data = {k: v for k, v in raw["alive"][host].items()
                    if v is not None and (v not in ([], {}) or k in ("ptr", "a_names"))}
            observations.append({"type": "scan_host", "key": {"address": host}, "data": data})
        return observations

    def scope(self):
        """Only the ticked kinds count as covered, so turning one off leaves its open deviations as they are."""
        types = (["dns_record"] if self.check_dns else []) + (["scan_host"] if self.sweep else [])
        # An incomplete sweep neither counts towards "not responding" nor closes what earlier sweeps found.
        scope = {"complete": not self.sweep_incomplete, "object_types": types}
        # The swept addresses when sweeping: "not responding" is judged inside them (checks._missing_scan_ips).
        described = self.sweep_scope if self.sweep else self.dns_scope
        if described is not None:
            scope.update(described.describe())
        if self.sweep:
            # "Not responding" is only judged from sweeps that could ping when ping is wanted.
            scope["methods"] = (["icmp"] if self.icmp_ok else []) + [f"tcp:{p}" for p in self.ports]
            if self.use_icmp and not self.icmp_ok:
                scope["ping_unavailable"] = True
        return scope
