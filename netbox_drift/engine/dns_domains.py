"""
The domain added to short DNS names an IP addresses source proposes. A PTR record can hold just a host name ('app01')
where NetBox documents names in full ('app01.example.com'); fixes then propose the full name.

The source's DNS domain rules (models.DnsDomainRule) are tried by weight: an address in one of a rule's prefixes or
IP ranges, or in a NetBox prefix at one of its sites, gets its domain. Otherwise the source's default domain applies
(parameters.default_domain). Names matching the source's skip pattern (parameters.domain_skip) are left as they are.

Only proposals use this. Comparisons already treat 'app01' and 'app01.example.com' as the same host
(collectors.dns_lookup.same_host), and the record lines show what DNS actually holds.
"""
import ipaddress
import re


class DomainRules:
    def __init__(self, source):
        from ipam.models import Prefix

        params = (source.parameters or {}) if source is not None else {}
        self.default = str(params.get("default_domain") or "").strip().lower().strip(".")
        pattern = params.get("domain_skip") or ""
        try:
            self.skip = re.compile(pattern, re.IGNORECASE) if pattern else None
        except re.error:
            self.skip = None
        self.rules = []  # (domain, [networks], [(first, last)], {site pks})
        self._site_prefixes = []  # (network, site pk) for prefixes at a rule's sites, most specific first
        if source is None or not source.pk:
            return
        sites = set()
        for rule in source.dns_domain_rules.prefetch_related("prefixes", "ip_ranges", "sites").order_by("weight", "pk"):
            networks = [ipaddress.ip_network(str(p.prefix), strict=False) for p in rule.prefixes.all()]
            ranges = [(ipaddress.ip_address(str(r.start_address.ip)), ipaddress.ip_address(str(r.end_address.ip)))
                      for r in rule.ip_ranges.all()]
            rule_sites = {s.pk for s in rule.sites.all()}
            sites |= rule_sites
            self.rules.append((rule.domain, networks, ranges, rule_sites))
        if sites:
            prefixes = Prefix.objects.filter(_site_id__in=sites).values_list("prefix", "_site_id")
            self._site_prefixes = sorted(
                ((ipaddress.ip_network(str(p), strict=False), site) for p, site in prefixes),
                key=lambda item: -item[0].prefixlen)

    def _site_of(self, address):
        for network, site in self._site_prefixes:
            if address.version == network.version and address in network:
                return site
        return None

    def domain_for(self, host):
        """The domain for short names at this address, or ''."""
        try:
            address = ipaddress.ip_address(str(host).split("/")[0])
        except ValueError:
            return self.default
        site = self._site_of(address) if self._site_prefixes else None
        for domain, networks, ranges, sites in self.rules:
            if any(address.version == n.version and address in n for n in networks) or \
                    any(first.version == address.version and first <= address <= last for first, last in ranges) or \
                    (site is not None and site in sites):
                return domain
        return self.default

    def qualify(self, name, host):
        """'app01' -> 'app01.<domain>' for this address; names with a domain, or matching the skip pattern, unchanged."""
        if not name or "." in name or (self.skip and self.skip.search(name)):
            return name
        domain = self.domain_for(host)
        return f"{name}.{domain}" if domain else name

    def qualify_all(self, names, host):
        return list(dict.fromkeys(self.qualify(n, host) for n in names))
