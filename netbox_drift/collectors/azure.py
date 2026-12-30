"""
Microsoft Azure collector: virtual machines and virtual networks, read from Azure Resource Manager's REST API. Only GET
requests are made, and the Reader role on each subscription is enough.

It signs in with the source's service principal (an app registration's client ID and secret, in the source's tenant)
or, without a credential, as NetBox's own Azure identity: the one used for Key Vault (secrets/backends.py).

In NetBox terms each Azure region is a cluster, named as Azure shows it ("UK South"). VMs are identified by their vmId,
NICs are VM interfaces, managed disks are virtual disks, a VNet's address spaces are container prefixes and its subnets
are active prefixes. They, and the VMs' private addresses, are in the VRF chosen for the VNet (models.VNetMapping).

Something that couldn't be read is never reported as gone. Without a subscription's VMs or VNets, or with a
subscription missing that an earlier run read, the run fails. Other gaps (NICs, disks, public IPs, sizes) leave those
details out, with a warning, and go in the scope's partial_types.

Filters (source parameters, regular expressions as in the vCenter collector): region_include/exclude ("uksouth" or
"UK South"), resource_group_include/exclude (the group, or "Subscription/group") and vm_include/exclude (VM name).
What they leave out is listed in the scope, so its NetBox records are left alone.
"""
import ipaddress
import re
import time
from concurrent.futures import ThreadPoolExecutor
from urllib.parse import urlsplit

from rq.timeouts import BaseTimeoutException

from ..choices import CredentialTypeChoices as C
from ..constants import LONG_JOB_SECONDS
from ..engine import normalise
from ..secrets import VaultError, resolve_secrets, sanitise, secret_scope
from ..secrets.masking import register_secret
from .base import AuthenticationFailed, Collector, CollectorError, DependencyMissing
from .vcenter import disk_size, memory_size, passes

API_HOST = "management.azure.com"
TOKEN_SCOPE = f"https://{API_HOST}/.default"
SUBSCRIPTIONS_API = "2022-12-01"
GROUPS_API = "2021-04-01"
COMPUTE_API = "2024-07-01"
DISKS_API = "2024-03-02"
SKUS_API = "2021-07-01"
NETWORK_API = "2024-05-01"
MAX_ATTEMPTS = 5
MAX_WAIT = 60  # seconds, for one Retry-After
MAX_PAGES = 1000
READ_TIMEOUT = 60  # seconds a list may take to answer, at least (the source's timeout can raise it)
NAME_LENGTH = 64  # NetBox's limit for interface and disk names; Azure allows 80
# Power states that say whether the VM is in use. The others (starting, stopping...) are passing or unknown.
POWER_STATES = ("running", "stopped", "deallocated")
TENANT = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9.-]{0,251}[A-Za-z0-9])?")
NO_PROVIDER = "MissingSubscriptionRegistration"  # the subscription has never used that service: it has none of them


def tenant_error(value):
    """Why `value` can't be an Entra tenant (its ID or a domain name), or ""."""
    return "" if TENANT.fullmatch(str(value or "")) else ("Enter the tenant's ID, or one of its domain names such as "
                                                          "example.onmicrosoft.com.")


class ApiError(CollectorError):
    def __init__(self, message, status=None, code=""):
        super().__init__(message)
        self.status, self.code = status, code


class AzureClient:
    """Read-only access to Azure Resource Manager. The token only ever goes to its own address."""

    def __init__(self, credential, timeout=30, max_attempts=MAX_ATTEMPTS):
        import requests
        from django.conf import settings

        self.credential, self.timeout, self.max_attempts = credential, timeout, max_attempts
        self.request_error = requests.RequestException
        self.session = requests.Session()
        self.session.trust_env = False  # no .netrc login or environment proxy: NetBox's own setting is used
        self.session.proxies = getattr(settings, "HTTP_PROXIES", None) or {}

    def close(self):
        self.session.close()

    def token(self):
        """A current token. azure-identity keeps it and renews it, so a long run doesn't outlive it."""
        try:
            token = self.credential.get_token(TOKEN_SCOPE).token
        except BaseTimeoutException:
            raise
        except Exception as exc:  # the reply can name the tenant and the app: only its error code is passed on
            code = re.search(r"AADSTS\d+", str(exc))
            raise AuthenticationFailed("Azure sign-in failed" + (f" ({code.group()})" if code else
                                                                 f" ({type(exc).__name__})") + ".") from None
        register_secret(token)
        return token

    def _get(self, url, params):
        for attempt in range(1, self.max_attempts + 1):
            wait = min(2 ** attempt, MAX_WAIT)
            headers = {"Authorization": f"Bearer {self.token()}", "Accept": "application/json"}
            try:
                response = self.session.get(url, params=params, headers=headers, timeout=self.timeout,
                                            allow_redirects=False)
            except self.request_error as exc:
                problem = ApiError(f"Could not reach Azure ({type(exc).__name__}).")
            else:
                if response.status_code == 200:
                    try:
                        body = response.json()
                    except ValueError:
                        body = None
                    if isinstance(body, dict):
                        return body
                    raise ApiError("Unexpected reply from Azure.", 200)
                problem = self._problem(response)
                if response.status_code != 429 and response.status_code < 500:
                    raise problem
                try:
                    wait = min(max(int(response.headers.get("Retry-After", wait)), 1), MAX_WAIT)
                except ValueError:
                    pass  # a date: the usual wait
            if attempt < self.max_attempts:
                time.sleep(wait)
        raise problem

    @staticmethod
    def _problem(response):
        try:
            code = str(response.json()["error"]["code"])
        except (ValueError, KeyError, TypeError):
            code = ""
        code = code if re.fullmatch(r"[A-Za-z0-9_.]{1,80}", code) else ""
        what = f"HTTP {response.status_code}" + (f", {code}" if code else "")
        if response.status_code in (401, 403):
            return ApiError(f"Azure refused access ({what}). Check the Reader role on the subscription.",
                            response.status_code, code)
        return ApiError(f"Azure returned an error ({what}).", response.status_code, code)

    def list(self, path, api_version, **params):
        """Every item of a list, across its pages."""
        url, query, items = f"https://{API_HOST}{path}", {"api-version": api_version, **params}, []
        for _ in range(MAX_PAGES):
            body = self._get(url, query)
            if not isinstance(body.get("value"), list):
                raise ApiError("Unexpected reply from Azure.", 200)
            items += [item for item in body["value"] if isinstance(item, dict)]
            url, query = body.get("nextLink"), None
            if not url:
                return items
            self._check_address(url)
        raise ApiError("Azure's reply has too many pages.")

    @staticmethod
    def _check_address(url):
        """The next page must be at the same place: the token goes with the request."""
        try:
            parts = urlsplit(str(url))
            same = (parts.scheme, parts.hostname, parts.port or 443, parts.username) == ("https", API_HOST, 443, None)
        except ValueError:
            same = False
        if not same:
            raise ApiError("Azure's reply points to another address for its next page.")


def sign_in(credential, tenant):
    """The azure-identity credential to use: a service principal, or NetBox's own identity without a credential."""
    if credential is None:
        from ..secrets.backends import _azure_credential

        try:
            return _azure_credential()
        except VaultError as exc:
            raise CollectorError(str(exc)) from None
    if credential.type != C.AZURE:
        raise CollectorError("The credential is not an Azure service principal.")
    if problem := tenant_error(tenant):
        raise CollectorError(problem)
    try:
        from azure.identity import ClientSecretCredential
    except ImportError:
        raise DependencyMissing("'azure-identity' is not installed. Install netbox-drift[azure].") from None
    from django.conf import settings

    try:
        secret = resolve_secrets(credential).get("password", "")  # registered for masking: callers hold the scope
    except BaseTimeoutException:
        raise
    except Exception as exc:
        raise CollectorError(sanitise(f"Could not read the credential: {exc}")[:300]) from None
    if not (credential.login_username and secret):
        raise CollectorError("The credential needs the app's Application (client) ID and its client secret value.")
    proxies = getattr(settings, "HTTP_PROXIES", None)
    try:
        return ClientSecretCredential(str(tenant), credential.login_username, secret,
                                      **({"proxies": proxies} if proxies else {}))
    except ValueError:
        raise CollectorError("The tenant or the client ID isn't valid.") from None


def read_subscriptions(client):
    """{subscription ID: name} the account can see."""
    return {str(s["subscriptionId"]).lower(): str(s.get("displayName") or s["subscriptionId"])
            for s in client.list("/subscriptions", SUBSCRIPTIONS_API) if s.get("subscriptionId")}


def list_inventory(credential, tenant="", timeout=10):
    """
    What the account can see, for the data source form's lists: {"subscriptions": [(ID, name)], "regions": [name],
    "groups": ["Subscription/group"]}. Cached for five minutes per tenant and credential version. Raises CollectorError
    with a message safe to show.
    """
    from django.core.cache import cache

    version = f"{credential.pk}:{credential.last_updated.timestamp() if credential.last_updated else ''}" \
        if credential else "own"
    cache_key = f"netbox_drift:azure-inventory:{version}:{str(tenant or '').lower()}"
    cached = cache.get(cache_key)
    if isinstance(cached, str):
        raise CollectorError(cached)  # failed a moment ago: don't make every form redraw wait again
    if cached is not None:
        return cached
    with secret_scope():
        client = None
        try:
            client = AzureClient(sign_in(credential, tenant), timeout, max_attempts=1)
            found = _read_inventory(client)
        except CollectorError as exc:
            cache.set(cache_key, str(exc), 60)
            raise
        finally:
            if client is not None:
                client.close()
    cache.set(cache_key, found, 300)
    return found


def _read_inventory(client):
    """The lists of list_inventory(). The subscriptions are read at the same time: one by one takes seconds."""
    names = read_subscriptions(client)

    def groups(sub):
        try:
            return [f"{names[sub]}/{g['name']}" for g in client.list(f"/subscriptions/{sub}/resourcegroups", GROUPS_API)
                    if g.get("name")]
        except ApiError:
            return []  # its groups can still be written as patterns

    def regions():
        for sub in names:  # the same in every subscription, so one that answers is enough
            try:
                found = client.list(f"/subscriptions/{sub}/locations", SUBSCRIPTIONS_API)
            except ApiError:
                continue
            # "Logical" ones are groups of regions, such as Europe: nothing is in them.
            return sorted({str(r.get("displayName") or r["name"]) for r in found if r.get("name") and
                           (r.get("metadata") or {}).get("regionType") != "Logical"}, key=str.lower)
        return []

    with ThreadPoolExecutor(max_workers=8) as pool:
        reading = pool.submit(regions)
        found = [group for listed in pool.map(groups, names) for group in listed]
        return {"subscriptions": sorted(names.items(), key=lambda s: s[1].lower()), "regions": reading.result(),
                "groups": sorted(found, key=str.lower)}


def lower_id(value):
    """A resource ID as a key: Azure doesn't keep the case of names the same between its replies."""
    return str(value or "").strip().lower()


def props(resource):
    value = (resource or {}).get("properties")
    return value if isinstance(value, dict) else {}


def ref_id(value):
    """The resource ID in a {"id": ...} reference."""
    return lower_id(value.get("id")) if isinstance(value, dict) else ""


def resource_group(resource):
    match = re.search(r"/resourceGroups/([^/]+)/", str(resource.get("id") or ""), re.IGNORECASE)
    return match.group(1) if match else ""


def region_key(value):
    """'UK South' and 'uksouth' are one region."""
    return re.sub(r"\s", "", str(value or "")).lower()


def networks_in(values):
    """The valid networks in a list of CIDR texts, normalised, in order."""
    found = []
    for value in values or []:
        try:
            network = str(ipaddress.ip_network(str(value).strip(), strict=False))
        except ValueError:
            continue
        if network not in found:
            found.append(network)
    return found


def vnet_networks(vnet):
    """(address spaces, [(subnet name, its networks)]) of a virtual network."""
    return networks_in((props(vnet).get("addressSpace") or {}).get("addressPrefixes")), \
        [(str(s.get("name") or ""), subnet_networks(s)) for s in props(vnet).get("subnets") or []]


def subnet_networks(subnet):
    """A subnet's networks: one, or (dual stack) a list."""
    return networks_in(props(subnet).get("addressPrefixes") or [props(subnet).get("addressPrefix")])


def power_state(vm):
    """'running', 'stopped' or 'deallocated' from a VM's instance view; "" for a passing or unknown state."""
    for status in (props(vm).get("instanceView") or {}).get("statuses") or []:
        kind, _, state = str(status.get("code") or "").partition("/")
        if kind == "PowerState":
            return state.lower() if state.lower() in POWER_STATES else ""
    return ""


def size_of(sku):
    """(vCPUs, memory in MiB) of a VM size; None for what Azure doesn't say."""
    values = {c.get("name"): c.get("value") for c in sku.get("capabilities") or [] if isinstance(c, dict)}

    def number(name):
        try:
            return float(values[name])
        except (KeyError, TypeError, ValueError):
            return None

    # Constrained sizes (Standard_M8-2ms) give the VM fewer vCPUs than the size has.
    cpus, memory = number("vCPUsAvailable") or number("vCPUs"), number("MemoryGB")
    return int(cpus) if cpus else None, memory * 1024 if memory else None


def guest_os(vm):
    """The marketplace image ('WindowsServer 2022-datacenter'), else just Windows or Linux."""
    storage = props(vm).get("storageProfile") or {}
    image = storage.get("imageReference") or {}
    named = " ".join(str(image[k]) for k in ("offer", "sku") if image.get(k)) if image.get("offer") else ""
    return named or str((storage.get("osDisk") or {}).get("osType") or "")


class AzureCollector(Collector):
    extra = "azure"
    DATA_AREAS = {"cluster": "clusters", "virtual_machine": "virtual_machines", "vm_interface": "virtual_machines",
                  "virtual_disk": "virtual_machines", "ip_address": "virtual_machines"}

    def __init__(self, data_source, logger=None):
        super().__init__(data_source, logger)
        self.client = None
        self.visible = {}  # every subscription the account can see: {ID: name}
        self.subscriptions = {}  # the ones collected: {ID: name}
        self.clusters = []
        self.excluded_vms, self.excluded_prefixes, self.excluded_ips = set(), set(), set()
        self.partial_types = set()
        self.vrfs = {}  # virtual network's resource ID -> name of the VRF it's mapped to
        self.mapped_networks = set()  # the ranges of those virtual networks

    @staticmethod
    def time_limit(source):
        """Seconds the collect job may run. How many subscriptions and VMs there are isn't known beforehand."""
        from django.conf import settings

        return max(settings.RQ_DEFAULT_TIMEOUT, LONG_JOB_SECONDS)

    @property
    def params(self):
        return self.source.parameters or {}

    @property
    def collect_vms(self):
        return self.params.get("collect_vms", True)

    @property
    def collect_vnets(self):
        return self.params.get("collect_vnets", True)

    # Driver -------------------------------------------------------------------------------------------------------
    def connect(self):
        credential = self.source.credential
        self.client = AzureClient(sign_in(credential, self.params.get("tenant_id")),
                                  max(self.source.timeout or 0, READ_TIMEOUT))
        try:
            self.visible = read_subscriptions(self.client)
        except AuthenticationFailed as exc:
            self.note_credential(credential, False, str(exc))
            raise
        self.note_credential(credential, True)
        if not self.visible:
            raise CollectorError("Signed in to Azure, but no subscriptions are visible. Give the account the Reader "
                                 "role on each subscription to collect.")

    def run(self):
        with secret_scope():
            try:
                return super().run()
            except (CollectorError, BaseTimeoutException):
                raise
            except Exception as exc:  # masked here, while the token is still registered
                raise CollectorError(sanitise(f"{type(exc).__name__}: {exc}")[:500]) from None

    def close(self):
        if self.client is not None:
            self.client.close()

    def test_connection(self):
        from .base import record_credential_health

        with secret_scope():
            try:
                self.connect()
                chosen = self.choose_subscriptions()
                return True, f"Connected. Subscriptions to collect: {', '.join(sorted(chosen.values()))}."[:500]
            except CollectorError as exc:
                return False, str(exc)
            except Exception as exc:
                return False, sanitise(f"{type(exc).__name__}: {exc}")[:300]
            finally:
                record_credential_health(self)
                self.close()

    # Collection ---------------------------------------------------------------------------------------------------
    def last_scope(self):
        """The scope of this source's last complete run, or {}."""
        if not self.source.pk:
            return {}
        last = self.source.snapshots.filter(status="completed", complete=True).order_by("-started").first()
        return (last.scope or {}) if last else {}

    def choose_subscriptions(self):
        """
        The subscriptions to collect: the picked ones, or all the account can see. A picked one, or without a pick one
        the last complete run read, that isn't visible any more fails the run: a role that was removed looks just
        like a deleted subscription, and would report everything in it as gone.
        """
        picked = [str(s).lower() for s in self.params.get("subscriptions") or []]
        if picked:
            hidden = [s for s in picked if s not in self.visible]
            if hidden:
                raise CollectorError(f"Not visible in Azure: subscription {', '.join(hidden)}. Check the account's "
                                     f"Reader role on it, or take it off the data source's list.")
            return {s: self.visible[s] for s in picked}
        before = self.last_scope().get("subscriptions")
        hidden = {k: v for k, v in (before if isinstance(before, dict) else {}).items() if k not in self.visible}
        if hidden:
            raise CollectorError(f"Read before but not visible in Azure now: subscription "
                                 f"{', '.join(sorted(hidden.values()))}. Check the account's Reader role on it. If "
                                 f"it's gone for good, pick the subscriptions to collect on the data source.")
        return dict(self.visible)

    def _warn(self, message):
        self.warnings.append({"pointer": "", "message": sanitise(message)[:500]})

    def _list(self, subscription, resource, version, **params):
        """A subscription's resources of one type. One that never used the service has none."""
        try:
            return self.client.list(f"/subscriptions/{subscription}/providers/{resource}", version, **params)
        except ApiError as exc:
            if exc.code == NO_PROVIDER:
                return []
            raise

    def _required(self, subscription, what, resource, version):
        try:
            return self._list(subscription, resource, version)
        except AuthenticationFailed:
            raise
        except CollectorError as exc:
            raise CollectorError(f"Could not read the {what} of subscription {self.visible[subscription]}: "
                                 f"{exc}") from None

    def _optional(self, subscription, what, effect, resource, version, **params):
        """The list, or None (with a warning) when it couldn't be read, which is not the same as an empty one."""
        try:
            return self._list(subscription, resource, version, **params)
        except AuthenticationFailed:
            raise
        except CollectorError as exc:
            self._warn(f"Could not read the {what} of subscription {self.visible[subscription]}, so {effect}. {exc}")
            return None

    def collect(self):
        self.subscriptions = self.choose_subscriptions()
        raw = {"regions": {}, "vms": [], "power": {}, "nics": {}, "disks": {}, "public_ips": {}, "vnets": [],
               "sizes": {}, "other_vms": [], "other_vnets": [], "unread": set()}
        for sub in self.subscriptions:
            # The VNets are needed for the VMs too: an address's mask is its subnet's.
            raw["vnets"] += [(sub, v) for v in self._required(
                sub, "virtual networks", "Microsoft.Network/virtualNetworks", NETWORK_API)]
            if self.collect_vms:
                self._collect_vms(sub, raw)
        # Region names are the same in every subscription and slow to read: only ask while one in use isn't known.
        for sub in self.subscriptions:
            used = {region_key(r.get("location")) for owner, r in raw["vms"] + raw["vnets"] if owner == sub}
            if used - set(raw["regions"]):
                for region in self._regions(sub):
                    raw["regions"][region_key(region.get("name"))] = str(region.get("displayName") or region["name"])
        # The other subscriptions' VMs share the region clusters: they aren't collected, and aren't gone either.
        for sub in self.visible:
            if sub in self.subscriptions:
                continue
            effect = "NetBox records of what's in it may be reported as not seen"
            if self.collect_vms:
                raw["other_vms"] += self._optional(sub, "virtual machines", effect,
                                                   "Microsoft.Compute/virtualMachines", COMPUTE_API) or []
            raw["other_vnets"] += self._optional(sub, "virtual networks", effect,
                                                 "Microsoft.Network/virtualNetworks", NETWORK_API) or []
        self._keep_mappings(raw)
        return raw

    def _keep_mappings(self, raw):
        """List the virtual networks on the source's page, where each can be given a VRF (plugin data only)."""
        from ..models import VNetMapping

        known = {m.external_id: m for m in VNetMapping.objects.filter(data_source=self.source)}
        for sub, vnet in raw["vnets"]:
            values = {"external_name": f"{self.subscriptions[sub]}/{vnet.get('name') or ''}"[:200],
                      "address_spaces": vnet_networks(vnet)[0]}
            mapping = known.get(lower_id(vnet.get("id")))
            if mapping is None:
                VNetMapping.objects.create(data_source=self.source, external_id=lower_id(vnet.get("id")), **values)
            elif any(getattr(mapping, name) != value for name, value in values.items()):
                for name, value in values.items():
                    setattr(mapping, name, value)
                mapping.save(update_fields=list(values))

    def _read_mappings(self, raw):
        from ..models import VNetMapping

        self.vrfs = {m.external_id: m.vrf.name for m in VNetMapping.objects.filter(
            data_source=self.source, vrf__isnull=False).select_related("vrf")}
        self.mapped_networks = set()
        for _, vnet in raw["vnets"]:
            if lower_id(vnet.get("id")) in self.vrfs:
                space, inside = vnet_networks(vnet)
                self.mapped_networks.update(map(ipaddress.ip_network, [*space, *(n for _, f in inside for n in f)]))

    def _vrf_key(self, vrf, clash):
        """
        The VRF part of an observation's key. Without a VRF nothing is said, and a record in any VRF will do; unless a
        virtual network with a VRF uses the same range (`clash`), whose records must not be taken for this one's.
        """
        return {"vrf": vrf} if vrf or clash else {}

    def _regions(self, subscription):
        try:
            regions = self.client.list(f"/subscriptions/{subscription}/locations", SUBSCRIPTIONS_API)
        except AuthenticationFailed:
            raise
        except CollectorError as exc:  # clusters are named after them, so guessing would propose the wrong ones
            raise CollectorError(f"Could not read Azure's regions: {exc}") from None
        return [r for r in regions if r.get("name")]

    def _collect_vms(self, sub, raw):
        vms = self._required(sub, "virtual machines", "Microsoft.Compute/virtualMachines", COMPUTE_API)
        raw["vms"] += [(sub, vm) for vm in vms]
        if not vms:
            return
        states = self._optional(sub, "power states", "they aren't compared", "Microsoft.Compute/virtualMachines",
                                COMPUTE_API, statusOnly="true")
        raw["power"].update({lower_id(vm.get("id")): power_state(vm) for vm in states or []})
        for key, what, effect, resource, version in (
                ("nics", "network interfaces", "its VMs' adapters and addresses aren't compared",
                 "Microsoft.Network/networkInterfaces", NETWORK_API),
                ("disks", "disks", "its VMs' disks aren't compared", "Microsoft.Compute/disks", DISKS_API),
                ("public_ips", "public IP addresses", "the addresses of adapters that have one aren't compared",
                 "Microsoft.Network/publicIPAddresses", NETWORK_API)):
            items = self._optional(sub, what, effect, resource, version)
            if items is None:
                raw["unread"].add(key)
            raw[key].update({lower_id(item.get("id")): item for item in items or []})
        for region in sorted({region_key(vm.get("location")) for vm in vms}):
            wanted = {lower_id((props(vm).get("hardwareProfile") or {}).get("vmSize")) for vm in vms
                      if region_key(vm.get("location")) == region}
            if wanted <= set(raw["sizes"]):
                continue
            skus = self._optional(sub, f"VM sizes in {region}", "vCPUs and memory aren't compared for some VMs",
                                  "Microsoft.Compute/skus", SKUS_API, **{"$filter": f"location eq '{region}'"})
            raw["sizes"].update({lower_id(s.get("name")): size_of(s) for s in skus or []
                                 if s.get("resourceType") == "virtualMachines"})

    # Observations -------------------------------------------------------------------------------------------------
    def _place_passes(self, resource, regions, subscription):
        """Whether the region and resource group filters let a VM or VNet in."""
        region, group = region_key(resource.get("location")), resource_group(resource)
        return passes(self.params, "region", region, regions.get(region)) and \
            passes(self.params, "resource_group", group, f"{subscription}/{group}")

    def to_observations(self, raw):
        self.excluded_vms, self.excluded_prefixes, self.excluded_ips = set(), set(), set()
        self.partial_types = set()
        self._read_mappings(raw)
        prefixes = self._prefixes(raw)  # always: it works out what the filters leave out
        observations = prefixes if self.collect_vnets else []
        if self.collect_vms:
            observations = self._vm_observations(raw) + observations
        return observations

    def _prefixes(self, raw):
        spaces, subnets, networks_of = {}, {}, {}  # by (VRF name or "", network)
        for sub, vnet in raw["vnets"]:
            name = str(vnet.get("name") or "")
            space, inside = vnet_networks(vnet)
            vrf = self.vrfs.get(lower_id(vnet.get("id")), "")
            if not self._place_passes(vnet, raw["regions"], self.subscriptions[sub]):
                self.excluded_prefixes.update(space, *(n for _, n in inside))
                continue
            for network in space:
                spaces.setdefault((vrf, network), []).append(name)
            for subnet, found in inside:
                for network in found:
                    subnets.setdefault((vrf, network), []).append(f"{name} / {subnet}")
            for network in {*space, *(n for _, found in inside for n in found)}:
                networks_of.setdefault((vrf, network), []).append(name)
        for vnet in raw["other_vnets"]:
            space, inside = vnet_networks(vnet)
            self.excluded_prefixes.update(space, *(n for _, n in inside))
        self.excluded_prefixes -= {network for _, network in networks_of}
        shared = {n: names for n, names in networks_of.items() if len(names) > 1}
        if shared and self.collect_vnets:
            ranges = [f"{n}{f' in VRF {vrf}' if vrf else ''} ({', '.join(sorted(names)[:5])}{', ...' if len(names) > 5 else ''})"
                      for (vrf, n), names in sorted(shared.items())]
            shown = ranges[:1]
            for text in ranges[1:]:
                if len("; ".join([*shown, text])) > 280:  # a warning holds 500 characters
                    break
                shown.append(text)
            more = f"; and {len(ranges) - len(shown)} more" if len(ranges) > len(shown) else ""
            self._warn(f"Used by more than one virtual network, and reported once: {'; '.join(shown)}{more}. To tell "
                       f"them apart, give them different VRFs on the data source's Virtual networks tab.")
        observations = []
        for vrf, network in sorted({*spaces, *subnets}, key=lambda n: (ipaddress.ip_network(n[1]).version,
                                                                       ipaddress.ip_network(n[1]), n[0])):
            # A subnet that takes up a whole address space is the more useful of the two.
            where = subnets.get((vrf, network))
            description = ", ".join(sorted(where)) if where else \
                f"VNet {', '.join(sorted(spaces[vrf, network]))}"
            clash = ipaddress.ip_network(network) in self.mapped_networks
            observations.append({"type": "prefix", "key": {"prefix": network, **self._vrf_key(vrf, clash)},
                                 "data": {"status": "active" if where else "container",
                                          "description": description[:200]}})
        return observations

    def _vm_observations(self, raw):
        if "nics" in raw["unread"]:
            self.partial_types.update(("vm_interface", "ip_address"))
        if "disks" in raw["unread"]:
            self.partial_types.add("virtual_disk")
        subnets = {lower_id(s.get("id")): subnet_networks(s) for _, vnet in raw["vnets"]
                   for s in props(vnet).get("subnets") or []}
        for vnet in raw["other_vnets"]:
            subnets.update({lower_id(s.get("id")): subnet_networks(s) for s in props(vnet).get("subnets") or []})
        for vm in raw["other_vms"]:
            self._leave_alone(vm)
        clusters, children = {}, []
        unread = {"nics": [], "ips": [], "sizes": []}
        for index, (sub, vm) in enumerate(raw["vms"]):
            name, details = str(vm.get("name") or ""), props(vm)
            if not self._place_passes(vm, raw["regions"], self.subscriptions[sub]) or \
                    not passes(self.params, "vm", name) or \
                    (details.get("virtualMachineScaleSet") and not self.params.get("include_scale_sets")):
                self._leave_alone(vm)
                continue
            region = region_key(vm.get("location"))
            cluster = clusters.setdefault(region, f"c{len(clusters)}")
            ref = f"v{index}"
            size = lower_id((details.get("hardwareProfile") or {}).get("vmSize"))
            vcpus, memory = raw["sizes"].get(size, (None, None))
            custom = ((details.get("hardwareProfile") or {}).get("vmSizeProperties") or {}).get("vCPUsAvailable")
            if vcpus is None or memory is None:
                unread["sizes"].append(name)
            external_id, uuid = lower_id(vm.get("id")), lower_id(details.get("vmId"))
            disks, disk_total = self._disks(details, raw["disks"], "disks" in raw["unread"], ref)
            nics, primary = self._nics(name, details, raw, subnets, ref, unread)
            data = {"name": name, "external_id": external_id, "instance_uuid": uuid,
                    "power_state": raw["power"].get(external_id, ""), "vcpus": custom or vcpus,
                    "memory_mb": memory_size(memory, self.params), "disk_gb": disk_total, "guest_os": guest_os(vm),
                    "cluster": raw["regions"].get(region, region),
                    "folder": f"{self.subscriptions[sub]}/{resource_group(vm)}",
                    "guest_hostname": str((details.get("osProfile") or {}).get("computerName") or "").lower(),
                    "primary_ip": primary}
            children.append({"type": "virtual_machine", "ref": ref, "parent": cluster,
                             "key": {"instance_uuid": uuid} if uuid else {"external_id": external_id},
                             "data": {k: v for k, v in data.items() if v not in (None, "")}})
            children += disks + nics
        self._note(unread["nics"], "adapters", "Their adapters and addresses aren't compared.")
        self._note(unread["ips"], "adapter addresses", "The addresses of those adapters aren't compared.")
        self._note(unread["sizes"], "size", "Their vCPUs or memory aren't compared.")
        cluster_type = self.cluster_type_name()
        names = {region: raw["regions"].get(region, region) for region in clusters}
        # A region that lost its last VM still has its cluster in NetBox, whose VMs are then gone.
        before = [c for c in self.last_scope().get("clusters") or []
                  if passes(self.params, "region", c, region_key(c))]
        self.clusters = sorted({*names.values(), *before})
        return [{"type": "cluster", "ref": ref, "key": {"name": names[region]},
                 "data": {"cluster_type": cluster_type, "external_id": f"azure:{region}"}}
                for region, ref in clusters.items()] + children

    def cluster_type_name(self):
        """Name of the NetBox cluster type to suggest for regions missing from NetBox."""
        from virtualization.models import ClusterType

        chosen = ClusterType.objects.filter(pk=self.params.get("cluster_type_id") or 0).first()
        return chosen.name if chosen else "Azure"

    def _note(self, names, what, effect):
        if names:
            shown = ", ".join(sorted(set(names))[:10]) + (f" and {len(set(names)) - 10} more"
                                                          if len(set(names)) > 10 else "")
            self._warn(f"Azure didn't give the {what} of {shown}. {effect}")

    def _leave_alone(self, vm):
        """A VM that exists but isn't collected: whatever NetBox calls it, it isn't reported as gone."""
        self.excluded_vms.update(filter(None, (str(vm.get("name") or "").lower(), lower_id(vm.get("id")),
                                               lower_id(props(vm).get("vmId")))))

    def _disks(self, details, known, unread, ref):
        """(virtual disk observations, total size or None when a size isn't known) of a VM."""
        storage = details.get("storageProfile") or {}
        observations, total = [], 0
        if unread:
            return [], None
        for disk in [storage.get("osDisk") or {}, *(storage.get("dataDisks") or [])]:
            managed = known.get(ref_id(disk.get("managedDisk")), {})
            name = str(managed.get("name") or disk.get("name") or "")[:NAME_LENGTH]
            if not name:
                continue
            gib = props(managed).get("diskSizeGB") or disk.get("diskSizeGB")
            size = disk_size(gib * 1024 * 1024, self.params) if gib else None
            total = total + size if size is not None and total is not None else None
            observations.append({"type": "virtual_disk", "parent": ref, "key": {"name": name},
                                 "data": {"size_gb": size} if size is not None else {}})
        return observations, round(total, 1) if total else None

    def _nics(self, vm_name, details, raw, subnets, ref, unread):
        """
        (adapter and address observations, primary IP) of a VM. All of its adapters, or none if one couldn't be read;
        likewise the addresses of an adapter. A partial list would make the rest look removed.
        """
        attached = [(ref_id(n), bool(props(n).get("primary")))
                    for n in (details.get("networkProfile") or {}).get("networkInterfaces") or []]
        if any(nic_id not in raw["nics"] for nic_id, _ in attached):
            if "nics" not in raw["unread"]:  # said once for the whole subscription otherwise
                unread["nics"].append(vm_name)
            self.partial_types.update(("vm_interface", "ip_address"))
            return [], ""
        observations, primary = [], ""
        for index, (nic_id, is_primary) in enumerate(attached):
            nic = raw["nics"][nic_id]
            name, nref = str(nic.get("name") or nic_id.rsplit("/", 1)[-1])[:NAME_LENGTH], f"{ref}n{index}"
            configs = props(nic).get("ipConfigurations") or []
            network = next((ref_id(props(c).get("subnet")) for c in configs if ref_id(props(c).get("subnet"))), "")
            where = re.search(r"/virtualnetworks/([^/]+)/subnets/([^/]+)$", network)
            data = {"mac": normalise.mac(props(nic).get("macAddress")), "enabled": True,
                    "portgroup": f"{where.group(1)}/{where.group(2)}"[:100] if where else ""}
            observations.append({"type": "vm_interface", "ref": nref, "parent": ref, "key": {"name": name},
                                 "data": {k: v for k, v in data.items() if v not in (None, "")}})
            addresses, main = self._addresses(configs, raw["public_ips"], subnets)
            if addresses is None:
                unread["ips"].append(f"{vm_name} ({name})")
                self.partial_types.add("ip_address")
                continue
            observations += [{"type": "ip_address", "parent": nref, "key": a, "data": {}}
                             for a in addresses]
            if main and (is_primary or len(attached) == 1):
                primary = main
        return observations, primary

    def _addresses(self, configs, public_ips, subnets):
        """
        (addresses as observation keys, the main private one) of an adapter, or (None, "") when one of them isn't fully
        known. Public addresses are the same everywhere, so they have no VRF.
        """
        addresses, main = [], ""
        for config in configs:
            details = props(config)
            private = str(details.get("privateIPAddress") or "")
            if private:
                try:
                    host = ipaddress.ip_address(private)
                except ValueError:
                    return None, ""
                network = next((n for n in map(ipaddress.ip_network, subnets.get(ref_id(details.get("subnet")), []))
                                if n.version == host.version and host in n), None)
                if network is None:
                    return None, ""  # a VNet the account can't read: the mask isn't known
                address = f"{host}/{network.prefixlen}"
                vrf = self.vrfs.get(ref_id(details.get("subnet")).partition("/subnets/")[0], "")
                clash = any(n.version == host.version and host in n for n in self.mapped_networks)
                addresses.append({"address": address, **self._vrf_key(vrf, clash)})
                if host.version == 4 and (details.get("primary") or not main):
                    main = address
            public = ref_id(details.get("publicIPAddress"))
            if public:
                if public not in public_ips:
                    return None, ""
                value = props(public_ips[public]).get("ipAddress")  # none while a dynamic one isn't in use
                if value:
                    host = ipaddress.ip_address(str(value))
                    if self.params.get("collect_public_ips", True):
                        addresses.append({"address": f"{host}/{host.max_prefixlen}"})
                    else:
                        self.excluded_ips.add(str(host))
        return [a for i, a in enumerate(addresses) if a not in addresses[:i]], main

    def scope(self):
        types = (["cluster", "virtual_machine", "vm_interface", "virtual_disk", "ip_address"]
                 if self.collect_vms else []) + (["prefix"] if self.collect_vnets else [])
        scope = {"subscriptions": self.subscriptions, "complete": True, "object_types": types}
        if self.collect_vms:
            scope["clusters"] = self.clusters
        for key, values in (("excluded_vms", self.excluded_vms if self.collect_vms else ()),
                            ("excluded_prefixes", self.excluded_prefixes if self.collect_vnets else ()),
                            ("excluded_ips", self.excluded_ips), ("partial_types", self.partial_types & set(types))):
            if values:
                scope[key] = sorted(values)
        return scope
