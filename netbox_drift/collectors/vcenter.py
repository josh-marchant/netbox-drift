"""
VMware vCenter collector (pyVmomi). Uses the property collector for bulk reads of clusters, ESXi hosts and VMs.
VM identity is the vCenter instance UUID; hosts and VMs carry the vCenter object ID for stable matching.

Filters (source parameters, regular expressions searched anywhere in the value, ignoring case):
cluster_include/exclude ("Cluster" or "Datacenter/Cluster"), vm_include/exclude (VM name), folder_include/exclude
and pool_include/exclude (path like "Prod/Web", or the plain folder/pool name). VMs filtered out are listed in the
snapshot scope so the missing checks leave their NetBox records alone.

vCenter leaves out the properties it can't give (an inaccessible or orphaned VM, a disconnected host, no permission).
Those are unknown: they are left out of the observation, never reported as empty or zero.
"""
import http.client
import re
import socket
import ssl

from rq.timeouts import BaseTimeoutException

from ..choices import CredentialTypeChoices as C
from ..constants import LONG_JOB_SECONDS
from ..engine import normalise
from ..engine.normalise import permitted
from ..secrets import resolve_secrets, sanitise, secret_scope
from .base import AuthenticationFailed, Collector, CollectorError

VM_PROPS = ["name", "config.instanceUuid", "config.uuid", "config.template", "runtime.powerState",
            "config.hardware.numCPU", "config.hardware.memoryMB", "config.hardware.device", "guest.net",
            "guest.guestFullName", "config.guestFullName", "runtime.host", "resourcePool", "parent",
            "guest.hostName", "guest.ipAddress", "config.managedBy", "summary.config", "runtime.connectionState"]
HOST_PROPS = ["name", "hardware.systemInfo.serialNumber", "hardware.systemInfo.model", "hardware.systemInfo.vendor",
              "config.product.version", "config.product.build", "parent", "summary.managementServerIp",
              "config.network.vnic", "runtime.connectionState", "config.network.pnic", "hardware.pciDevice",
              "config.network.portgroup"]
CLUSTER_PROPS = ["name", "parent"]
TREE_PROPS = ["name", "parent"]  # folders and resource pools, to build their paths
PORTGROUP_PROPS = ["name", "key", "config.defaultPortConfig"]
ROOT_FOLDER, ROOT_POOL = "vm", "Resources"
SRM_EXTENSION = "com.vmware.vcdr"
READ_TIMEOUT = 180  # seconds a bulk read may take to answer, at least (the source's timeout can raise it)
BLANK_SERIALS = ("none", "to be filled by o.e.m.")
UPLINK_PORTGROUP = re.compile(r"-DVUplinks-\d+$")  # a distributed switch's own uplink port group; no VM uses it


class ConnectionFailed(CollectorError):
    """Connecting to vCenter failed. `reason` says why in fixed words, without the address (for the form)."""

    def __init__(self, message, reason):
        super().__init__(message)
        self.reason = reason


def connection_problem(exc):
    """Why connecting to vCenter failed, in words that repeat nothing the user typed."""
    if isinstance(exc, ssl.SSLCertVerificationError):
        return "Could not connect to vCenter: its certificate isn't trusted."
    if isinstance(exc, ssl.SSLError):
        return "Could not connect to vCenter: the TLS connection failed."
    if isinstance(exc, TimeoutError):
        return "Could not connect to vCenter: it didn't answer in time."
    if isinstance(exc, (socket.gaierror, http.client.InvalidURL, ValueError)):
        return "Could not connect to vCenter: the address isn't valid or can't be looked up."
    return f"Could not connect to vCenter ({type(exc).__name__})."


def readable_name(name):
    """The VM's name, or "" when vCenter only has a placeholder for it (its files can't be read)."""
    name = str(name or "")
    return "" if name.startswith("/vmfs/") or name.lower() == "unknown" else name


def in_tree(node, nodes):
    """Whether a folder or pool can be placed: no folder at all, or one that was read."""
    return node is None or not nodes or getattr(node, "_moId", None) in nodes


def passes(params, name, *values):
    """
    True when one of `values` passes the `<name>_include` / `<name>_exclude` patterns in the source parameters:
    at least one include pattern must match (when there are any) and no exclude pattern may match.
    """
    values = [str(v) for v in values if v not in (None, "")]
    include = (params or {}).get(f"{name}_include") or []
    exclude = (params or {}).get(f"{name}_exclude") or []
    if include and not any(_search(p, v) for p in include for v in values):
        return False
    return not any(_search(p, v) for p in exclude for v in values)


def _search(pattern, value):
    try:
        return re.search(str(pattern), value, re.IGNORECASE) is not None
    except re.error:
        return False  # the form refuses invalid patterns; one set through the API matches nothing


def tree_path(start, nodes, root_name):
    """
    "Parent/Child" path of a folder or resource pool from {moId: (name, parent moId)}, without the datacenter's root
    VM folder or the cluster's root pool. Objects directly in the root get the root's name ("vm", "Resources").
    """
    names, node = [], getattr(start, "_moId", None)
    for _ in range(50):
        if node not in nodes:
            break
        name, parent = nodes[node]
        if parent not in nodes:  # the root: its parent is a datacenter or a cluster
            break
        names.append(name)
        node = parent
    return "/".join(reversed(names)) or root_name


def vlan_of_spec(vlan):
    """VLAN ID from a distributed port group's VLAN spec; None for trunks, private VLANs and 'none'."""
    vlan_id = getattr(vlan, "vlanId", None)
    if isinstance(vlan_id, bool) or not isinstance(vlan_id, int):
        return None  # a trunk spec holds ranges
    return vlan_id if 1 <= vlan_id <= 4094 else None


def hint_data(hint):
    """Neighbour data (device collector shape) from a vSphere PhysicalNic network hint, or {}."""
    lldp = getattr(hint, "lldpInfo", None)
    if lldp is not None and (getattr(lldp, "portId", None) or getattr(lldp, "chassisId", None)):
        params = {getattr(p, "key", ""): getattr(p, "value", "") for p in (getattr(lldp, "parameter", None) or [])}
        data = {"protocol": "lldp", "remote_system": params.get("System Name") or "",
                "remote_port": lldp.portId or "", "remote_chassis_id": lldp.chassisId or "",
                "remote_port_description": params.get("Port Description") or "",
                "remote_mgmt_ip": params.get("Management Address") or ""}
        return {k: str(v)[:200] for k, v in data.items() if v}
    cdp = getattr(hint, "connectedSwitchPort", None)
    if cdp is not None and (getattr(cdp, "devId", None) or getattr(cdp, "portId", None)):
        data = {"protocol": "cdp", "remote_system": cdp.devId or getattr(cdp, "systemName", "") or "",
                "remote_port": cdp.portId or "",
                "remote_mgmt_ip": getattr(cdp, "address", "") or getattr(cdp, "mgmtAddr", "") or "",
                "remote_description": getattr(cdp, "hardwarePlatform", "") or ""}
        return {k: str(v)[:200] for k, v in data.items() if v}
    return {}


def cluster_type_name(params):
    """
    Name of the NetBox cluster type to suggest for clusters missing from NetBox. Stored as `cluster_type_id` (so a
    renamed type still works); older sources stored the name as `cluster_type`.
    """
    from virtualization.models import ClusterType

    type_id = (params or {}).get("cluster_type_id")
    if type_id:
        cluster_type = ClusterType.objects.filter(pk=type_id).first()
        if cluster_type:
            return cluster_type.name
    return (params or {}).get("cluster_type") or "VMware vSphere"


def memory_size(memory_mib, params):
    """
    vCenter reports MiB. NetBox 4.x stores memory in MB and displays it with decimal multiples, so a VM shown as
    "8 GB" in vSphere is usually recorded as 8000. The default "decimal" convention converts to that; use
    parameters {"size_units": "exact"} to compare raw MiB instead.
    """
    if memory_mib in (None, ""):
        return None
    if (params or {}).get("size_units", "decimal") == "exact":
        return int(memory_mib)
    return int(round(memory_mib / 1024 * 1000))


def disk_size(capacity_kib, params):
    """Disk size in GB as vSphere displays it (GiB) for the decimal convention; exact decimal GB otherwise."""
    if (params or {}).get("size_units", "decimal") == "exact":
        return round(capacity_kib * 1024 / 1e9, 1)
    return round(capacity_kib / 1024 / 1024, 1)


def list_inventory(host, credential, port=443, verify_ssl=True, timeout=10):
    """
    What the data source form's filter pick-lists offer, read live from vCenter: {"clusters": ["DC1/Prod", ...],
    "folders": ["Prod/Web", "vm", ...], "pools": ["Resources", "Prod", ...], "portgroups": ["VM Network", ...]}.
    Names and paths are the ones the collector matches its filters against. Cached for five minutes per address and
    credential version. Raises CollectorError with a message safe to show.
    """
    from django.core.cache import cache

    from ..models import DataSource

    if not host:
        raise CollectorError("Enter the vCenter address.")
    if credential is None or credential.type not in (C.VCENTER, C.HTTP_BASIC):
        raise CollectorError("Choose a vCenter account credential.")
    version = credential.last_updated.timestamp() if credential.last_updated else ""
    cache_key = f"netbox_drift:vcenter-inventory:{credential.pk}:{version}:{host}:{port}:{bool(verify_ssl)}"
    cached = cache.get(cache_key)
    if isinstance(cached, str):
        raise CollectorError(cached)  # failed a moment ago: don't make every form redraw wait again
    if cached is not None:
        return cached
    source = DataSource(name="inventory", type="vcenter", credential=credential, timeout=timeout,
                        parameters={"host": host, "port": port, "verify_ssl": verify_ssl, "host_nics": False})
    collector = VCenterCollector(source)
    collector.http_timeout = timeout
    message = None
    with secret_scope():
        try:
            collector.connect()
            inventory = collector.inventory()
        except ConnectionFailed as exc:
            message = exc.reason
        except CollectorError as exc:
            message = str(exc)
        except Exception as exc:
            message = f"Could not read the vCenter inventory: {type(exc).__name__}"
        finally:
            collector.close()
    if message is not None:
        cache.set(cache_key, message, 60)
        raise CollectorError(message)
    cache.set(cache_key, inventory, 300)
    return inventory


class VCenterCollector(Collector):
    extra = "vcenter"
    DATA_AREAS = {"cluster": "clusters", "device": "server_hardware", "interface": "server_ports",
                  "neighbor": "server_cabling", "virtual_machine": "virtual_machines",
                  "vm_interface": "virtual_machines", "virtual_disk": "virtual_machines",
                  "ip_address": "virtual_machines"}

    def __init__(self, data_source, logger=None):
        super().__init__(data_source, logger)
        self.si = None
        self.http_timeout = None  # socket timeout for every call; set for the form's quick inventory read
        self.clusters = []
        self.excluded_vms = []
        self.partial_types = set()  # object types not read in full: deviations about them aren't closed

    @staticmethod
    def time_limit(source):
        """Seconds the collect job may run. How many hosts and VMs there are isn't known beforehand."""
        from django.conf import settings

        return max(settings.RQ_DEFAULT_TIMEOUT, LONG_JOB_SECONDS)

    @property
    def host_nics(self):
        return (self.source.parameters or {}).get("host_nics", True)

    def connect(self):
        self.require("pyVmomi", "vcenter")
        from pyVim.connect import SmartConnect

        params = self.source.parameters or {}
        credential = self.source.credential
        if credential is None or credential.type not in (C.VCENTER, C.HTTP_BASIC):
            raise CollectorError("Assign a vCenter account credential to this data source.")
        context = None
        if not params.get("verify_ssl", True):
            context = ssl._create_unverified_context()  # noqa: S323 - explicit opt-out per data source
        try:
            secrets = resolve_secrets(credential)  # registered for masking: the callers hold the scope
        except BaseTimeoutException:
            raise
        except Exception as exc:
            raise CollectorError(sanitise(f"Could not read the credential: {exc}")[:300]) from None
        timeout = self.http_timeout or self.source.timeout
        try:
            self._check_answers(params["host"], int(params.get("port", 443)), timeout)
            self.si = SmartConnect(host=params["host"], user=credential.login_username, pwd=secrets.get("password", ""),
                                   port=int(params.get("port", 443)), sslContext=context,
                                   connectionPoolTimeout=self.source.timeout, httpConnectionTimeout=timeout)
            self.note_credential(credential, True)
        except BaseTimeoutException:
            raise
        except Exception as exc:
            message = sanitise(f"{type(exc).__name__}: {getattr(exc, 'msg', '') or exc}")[:300]
            if "InvalidLogin" in type(exc).__name__ or "incorrect user name or password" in message.lower():
                self.note_credential(credential, False, message)
                username = credential.login_username or ""
                hint = "" if "@" in username or "\\" in username else \
                    " (vCenter usually expects user@domain, e.g. user@vsphere.local)"
                raise AuthenticationFailed(f"vCenter login failed: {type(exc).__name__}{hint}") from None
            raise ConnectionFailed(f"vCenter connection failed: {message}", connection_problem(exc)) from None
        if self.http_timeout is None:
            self._allow_slow_reads(max(self.source.timeout, READ_TIMEOUT))

    @staticmethod
    def _check_answers(host, port, timeout):
        """Open and close a connection: pyVmomi's first request, for the API version, has no timeout of its own."""
        from pyVim.connect import parse_hostport

        host, port = parse_hostport(host, port)
        socket.create_connection((host.strip("[]"), int(port)), timeout=timeout).close()

    def _allow_slow_reads(self, timeout):
        """Logged in: a large vCenter can take minutes to answer a bulk read, longer than a login should."""
        stub = getattr(self.si, "_stub", None)
        if isinstance(getattr(stub, "schemeArgs", None), dict):
            stub.schemeArgs["timeout"] = timeout
            stub.DropConnections()  # the open ones keep the old timeout; the session is a cookie, so it stays

    def run(self):
        with secret_scope():
            try:
                return super().run()
            except (CollectorError, BaseTimeoutException):
                raise
            except Exception as exc:  # masked here, while the password is still registered
                raise CollectorError(sanitise(f"{type(exc).__name__}: {exc}")[:500]) from None

    def close(self):
        if self.si is not None:
            from pyVim.connect import Disconnect

            try:
                Disconnect(self.si)
            except BaseTimeoutException:
                raise
            except Exception:
                pass
            finally:
                self.si = None

    def _retrieve(self, vim_type, props):
        from pyVmomi import vim, vmodl

        content = self.si.RetrieveContent()
        view = content.viewManager.CreateContainerView(content.rootFolder, [vim_type], True)
        try:
            spec = vmodl.query.PropertyCollector.FilterSpec(
                objectSet=[vmodl.query.PropertyCollector.ObjectSpec(
                    obj=view, skip=True,
                    selectSet=[vmodl.query.PropertyCollector.TraversalSpec(
                        name="traverse", path="view", skip=False, type=vim.view.ContainerView)])],
                propSet=[vmodl.query.PropertyCollector.PropertySpec(type=vim_type, pathSet=props, all=False)])
            options = vmodl.query.PropertyCollector.RetrieveOptions(maxObjects=1000)
            result = content.propertyCollector.RetrievePropertiesEx([spec], options)
            objects = []
            while result:
                for obj in result.objects:
                    objects.append((obj.obj, {p.name: p.val for p in obj.propSet}))
                if not result.token:
                    break
                result = content.propertyCollector.ContinueRetrievePropertiesEx(result.token)
            return objects
        finally:
            view.Destroy()

    def collect(self):
        from pyVmomi import vim

        clusters = self._retrieve(vim.ClusterComputeResource, CLUSTER_PROPS)
        hosts = self._retrieve(vim.HostSystem, HOST_PROPS)
        vms = self._retrieve(vim.VirtualMachine, VM_PROPS)
        datacenters = {dc._moId: dc.name for dc, _ in self._retrieve(vim.Datacenter, ["name"])}
        folders = {obj._moId: (props.get("name") or "", getattr(props.get("parent"), "_moId", None))
                   for obj, props in self._retrieve(vim.Folder, TREE_PROPS)}
        pools = {obj._moId: (props.get("name") or "", getattr(props.get("parent"), "_moId", None))
                 for obj, props in self._retrieve(vim.ResourcePool, TREE_PROPS)}
        portgroups = {}
        try:
            for obj, props in self._retrieve(vim.dvs.DistributedVirtualPortgroup, PORTGROUP_PROPS):
                config = props.get("config.defaultPortConfig")
                portgroups[props.get("key") or obj._moId] = (props.get("name") or "",
                                                             vlan_of_spec(getattr(config, "vlan", None)))
        except BaseTimeoutException:
            raise
        except Exception as exc:  # no distributed switches licensed/visible: standard port groups still work
            self.warnings.append({"pointer": "", "message": sanitise(
                f"Could not read distributed port groups ({type(exc).__name__}); their VLANs are not checked.")})
        hints = {}
        if self.host_nics:
            for obj, props in hosts:
                hints[obj._moId] = self._network_hints(obj, props)
        return {"clusters": clusters, "hosts": hosts, "vms": vms, "datacenters": datacenters, "hints": hints,
                "folders": folders, "pools": pools, "portgroups": portgroups}

    def inventory(self):
        """Cluster names, VM folder and resource pool paths and port group names (see list_inventory)."""
        from pyVmomi import vim

        datacenters = {dc._moId: dc.name for dc, _ in self._retrieve(vim.Datacenter, ["name"])}
        clusters = set()
        for obj, props in self._retrieve(vim.ClusterComputeResource, CLUSTER_PROPS):
            datacenter = self._datacenter_of(obj, datacenters)
            clusters.add(f"{datacenter}/{props['name']}" if datacenter else props["name"])
        folder_rows = self._retrieve(vim.Folder, TREE_PROPS + ["childType"])
        folders = {obj._moId: (props.get("name") or "", getattr(props.get("parent"), "_moId", None))
                   for obj, props in folder_rows}
        vm_folders = {tree_path(obj, folders, ROOT_FOLDER) for obj, props in folder_rows
                      if "VirtualMachine" in (props.get("childType") or [])}  # not host, network or storage folders
        pool_rows = self._retrieve(vim.ResourcePool, TREE_PROPS)
        pools = {obj._moId: (props.get("name") or "", getattr(props.get("parent"), "_moId", None))
                 for obj, props in pool_rows}
        pool_paths = {tree_path(obj, pools, ROOT_POOL) for obj, _ in pool_rows}
        portgroups = {props.get("name") for _, props in
                      self._retrieve(vim.Network, ["name"])}  # standard and distributed port groups alike
        key = str.lower
        portgroups = [p for p in portgroups if p and not UPLINK_PORTGROUP.search(p)]
        return {"clusters": sorted(clusters, key=key), "folders": sorted(vm_folders, key=key),
                "pools": sorted(pool_paths, key=key), "portgroups": sorted(portgroups, key=key)}

    def _network_hints(self, host, props):
        """
        {vmnic: neighbour data} from the host's LLDP/CDP hints (QueryNetworkHint). None when they couldn't be read
        (disconnected host, permission, error), so "no LLDP" isn't reported on top of the reason.
        """
        names = [p.device for p in (props.get("config.network.pnic") or []) if not p.device.startswith("vusb")]
        if not names or str(props.get("runtime.connectionState") or "connected") != "connected":
            return None
        try:
            hints = host.configManager.networkSystem.QueryNetworkHint(device=names) or []
        except BaseTimeoutException:
            raise
        except Exception as exc:
            name = props.get("name") or host._moId
            if type(exc).__name__ == "NoPermission":
                privilege = getattr(exc, "privilegeId", "") or "unknown"
                self.warnings.append({"pointer": "", "message": f"{name}: vCenter refused the LLDP/CDP lookup "
                                      f"(missing privilege {privilege}); host cable checks skipped."})
            else:
                self.warnings.append({"pointer": "", "message": sanitise(
                    f"{name}: could not read LLDP/CDP ({type(exc).__name__}); host cable checks skipped.")})
            return None
        return {hint.device: data for hint in hints if (data := hint_data(hint))}

    def scope(self):
        params = self.source.parameters or {}
        types = ["cluster", "device", "virtual_machine", "vm_interface", "virtual_disk"]
        if params.get("collect_ips", True):
            types.append("ip_address")
        if self.host_nics:
            types += ["interface", "neighbor"]
        scope = {"clusters": self.clusters, "complete": True, "object_types": types}
        if params.get("permitted_subnets"):
            scope["permitted_subnets"] = list(params["permitted_subnets"])
        if self.excluded_vms:
            scope["excluded_vms"] = sorted(set(self.excluded_vms))
        if self.partial_types & set(types):
            scope["partial_types"] = sorted(self.partial_types & set(types))
        return scope

    @staticmethod
    def _datacenter_of(obj, datacenters):
        node = obj
        for _ in range(10):
            node = getattr(node, "parent", None)
            if node is None:
                return None
            if node._moId in datacenters:
                return datacenters[node._moId]
        return None

    def _last_reported(self, obs_type, id_field, objects):
        """
        {external ID: what this source last reported} for objects vCenter won't identify now: an object keeps its
        vCenter object ID, so its instance UUID or serial is the one an earlier run read.
        """
        from ..models import Observation

        wanted = [f"{(self.source.parameters or {})['host']}/{obj._moId}" for obj in objects]
        if not wanted or not self.source.pk:
            return {}
        rows = Observation.objects.filter(in_snapshot__data_source=self.source, obs_type=obs_type,
                                          data__external_id__in=wanted) \
            .order_by("in_snapshot__started", "pk").values_list("natural_key", "data")
        known = {}
        for key, data in rows.iterator():
            facts, external_id = {**data, **key}, data["external_id"]
            identifier = str(facts.get(id_field) or "")
            # Older snapshots used the object ID itself as the UUID.
            if identifier and identifier.lower() != external_id.rsplit("/", 1)[-1].lower():
                known[external_id] = facts
        return known

    def _note_unread(self, what, names, effect):
        if names:
            shown = ", ".join(sorted(names)[:10]) + (f" and {len(names) - 10} more" if len(names) > 10 else "")
            self.warnings.append({"pointer": "", "message": f"vCenter didn't give the {what} of {shown}: {effect}"})

    def to_observations(self, raw):
        from pyVmomi import vim

        params = self.source.parameters or {}
        include_templates = params.get("include_templates", False)
        observations = []
        cluster_refs = {}
        excluded_clusters = set()
        self.excluded_vms = []
        self.partial_types = set()
        for index, (obj, props) in enumerate(raw["clusters"]):
            datacenter = self._datacenter_of(obj, raw["datacenters"]) or ""
            name = props["name"]
            if not passes(params, "cluster", name, f"{datacenter}/{name}"):
                excluded_clusters.add(obj._moId)
                continue
            ref = f"c{index}"
            cluster_refs[obj._moId] = ref
            observations.append({"type": "cluster", "ref": ref, "key": {"name": name},
                                 "data": {"cluster_type": cluster_type_name(params),
                                          "external_id": f"{params['host']}/{obj._moId}",
                                          "datacenter": datacenter}})
        self.clusters = sorted({o["key"]["name"] for o in observations})
        host_cluster = {}
        host_portgroups = {}
        excluded_hosts, unread_hosts = set(), []
        known_hosts = self._last_reported("device", "serial", [
            obj for obj, props in raw["hosts"] if props.get("hardware.systemInfo.serialNumber") is None])
        for index, (obj, props) in enumerate(raw["hosts"]):
            parent = props.get("parent")
            parent_id = getattr(parent, "_moId", None)
            if parent_id in excluded_clusters or (parent_id not in cluster_refs and parent is not None and not passes(
                    params, "cluster", getattr(parent, "name", ""))):
                excluded_clusters.add(parent_id)  # a standalone host is filtered like a cluster of its own
                excluded_hosts.add(obj._moId)
                continue
            cluster_ref = cluster_refs.get(parent_id)
            host_cluster[obj._moId] = (cluster_ref, getattr(parent, "name", None))
            host_portgroups[obj._moId] = {
                getattr(pg.spec, "name", ""): (pg.spec.vlanId if 1 <= int(getattr(pg.spec, "vlanId", 0) or 0) <= 4094
                                               else None)
                for pg in props.get("config.network.portgroup") or [] if getattr(pg, "spec", None) is not None}
            external_id = f"{params['host']}/{obj._moId}"
            serial = (props.get("hardware.systemInfo.serialNumber") or "").strip()
            if serial.lower() in BLANK_SERIALS:
                serial = ""
            name = props.get("name") or ""
            mgmt = ""
            for vnic in props.get("config.network.vnic") or []:
                ip = getattr(getattr(vnic.spec, "ip", None), "ipAddress", None)
                if ip:
                    mgmt = ip
                    break
            known_serial = serial or known_hosts.get(external_id, {}).get("serial")
            key = {"serial": known_serial} if known_serial else {"hostname": name}
            if "config.network.pnic" not in props:
                unread_hosts.append(name or obj._moId)
                self.partial_types.update(("interface", "neighbor"))
            data = {"hostname": name, "model": props.get("hardware.systemInfo.model") or "",
                    "manufacturer": props.get("hardware.systemInfo.vendor") or "",
                    "os_version": props.get("config.product.version") or "", "platform": "VMware ESXi",
                    "external_id": external_id}
            if mgmt:
                data["management_ip"] = mgmt
            if serial:
                data["serial"] = serial
            observation = {"type": "device", "ref": f"h{index}", "key": key,
                           "data": {k: v for k, v in data.items() if v not in (None, "")}}
            if cluster_ref:
                observation["parent"] = cluster_ref
            observations.append(observation)
            if self.host_nics:
                if (raw.get("hints") or {}).get(obj._moId) is None:
                    self.partial_types.add("neighbor")
                observations += self._host_nic_observations(f"h{index}", name, props,
                                                            (raw.get("hints") or {}).get(obj._moId))

        subnets = params.get("permitted_subnets") or []
        folders, pools = raw.get("folders") or {}, raw.get("pools") or {}
        unread_vms, unplaced = [], []
        known_vms = self._last_reported("virtual_machine", "instance_uuid", [
            obj for obj, props in raw["vms"] if not self._setting(props, "instanceUuid")])
        for index, (obj, props) in enumerate(raw["vms"]):
            template = self._setting(props, "template")
            if template and not include_templates:
                continue
            host = props.get("runtime.host")
            host_id = getattr(host, "_moId", None)
            if host_id in excluded_hosts:
                continue  # on a host or cluster filtered out: outside this source's scope altogether
            external_id = f"{params['host']}/{obj._moId}"
            known = known_vms.get(external_id, {})
            name = readable_name(props.get("name")) or readable_name(known.get("name"))
            # Without its configuration a VM has no UUID here: the one read earlier, or else just its object ID.
            uuid = self._setting(props, "instanceUuid") or known.get("instance_uuid") or self._setting(props, "uuid")
            leave_alone = [str(v).lower() for v in (name, uuid, external_id) if v]
            if (host_id is not None and host_id not in host_cluster) or not (name or uuid) or (
                    host_id is None and (params.get("cluster_include") or params.get("cluster_exclude"))):
                unplaced.append(name or obj._moId)  # it exists, but which cluster (or which VM) it is isn't known
                self.excluded_vms += leave_alone
                continue
            if "config.hardware.device" not in props:
                unread_vms.append(name or obj._moId)
                self.excluded_vms += leave_alone  # it exists, even if nothing in NetBox matches it
                self.partial_types.update(("vm_interface", "virtual_disk", "ip_address"))
            cluster_ref, cluster_name = host_cluster.get(host_id, (None, None))
            folder = tree_path(props.get("parent"), folders, ROOT_FOLDER) if in_tree(props.get("parent"), folders) \
                else None
            pool = "" if props.get("resourcePool") is None else \
                tree_path(props["resourcePool"], pools, ROOT_POOL) if in_tree(props["resourcePool"], pools) else None
            managed_by = self._setting(props, "managedBy")
            srm = SRM_EXTENSION in str(getattr(managed_by, "extensionKey", "") or "").lower()
            if srm and params.get("skip_srm_placeholders", True):
                continue  # a copy of a protected VM, which is reported where it runs
            if not self._vm_passes(params, name, folder, pool):
                self.excluded_vms += leave_alone
                continue
            ref = f"v{index}"
            devices = props.get("config.hardware.device") or []
            disks = [d for d in devices if isinstance(d, vim.vm.device.VirtualDisk)]
            nics = [d for d in devices if isinstance(d, vim.vm.device.VirtualEthernetCard)]
            sizes = [d.capacityInKB for d in disks]
            disk_gb = disk_size(sum(sizes), params) if "config.hardware.device" in props and all(sizes) else None
            # vCenter can't tell the power state of a VM it has lost touch with.
            in_touch = str(props.get("runtime.connectionState") or "connected") == "connected"
            data = {"name": name, "power_state": str(props.get("runtime.powerState") or "") if in_touch else "",
                    "vcpus": props.get("config.hardware.numCPU"),
                    "memory_mb": memory_size(props.get("config.hardware.memoryMB"), params),
                    "disk_gb": disk_gb,
                    "guest_os": props.get("guest.guestFullName") or props.get("config.guestFullName") or "",
                    "host": getattr(host, "name", "") if host is not None else "",
                    "cluster": cluster_name or "", "instance_uuid": uuid,
                    "bios_uuid": self._setting(props, "uuid") or "",
                    "guest_hostname": str(props.get("guest.hostName") or "").strip().lower()[:255],
                    "folder": folder, "resource_pool": pool,
                    "external_id": external_id}
            if template:
                data["template"] = True
            if srm:
                data["srm_placeholder"] = True
            observation = {"type": "virtual_machine", "ref": ref,
                           "key": {"instance_uuid": uuid} if uuid else {"external_id": external_id}, "data": data}
            if cluster_ref:
                observation["parent"] = cluster_ref
            observations.append(observation)
            for disk in disks:
                label = getattr(disk.deviceInfo, "label", None) or f"Hard disk {disk.key}"
                datastore = getattr(getattr(disk.backing, "datastore", None), "name", "") \
                    if getattr(disk, "backing", None) else ""
                observations.append({"type": "virtual_disk", "parent": ref, "key": {"name": label},
                                     "data": {**({"size_gb": disk_size(disk.capacityInKB, params)}
                                                 if disk.capacityInKB else {}),
                                              **({"datastore": datastore} if datastore else {})}})
            guest_net = {normalise.mac(n.macAddress): n for n in (props.get("guest.net") or []) if n.macAddress}
            addresses, excluded_nics, ip_observations = [], [], {}
            for nic_index, nic in enumerate(nics):
                label = getattr(nic.deviceInfo, "label", None) or f"Network adapter {nic_index + 1}"
                mac = normalise.mac(getattr(nic, "macAddress", ""))
                portgroup, vlan_id = self._portgroup(nic, raw.get("portgroups") or {}, host_portgroups.get(host_id))
                patterns = params.get("vm_interface_exclude") or []
                # With a port group that couldn't be read, no telling whether it's one to skip.
                if (patterns and not portgroup) or any(_search(p, v) for p in patterns for v in (label, portgroup)):
                    excluded_nics.append(label)
                    continue
                nref = f"{ref}n{nic_index}"
                connected = bool(getattr(getattr(nic, "connectable", None), "connected", True))
                nic_data = {"mac": mac, "portgroup": portgroup[:100], "enabled": connected}
                if vlan_id:  # a port group with one VLAN: an access port on it, in NetBox terms
                    nic_data.update(untagged_vlan=vlan_id, mode="access")
                observations.append({"type": "vm_interface", "ref": nref, "parent": ref, "key": {"name": label},
                                     "data": {k: v for k, v in nic_data.items() if v != ""}})
                if params.get("collect_ips", True) and mac in guest_net:
                    for ip in getattr(guest_net[mac].ipConfig, "ipAddress", None) or []:
                        address = f"{ip.ipAddress}/{ip.prefixLength}"
                        value = normalise.ip_interface(address)
                        if not value or value.startswith("fe80") or value.startswith("169.254") or \
                                not permitted(value, subnets):
                            continue
                        addresses.append(value)
                        ip_observations[value] = {"type": "ip_address", "parent": nref, "key": {"address": value},
                                                  "data": {"source": "guest_tools"}}
                        observations.append(ip_observations[value])
            primary = self._primary_ip(props.get("guest.ipAddress"), addresses)
            if primary:
                data["primary_ip"] = primary
                # The guest's host name, as the primary IP's DNS name (compared, and set when the VM is added).
                dns = normalise.dns_name(data.get("guest_hostname")) if params.get("dns_from_guest", True) else ""
                if dns and primary in ip_observations:
                    ip_observations[primary]["data"]["dns_name"] = dns
            if excluded_nics:
                data["excluded_interfaces"] = excluded_nics
            observation["data"] = {k: v for k, v in data.items() if v not in (None, "")}
        self._note_unread("network adapters", unread_hosts, "their ports and cabling aren't compared. The host may be "
                          "disconnected, or the account can't read it.")
        self._note_unread("configuration", unread_vms, "their hardware, disks and adapters aren't compared. The VM may "
                          "be inaccessible or orphaned, or the account can't read it.")
        self._note_unread("host or name", unplaced, "they aren't compared, and their NetBox records are left alone. "
                          "Check the account can read every host.")
        return observations

    @staticmethod
    def _setting(props, name):
        """A VM's config.<name>, or the copy in its summary, which vCenter often still has when config is unreadable."""
        value = props.get(f"config.{name}")
        return value if value is not None else getattr(props.get("summary.config"), name, None)

    @staticmethod
    def _vm_passes(params, name, folder, pool):
        """Whether the filters let the VM in. A folder or pool that couldn't be read (None) passes no filter on it."""
        if not passes(params, "vm", name):
            return False
        leaf = lambda path: path.rsplit("/", 1)[-1]  # noqa: E731
        for kind, path in (("folder", folder), ("pool", pool)):
            if path is None and (params.get(f"{kind}_include") or params.get(f"{kind}_exclude")):
                return False
        if folder is not None and not passes(params, "folder", folder, leaf(folder)):
            return False
        return not pool or passes(params, "pool", pool, leaf(pool))

    @staticmethod
    def _portgroup(nic, distributed, standard):
        """(port group name, VLAN ID or None) of a VM network adapter, from its backing; "" for one not read."""
        backing = getattr(nic, "backing", None)
        port = getattr(backing, "port", None)
        key = getattr(port, "portgroupKey", None)
        if key:
            return distributed.get(key, ("", None))
        name = getattr(backing, "deviceName", None)
        if name:
            return name, (standard or {}).get(name)
        return getattr(getattr(nic, "deviceInfo", None), "summary", "") or "", None

    @staticmethod
    def _primary_ip(guest_ip, addresses):
        """The guest's primary address (as VMware Tools reports it) among the collected ones, else the first IPv4."""
        if guest_ip:
            host = str(guest_ip).split("/")[0].lower()
            for address in addresses:
                if address.split("/")[0].lower() == host:
                    return address
        return next((a for a in addresses if ":" not in a), addresses[0] if addresses else "")

    def _host_nic_observations(self, ref, name, props, hints):
        """
        Physical NICs as interface observations ("alias": the name is ESXi's vmnicN, not the port's name in
        NetBox; matching ties it to the physical port by MAC, label or cable), plus LLDP/CDP neighbours.
        """
        pci = {getattr(d, "id", ""): " ".join(x for x in (getattr(d, "vendorName", ""), getattr(d, "deviceName", ""))
                                              if x) for d in (props.get("hardware.pciDevice") or [])}
        observations, silent = [], []
        hints_read = hints is not None
        hints = hints or {}
        for index, pnic in enumerate(props.get("config.network.pnic") or []):
            device = pnic.device
            if device.startswith("vusb"):
                continue  # the iDRAC/BMC USB NIC, not a network port
            link = getattr(pnic, "linkSpeed", None)
            nic = pci.get(getattr(pnic, "pci", ""), "")
            if getattr(pnic, "driver", None):
                nic = f"{nic} ({pnic.driver})".strip()
            data = {"mac": normalise.mac(getattr(pnic, "mac", "")), "enabled": True,
                    "oper_status": "up" if link is not None else "down", "alias": True}
            if link is not None and getattr(link, "speedMb", None):
                data["speed_kbps"] = int(link.speedMb) * 1000
            if nic:
                data["nic"] = nic[:100]
            observations.append({"type": "interface", "ref": f"{ref}p{index}", "parent": ref,
                                 "key": {"name": device}, "data": {k: v for k, v in data.items() if v not in (None, "")}})
            if device in hints:
                observations.append({"type": "neighbor", "parent": ref, "key": {"local_interface": device},
                                     "data": hints[device]})
            elif link is not None:
                silent.append(device)
        if silent and hints_read:
            self.warnings.append({"pointer": "", "message": (
                f"{name}: no LLDP/CDP information on {', '.join(silent)}, so their cabling can't be checked. On the "
                f"distributed switch, set Discovery protocol to LLDP with operation Listen or Both.")})
        return observations

    def test_connection(self):
        with secret_scope():
            try:
                self.connect()
                about = self.si.content.about
                return True, f"Connected to {about.fullName}."
            except CollectorError as exc:
                return False, str(exc)
            except Exception as exc:
                return False, sanitise(f"{type(exc).__name__}: {exc}")[:300]
            finally:
                from .base import record_credential_health

                record_credential_health(self)
                self.close()
