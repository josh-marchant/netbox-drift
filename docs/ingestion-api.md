# External collector API

External collectors send one JSON envelope per run: who collected it, what scope it covers, and a flat list of typed
observations that reference each other by local IDs. Small runs go in one request; large runs open a snapshot, upload
batches, then commit. Nothing heavy runs in the request: the snapshot is stored and processing is queued.

Use it for anything Drift has no built-in collector for: an Ansible playbook, a config backup tool, a hypervisor
other than vCenter, a cloud inventory or a scanner. Drift treats the data exactly like a built-in source: the same
checks, deviations, fixes and alerts.

* [Set up an external source](#set-up-an-external-source)
* [Authentication](#authentication)
* [Endpoints](#endpoints)
* [Envelope](#envelope)
* [Examples](#examples)
* [Responses](#responses)

## Set up an external source

1. **Drift → Data sources → Add**, type **External API**. Name it after the tool that will send data.
2. Save, then **Generate token** on the source's page. The token is shown once: copy it into the tool's secret
   store. **Rotate token** replaces it if it leaks.
3. Point the tool at the endpoints below with that token, and send a test run. Each upload appears as a snapshot on
   the source's page, with any validation errors.

![An external source](images/datasource-external.png)

## Authentication

Create a data source of type **External API**, then **Generate token** (shown once; only a hash is stored).

```
Authorization: Bearer drift_<token>
```

- A token can only ingest for its own source, and only while the source is enabled.
- Optionally restrict tokens to source networks (*Allowed source networks*). Behind a reverse proxy this relies on the
  proxy setting the client address: see [Configuration](configuration.md#ingestion).
- HTTPS is required (`ingest_require_https`).
- Rate limit per source: `ingest_rate_per_minute` (HTTP 429 with `Retry-After` beyond).
- Rotate with **Rotate token** in the UI or `POST /api/plugins/drift/data-sources/{id}/rotate-token/`.

## Endpoints

| Method and path | Purpose |
| --- | --- |
| `POST /api/plugins/drift/ingest/` | Single-shot snapshot, up to 10 MB (gzip accepted with `Content-Encoding: gzip`) |
| `POST /api/plugins/drift/ingest/snapshots/` | Open a chunked snapshot (envelope without observations) |
| `POST /api/plugins/drift/ingest/snapshots/{id}/observations/` | Append a batch of up to 5,000 observations |
| `POST /api/plugins/drift/ingest/snapshots/{id}/commit/` | Close the snapshot and queue processing |
| `DELETE /api/plugins/drift/ingest/snapshots/{id}/` | Abort an open snapshot |
| `GET /api/plugins/drift/ingest/snapshots/{id}/` | Status, counts, warnings and errors |
| `GET /api/plugins/drift/ingest/schema/` | The JSON Schema for `schema_version` 1.0 (public) |

In chunked uploads, an observation's `parent` may refer to a `ref` sent in an earlier batch. An upload that receives
nothing for 24 hours without being committed is aborted; start again with a new `idempotency_key`.

Snapshots of one source are processed one at a time. If an older one is processed after a newer one, the observations
the newer one also reported are stored and matched but not compared, and a warning on the snapshot says so.

## Envelope

| Field | Meaning |
| --- | --- |
| `schema_version` | `"1.0"` |
| `idempotency_key` | A retry with the same key returns the original snapshot instead of creating a duplicate |
| `collected_at` | When collection finished (ISO 8601, UTC) |
| `scope` | What the run covered: `sites` (slugs), `prefixes`, `clusters`, `devices`, `manufacturers`, `object_types`, and `complete`. Only a complete scope from a source with *Report what's missing* (`authoritative`) can raise `missing` deviations, for the source's Coverage narrowed by these (see [Missing objects](checks.md#missing-objects)) |
| `observations` | Each has a `type`, a `key` (natural identity), `data` (observed fields), an optional `ref` (local ID) and an optional `parent`: another observation's `ref`, or `{"type": ..., "key": {...}}` matching an existing NetBox object |

**Observation types and keys**

| Type | Key | Known `data` fields |
| --- | --- | --- |
| `device` | any of `serial`, `name`, `hostname`, `management_ip`, `external_id` | hostname, manufacturer, model, part_number, serial, os_version, platform, management_ip, status, site, role, mac |
| `module` | any of `bay`, `serial`, `name` | model, part_id, serial, description, manufacturer; bay hints when you don't know NetBox's bay names: bay_kind (`psu`, `pcie`, `integrated`, `raid`, `boss`), slot (number); with no such bay the install fix adds one |
| `inventory_item` | any of `name`, `serial` | part_id, serial, description, manufacturer |
| `interface` | `name` | enabled, oper_status, description, speed_kbps, mtu, mac, mode (access/trunk/tagged-all), untagged_vlan, tagged_vlans, lag, type, alias (`true` when `name` is the OS's name for a physical port, e.g. ESXi `vmnic2`: matched to the port by MAC, label or cable), nic (adapter model), names (other names the port goes by, best first, when NetBox may spell it differently, e.g. a Dell FQDD `NIC.Slot.1-1` with `["NIC in Slot 1 Port 1", "Ethernet Slot1/1"]`: matched by MAC, then these names, then cable; labels are never touched), mgmt_only (with `names`: the server's management controller port, matched among management-only interfaces), preferred_name (with `names`: the name to give the port when it is created or renamed), media (the module in the port, e.g. `SFP-10G-SR` or `25GBASE-CR-5.0M`: sets the type of cables Drift offers to add) |
| `ip_address` | `address` (CIDR), optional `vrf` | status, mac, dns_name, seen_via, open_ports, source |
| `mac_address` | `mac` | vendor, interface |
| `vlan` | `vid` | name, status |
| `prefix` | `prefix`, optional `vrf` | description, vlan, site, gateway |
| `neighbor` | `local_interface` | protocol, remote_system, remote_port, remote_chassis_id, remote_mgmt_ip, remote_description |
| `arp_entry` | `address` | mac, interface |
| `cluster` | any of `name`, `external_id` | cluster_type, site, group, datacenter |
| `virtual_machine` | any of `external_id`, `instance_uuid`, `name` | name, power_state, vcpus, memory_mb, disk_gb, guest_os, host, cluster |
| `vm_interface` | `name` | mac, bridge, vlan, enabled, portgroup |
| `virtual_disk` | `name` | size_gb, datastore |
| `service` | `protocol`, `port` | name, description |
| `config` | `kind` | format, sha256, retrieved_at, text |

Any observation may include `area` (e.g. `"server_ports"`) to place it in a data area other than its type's default. Only areas that suit the type are accepted (an interface: `network_ports` or `server_ports`); any other is ignored, with a warning on the snapshot. See [sources of truth](checks.md#sources-of-truth).

Unknown fields inside `data` are kept and reported as warnings rather than rejected, so collectors built for a newer
schema still work. A value of the wrong kind that Drift can't use (an invalid prefix, say) becomes a warning on that
observation; the rest of the snapshot is processed, and existing deviations it might have confirmed stay open. Key
fields must be text or numbers, not lists or objects. Unknown observation types are rejected. Diode-format data is not supported.

## Examples

### A switch collected by an Ansible playbook

A full device run for one site. The scope is complete for these object types, so anything documented at that site but
not reported here can become a `missing` deviation.

```json
{
  "schema_version": "1.0",
  "idempotency_key": "ansible-campus-20261123T0200Z",
  "collected_at": "2026-11-23T02:00:14Z",
  "scope": {"sites": ["lon-hq"], "object_types": ["device", "interface", "ip_address", "vlan", "neighbor"],
            "complete": true},
  "observations": [
    {"type": "device", "ref": "d1", "key": {"serial": "FOC2231X0AB"},
     "data": {"hostname": "lon-hq-acc-01", "manufacturer": "Cisco", "model": "C9300-48P", "os_version": "17.9.4a",
              "platform": "cisco_ios", "management_ip": "10.10.0.21"}},
    {"type": "interface", "ref": "i1", "parent": "d1", "key": {"name": "GigabitEthernet1/0/1"},
     "data": {"enabled": true, "oper_status": "up", "description": "AP-L2-01", "speed_kbps": 1000000, "mtu": 1500,
              "mac": "70:1f:53:aa:01:01", "mode": "access", "untagged_vlan": 120}},
    {"type": "interface", "ref": "i2", "parent": "d1", "key": {"name": "Vlan10"},
     "data": {"enabled": true, "type": "virtual"}},
    {"type": "ip_address", "parent": "i2", "key": {"address": "10.10.0.21/24", "vrf": null},
     "data": {"status": "active"}},
    {"type": "vlan", "parent": "d1", "key": {"vid": 120}, "data": {"name": "WIFI-STAFF"}},
    {"type": "neighbor", "parent": "d1", "key": {"local_interface": "GigabitEthernet1/0/48"},
     "data": {"protocol": "lldp", "remote_system": "lon-hq-core-01", "remote_port": "TenGigabitEthernet1/1/3",
              "remote_chassis_id": "00:1b:54:c2:10:00"}}
  ]
}
```

### Running configs from a config backup tool (Oxidized, RANCID)

Config-only, so the scope is not complete and no `missing` deviations are raised. Each config attaches to an existing
NetBox device by key rather than a `ref`.

```json
{
  "schema_version": "1.0",
  "idempotency_key": "oxidized-20261123T0300Z",
  "collected_at": "2026-11-23T03:00:02Z",
  "scope": {"object_types": ["config"], "complete": false},
  "observations": [
    {"type": "config", "parent": {"type": "device", "key": {"name": "lon-hq-acc-01"}}, "key": {"kind": "running"},
     "data": {"format": "cisco_ios", "retrieved_at": "2026-11-23T02:58:40Z",
              "text": "hostname lon-hq-acc-01\n!\ninterface GigabitEthernet1/0/1\n description AP-L2-01\n"}}
  ]
}
```

### A Proxmox VE cluster from a scheduled script

```json
{
  "schema_version": "1.0",
  "idempotency_key": "pve-dc1-20261123T0215Z",
  "collected_at": "2026-11-23T02:15:09Z",
  "scope": {"clusters": ["pve-dc1"], "object_types": ["cluster", "virtual_machine", "vm_interface", "ip_address"],
            "complete": true},
  "observations": [
    {"type": "cluster", "ref": "c1", "key": {"name": "pve-dc1"}, "data": {"cluster_type": "Proxmox VE", "site": "dc1"}},
    {"type": "virtual_machine", "ref": "v1", "parent": "c1", "key": {"external_id": "pve-dc1/qemu/104"},
     "data": {"name": "app-web-03", "power_state": "running", "vcpus": 4, "memory_mb": 8192, "disk_gb": 80,
              "guest_os": "Ubuntu 24.04"}},
    {"type": "vm_interface", "ref": "n1", "parent": "v1", "key": {"name": "net0"},
     "data": {"mac": "bc:24:11:5e:7a:02", "bridge": "vmbr0", "vlan": 210}},
    {"type": "ip_address", "parent": "n1", "key": {"address": "10.21.0.43/24", "vrf": null},
     "data": {"source": "guest_agent"}}
  ]
}
```

### An IP scan of a subnet

Useful for finding undocumented hosts. The scope is not complete: a host that doesn't answer isn't proof it's gone.

```json
{
  "schema_version": "1.0",
  "idempotency_key": "scan-10.30.0.0-24-20261123T0400Z",
  "collected_at": "2026-11-23T04:00:51Z",
  "scope": {"prefixes": ["10.30.0.0/24"], "object_types": ["ip_address"], "complete": false},
  "observations": [
    {"type": "ip_address", "key": {"address": "10.30.0.17/24", "vrf": null},
     "data": {"mac": "00:50:56:9a:3c:11", "dns_name": "printer-l3-02.example.internal", "seen_via": "nmap",
              "open_ports": [80, 443, 9100]}}
  ]
}
```

### Sending it

```bash
curl -sS https://netbox.example.com/api/plugins/drift/ingest/ \
  -H "Authorization: Bearer $DRIFT_TOKEN" -H "Content-Type: application/json" \
  --data @snapshot.json

# gzip
gzip -c snapshot.json | curl -sS https://netbox.example.com/api/plugins/drift/ingest/ \
  -H "Authorization: Bearer $DRIFT_TOKEN" -H "Content-Type: application/json" -H "Content-Encoding: gzip" \
  --data-binary @-
```

## Responses

| Status | When | Body |
| --- | --- | --- |
| 202 Accepted | Snapshot stored and queued | `{"snapshot_id": 4821, "status": "queued", "status_url": "/api/plugins/drift/ingest/snapshots/4821/", "counts": {...}, "warnings": [...], "errors": []}` |
| 200 OK | Same `idempotency_key` sent again | The original snapshot's status |
| 400 Bad Request | Schema validation failed, or a value can't be stored (NaN, Infinity, a NUL character, nesting over 100 levels) | `{"errors": [{"pointer": "/observations/3/key", "message": "..."}]}` |
| 401 / 403 | Missing, invalid or out-of-scope token; source disabled; address not allowed; plain HTTP | Error message only |
| 409 Conflict | Appending to or committing a snapshot that is not open | Error |
| 413 Payload Too Large | Over the single-shot (or decompressed) limit, or a batch over 5,000 | Error pointing to the chunked endpoints |
| 429 Too Many Requests | Per-source rate limit hit | `Retry-After` header |
