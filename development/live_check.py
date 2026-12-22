"""
Integration check against the local *copy* of the inventory (database netbox_drift only).

Run inside the drift-netbox container:
    manage.py shell < /opt/netbox-plugins/../live_check.py   (see development/README.md)

It builds a snapshot from NetBox's own data for the busiest site, pushes it through the real HTTP ingestion API and
the RQ worker, and reports counts only (no inventory values are printed). It then mutates the snapshot to confirm
detections, evaluates compliance rules, applies one fix as a temporary superuser, and renders the UI pages.
Everything it creates is plugin data on the copy, plus the single applied fix.
"""
import copy
import json
import os
import time
from collections import Counter

import requests
from django.conf import settings
from django.db.models import Count

assert settings.DATABASES["default"]["NAME"] == "netbox_drift", "Refusing to run outside the netbox_drift copy"

from dcim.models import Device, Interface, Site  # noqa: E402
from ipam.models import IPAddress  # noqa: E402
from netbox_drift.models import DataSource, Deviation, Snapshot  # noqa: E402

BASE = os.environ.get("DRIFT_LIVE_BASE", "http://localhost:8080")
STEP = os.environ.get("DRIFT_LIVE_STEP", "all")


def log(title, value=""):
    print(f"[live] {title}: {value}" if value != "" else f"[live] {title}")


def site_under_test():
    return Site.objects.annotate(n=Count("devices")).order_by("-n").first()


def build_envelope(site, key):
    observations = []
    devices = Device.objects.filter(site=site).select_related("device_type", "platform").order_by("pk")
    for index, device in enumerate(devices):
        ref = f"d{index}"
        identity = {"serial": device.serial} if device.serial else {"hostname": device.name or f"unnamed-{device.pk}"}
        data = {"hostname": device.name or "", "model": device.device_type.model}
        if device.platform:
            data["platform"] = device.platform.slug
        observations.append({"type": "device", "ref": ref, "key": identity, "data": data})
        for iface in Interface.objects.filter(device=device).select_related("untagged_vlan", "lag") \
                .prefetch_related("tagged_vlans").order_by("pk"):
            iref = f"{ref}i{iface.pk}"
            payload = {"enabled": iface.enabled, "description": iface.description}
            if iface.mtu:
                payload["mtu"] = iface.mtu
            if iface.mode == "access":
                payload.update(mode="access", untagged_vlan=iface.untagged_vlan.vid if iface.untagged_vlan else None,
                               tagged_vlans=[])
            elif iface.mode == "tagged":
                payload.update(mode="tagged", untagged_vlan=iface.untagged_vlan.vid if iface.untagged_vlan else None,
                               tagged_vlans=sorted(v.vid for v in iface.tagged_vlans.all()))
            if iface.lag:
                payload["lag"] = iface.lag.name
            observations.append({"type": "interface", "ref": iref, "parent": ref, "key": {"name": iface.name},
                                 "data": {k: v for k, v in payload.items() if v is not None}})
            for ip in IPAddress.objects.filter(assigned_object_type__model="interface",
                                               assigned_object_id=iface.pk).select_related("vrf"):
                ip_key = {"address": str(ip.address)}
                if ip.vrf:
                    ip_key["vrf"] = ip.vrf.name
                observations.append({"type": "ip_address", "parent": iref, "key": ip_key,
                                     "data": {"status": "active"}})
    return {"schema_version": "1.0", "idempotency_key": key, "collected_at": "2026-11-23T10:00:00Z",
            "scope": {"sites": [site.slug], "object_types": ["device", "interface", "ip_address"], "complete": True},
            "observations": observations}


def push(token, envelope):
    response = requests.post(f"{BASE}/api/plugins/drift/ingest/", data=json.dumps(envelope),
                             headers={"Authorization": f"Bearer {token}", "Content-Type": "application/json"},
                             timeout=120)
    assert response.status_code in (200, 202), (response.status_code, response.text[:300])
    snapshot_id = response.json()["snapshot_id"]
    for _ in range(240):
        snapshot = Snapshot.objects.get(pk=snapshot_id)
        if snapshot.status in ("completed", "failed"):
            return snapshot
        time.sleep(1)
    raise TimeoutError("Snapshot was not processed by the worker in time")


def summary(source):
    rows = Deviation.objects.filter(data_sources=source, status__in=("open", "acknowledged", "stale", "suppressed"))
    return dict(Counter(f"{d.kind}:{d.check_definition.slug if d.check_definition else d.field}" for d in rows))


source, _ = DataSource.objects.get_or_create(name="Integration: generated from NetBox",
                                             defaults={"type": "external", "authoritative": True})
token = source.generate_token()
source.save()
site = site_under_test()
stamp = int(time.time())

# 1. Baseline: a snapshot that mirrors NetBox exactly must raise nothing.
envelope = build_envelope(site, f"live-baseline-{stamp}")
started = time.monotonic()
snapshot = push(token, envelope)
log("baseline observations", len(envelope["observations"]))
log("baseline snapshot", f"status={snapshot.status} matched={snapshot.counts.get('matched')} "
                         f"unmatched={snapshot.counts.get('unmatched')} took={time.monotonic() - started:.1f}s "
                         f"(processing {snapshot.counts.get('duration_seconds')}s)")
log("baseline active deviations by check", summary(source) or "none")

# 2. Mutations: confirm detections on real objects.
mutated = copy.deepcopy(envelope)
mutated["idempotency_key"] = f"live-mutated-{stamp}"
interfaces = [o for o in mutated["observations"] if o["type"] == "interface"]
changed = 0
for obs in interfaces:
    if "mtu" in obs["data"] and changed < 2:
        obs["data"]["mtu"] = int(obs["data"]["mtu"]) + 100
        changed += 1
first_device = next(o for o in mutated["observations"] if o["type"] == "device")
mutated["observations"].append({"type": "interface", "ref": "live-new", "parent": first_device["ref"],
                                "key": {"name": "drift-test-interface99"}, "data": {"enabled": True}})
mutated["observations"].append({"type": "device", "ref": "live-rogue", "key": {"serial": f"DRIFTTEST{stamp}"},
                                "data": {"hostname": "drift-integration-rogue"}})
dropped = next((o for o in interfaces if o["parent"] != first_device["ref"]), None)
if dropped:
    mutated["observations"].remove(dropped)
snapshot = push(token, mutated)
log("mutated snapshot", f"status={snapshot.status} created={snapshot.counts.get('deviations_created')}")
log("active deviations after mutation", summary(source))

# 3. Same mutation again (grace period of 2 snapshots for 'missing').
again = copy.deepcopy(mutated)
again["idempotency_key"] = f"live-mutated2-{stamp}"
snapshot = push(token, again)
log("repeat snapshot", f"created={snapshot.counts.get('deviations_created')} "
                       f"updated={snapshot.counts.get('deviations_updated')}")
log("active deviations after repeat", summary(source))

# 4. Back to baseline: everything from this source resolves.
envelope["idempotency_key"] = f"live-baseline2-{stamp}"
snapshot = push(token, envelope)
log("return to baseline", f"resolved={snapshot.counts.get('deviations_resolved')}")
log("active deviations after baseline", summary(source) or "none")

# 5. Compliance rules over the whole copy.
from netbox_drift.engine.compliance import evaluate_all  # noqa: E402

result = evaluate_all()
violations = Counter(Deviation.objects.filter(compliance_rule__isnull=False, status="open")
                     .values_list("compliance_rule__name", flat=True))
log("compliance rules", dict(violations))
log("compliance lifecycle", result.summary())

# 6. Apply one real fix (MTU) with a temporary superuser, check the change log, then remove the user.
from core.models import ObjectChange  # noqa: E402
from django.contrib.auth import get_user_model  # noqa: E402

from netbox_drift.remediation.apply import create_run, execute_run  # noqa: E402

snapshot = push(token, {**mutated, "idempotency_key": f"live-apply-{stamp}"})
target = Deviation.objects.filter(data_sources=source, field="mtu", status="open").first()
User = get_user_model()
user, _ = User.objects.get_or_create(username="drift-integration", defaults={"is_superuser": True})
if target:
    run = create_run(user, [target], target="live")
    execute_run(run)
    changes = ObjectChange.objects.filter(request_id=run.request_id).count()
    log("apply", f"run status={run.status} change log entries={changes} error={run.error or '-'}")
    target.refresh_from_db()
    log("deviation after apply", target.status)

# 7. Render UI pages with real data.
from django.test import Client  # noqa: E402
from django.test.utils import override_settings  # noqa: E402
from django.urls import reverse  # noqa: E402

client = Client()
client.force_login(user)
codes = Counter()
with override_settings(ALLOWED_HOSTS=["*"]):
    urls = [reverse("plugins:netbox_drift:overview"), reverse("plugins:netbox_drift:deviation_list"),
            reverse("plugins:netbox_drift:deviation_list") + "?kind=missing", source.get_absolute_url(),
            snapshot.get_absolute_url(), "/api/plugins/drift/metrics/"]
    urls += [d.get_absolute_url() for d in Deviation.objects.filter(data_sources=source)[:20]]
    urls += [reverse("dcim:device_drift", args=[d.pk]) for d in Device.objects.filter(site=site)[:10]]
    urls += [reverse("dcim:site_drift", args=[site.pk]), "/"]
    for url in urls:
        codes[client.get(url).status_code] += 1
log("UI/API page status codes", dict(codes))
user.delete()
