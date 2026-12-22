"""
Load test: 10,000 synthetic devices pushed through the chunked ingestion API and processed by the worker.

Runs only against the netbox_drift copy and cleans up after itself (its own data source, snapshots, observations and
deviations). Synthetic devices use the reserved 198.18.0.0/15 benchmarking range and DRIFTLOAD serials.
"""
import json
import os
import time

import requests
from django.conf import settings

assert settings.DATABASES["default"]["NAME"] == "netbox_drift", "Refusing to run outside the netbox_drift copy"

from netbox_drift.models import DataSource, Deviation, Snapshot  # noqa: E402

BASE = os.environ.get("DRIFT_LIVE_BASE", "http://localhost:8080")
DEVICES = int(os.environ.get("DRIFT_LOAD_DEVICES", "10000"))
INTERFACES = int(os.environ.get("DRIFT_LOAD_INTERFACES", "4"))
BATCH = 5000


def observations():
    for d in range(DEVICES):
        ref = f"d{d}"
        yield {"type": "device", "ref": ref, "key": {"serial": f"DRIFTLOAD{d:06d}"},
               "data": {"hostname": f"load-{d:05d}", "model": "LOAD-48", "platform": "loadtest"}}
        for i in range(INTERFACES):
            yield {"type": "interface", "ref": f"{ref}i{i}", "parent": ref, "key": {"name": f"ethernet1/1/{i + 1}"},
                   "data": {"enabled": True, "mtu": 1500}}
        yield {"type": "ip_address", "parent": f"{ref}i0",
               "key": {"address": f"198.18.{d // 250}.{d % 250 + 1}/24"}}


source = DataSource.objects.create(name=f"Load test {int(time.time())}", type="external")
token = source.generate_token()
source.save()
headers = {"Authorization": f"Bearer {token}", "Content-Type": "application/json"}
started = time.monotonic()
try:
    envelope = {"schema_version": "1.0", "idempotency_key": "load", "collected_at": "2026-11-23T12:00:00Z",
                "scope": {"object_types": ["device", "interface", "ip_address"], "complete": False}}
    opened = requests.post(f"{BASE}/api/plugins/drift/ingest/snapshots/", data=json.dumps(envelope), headers=headers,
                           timeout=60)
    assert opened.status_code == 201, opened.text[:200]
    sid = opened.json()["snapshot_id"]
    batch, sent, posts = [], 0, 0
    for obs in observations():
        batch.append(obs)
        if len(batch) == BATCH:
            r = requests.post(f"{BASE}/api/plugins/drift/ingest/snapshots/{sid}/observations/",
                              data=json.dumps({"observations": batch}), headers=headers, timeout=300)
            assert r.status_code == 202, r.text[:200]
            sent, posts, batch = sent + len(batch), posts + 1, []
    if batch:
        r = requests.post(f"{BASE}/api/plugins/drift/ingest/snapshots/{sid}/observations/",
                          data=json.dumps({"observations": batch}), headers=headers, timeout=300)
        assert r.status_code == 202, r.text[:200]
        sent, posts = sent + len(batch), posts + 1
    ingested = time.monotonic()
    requests.post(f"{BASE}/api/plugins/drift/ingest/snapshots/{sid}/commit/", headers=headers, timeout=60)
    print(f"[load] ingested {sent} observations in {posts} batches: {ingested - started:.1f}s")
    for _ in range(3600):
        snapshot = Snapshot.objects.get(pk=sid)
        if snapshot.status in ("completed", "failed"):
            break
        time.sleep(1)
    print(f"[load] processing status={snapshot.status} wall={time.monotonic() - ingested:.1f}s "
          f"engine={snapshot.counts.get('duration_seconds')}s created={snapshot.counts.get('deviations_created')}")
    # Second run with identical data: the idempotent path (re-seen deviations, no new rows).
    snapshot2_started = time.monotonic()
    from netbox_drift.engine.processing import process_snapshot
    from netbox_drift.ingestion.loader import create_snapshot

    snap2, _ = create_snapshot(source, {**envelope, "idempotency_key": "load-2", "observations": list(observations())})
    counts = process_snapshot(snap2)
    print(f"[load] repeat run (in-process): {time.monotonic() - snapshot2_started:.1f}s engine="
          f"{counts['duration_seconds']}s created={counts.get('deviations_created')} "
          f"deviations total={Deviation.objects.filter(data_sources=source).count()}")
finally:
    Deviation.objects.filter(data_sources=source).delete()
    source.delete()
    print("[load] cleaned up")
