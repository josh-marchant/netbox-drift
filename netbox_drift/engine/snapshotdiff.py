"""Snapshot-to-snapshot diff: what changed on the network between two collection runs."""
from django.contrib.contenttypes.models import ContentType

IGNORED_FIELDS = {"uptime", "age", "retrieved_at", "sha256"}


def _rows(snapshot, observations=None):
    queryset = snapshot.observations if observations is None else observations.filter(in_snapshot=snapshot)
    return list(queryset.values("pk", "parent_id", "obs_type", "key_str", "natural_key", "data",
                                "matched_type_id", "matched_id"))


def _keyed(rows, device_id=None):
    """
    Key each observation by (root identity, type, own key). The root identity is the matched NetBox object of the
    top-level parent when there is one, so a device whose serial changed between runs still lines up.
    """
    from dcim.models import Device

    device_ct = ContentType.objects.get_for_model(Device).pk
    by_pk = {r["pk"]: r for r in rows}

    def root(row, depth=0):
        parent = by_pk.get(row["parent_id"])
        return root(parent, depth + 1) if parent is not None and depth < 10 else row

    keyed = {}
    for row in rows:
        top = root(row)
        if device_id is not None and not (top["obs_type"] == "device" and top["matched_type_id"] == device_ct
                                          and top["matched_id"] == device_id):
            continue
        identity = f"nb:{top['matched_type_id']}:{top['matched_id']}" if top["matched_id"] else top["key_str"]
        own = row["key_str"].rsplit("|", 1)[-1]
        keyed[(identity, row["obs_type"], own)] = row
    return keyed


def diff_snapshots(a, b, device_id=None, observations=None):
    """`observations`: a queryset of those to compare, e.g. the ones a user may view (default: all of them)."""
    old = _keyed(_rows(a, observations), device_id)
    new = _keyed(_rows(b, observations), device_id)
    added = [new[k] for k in sorted(set(new) - set(old))]
    removed = [old[k] for k in sorted(set(old) - set(new))]
    changed = []
    for key in sorted(set(old) & set(new)):
        before, after = old[key]["data"] or {}, new[key]["data"] or {}
        fields = []
        for name in sorted(set(before) | set(after)):
            if name in IGNORED_FIELDS:
                continue
            if name == "text":
                if before.get("text") != after.get("text"):
                    fields.append({"field": "config text", "before": f"{len(before.get('text') or '')} chars",
                                   "after": f"{len(after.get('text') or '')} chars"})
                continue
            if before.get(name) != after.get(name):
                fields.append({"field": name, "before": before.get(name), "after": after.get(name)})
        if fields:
            changed.append({"type": new[key]["obs_type"], "key": new[key]["natural_key"], "fields": fields})
    return {"added": added, "removed": removed, "changed": changed,
            "summary": {"added": len(added), "removed": len(removed), "changed": len(changed)}}
