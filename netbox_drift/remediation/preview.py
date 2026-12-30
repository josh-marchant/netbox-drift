"""Human-readable before/after rows for the Review fix page (no writes)."""
from django.contrib.contenttypes.fields import GenericForeignKey

from ..engine.proposals import _value_for_hash, field_state, get_model, has_pending, is_pending_ref

# Where NetBox's own verbose name is too terse for a fix ("mode") or too technical ("assigned object").
FIELD_TITLES = {
    ("dcim.interface", "mode"): "802.1Q mode",
    ("virtualization.vminterface", "mode"): "802.1Q mode",
    ("ipam.ipaddress", "assigned_object"): "Assigned to",
    ("dcim.macaddress", "assigned_object"): "Assigned to",
}


def field_title(model, name):
    """'Untagged VLAN' for Interface.untagged_vlan, 'MTU' for mtu: the field's name as NetBox shows it."""
    if isinstance(model, str):
        try:
            model = get_model(model)
        except Exception:
            model = None
    label = model._meta.label_lower if model is not None else ""
    if (label, name) in FIELD_TITLES:
        return FIELD_TITLES[(label, name)]
    if name == "custom_fields":
        return "Custom fields"
    text = ""
    if model is not None:
        try:
            text = str(getattr(model._meta.get_field(name), "verbose_name", "") or "")
        except Exception:
            text = ""
    text = text or name.replace("_", " ")
    return text[:1].upper() + text[1:]


def _label(model, name, value):
    if value is None or value == "":
        return "—"
    if is_pending_ref(value):  # created by another fix in the run
        return f"{value['pending'].get('name') or 'new object'} (new)"
    if isinstance(value, dict) and "type" in value and "id" in value:
        target = get_model(value["type"]).objects.filter(pk=value["id"]).first()
        return str(target) if target else f"{value['type']} #{value['id']}"
    try:
        field = model._meta.get_field(name)
    except Exception:
        return str(value)
    if isinstance(field, GenericForeignKey):
        return str(value)
    if field.many_to_many or (field.is_relation and isinstance(value, list)):
        related = field.related_model.objects.filter(pk__in=value)
        return ", ".join(str(o) for o in related) or "—"
    if field.is_relation:
        obj = field.related_model.objects.filter(pk=value).first()
        return str(obj) if obj else f"#{value}"
    if field.choices:
        return dict(field.flatchoices).get(value, value)
    return str(value)


def _cable_type_text(proposal):
    from ..engine.cabling import describe

    spec = next((s for s in proposal.get("required_inputs") or [] if s.get("name") == "type"), None)
    fields = proposal.get("fields") or {}
    if spec is None:
        return "not set"
    labels = spec.get("choice_labels") or {}
    if spec.get("default"):
        return f"{describe({'type': spec['default'], 'length': fields.get('length')}, labels)} (detected)"
    if spec.get("suggested"):
        return f"{describe({'type': spec['suggested']}, labels)} (suggested: please confirm)"
    return "unknown: choose when applying"


def _identify_text(proposal):
    """What applying does with the default choice (shown before the page script takes over)."""
    from dcim.models import Interface

    alias, mac = proposal.get("alias"), proposal.get("mac")
    spec = next((s for s in proposal.get("required_inputs") or [] if s.get("name") == "port"), {})
    if proposal.get("duplicate") and str(spec.get("default")) == str(proposal["duplicate"]):
        duplicate = Interface.objects.filter(pk=proposal["duplicate"]).first()
        return f"Keeps {duplicate or alias} as this adapter's port: label {alias}, primary MAC {mac}. Nothing is deleted."
    return "Choose the port."


def object_key(proposal, deviation_pk):
    """What a fix changes, as the executor groups fixes into one write (remediation/apply.py)."""
    action = proposal.get("action")
    if action in ("update", "status") and proposal.get("model") and proposal.get("pk"):
        return (proposal["model"], proposal["pk"])
    if action == "connect" and proposal.get("a") and proposal.get("b") and \
            not has_pending([proposal["a"], proposal["b"]]):
        return ("connect",) + tuple(sorted([(proposal["a"]["model"], proposal["a"]["pk"]),
                                            (proposal["b"]["model"], proposal["b"]["pk"])]))
    return ("single", deviation_pk)


def group_by_object(rows):
    """
    Fixes grouped by the NetBox object they change, so each change is shown once. Several field fixes to one object
    (an interface's tagged VLANs, untagged VLAN and 802.1Q mode) get one change list: a line per field, with the
    fixes that make it (`fixes`). Two fixes wanting different values for a field are one line marked `conflict`,
    which the executor would refuse. Other groups (one fix, a cable, an object to create) keep their own rows.
    """
    groups, order = {}, []
    for row in rows:
        key = object_key(row["deviation"].proposed_change or {}, row["deviation"].pk)
        if key not in groups:
            groups[key] = []
            order.append(key)
        groups[key].append(row)
    result = []
    for key in order:
        fixes = groups[key]
        first = fixes[0]["deviation"]
        group = {"fixes": fixes, "merged": False, "changes": [], "target": fixes[0].get("target"),
                 "parent": first.device or first.virtual_machine,
                 "fixes_attr": " ".join(str(row["deviation"].pk) for row in fixes)}
        if key[0] not in ("single", "connect") and len(fixes) > 1:
            lines = {}
            for row in fixes:
                pk = row["deviation"].pk
                for change in row["changes"]:
                    name = change.get("name") or change["field"]
                    line = lines.get(name)
                    if line is None:
                        lines[name] = {**change, "fixes": [pk], "afters": {change["after"]: [pk]}}
                        continue
                    line["fixes"].append(pk)
                    line["afters"].setdefault(change["after"], []).append(pk)
                    line["done"] = line.get("done") and change.get("done")
            names = {row["deviation"].pk: row["deviation"].field_label or row["deviation"].issue_name for row in fixes}
            for line in lines.values():
                line["conflict"] = len(line["afters"]) > 1
                line["fixes_attr"] = " ".join(str(pk) for pk in line["fixes"])
                line["alternatives"] = [(after, ", ".join(names[pk] for pk in pks))
                                        for after, pks in line["afters"].items()]
            group.update(merged=True, changes=list(lines.values()),
                         conflict=any(line["conflict"] for line in lines.values()))
        result.append(group)
    return nest_dependents(result)


def nest_dependents(groups):
    """
    Put each fix that builds on another (a new device's interface, a new interface's IP) right under that fix, one
    level deeper (`depth`), with `after` naming what it waits for. Fixes on a device or VM that doesn't exist yet are
    shown under its name.
    """
    owner = {row["deviation"].pk: group for group in groups for row in group["fixes"]}
    children, roots = {}, []
    for group in groups:
        parent = owner.get(group["fixes"][0]["deviation"].depends_on_id)
        if parent is not None and parent is not group:
            children.setdefault(id(parent), []).append(group)
        else:
            roots.append(group)
    ordered = []

    def walk(group, depth, heading):
        first = group["fixes"][0]["deviation"]
        proposal = first.proposed_change or {}
        if group["parent"] is None:
            if proposal.get("action") == "create" and proposal.get("model") in ("dcim.device",
                                                                                "virtualization.virtualmachine"):
                heading = f"{first.name} (new)"
            group["parent"] = heading
        group["depth"] = depth
        ordered.append(group)
        for child in children.get(id(group), []):
            child["after"] = first.name
            walk(child, depth + 1, group["parent"])

    for group in roots:
        walk(group, 0, None)
    seen = {id(g) for g in ordered}
    ordered += [g for g in groups if id(g) not in seen]  # a cycle can't happen, but never drop a fix
    return ordered


def preview_rows(deviations):
    rows = []
    for deviation in deviations:
        proposal = deviation.proposed_change or {}
        action = proposal.get("action")
        row = {"deviation": deviation, "action": action, "summary": proposal.get("summary", ""), "changes": [],
               "stale": False, "done": False, "stale_fields": [], "target": None}
        if action == "connect":
            for side in ("a", "b"):
                if is_pending_ref(proposal[side]):
                    row["changes"].append({"field": f"Endpoint {side.upper()}", "before": "no cable",
                                           "after": _label(None, "", proposal[side])})
                    continue
                end = get_model(proposal[side]["model"]).objects.filter(pk=proposal[side]["pk"]).first()
                row["changes"].append({"field": f"Endpoint {side.upper()}", "before": "no cable",
                                       "after": f"{getattr(end, 'device', '')} {end}" if end else "missing"})
            row["changes"].append({"field": "Cable type", "before": "", "after": _cable_type_text(proposal),
                                   "input": "type"})
            rows.append(row)
            continue
        if action == "identify_port":
            from dcim.models import Interface

            port = Interface.objects.filter(pk=proposal.get("port")).first() if proposal.get("port") else None
            row["target"] = port
            row["changes"].append({"field": "Port", "before": "", "after": str(port) if port else "chosen in the form",
                                   "input": None if port else "port", "input_after": None if port else "new_port"})
            if port is None:
                # The outcome depends on the Port choice: the page script rewrites this line as it changes.
                row["changes"].append({"field": "What happens", "before": "", "explain_for": "port",
                                       "after": _identify_text(proposal)})
                rows.append(row)
                continue
            row["changes"].append({"field": "Label", "before": getattr(port, "label", "") or "",
                                   "after": proposal.get("alias")})
            row["changes"].append({"field": "MAC address", "before": str(getattr(port, "primary_mac_address", "") or ""),
                                   "after": proposal.get("mac")})
            if proposal.get("duplicate"):
                duplicate = Interface.objects.filter(pk=proposal["duplicate"]).first()
                row["changes"].append({"field": "Duplicate interface", "before": str(duplicate or "gone"),
                                       "after": "deleted, unless kept as the port", "danger": True})
            rows.append(row)
            continue
        if action == "remember_type":
            from dcim.models import ModuleType

            row["target"] = ModuleType.objects.filter(pk=proposal.get("pk")).first()
            row["changes"].append({"field": "Reported as", "before": "—",
                                   "after": ", ".join(k.split(":", 1)[-1] for k in proposal.get("keys") or [])})
            row["changes"].append({"field": "What happens", "before": "",
                                   "after": f"Drift remembers it as {row['target'] or 'the module type'} for every "
                                            "server (nothing in NetBox changes)"})
            rows.append(row)
            continue
        model = get_model(proposal["model"]) if proposal.get("model") else None
        if model is None:
            rows.append(row)
            continue
        obj = model.objects.filter(pk=proposal["pk"]).first() if proposal.get("pk") else None
        row["target"] = obj
        # A module's type (and bay, when Drift can't place it) is picked or created in the form: the picker sits beside
        # that line.
        picked = {"module_type", "module_bay"} if proposal.get("model") == "dcim.module" else set()
        done = []
        if obj is not None and action in ("update", "status"):
            done, pending, stale = field_state(obj, proposal)
            row["stale"], row["stale_fields"] = bool(stale), [field_title(model, name) for name in stale]
            row["done"] = bool(done) and not pending and not stale
        for name, value in {**(proposal.get("fields") or {}), **(proposal.get("m2m") or {})}.items():
            before = "—"
            if obj is not None:
                if name == "custom_fields":
                    before = str(obj.custom_field_data)
                else:
                    try:
                        before = _label(model, name, _value_for_hash(obj, name))
                    except Exception:
                        before = str(getattr(obj, name, "") or "—")
            change = {"field": field_title(model, name), "name": name, "before": before,
                      "after": _label(model, name, value), "done": name in done}
            if name in picked:  # decided by a picker: shown beside this line
                change["input"] = name
                if value in (None, ""):
                    change["after"] = "chosen in the form"
            row["changes"].append(change)
        if action == "create" and proposal.get("bay"):
            bay = proposal["bay"]
            where = f"{bay.get('name')} (position {bay['position']})" if bay.get("position") else bay.get("name")
            row["changes"].append({
                "field": "What happens", "before": "",
                "after": f"Create new bay adds {where} and installs the module there. A chosen bay is renamed "
                         f"{bay.get('name')} so the next collection finds it; if it already holds a module, that "
                         "module is this part: its serial is filled in and nothing new is installed."})
        if action == "create":
            row["changes"] += _children_lines(proposal.get("post") or {})
        elif action == "update" and (proposal.get("post") or {}).get("primary_of"):
            row["changes"].append({"field": "Primary IP", "before": "—", "after": "made the device's primary IP"})
        rows.append(row)
    return rows


def _children_lines(post):
    """A new VM's adapters and disks, created with it (unless 'Only the VM' is chosen)."""
    lines = []
    for spec in post.get("children") or []:
        fields = spec.get("fields") or {}
        if spec.get("model") == "virtualization.vminterface":
            facts = [f"MAC {post_mac}" for post_mac in [(spec.get("post") or {}).get("create_mac")] if post_mac]
            if spec.get("vlan"):
                facts.append(f"VLAN {spec['vlan'].get('vid')}")
            facts += [str((ip.get("fields") or {}).get("address")) +
                      (f" in VRF {ip['vrf_name']}" if ip.get("vrf_name") else "") for ip in spec.get("children") or []]
            lines.append({"field": f"Adapter {fields.get('name')}", "before": "—",
                          "after": ", ".join(facts) or "no MAC or addresses"})
        elif spec.get("model") == "virtualization.virtualdisk":
            from ..engine.messages import format_mb

            lines.append({"field": f"Disk {fields.get('name')}", "before": "—",
                          "after": format_mb(fields.get("size") or 0)})
    if post.get("primary_ip") and lines:
        lines.append({"field": "Primary IP", "before": "—", "after": post["primary_ip"]})
    if post.get("create_mac"):
        lines.append({"field": "MAC address", "before": "—", "after": post["create_mac"]})
    if post.get("create_ip"):
        primary = " (the device's primary IP)" if post["create_ip"].get("primary_of") else ""
        lines.append({"field": "IP address", "before": "—", "after": post["create_ip"]["address"] + primary})
    if post.get("primary_of"):
        lines.append({"field": "Primary IP", "before": "—", "after": "made the device's primary IP"})
    if post.get("remember_type"):
        lines.append({"field": "Drift remembers", "before": "—",
                      "after": "the chosen module type for " + ", ".join(
                          k.split(":", 1)[-1] for k in post["remember_type"])})
    if post.get("delete_inventory_item"):
        from dcim.models import InventoryItem

        item = InventoryItem.objects.filter(pk=post["delete_inventory_item"]).first()
        if item is not None:
            lines.append({"field": "Inventory item", "before": item.name, "after": "deleted (now the module)",
                          "danger": True})
    if (post.get("identity") or {}).get("external_id"):
        lines.append({"field": "Drift identity", "before": "—", "after": post["identity"]["external_id"]})
    return lines
