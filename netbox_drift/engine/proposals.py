"""
Proposed change format, stored as JSON on each deviation.

    {"action": "create" | "update" | "status" | "connect",
     "model": "dcim.interface", "pk": 12,               # update/status
     "fields": {"mtu": 9000},                            # FKs as primary keys, GFKs as {"type": label, "id": pk}
     "m2m": {"tagged_vlans": [3, 4]},
     "hash_fields": ["mtu"], "target_hash": "...",       # stale protection for updates
     "original": {"mtu": 1500},                          # per-field values at detection (see field_state)
     "unique": {"model": ..., "filter": {...}},          # stale protection for creates
     "required_inputs": [{"name": "site", "model": "dcim.site", "label": "Site", "default": 3}],
     "choices": {"status": ["offline", "decommissioning"]},
     "summary": "Set MTU 1500 → 9000"}

An object another fix creates (a new device's interface, an IP on a new interface) is referred to before it exists as
{"pending": {"model": ..., "filter": {...}, "name": "sw1 ethernet1/1/5"}}, wherever a primary key would go (a GFK
holds it beside "type"; a cable end beside "model"). The run looks it up by that filter just before applying the fix,
after the fix that creates it (remediation/apply.resolve_pending). Filter values may be pending themselves.
"""
import hashlib
import json

from django.apps import apps


def model_label(obj_or_model):
    if isinstance(obj_or_model, Pending):
        return obj_or_model.model
    meta = obj_or_model._meta
    return f"{meta.app_label}.{meta.model_name}"


class Pending:
    """
    A NetBox object that a fix found in the same snapshot creates: stands in for it while its children are checked,
    so their fixes can be applied in the same run. `filter` finds it once created (the creating fix's unique filter);
    `fingerprint` is the creating detection's, so the child's deviation depends on it.
    """

    pk = None
    label = None

    def __init__(self, model, filter, name, fingerprint="", device=None, **attrs):
        self.model, self.filter, self.name, self.fingerprint = model, dict(filter), str(name), fingerprint
        self.device = device  # an interface's device (a NetBox device, or a Pending one)
        for key, value in attrs.items():
            setattr(self, key, value)

    def __str__(self):
        return self.name

    def __repr__(self):
        return f"<Pending {self.model} {self.name}>"

    @property
    def described(self):
        return f"{self.device} {self.name}" if self.device is not None else self.name

    def ref(self):
        return {"pending": {"model": self.model, "filter": {k: ref(v) for k, v in self.filter.items()},
                            "name": self.described}}


def ref(value):
    """A primary key for a NetBox object, a pending reference for one a fix in the run creates."""
    if isinstance(value, Pending):
        return value.ref()
    return getattr(value, "pk", value)


def is_pending_ref(value):
    return isinstance(value, dict) and "pending" in value


def has_pending(value):
    """Whether a proposal (or any part of one) refers to an object that doesn't exist yet."""
    if isinstance(value, dict):
        return "pending" in value or any(has_pending(v) for v in value.values())
    if isinstance(value, (list, tuple)):
        return any(has_pending(v) for v in value)
    return False


def get_model(label):
    app_label, model_name = label.split(".")
    return apps.get_model(app_label, model_name)


def _value_for_hash(obj, field_name):
    if field_name == "custom_fields":
        return obj.custom_field_data
    try:
        field = obj._meta.get_field(field_name)
    except Exception:
        return str(getattr(obj, field_name, None))
    if field.many_to_many:
        return sorted(getattr(obj, field_name).values_list("pk", flat=True)) if obj.pk else []
    if field.is_relation:
        return getattr(obj, field.attname)
    value = getattr(obj, field_name)
    return value if isinstance(value, (int, float, bool, type(None))) else str(value)


def _plain(value):
    """JSON-safe, comparable form of a hashed value."""
    return json.loads(json.dumps(value, sort_keys=True, default=str))


def target_hash(obj, fields):
    payload = {f: _value_for_hash(obj, f) for f in sorted(fields)}
    return hashlib.sha256(json.dumps(payload, sort_keys=True, default=str).encode()).hexdigest()


def originals(obj, fields):
    return {f: _plain(_value_for_hash(obj, f)) for f in fields}


def _at_target(proposal, name, current):
    choices = (proposal.get("choices") or {}).get(name)
    if choices:
        return current in choices
    if name in (proposal.get("m2m") or {}):
        return current == sorted(proposal["m2m"][name])
    if name not in (proposal.get("fields") or {}):
        return False
    target = _plain(proposal["fields"][name])
    if name == "custom_fields" and isinstance(target, dict) and isinstance(current, dict):
        return all(current.get(k) == v for k, v in target.items())
    return current == target


def field_state(obj, proposal):
    """
    Per-field state of an update/status proposal against the object as it is now: (done, pending, stale).

    done: already holds the proposed value (e.g. set by another fix); pending: unchanged since detection, still to
    write; stale: changed in NetBox to something else since detection. Proposals made before per-field originals were
    recorded fall back to the whole-object hash for fields not already done.
    """
    fields = proposal.get("hash_fields") or []
    known = proposal.get("original")
    hash_ok = not proposal.get("target_hash") or target_hash(obj, fields) == proposal["target_hash"]
    done, pending, stale = [], [], []
    for name in fields:
        current = _plain(_value_for_hash(obj, name))
        if _at_target(proposal, name, current):
            done.append(name)
        elif known is not None and name in known:
            (pending if current == known[name] else stale).append(name)
        else:
            (pending if hash_ok else stale).append(name)
    return done, pending, stale


def rebase(obj, proposal):
    """Re-anchor a proposal on the object's current values (after a fix this proposal does not conflict with)."""
    fields = proposal.get("hash_fields") or []
    return {**proposal, "target_hash": target_hash(obj, fields), "original": originals(obj, fields)}


def update(obj, fields, summary, m2m=None, extra=None):
    hash_fields = sorted(set(fields) | set(m2m or {}))
    proposal = {
        "action": "update",
        "model": model_label(obj),
        "pk": obj.pk,
        "fields": fields,
        "hash_fields": hash_fields,
        "target_hash": target_hash(obj, hash_fields),
        "original": originals(obj, hash_fields),
        "summary": summary,
    }
    if m2m:
        proposal["m2m"] = m2m
    if extra:
        proposal.update(extra)
    return proposal


def status_change(obj, choices, summary, default=None):
    default = default or choices[0]
    return {
        "action": "status",
        "model": model_label(obj),
        "pk": obj.pk,
        "fields": {"status": default},
        "choices": {"status": list(choices)},
        "hash_fields": ["status"],
        "target_hash": target_hash(obj, ["status"]),
        "original": originals(obj, ["status"]),
        "summary": summary,
    }


def create(model, fields, summary, unique=None, required_inputs=None, m2m=None, post=None):
    proposal = {
        "action": "create",
        "model": model if isinstance(model, str) else model_label(model),
        "fields": fields,
        "summary": summary,
    }
    if unique:
        proposal["unique"] = unique
    if required_inputs:
        proposal["required_inputs"] = required_inputs
    if m2m:
        proposal["m2m"] = m2m
    if post:
        proposal["post"] = post
    return proposal


def remember_type(module_type, keys, summary):
    """Remember that a part reported under these names (engine/hardware.type_keys) is this module type."""
    return {"action": "remember_type", "model": "dcim.moduletype", "pk": module_type.pk, "keys": list(keys),
            "summary": summary}


def _end(obj):
    if isinstance(obj, Pending):
        return {"model": obj.model, "pk": None, **obj.ref()}
    return {"model": model_label(obj), "pk": obj.pk}


def connect(a, b, summary, fields=None, required_inputs=None):
    proposal = {
        "action": "connect",
        "model": "dcim.cable",
        "a": _end(a),
        "b": _end(b),
        "summary": summary,
    }
    if fields:
        proposal["fields"] = fields
    if required_inputs:
        proposal["required_inputs"] = required_inputs
    return proposal


def identify_port(device, alias, mac, port, duplicate, summary, required_inputs=None, set_label=True):
    """
    Record an OS-named adapter on its physical port: MAC (primary) and label; delete the duplicate interface.
    set_label=False (ports named by hardware, e.g. iDRAC FQDDs): only the MAC is recorded, the label is left alone.
    """
    proposal = {"action": "identify_port", "model": "dcim.interface", "device": device.pk, "alias": alias, "mac": mac,
                "port": port.pk if port is not None else None,
                "duplicate": duplicate.pk if duplicate is not None else None, "summary": summary}
    if not set_label:
        proposal["set_label"] = False
    if required_inputs:
        proposal["required_inputs"] = required_inputs
    return proposal


def gfk(obj):
    if isinstance(obj, Pending):
        return {"type": obj.model, "id": None, **obj.ref()}
    return {"type": model_label(obj), "id": obj.pk} if obj is not None else None


def required_input(name, model, label, default=None, required=True, choices=None, help_text="", suggested=None,
                   choice_labels=None, query=None, suggested_label=None, create_option=None, create_for=None,
                   optional=False):
    """
    An input the person applying the fix provides. `default` is used when nobody gives one (bulk apply, API);
    `suggested` is only pre-selected in the form, so a best guess must be confirmed. `choice_labels` names the
    choices. A `create_for` input must be filled in while it's shown, unless `optional` (e.g. a part number).
    """
    spec = {"name": name, "label": label, "required": required}
    if suggested is not None:
        spec["suggested"] = suggested
    if suggested_label:
        spec["suggested_label"] = suggested_label
    if query:
        spec["query"] = query  # API filters for the object picker, e.g. {"device_id": 12}
    if create_option:
        spec["create_option"] = create_option  # an extra picker entry meaning "create a new one" (value "new")
    if create_for:
        spec["create_for"] = create_for  # only shown/used when that input is set to "create a new one"
        if optional:
            spec["optional"] = True  # may be left empty even while shown
    if choice_labels:
        spec["choice_labels"] = choice_labels
    if model:
        spec["model"] = model
    if default is not None:
        spec["default"] = default
    if choices:
        spec["choices"] = choices
    if help_text:
        spec["help_text"] = help_text
    return spec


# Optional inputs that assign a new IP address to an interface (remediation/apply.interface_choice reads them).
ASSIGN_INPUTS = ("assign_to", "assign_device", "assign_interface", "assign_vm", "assign_vminterface", "make_primary")
ASSIGN_CHOICES = {"none": "Nothing", "device": "Device", "vm": "Virtual machine"}


def interface_inputs():
    """
    Optional "assign to an interface" inputs for a fix that creates an IP address: "Assign to" nothing, a device or a
    VM; then that device's or VM's picker and one of its interfaces (only the chosen kind's pickers show), and whether
    the address becomes its primary IP.
    """
    def shown(spec, *kinds):
        spec["shown_when"] = {"input": "assign_to", "values": list(kinds)}
        return spec

    # Pre-selected in the form only: an API caller that leaves it out is judged by the pickers it fills in.
    kind = required_input("assign_to", None, "Assign to", suggested="none", choices=list(ASSIGN_CHOICES),
                          choice_labels=ASSIGN_CHOICES, required=False)
    kind["radio"] = True
    device = shown(required_input("assign_device", "dcim.device", "Device", required=False), "device")
    device_port = shown(required_input("assign_interface", "dcim.interface", "Interface", required=False), "device")
    device_port["query_inputs"] = {"device_id": "assign_device"}  # lists the chosen device's interfaces
    vm = shown(required_input("assign_vm", "virtualization.virtualmachine", "Virtual machine", required=False), "vm")
    vm_port = shown(required_input("assign_vminterface", "virtualization.vminterface", "Interface", required=False),
                    "vm")
    vm_port["query_inputs"] = {"virtual_machine_id": "assign_vm"}
    primary = shown(required_input("make_primary", None, "Make it the primary IP", required=False,
                                   help_text="Its primary IPv4 or IPv6 address."), "device", "vm")
    primary["checkbox"] = True
    return [kind, device, device_port, vm, vm_port, primary]
