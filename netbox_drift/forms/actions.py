"""Forms for deviation actions: acknowledge, dismiss, comment, suppress and apply."""
from django import forms
from django.contrib.auth import get_user_model
from django.core.exceptions import ValidationError

from utilities.forms.fields import DynamicModelChoiceField
from utilities.forms.widgets import DateTimePicker

from .. import branching
from ..choices import RemediationTargetChoices
from ..engine.proposals import ASSIGN_INPUTS, get_model
from ..remediation.apply import ApplyError, interface_choice
from .fields import CheckboxList, RadioList  # noqa: F401

User = get_user_model()


class AcknowledgeForm(forms.Form):
    # The view narrows it to views/deviations.assignable_users.
    assigned_to = DynamicModelChoiceField(queryset=User.objects.filter(is_active=True), required=False,
                                          query_params={"is_active": "true"})
    note = forms.CharField(required=False, widget=forms.Textarea(attrs={"rows": 2}))


class DismissForm(forms.Form):
    # What dismissing does is explained above the form (inc/action_help.html).
    note = forms.CharField(label="Reason", widget=forms.Textarea(attrs={"rows": 2}))


class CommentForm(forms.Form):
    note = forms.CharField(widget=forms.Textarea(attrs={"rows": 2}))


class SuppressForm(forms.Form):
    MATCH_CHOICES = (
        ("object", "This object and field"),
        ("check_site", "This check at this site"),
        ("check", "This check everywhere"),
    )
    name = forms.CharField(max_length=100)
    match = forms.ChoiceField(choices=MATCH_CHOICES, widget=RadioList, initial="object", label="Suppress")
    reason = forms.CharField(widget=forms.Textarea(attrs={"rows": 2}))
    expires_at = forms.DateTimeField(required=False, widget=DateTimePicker(),
                                     help_text="Leave empty for no expiry (not recommended).")

    def __init__(self, *args, match_choices=None, **kwargs):
        """match_choices: the bulk page's options, e.g. "problem" (one check and field) everywhere or at a site."""
        super().__init__(*args, **kwargs)
        if match_choices:
            self.fields["match"].choices = match_choices


class BulkActionForm(forms.Form):
    pk = forms.ModelMultipleChoiceField(queryset=None, widget=forms.MultipleHiddenInput)
    note = forms.CharField(required=False, widget=forms.Textarea(attrs={"rows": 2}), label="Note / reason")

    def __init__(self, *args, queryset=None, **kwargs):
        super().__init__(*args, **kwargs)
        self.fields["pk"].queryset = queryset


NEW = "new"  # input value meaning "create a new one" (the picker's create option)
# "Create new …" inputs that may stay empty, also in fixes saved before required_input(optional=True) existed.
OPTIONAL_CREATE_INPUTS = {"new_type_part", "new_type_profile", "new_bay_position"}


class CreatableModelChoiceField(DynamicModelChoiceField):
    """An object picker with an extra first entry ("Create new interface") whose value is NEW."""

    def clean(self, value):
        from django.conf import settings

        if value == settings.FILTERS_NULL_CHOICE_VALUE:
            return NEW
        return super().clean(value)


def _input_field(spec, prefix=""):
    """`prefix`: the deviation's field-name prefix, for pickers filtered by another input (query_inputs)."""
    label = spec.get("label") or spec["name"]
    required = spec.get("required", True)
    if spec.get("checkbox"):
        return forms.BooleanField(required=False, label=label, initial=bool(spec.get("default")),
                                  help_text=spec.get("help_text", ""))
    if spec.get("model"):
        model = get_model(spec["model"])
        initial = spec.get("default", spec.get("suggested"))
        if initial == NEW and spec.get("create_option"):
            from django.conf import settings

            initial = settings.FILTERS_NULL_CHOICE_VALUE  # the picker's "Create new …" entry, pre-selected
        help_text = spec.get("help_text", "")
        queryset = model.objects.all()
        if spec.get("query", {}).get("device_id"):
            queryset = queryset.filter(device_id=spec["query"]["device_id"])
        field_class = CreatableModelChoiceField if spec.get("create_option") else DynamicModelChoiceField
        extra = {"null_option": spec["create_option"]} if spec.get("create_option") else {}
        query = dict(spec.get("query") or {})
        for param, other in (spec.get("query_inputs") or {}).items():
            query[param] = f"${prefix}{other}"  # NetBox's picker refilters as the other input changes
        return field_class(queryset=queryset, required=required, label=label, help_text=help_text,
                           initial=initial, query_params=query, **extra)
    if spec.get("choices"):
        names = spec.get("choice_labels") or {}
        choices = [(c, names.get(str(c)) or (c.title() if isinstance(c, str) else c)) for c in spec["choices"]]
        if spec.get("radio"):
            return forms.ChoiceField(choices=choices, required=required, label=label, widget=RadioList,
                                     initial=spec.get("default", spec.get("suggested")),
                                     help_text=spec.get("help_text", ""))
        if spec["name"] == "confirm":
            return forms.BooleanField(required=True, label=label)
        initial = spec.get("default", spec.get("suggested"))
        help_text = spec.get("help_text", "")
        if spec.get("suggested") and spec.get("default") is None:
            help_text = f"Best guess, please check it. {help_text}".strip()
        if initial is None:
            choices = [("", "---------")] + choices  # nothing to go on: the person must choose
        return forms.ChoiceField(choices=choices, required=required, label=label, initial=initial,
                                 help_text=help_text)
    return forms.CharField(required=required, label=label, initial=spec.get("default"),
                           help_text=spec.get("help_text", ""))


class ApplyForm(forms.Form):
    """Built dynamically from the deviations' proposals. Field names are '<deviation pk>__<input name>'."""

    target = forms.ChoiceField(choices=RemediationTargetChoices, widget=RadioList, required=False)
    branch = forms.ChoiceField(required=False, label="Existing branch")
    new_branch = forms.CharField(required=False, max_length=100, label="Or new branch name")
    dry_run = forms.BooleanField(required=False, label="Dry run (show what would be written, write nothing)")
    check_after = forms.BooleanField(
        required=False, label="Check the result after applying",
        help_text="Collect each device or VM again once the fixes are written, so its Drift card shows anything left. "
                  "Live data only.")

    def __init__(self, *args, deviations=(), active=None, user=None, **kwargs):
        """
        `user`: whose branches to offer (netbox-branching's view permission), and whether they may name a new one.
        `active`: pks of the fixes being applied (default: all). The others (unticked in the fix pop-up) still get
        their fields, so they can be ticked again, but nothing is required or read from them.
        """
        super().__init__(*args, **kwargs)
        self.deviations = list(deviations)
        self.active = {d.pk for d in self.deviations} if active is None else set(active)
        # Worth a collection when the fixes create things (a new device, its ports): what's left shows at once.
        self.fields["check_after"].initial = any((d.proposed_change or {}).get("action") == "create"
                                                 for d in self.deviations)
        self.branching = branching.enabled()
        if self.branching:
            self.fields["target"].required = True  # no default: the user must choose each time
            self.fields["branch"].choices = [("", "---------")] + [
                (b.pk, b.name) for b in branching.list_branches(user)]
            if not branching.can_add_branch(user):
                del self.fields["new_branch"]
        else:
            del self.fields["target"]
            del self.fields["branch"]
            del self.fields["new_branch"]
        self.input_fields = {}
        for deviation in self.deviations:
            proposal = deviation.proposed_change or {}
            names = []
            for spec in proposal.get("required_inputs") or []:
                name = f"{deviation.pk}__{spec['name']}"
                self.fields[name] = _input_field(spec, prefix=f"{deviation.pk}__")
                if spec.get("create_option") and proposal.get("action") == "identify_port":
                    # Facts for the "What happens" line, which the page script rewrites as the choice changes.
                    self.fields[name].widget.attrs.update({
                        "data-alias": proposal.get("alias") or "", "data-mac": proposal.get("mac") or "",
                        "data-new-type": proposal.get("new_port_type") or "",
                        "data-set-label": "false" if proposal.get("set_label") is False else "true",
                        "data-new-name-field": f"{deviation.pk}__new_port"})
                if spec.get("create_option") and proposal.get("duplicate"):
                    # "Use existing vmnicN": keep the adapter's own interface as the port (added by the page script).
                    self.fields[name].widget.attrs.update({
                        "data-existing-value": str(proposal["duplicate"]),
                        "data-existing-name": proposal.get("alias") or "interface",
                        "data-existing-label": f"Use existing {proposal.get('alias') or 'interface'}"})
                if spec.get("shown_when"):  # shown only while that input has one of these values (see the templates)
                    when = spec["shown_when"]
                    self.fields[name].widget.attrs["data-shown-when"] = \
                        f"{deviation.pk}__{when['input']}={'|'.join(when['values'])}"
                if spec.get("create_for"):  # shown only while that picker is on "Create new …" (see the templates)
                    self.fields[name].widget.attrs["data-create-for"] = f"{deviation.pk}__{spec['create_for']}"
                    # The page script makes shown inputs required, except these.
                    if spec.get("optional") or spec["name"] in OPTIONAL_CREATE_INPUTS:
                        self.fields[name].widget.attrs["data-create-optional"] = "true"
                names.append(name)
            for field_name, choices in (proposal.get("choices") or {}).items():
                from ..remediation.preview import _label, field_title

                name = f"{deviation.pk}__{field_name}"
                model = proposal.get("model")
                try:
                    model_class = get_model(model) if model else None
                except Exception:
                    model_class = None
                self.fields[name] = forms.ChoiceField(
                    choices=[(c, _label(model_class, field_name, c) if model_class else c.replace("_", " ").title())
                             for c in choices],
                    label=field_title(model_class, field_name),
                    initial=(proposal.get("fields") or {}).get(field_name))
                names.append(name)
            self.input_fields[deviation.pk] = names
            for name in names:
                if deviation.pk not in self.active:
                    self.fields[name].required = False
                widget = self.fields[name].widget
                if isinstance(widget, forms.CheckboxInput):
                    widget.attrs.setdefault("class", "form-check-input")
                elif isinstance(widget, forms.Select) and not widget.attrs.get("class"):
                    widget.attrs["class"] = "form-select form-select-sm"
                elif isinstance(widget, forms.TextInput):
                    widget.attrs.setdefault("class", "form-control form-control-sm")

    def clean(self):
        super().clean()
        # Module installs: "Create new bay" needs a name; two fixes can't add the same bay.
        new_bays = {}
        for deviation in self.deviations:
            proposal = deviation.proposed_change or {}
            name = f"{deviation.pk}__new_bay_name"
            if deviation.pk not in self.active or name not in self.fields:
                continue
            if self.cleaned_data.get(f"{deviation.pk}__module_bay") != NEW:
                continue
            bay_name = str(self.cleaned_data.get(name) or "").strip()
            if not bay_name:
                self.add_error(name, "Name the new bay.")
                continue
            key = ((proposal.get("fields") or {}).get("device"), bay_name.lower())
            if key in new_bays:
                self.add_error(name, f"Already added by the fix for {new_bays[key]}.")
            new_bays.setdefault(key, deviation.name)
        # Two fixes can't record different adapters on the same physical port.
        chosen = {}
        for deviation in self.deviations:
            proposal = deviation.proposed_change or {}
            if deviation.pk not in self.active or proposal.get("action") != "identify_port":
                continue
            name = f"{deviation.pk}__port"
            picked = self.cleaned_data.get(name)
            port = proposal.get("port") or getattr(picked, "pk", None)
            new_name = str(self.cleaned_data.get(f"{deviation.pk}__new_port") or "").strip()
            if picked == NEW and not new_name:
                self.add_error(f"{deviation.pk}__new_port", "Name the new interface.")
                continue
            if picked != NEW:
                new_name = ""  # only used with "Create new interface"
            if new_name:
                key = ("new", proposal.get("device"), new_name.lower())
                from dcim.models import Interface

                if Interface.objects.filter(device_id=proposal.get("device"), name__iexact=new_name).exists():
                    self.add_error(f"{deviation.pk}__new_port", f"{new_name} already exists: choose it as the port.")
                elif key in chosen:
                    self.add_error(f"{deviation.pk}__new_port", f"Already used for {chosen[key]}.")
                chosen.setdefault(key, proposal.get("alias") or deviation.name)
                continue
            if port is None:
                if name in self.fields:
                    self.add_error(name, "Choose the port, or Create new interface.")
                continue
            if port in chosen:
                message = f"Already chosen for {chosen[port]}: pick a different port."
                if name in self.fields:
                    self.add_error(name, message)
                else:
                    raise ValidationError(f"{proposal.get('alias')}: {message}")
            chosen.setdefault(port, proposal.get("alias") or deviation.name)
        # IP addresses assigned to an interface: the interface must be on the chosen device or VM.
        for deviation in self.deviations:
            proposal = deviation.proposed_change or {}
            if deviation.pk not in self.active or not any(
                    spec.get("name") == "assign_interface" for spec in proposal.get("required_inputs") or []):
                continue
            values = {name: self.cleaned_data.get(f"{deviation.pk}__{name}") for name in ASSIGN_INPUTS}
            try:
                interface_choice(values)
            except ApplyError as exc:
                # Under the picker to fill in: the device/VM, else its interface.
                parent, port = ("assign_vm", "assign_vminterface") if values.get("assign_to") == "vm" else \
                    ("assign_device", "assign_interface")
                field = None
                if values.get("assign_to") in ("device", "vm"):
                    field = f"{deviation.pk}__{port if values.get(parent) else parent}"
                self.add_error(field, str(exc))
        if self.branching:
            target = self.cleaned_data.get("target")
            if target == RemediationTargetChoices.BRANCH and not (self.cleaned_data.get("branch") or
                                                                  self.cleaned_data.get("new_branch")):
                raise ValidationError("Choose an existing branch or enter a name for a new one.")
            if self.cleaned_data.get("branch") and self.cleaned_data.get("new_branch"):
                raise ValidationError("Choose an existing branch or a new name, not both.")
        return self.cleaned_data

    def inputs(self):
        result = {}
        for deviation in self.deviations:
            if deviation.pk not in self.active:
                continue
            values = {}
            for name in self.input_fields.get(deviation.pk, []):
                value = self.cleaned_data.get(name)
                if hasattr(value, "pk"):
                    value = value.pk
                if value is True:
                    value = "yes"
                if value not in (None, ""):
                    values[name.split("__", 1)[1]] = value
            result[str(deviation.pk)] = values
        return result
