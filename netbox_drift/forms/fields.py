"""Form fields used instead of raw JSON boxes."""
import ipaddress
import re

from django import forms
from django.core.exceptions import ValidationError
from django.http import QueryDict


class LinesField(forms.CharField):
    """A list entered one item per line (blank lines ignored). `item_validator(text) -> value` may raise."""

    def __init__(self, *args, item_validator=None, rows=3, **kwargs):
        kwargs.setdefault("required", False)
        kwargs.setdefault("widget", forms.Textarea(attrs={"rows": rows, "class": "font-monospace"}))
        super().__init__(*args, **kwargs)
        self.item_validator = item_validator

    def prepare_value(self, value):
        if isinstance(value, (list, tuple)):
            return "\n".join(str(v) for v in value)
        return value

    def to_python(self, value):
        if isinstance(value, (list, tuple)):
            items = [str(v).strip() for v in value]
        else:
            items = [line.strip() for line in str(value or "").splitlines()]
        items = [i for i in items if i]
        if self.item_validator is None:
            return items
        result, errors = [], []
        for item in items:
            try:
                result.append(self.item_validator(item))
            except (ValueError, ValidationError) as exc:
                errors.append(f"{item}: {exc.messages[0] if isinstance(exc, ValidationError) else exc}")
        if errors:
            raise ValidationError(errors)
        return result


def network(text):
    """'10.0.0.0/8' or a single address -> canonical network string."""
    try:
        return str(ipaddress.ip_network(text, strict=False))
    except ValueError:
        raise ValueError("not a valid network (e.g. 10.1.2.0/24)") from None


def ip_address(text):
    """A single IPv4 or IPv6 address -> canonical string."""
    try:
        return str(ipaddress.ip_address(text.strip()))
    except ValueError:
        raise ValueError("not a valid IP address (e.g. 10.0.0.53)") from None


def dns_zone(text):
    """A DNS zone name ('corp.example.com', '20.10.in-addr.arpa'), lower case without the trailing dot."""
    zone = text.strip().lower().rstrip(".")
    if not re.fullmatch(r"[0-9a-z_-]+(\.[0-9a-z_-]+)+", zone):
        raise ValueError("not a valid zone name (e.g. corp.example.com or 20.10.in-addr.arpa)")
    return zone


def tcp_port(text):
    try:
        port = int(text.strip())
    except ValueError:
        port = 0
    if not 1 <= port <= 65535:
        raise ValueError("not a port number (1-65535)")
    return port


def network_or_exclusion(text):
    """A network, or '!network' for a block to leave out of the networks around it."""
    text = text.strip()
    if text.startswith("!"):
        return "!" + network(text[1:].strip())
    return network(text)


def regex(text):
    try:
        re.compile(text)
    except re.error as exc:
        raise ValueError(f"invalid pattern ({exc})") from None
    return text


_SUBTREE = "(/|$)"


def exact_pattern(name, subtree=False):
    """
    The filter pattern for a name picked from a list: exactly that name ('^Prod$'), or for a folder or resource pool
    path that path and everything below it ('^Prod/Web(/|$)').
    """
    return f"^{re.escape(name)}{_SUBTREE if subtree else '$'}"


def picked_name(pattern, subtree=False):
    """The name exact_pattern() made `pattern` from, or None for a pattern written by hand."""
    pattern, end = str(pattern), _SUBTREE if subtree else "$"
    if not (pattern.startswith("^") and pattern.endswith(end)) or len(pattern) <= len(end) + 1:
        return None
    inner = pattern[1:-len(end)]
    name = re.sub(r"\\(.)", r"\1", inner)
    return name if re.escape(name) == inner else None


def split_patterns(patterns, subtree=False):
    """Stored filter patterns -> (names picked from a list, patterns written by hand), each in their order."""
    names, others = [], []
    for pattern in patterns or []:
        name = picked_name(pattern, subtree)
        (names if name is not None else others).append(name if name is not None else pattern)
    return names, others


def join_patterns(names, patterns, subtree=False):
    """Picked names and hand-written patterns -> the stored list (picked first, no duplicates)."""
    return list(dict.fromkeys([exact_pattern(n, subtree) for n in names or []] + list(patterns or [])))


class QueryStringField(forms.CharField):
    """
    A NetBox list filter entered the way it appears in the browser's address bar after '?', e.g.
    'status=active&role=core-switch&site=lon-hq'. Stored as {"status": ["active"], ...}.
    """

    def __init__(self, *args, **kwargs):
        kwargs.setdefault("required", False)
        kwargs.setdefault("widget", forms.TextInput(attrs={"class": "font-monospace",
                                                            "placeholder": "status=active&role=core-switch"}))
        super().__init__(*args, **kwargs)

    def prepare_value(self, value):
        if isinstance(value, dict):
            query = QueryDict(mutable=True)
            for key, item in value.items():
                query.setlist(key, [str(v) for v in (item if isinstance(item, (list, tuple)) else [item])])
            return query.urlencode(safe="/:,")
        return value

    def to_python(self, value):
        if isinstance(value, dict):
            return value
        text = str(value or "").strip()
        if "?" in text:  # a whole URL pasted from the browser
            text = text.split("?", 1)[1]
        text = text.split("#", 1)[0]
        query = QueryDict(text)
        return {key: query.getlist(key) for key in query if key not in ("page", "per_page", "sort", "export")}


class _ChoiceListMixin:
    template_name = "netbox_drift/widgets/choice_list.html"
    option_help = None  # {value: "help text"}: shown under each option, and the list is then stacked

    def __init__(self, *args, option_help=None, grid=False, **kwargs):
        """grid=True lays short options out in even columns instead of a wrapping line."""
        super().__init__(*args, **kwargs)
        if option_help is not None:
            self.option_help = option_help
        self.grid = grid

    def create_option(self, name, value, label, selected, index, subindex=None, attrs=None):
        option = super().create_option(name, value, label, selected, index, subindex=subindex, attrs=attrs)
        option["help"] = (self.option_help or {}).get(str(value), "")
        return option

    def get_context(self, name, value, attrs):
        context = super().get_context(name, value, attrs)
        context["widget"]["stacked"] = bool(self.option_help)
        context["widget"]["grid"] = self.grid
        return context


class CheckboxList(_ChoiceListMixin, forms.CheckboxSelectMultiple):
    """
    Tick-box list that renders correctly in NetBox. Never use forms.CheckboxSelectMultiple or forms.RadioSelect in
    this plugin: NetBox's input.html override adds class="form-control" to every option input (see the template).
    """


class RadioList(_ChoiceListMixin, forms.RadioSelect):
    """Radio-button list that renders correctly in NetBox (see CheckboxList)."""
