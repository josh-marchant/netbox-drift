"""The suppression form's preview, limited to people who can save the form and to a bounded amount of work."""
import copy
import json
import os
import subprocess
import sys

from django.core.exceptions import PermissionDenied
from django.shortcuts import render

from .deviations import SuppressionPreviewView as PreviewView

# Prints the indexes of the texts a pattern is found in. Reads [pattern, texts] as JSON.
_SEARCH = ("import json, re, sys; pattern, texts = json.load(sys.stdin); search = re.compile(pattern).search; "
           "print(json.dumps([i for i, text in enumerate(texts) if search(text)]))")


class PatternError(Exception):
    pass


def _python():
    """The Python interpreter. Under uWSGI sys.executable is uWSGI itself."""
    if os.path.basename(sys.executable or "").lower().startswith("python"):
        return sys.executable
    return os.path.join(sys.prefix, "bin", "python3")


def search_all(pattern, texts, timeout):
    """
    The indexes of the texts the pattern is found in. Python can't stop a regular expression once it has started, and
    some patterns take practically for ever, so it runs in a separate process that is ended after `timeout` seconds.
    """
    try:
        result = subprocess.run([_python(), "-I", "-S", "-c", _SEARCH], input=json.dumps([pattern, texts]),
                                capture_output=True, text=True, timeout=timeout, check=True, env={})
        return json.loads(result.stdout)
    except subprocess.TimeoutExpired:
        raise PatternError("“Name or key matches” took too long to check. Use a simpler pattern.") from None
    except (OSError, subprocess.CalledProcessError, ValueError):
        raise PatternError("“Name or key matches” couldn't be checked, so there's no preview.") from None


class SuppressionPreviewView(PreviewView):
    """The preview runs a pattern the user typed, so it needs the permission to add or change suppressions."""

    MAX_PATTERN = 300  # as on the model
    MAX_ROWS = 20_000
    TIMEOUT = 3  # seconds

    def get(self, request):
        if not any(request.user.has_perm(f"netbox_drift.{action}_suppression") for action in ("add", "change")):
            raise PermissionDenied
        if len(request.GET.get("key_regex", "").strip()) > self.MAX_PATTERN:
            return render(request, "netbox_drift/htmx/suppression_preview.html", {
                "has_criteria": True,
                "error": f"“Name or key matches” can be at most {self.MAX_PATTERN} characters."})
        return super().get(request)

    def _matches(self, request, probe, existing):
        if probe.key_regex:
            without_pattern = copy.copy(probe)
            without_pattern.key_regex = ""
            probe.matching = lambda queryset: self._search(probe.key_regex, without_pattern.matching(queryset))
        try:
            return super()._matches(request, probe, existing)
        except PatternError as exc:
            return {"error": str(exc)}

    def _search(self, pattern, rows):
        if len(rows) > self.MAX_ROWS:
            raise PatternError("Too many deviations to check a pattern against. Fill in another field as well.")
        # The same text Suppression.criteria_match searches.
        found = search_all(pattern, [f"{d.name}\n{d.key_str}" for d in rows], self.TIMEOUT)
        return [rows[index] for index in found]
