"""
SSH session log for the device collector (Drift settings → SSH session log).

Sessions are recorded in memory while the collector's worker threads run (no database access there), then saved in
one go from the main thread by save_sessions(). Every response passes through mask() inside the thread that holds
the credential's secret_scope, so the credential's own secrets and secret-looking config lines never reach the log.
"""
import functools
import json
import logging
import re
import time

from django.utils import timezone

from ..choices import SSHSessionPurposeChoices, SSHSessionStatusChoices as Status
from ..constants import SSH_LOG_OUTPUT_LIMIT
from ..secrets import sanitise
from .base import AuthenticationFailed, CollectorError

logger = logging.getLogger("netbox_drift.collectors.session_log")

# Config lines whose value follows an optional encryption type: "password 7 0822455D0A16", "enable secret 5 $1$..",
# "tacacs-server key 7 ...", "key-string ...". sanitise() alone would only redact the type digit.
_CONFIG_SECRET = re.compile(
    r"(?im)\b(password|secret|community|key-string|key|passphrase|pre-shared-key)([ \t]+)(\d{1,2}[ \t]+)?(\S+)")

# A reply that is the device refusing the command, e.g. OS10's "% Error: Unrecognized command." (also what OS10 says
# when the account's role may not run it) or IOS's "% Invalid input detected".
_CLI_ERROR = re.compile(r"^\s*(% ?(?:error|invalid|incomplete|ambiguous|unrecognized|unknown)[^\n]*)", re.I)

RECORDED_METHODS = {"send_command": None, "send_command_timing": None, "enable": "enable"}


def mask(text):
    """Remove secrets from a response: secret-looking config lines first (before sanitise() touches the type
    digit and hides the value from the pattern), then the credential's own values and the generic patterns."""
    text = _CONFIG_SECRET.sub(lambda m: f"{m.group(1)}{m.group(2)}{m.group(3) or ''}[redacted]", text)
    return sanitise(text)


def _as_text(value):
    if value is None:
        return ""
    if isinstance(value, str):
        return value
    try:
        return json.dumps(value, indent=1, default=str)  # TextFSM results are lists of dicts
    except (TypeError, ValueError):
        return str(value)


class SessionRecorder:
    """One SSH connection attempt: who, where, how, and each command with its (masked) response."""

    def __init__(self, device, host, port, driver, credential, purpose=SSHSessionPurposeChoices.COLLECTION):
        self.session = {
            "device_id": getattr(device, "pk", None), "device_name": str(getattr(device, "name", "") or "")[:200],
            "host": str(host)[:255], "port": port or 22, "driver": driver[:50],
            "credential_id": getattr(credential, "pk", None),
            "credential_name": str(getattr(credential, "name", "") or "")[:100],
            "username": str(getattr(credential, "username", "") or "")[:200],
            "purpose": purpose, "started": timezone.now(), "finished": None, "status": Status.SUCCESS, "error": "",
        }
        self.commands = []

    def wrap(self, connection):
        """Record calls on this connection object (Netmiko, or NAPALM's underlying Netmiko connection)."""
        if connection is None:
            return connection
        for method, label in RECORDED_METHODS.items():
            original = getattr(connection, method, None)
            if original is None or getattr(original, "_drift_recorded", False):
                continue
            setattr(connection, method, self._recording(original, label))
        return connection

    def _recording(self, original, label):
        @functools.wraps(original)
        def call(*args, **kwargs):
            command = label or (args[0] if args else kwargs.get("command_string", ""))
            started, clock = timezone.now(), time.monotonic()
            try:
                result = original(*args, **kwargs)
            except Exception as exc:
                self.add(command, "", started, clock, error=f"{type(exc).__name__}: {exc}")
                raise
            self.add(command, result, started, clock)
            return result

        call._drift_recorded = True
        return call

    def add(self, command, output, started, clock, error=""):
        text = mask(_as_text(output))
        if not error and (match := _CLI_ERROR.match(text)):
            error = f"Device replied with an error: {match.group(1).strip()}"
        truncated = len(text) > SSH_LOG_OUTPUT_LIMIT
        self.commands.append({
            "sequence": len(self.commands) + 1, "command": mask(str(command))[:500],
            "output": text[:SSH_LOG_OUTPUT_LIMIT], "started": started, "truncated": truncated,
            "duration_ms": max(0, int((time.monotonic() - clock) * 1000)), "error": mask(error)[:500],
        })

    def finish(self, exc=None):
        """Close the session; `exc` is the exception the connection ended with (None for success)."""
        self.session["finished"] = timezone.now()
        if exc is None:
            return
        if isinstance(exc, AuthenticationFailed):
            self.session["status"] = Status.AUTH_FAILED
        elif isinstance(exc, CollectorError) and str(exc).startswith("Connection failed"):
            self.session["status"] = Status.CONNECT_FAILED
        else:
            self.session["status"] = Status.ERROR
        message = str(exc) if isinstance(exc, CollectorError) else f"{type(exc).__name__}: {exc}"
        self.session["error"] = mask(message)[:500]


def save_sessions(recorders, data_source, snapshot=None):
    """Store recorded sessions (main thread). Never raises: a logging problem must not fail a collection."""
    from ..models import SSHCommand, SSHSession

    recorders = [r for r in recorders if r is not None]
    if not recorders:
        return 0
    try:
        for recorder in recorders:
            if recorder.session["finished"] is None:
                recorder.finish()
        sessions = SSHSession.objects.bulk_create([
            SSHSession(data_source=data_source, in_snapshot=snapshot, command_count=len(r.commands), **r.session)
            for r in recorders])
        SSHCommand.objects.bulk_create([
            SSHCommand(session=session, **command)
            for session, recorder in zip(sessions, recorders) for command in recorder.commands], batch_size=200)
        return len(sessions)
    except Exception:
        logger.exception("Could not save the SSH session log for %s", data_source)
        return 0


def prune_sessions(now=None):
    """Delete sessions older than the retention setting. Runs even while logging is off, so old logs age out."""
    import datetime

    from ..constants import plugin_setting
    from ..models import SSHSession

    days = int(plugin_setting("ssh_log_retention_days") or 7)
    old = SSHSession.objects.filter(started__lt=(now or timezone.now()) - datetime.timedelta(days=days))
    count = old.count()
    old.delete()
    return count
